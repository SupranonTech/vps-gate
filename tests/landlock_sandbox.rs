use std::collections::BTreeMap;
use std::fs;
use std::io::{self, Write};
use std::path::PathBuf;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};

use vps_gate::exec::execute_plan;
use vps_gate::landlock::{kernel_abi_version, LandlockMode, LandlockSpec};
use vps_gate::policy::{EffectiveLimits, ExecutionPlan};

static COUNTER: AtomicUsize = AtomicUsize::new(0);

#[derive(Clone, Default)]
struct SharedBuf(Arc<Mutex<Vec<u8>>>);

impl SharedBuf {
    fn text(&self) -> String {
        String::from_utf8_lossy(&self.0.lock().unwrap()).into_owned()
    }
}

impl Write for SharedBuf {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        self.0.lock().unwrap().extend_from_slice(buf);
        Ok(buf.len())
    }
    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

fn temp_dir(label: &str) -> PathBuf {
    let id = COUNTER.fetch_add(1, Ordering::SeqCst);
    let dir = std::env::temp_dir().join(format!(
        "vps_gate_ll_{}_{}_{}",
        std::process::id(),
        label,
        id
    ));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).unwrap();
    dir
}

fn limits() -> EffectiveLimits {
    EffectiveLimits {
        timeout_secs: 5,
        cpu_secs: 5,
        memory_mb: 256,
        max_output_bytes: 65_536,
        fsize_mb: 16,
    }
}

#[test]
fn landlock_kernel_blocks_secret_read_and_write_even_if_argv_bypassed() {
    let abi = kernel_abi_version().expect("expected Linux Landlock ABI >= 1 on test host");
    assert!(abi >= 1);

    let base = temp_dir("enforce");
    let allowed = base.join("allowed");
    let secret = base.join("secret");
    fs::create_dir_all(&allowed).unwrap();
    fs::create_dir_all(&secret).unwrap();

    let good_file = allowed.join("app.log");
    let secret_file = secret.join("prod.env");
    fs::write(&good_file, "healthy\n").unwrap();
    fs::write(&secret_file, "API_SECRET=do_not_leak\n").unwrap();

    // 1. Reading inside allowed root succeeds under Landlock Enforce
    let ok_plan = ExecutionPlan {
        rule_id: "ll-read-good".into(),
        binary: PathBuf::from("/usr/bin/cat"),
        args: vec![good_file.to_string_lossy().into_owned()],
        env: BTreeMap::new(),
        limits: limits(),
        no_new_privs: true,
        landlock: LandlockSpec {
            mode: LandlockMode::Enforce,
            binary: PathBuf::from("/usr/bin/cat"),
            read_paths: vec![allowed.clone()],
            write_paths: vec![],
        },
    };
    let out = SharedBuf::default();
    let err = SharedBuf::default();
    let res = execute_plan(&ok_plan, out.clone(), err.clone()).unwrap();
    assert!(res.landlock_enforced);
    assert_eq!(res.exit_code, 0, "stderr: {}", err.text());
    assert_eq!(out.text(), "healthy\n");

    // 2. Reading outside allowed root (simulating TOCTOU / rogue child) is kernel-blocked with EACCES
    let deny_read = ExecutionPlan {
        rule_id: "ll-read-secret".into(),
        binary: PathBuf::from("/usr/bin/cat"),
        args: vec![secret_file.to_string_lossy().into_owned()],
        env: BTreeMap::new(),
        limits: limits(),
        no_new_privs: true,
        landlock: LandlockSpec {
            mode: LandlockMode::Enforce,
            binary: PathBuf::from("/usr/bin/cat"),
            read_paths: vec![allowed.clone()],
            write_paths: vec![],
        },
    };
    let out2 = SharedBuf::default();
    let err2 = SharedBuf::default();
    let res2 = execute_plan(&deny_read, out2.clone(), err2.clone()).unwrap();
    assert!(res2.landlock_enforced);
    assert_ne!(res2.exit_code, 0);
    assert!(out2.text().is_empty(), "secret leaked: {}", out2.text());
    assert!(
        err2.text().contains("Permission denied"),
        "expected kernel EACCES, got: {}",
        err2.text()
    );

    // 3. Writing into a read-only allowed directory is kernel-blocked with EACCES
    let target_write = allowed.join("pwn.txt");
    let deny_write = ExecutionPlan {
        rule_id: "ll-write-denied".into(),
        binary: PathBuf::from("/usr/bin/touch"),
        args: vec![target_write.to_string_lossy().into_owned()],
        env: BTreeMap::new(),
        limits: limits(),
        no_new_privs: true,
        landlock: LandlockSpec {
            mode: LandlockMode::Enforce,
            binary: PathBuf::from("/usr/bin/touch"),
            read_paths: vec![allowed.clone()],
            write_paths: vec![],
        },
    };
    let err3 = SharedBuf::default();
    let res3 = execute_plan(&deny_write, SharedBuf::default(), err3.clone()).unwrap();
    assert!(res3.landlock_enforced);
    assert_ne!(res3.exit_code, 0);
    assert!(
        !target_write.exists(),
        "file should not have been created under read-only Landlock"
    );
    assert!(
        err3.text().contains("Permission denied"),
        "expected kernel EACCES on write, got: {}",
        err3.text()
    );

    let _ = fs::remove_dir_all(&base);
}
