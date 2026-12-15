use std::collections::BTreeMap;
use std::fs;
use std::io::{self, Write};
use std::path::PathBuf;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::thread;

use sha2::{Digest, Sha256};

use vps_gate::exec::{execute_plan, hex_encode};
use vps_gate::landlock::{LandlockMode, LandlockSpec};
use vps_gate::ledger::{
    append_receipt, verify_ledger, LedgerError, ReceiptInput, Verdict, GENESIS_HASH,
};
use vps_gate::policy::{EffectiveLimits, ExecutionPlan, PolicyMode};
use vps_gate::ssh::{
    openssh_sha256_fingerprint_from_b64, parse_auth_info_str, parse_ssh_connection,
};

static COUNTER: AtomicUsize = AtomicUsize::new(0);

#[derive(Clone, Default)]
struct SharedBuf(Arc<Mutex<Vec<u8>>>);

impl SharedBuf {
    fn bytes(&self) -> Vec<u8> {
        self.0.lock().unwrap().clone()
    }
    fn text(&self) -> String {
        String::from_utf8_lossy(&self.bytes()).into_owned()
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

fn temp_file(label: &str) -> PathBuf {
    let id = COUNTER.fetch_add(1, Ordering::SeqCst);
    std::env::temp_dir().join(format!(
        "vps_gate_exec_{}_{}_{}.jsonl",
        std::process::id(),
        label,
        id
    ))
}

fn default_limits() -> EffectiveLimits {
    EffectiveLimits {
        timeout_secs: 5,
        cpu_secs: 5,
        memory_mb: 256,
        max_output_bytes: 65_536,
        fsize_mb: 16,
    }
}

fn ll_off(bin: &str) -> LandlockSpec {
    LandlockSpec {
        mode: LandlockMode::Off,
        binary: PathBuf::from(bin),
        read_paths: vec![],
        write_paths: vec![],
    }
}

#[test]
fn scrubs_parent_environment_and_sets_no_new_privs() {
    std::env::set_var("VPS_GATE_SECRET_LEAK_TEST", "top-secret-value");

    let mut env = BTreeMap::new();
    env.insert("APP_MODE".to_string(), "readonly".to_string());

    let plan = ExecutionPlan {
        rule_id: "env-check".into(),
        binary: PathBuf::from("/usr/bin/env"),
        args: vec![],
        env,
        limits: default_limits(),
        no_new_privs: true,
        landlock: LandlockSpec {
            mode: LandlockMode::Enforce,
            binary: PathBuf::from("/usr/bin/env"),
            read_paths: vec![],
            write_paths: vec![],
        },
    };

    let out = SharedBuf::default();
    let err = SharedBuf::default();
    let res = execute_plan(&plan, out.clone(), err.clone()).unwrap();

    assert_eq!(res.exit_code, 0);
    assert!(res.landlock_enforced);
    assert!(!res.timed_out);
    assert!(!res.output_truncated);

    let text = out.text();
    assert!(
        !text.contains("VPS_GATE_SECRET_LEAK_TEST"),
        "leaked parent env: {text}"
    );
    assert!(
        text.contains("APP_MODE=readonly"),
        "missing policy env: {text}"
    );
    assert!(text.contains("PATH=/usr/sbin:/usr/bin:/sbin:/bin"));
    assert_eq!(res.stdout_sha256, hex_encode(&Sha256::digest(out.bytes())));

    let nnp_plan = ExecutionPlan {
        rule_id: "nnp-check".into(),
        binary: PathBuf::from("/usr/bin/grep"),
        args: vec!["^NoNewPrivs:".into(), "/proc/self/status".into()],
        env: BTreeMap::new(),
        limits: default_limits(),
        no_new_privs: true,
        landlock: LandlockSpec {
            mode: LandlockMode::Enforce,
            binary: PathBuf::from("/usr/bin/grep"),
            read_paths: vec![PathBuf::from("/proc")],
            write_paths: vec![],
        },
    };
    let nnp_out = SharedBuf::default();
    let nnp_err = SharedBuf::default();
    let nnp_res = execute_plan(&nnp_plan, nnp_out.clone(), nnp_err).unwrap();
    assert_eq!(nnp_res.exit_code, 0);
    assert!(nnp_res.landlock_enforced);
    assert!(
        nnp_out.text().contains("NoNewPrivs:\t1"),
        "expected NoNewPrivs: 1, got {:?}",
        nnp_out.text()
    );
}

#[test]
fn kills_process_group_on_wall_clock_timeout() {
    let mut limits = default_limits();
    limits.timeout_secs = 1;

    let plan = ExecutionPlan {
        rule_id: "timeout-pgid".into(),
        binary: PathBuf::from("/bin/sh"),
        args: vec!["-c".into(), "sleep 30 & wait".into()],
        env: BTreeMap::new(),
        limits,
        no_new_privs: true,
        landlock: ll_off("/bin/sh"),
    };

    let res = execute_plan(&plan, SharedBuf::default(), SharedBuf::default()).unwrap();
    assert!(res.timed_out, "expected timed_out = true, got {res:?}");
    assert_eq!(res.exit_code, 124);
    assert!(
        res.duration_ms < 3500,
        "timeout took too long: {}ms",
        res.duration_ms
    );
}

#[test]
fn enforces_output_byte_budget_and_hashes_exact_stream() {
    let mut limits = default_limits();
    limits.max_output_bytes = 4096;

    let plan = ExecutionPlan {
        rule_id: "output-cap".into(),
        binary: PathBuf::from("/usr/bin/dd"),
        args: vec![
            "if=/dev/zero".into(),
            "bs=1024".into(),
            "count=256".into(),
            "status=none".into(),
        ],
        env: BTreeMap::new(),
        limits,
        no_new_privs: true,
        landlock: LandlockSpec {
            mode: LandlockMode::Enforce,
            binary: PathBuf::from("/usr/bin/dd"),
            read_paths: vec![],
            write_paths: vec![],
        },
    };

    let out = SharedBuf::default();
    let err = SharedBuf::default();
    let res = execute_plan(&plan, out.clone(), err.clone()).unwrap();

    assert!(
        res.output_truncated,
        "expected output_truncated = true, got {res:?}"
    );
    assert_eq!(res.exit_code, 125);
    assert_eq!(res.stdout_bytes + res.stderr_bytes, 4096);
    assert_eq!(out.bytes().len(), res.stdout_bytes);
    assert_eq!(res.stdout_sha256, hex_encode(&Sha256::digest(out.bytes())));
}

#[test]
fn ledger_chains_concurrent_writes_and_detects_tampering() {
    let path = temp_file("ledger");
    let _ = fs::remove_file(&path);

    let mut handles = Vec::new();
    for worker in 0..4 {
        let p = path.clone();
        handles.push(thread::spawn(move || {
            for i in 0..3 {
                append_receipt(
                    &p,
                    ReceiptInput {
                        policy_name: "ops-agent".into(),
                        mode: PolicyMode::Enforce,
                        landlock_enforced: true,
                        client_ip: Some("203.0.113.10".into()),
                        ssh_user: Some("agent".into()),
                        key_type: Some("ssh-ed25519".into()),
                        key_fingerprint: Some("SHA256:testfp".into()),
                        raw_command: format!("systemctl status app-{worker}-{i}"),
                        verdict: Verdict::Allow,
                        rule_id: Some("systemctl-ops".into()),
                        deny_code: None,
                        deny_reason: None,
                        exit_code: Some(0),
                        timed_out: false,
                        output_truncated: false,
                        duration_ms: 12,
                        stdout_bytes: 32,
                        stderr_bytes: 0,
                        stdout_sha256: Some(GENESIS_HASH.into()),
                        stderr_sha256: Some(GENESIS_HASH.into()),
                    },
                )
                .unwrap();
            }
        }));
    }
    for h in handles {
        h.join().unwrap();
    }

    let verified = verify_ledger(&path).unwrap();
    assert_eq!(verified.entries, 12);
    assert_ne!(verified.head_hash, GENESIS_HASH);

    let orig = fs::read_to_string(&path).unwrap();
    let mut lines: Vec<String> = orig.lines().map(ToOwned::to_owned).collect();
    assert_eq!(lines.len(), 12);
    lines[4] = lines[4].replace("systemctl status", "systemctl stop");
    fs::write(&path, format!("{}\n", lines.join("\n"))).unwrap();

    match verify_ledger(&path) {
        Err(LedgerError::VerifyFailed { line: 5, .. }) => {}
        other => panic!("expected VerifyFailed at line 5, got {other:?}"),
    }

    let mut tail_tampered: Vec<String> = orig.lines().map(ToOwned::to_owned).collect();
    tail_tampered[11] = tail_tampered[11].replace("\"exit_code\":0", "\"exit_code\":1");
    fs::write(&path, format!("{}\n", tail_tampered.join("\n"))).unwrap();

    let append_res = append_receipt(
        &path,
        ReceiptInput {
            policy_name: "ops-agent".into(),
            mode: PolicyMode::Enforce,
            landlock_enforced: true,
            client_ip: None,
            ssh_user: None,
            key_type: None,
            key_fingerprint: None,
            raw_command: "systemctl status nginx".into(),
            verdict: Verdict::Allow,
            rule_id: Some("systemctl-ops".into()),
            deny_code: None,
            deny_reason: None,
            exit_code: Some(0),
            timed_out: false,
            output_truncated: false,
            duration_ms: 1,
            stdout_bytes: 0,
            stderr_bytes: 0,
            stdout_sha256: None,
            stderr_sha256: None,
        },
    );
    assert!(matches!(append_res, Err(LedgerError::CorruptedTail(_))));

    let _ = fs::remove_file(&path);
}

#[test]
fn parses_ssh_connection_and_computes_openssh_sha256_fingerprint() {
    let (ip, port) = parse_ssh_connection("198.51.100.42 53122 203.0.113.7 22");
    assert_eq!(ip.as_deref(), Some("198.51.100.42"));
    assert_eq!(port.as_deref(), Some("53122"));

    assert_eq!(
        openssh_sha256_fingerprint_from_b64("YWJj").as_deref(),
        Some("SHA256:ungWv48Bz+pBQUDeXa4iI7ADYaOWF3qctBD/YfIAFa0")
    );

    let auth_info = "publickey ssh-ed25519 YWJj\n";
    let (kt, fp) = parse_auth_info_str(auth_info).unwrap();
    assert_eq!(kt.as_deref(), Some("ssh-ed25519"));
    assert_eq!(
        fp.as_deref(),
        Some("SHA256:ungWv48Bz+pBQUDeXa4iI7ADYaOWF3qctBD/YfIAFa0")
    );
}
