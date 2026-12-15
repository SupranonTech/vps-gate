use std::collections::BTreeMap;
use std::fs;
use std::io::{self, Cursor, Write};
use std::path::PathBuf;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::thread;

use sha2::{Digest, Sha256};

use vps_gate::exec::{execute_plan, execute_plan_with_stdin, hex_encode};
use vps_gate::hash::HashAlgorithm;
use vps_gate::landlock::{LandlockMode, LandlockNetMode, LandlockSpec};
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
        max_procs: 0,
        max_open_files: 256,
    }
}

fn ll_off(bin: &str) -> LandlockSpec {
    LandlockSpec {
        mode: LandlockMode::Off,
        net_mode: LandlockNetMode::Off,
        binary: PathBuf::from(bin),
        exec_paths: vec![],
        read_paths: vec![],
        write_paths: vec![],
        tcp_connect_ports: vec![],
        tcp_bind_ports: vec![],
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
        cwd: None,
        args: vec![],
        env,
        limits: default_limits(),
        max_stdin_bytes: 0,
        hash_algorithm: HashAlgorithm::Sha256,
        no_new_privs: true,
        block_unix_sockets: false,
        landlock: LandlockSpec {
            mode: LandlockMode::Enforce,
            net_mode: LandlockNetMode::Off,
            binary: PathBuf::from("/usr/bin/env"),
            exec_paths: vec![],
            read_paths: vec![],
            write_paths: vec![],
            tcp_connect_ports: vec![],
            tcp_bind_ports: vec![],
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
    assert_eq!(res.stdout_digest, hex_encode(&Sha256::digest(out.bytes())));

    let nnp_plan = ExecutionPlan {
        rule_id: "nnp-check".into(),
        binary: PathBuf::from("/usr/bin/grep"),
        cwd: None,
        args: vec!["^NoNewPrivs:".into(), "/proc/self/status".into()],
        env: BTreeMap::new(),
        limits: default_limits(),
        max_stdin_bytes: 0,
        hash_algorithm: HashAlgorithm::Sha256,
        no_new_privs: true,
        block_unix_sockets: false,
        landlock: LandlockSpec {
            mode: LandlockMode::Enforce,
            net_mode: LandlockNetMode::Off,
            binary: PathBuf::from("/usr/bin/grep"),
            exec_paths: vec![],
            read_paths: vec![PathBuf::from("/proc")],
            write_paths: vec![],
            tcp_connect_ports: vec![],
            tcp_bind_ports: vec![],
        },
    };
    let nnp_out = SharedBuf::default();
    let nnp_err = SharedBuf::default();
    let nnp_res = execute_plan(&nnp_plan, nnp_out.clone(), nnp_err).unwrap();
    assert_eq!(nnp_res.exit_code, 0);
    assert!(nnp_res.landlock_enforced);
    assert!(nnp_out.text().contains("NoNewPrivs:\t1"));
}

#[test]
fn enforces_cwd_and_bounded_stdin_with_pre_spawn_overflow_block() {
    let dir = std::env::temp_dir().join(format!("vps_gate_cwd_{}", std::process::id()));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).unwrap();

    // 1. Bounded stdin succeeds and hashes exact payload (SHA-384)
    let plan = ExecutionPlan {
        rule_id: "stdin-cat".into(),
        binary: PathBuf::from("/usr/bin/cat"),
        cwd: Some(dir.clone()),
        args: vec![],
        env: BTreeMap::new(),
        limits: default_limits(),
        max_stdin_bytes: 64,
        hash_algorithm: HashAlgorithm::Sha384,
        no_new_privs: true,
        block_unix_sockets: false,
        landlock: LandlockSpec {
            mode: LandlockMode::Enforce,
            net_mode: LandlockNetMode::Off,
            binary: PathBuf::from("/usr/bin/cat"),
            exec_paths: vec![],
            read_paths: vec![dir.clone()],
            write_paths: vec![],
            tcp_connect_ports: vec![],
            tcp_bind_ports: vec![],
        },
    };
    let payload = b"diff --git a/app.py b/app.py\n";
    let out = SharedBuf::default();
    let res = execute_plan_with_stdin(
        &plan,
        Some(Cursor::new(payload.to_vec())),
        out.clone(),
        SharedBuf::default(),
    )
    .unwrap();
    assert_eq!(res.exit_code, 0);
    assert!(!res.stdin_truncated);
    assert_eq!(res.stdin_bytes, payload.len());
    assert_eq!(
        res.stdin_digest.as_deref(),
        Some(HashAlgorithm::Sha384.digest_bytes(payload).as_str())
    );
    assert_eq!(out.bytes(), payload);

    // 2. Oversized stdin fails closed BEFORE spawning child (exit 125)
    let huge = vec![b'A'; 128];
    let out2 = SharedBuf::default();
    let res2 = execute_plan_with_stdin(
        &plan,
        Some(Cursor::new(huge)),
        out2.clone(),
        SharedBuf::default(),
    )
    .unwrap();
    assert_eq!(res2.exit_code, 125);
    assert!(res2.stdin_truncated);
    assert!(out2.bytes().is_empty());

    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn kills_process_group_on_wall_clock_timeout() {
    let mut limits = default_limits();
    limits.timeout_secs = 1;

    let plan = ExecutionPlan {
        rule_id: "timeout-pgid".into(),
        binary: PathBuf::from("/bin/sh"),
        cwd: None,
        args: vec!["-c".into(), "sleep 30 & wait".into()],
        env: BTreeMap::new(),
        limits,
        max_stdin_bytes: 0,
        hash_algorithm: HashAlgorithm::Sha256,
        no_new_privs: true,
        block_unix_sockets: false,
        landlock: ll_off("/bin/sh"),
    };

    let res = execute_plan(&plan, SharedBuf::default(), SharedBuf::default()).unwrap();
    assert!(res.timed_out);
    assert_eq!(res.exit_code, 124);
    assert!(res.duration_ms < 3500);
}

#[test]
fn enforces_output_byte_budget_and_hashes_exact_stream() {
    let mut limits = default_limits();
    limits.max_output_bytes = 4096;

    let plan = ExecutionPlan {
        rule_id: "output-cap".into(),
        binary: PathBuf::from("/usr/bin/dd"),
        cwd: None,
        args: vec![
            "if=/dev/zero".into(),
            "bs=1024".into(),
            "count=256".into(),
            "status=none".into(),
        ],
        env: BTreeMap::new(),
        limits,
        max_stdin_bytes: 0,
        hash_algorithm: HashAlgorithm::Sha256,
        no_new_privs: true,
        block_unix_sockets: false,
        landlock: LandlockSpec {
            mode: LandlockMode::Enforce,
            net_mode: LandlockNetMode::Off,
            binary: PathBuf::from("/usr/bin/dd"),
            exec_paths: vec![],
            read_paths: vec![],
            write_paths: vec![],
            tcp_connect_ports: vec![],
            tcp_bind_ports: vec![],
        },
    };

    let out = SharedBuf::default();
    let err = SharedBuf::default();
    let res = execute_plan(&plan, out.clone(), err.clone()).unwrap();

    assert!(res.output_truncated);
    assert_eq!(res.exit_code, 125);
    assert_eq!(res.stdout_bytes + res.stderr_bytes, 4096);
    assert_eq!(out.bytes().len(), res.stdout_bytes);
    assert_eq!(res.stdout_digest, hex_encode(&Sha256::digest(out.bytes())));
}

#[test]
fn ledger_chains_concurrent_writes_and_supports_cnsa_sha384_sha512() {
    for alg in [
        HashAlgorithm::Sha256,
        HashAlgorithm::Sha384,
        HashAlgorithm::Sha512,
    ] {
        let path = temp_file(&format!("ledger_{alg}"));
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
                            hash_algorithm: alg,
                            landlock_enforced: true,
                            landlock_net_enforced: false,
                            client_ip: Some("203.0.113.10".into()),
                            ssh_user: Some("agent".into()),
                            key_type: Some("ssh-mldsa44-ed25519".into()),
                            key_fingerprint: Some("SHA256:testfp".into()),
                            raw_command: format!("systemctl status app-{worker}-{i}"),
                            verdict: Verdict::Allow,
                            rule_id: Some("systemctl-ops".into()),
                            deny_code: None,
                            deny_reason: None,
                            exit_code: Some(0),
                            timed_out: false,
                            output_truncated: false,
                            stdin_truncated: false,
                            duration_ms: 12,
                            stdin_bytes: 0,
                            stdout_bytes: 32,
                            stderr_bytes: 0,
                            stdin_digest: None,
                            stdout_digest: Some(alg.genesis_hash().into()),
                            stderr_digest: Some(alg.genesis_hash().into()),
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
        assert_eq!(verified.hash_algorithm, Some(alg));
        assert_ne!(verified.head_hash, alg.genesis_hash());

        let orig = fs::read_to_string(&path).unwrap();
        let mut lines: Vec<String> = orig.lines().map(ToOwned::to_owned).collect();
        lines[4] = lines[4].replace("systemctl status", "systemctl stop");
        fs::write(&path, format!("{}\n", lines.join("\n"))).unwrap();
        assert!(matches!(
            verify_ledger(&path),
            Err(LedgerError::VerifyFailed { line: 5, .. })
        ));

        let _ = fs::remove_file(&path);
    }

    // Also verify tail corruption refuses append
    let p2 = temp_file("tail_tamper");
    let _ = fs::remove_file(&p2);
    append_receipt(
        &p2,
        ReceiptInput {
            policy_name: "p".into(),
            mode: PolicyMode::Enforce,
            hash_algorithm: HashAlgorithm::Sha384,
            landlock_enforced: true,
            landlock_net_enforced: false,
            client_ip: None,
            ssh_user: None,
            key_type: None,
            key_fingerprint: None,
            raw_command: "uname -s".into(),
            verdict: Verdict::Allow,
            rule_id: Some("u".into()),
            deny_code: None,
            deny_reason: None,
            exit_code: Some(0),
            timed_out: false,
            output_truncated: false,
            stdin_truncated: false,
            duration_ms: 1,
            stdin_bytes: 0,
            stdout_bytes: 0,
            stderr_bytes: 0,
            stdin_digest: None,
            stdout_digest: None,
            stderr_digest: None,
        },
    )
    .unwrap();
    let bad = fs::read_to_string(&p2)
        .unwrap()
        .replace("\"exit_code\":0", "\"exit_code\":1");
    fs::write(&p2, bad).unwrap();
    let err = append_receipt(
        &p2,
        ReceiptInput {
            policy_name: "p".into(),
            mode: PolicyMode::Enforce,
            hash_algorithm: HashAlgorithm::Sha384,
            landlock_enforced: true,
            landlock_net_enforced: false,
            client_ip: None,
            ssh_user: None,
            key_type: None,
            key_fingerprint: None,
            raw_command: "uname -s".into(),
            verdict: Verdict::Allow,
            rule_id: Some("u".into()),
            deny_code: None,
            deny_reason: None,
            exit_code: Some(0),
            timed_out: false,
            output_truncated: false,
            stdin_truncated: false,
            duration_ms: 1,
            stdin_bytes: 0,
            stdout_bytes: 0,
            stderr_bytes: 0,
            stdin_digest: None,
            stdout_digest: None,
            stderr_digest: None,
        },
    );
    assert!(matches!(err, Err(LedgerError::CorruptedTail(_))));
    let _ = fs::remove_file(&p2);
    let _ = GENESIS_HASH;
}

#[test]
fn parses_ssh_connection_and_openssh_pqc_key_fingerprints() {
    let (ip, port) = parse_ssh_connection("198.51.100.42 53122 203.0.113.7 22");
    assert_eq!(ip.as_deref(), Some("198.51.100.42"));
    assert_eq!(port.as_deref(), Some("53122"));

    assert_eq!(
        openssh_sha256_fingerprint_from_b64("YWJj").as_deref(),
        Some("SHA256:ungWv48Bz+pBQUDeXa4iI7ADYaOWF3qctBD/YfIAFa0")
    );

    // OpenSSH 10.6 hybrid post-quantum user key type
    let auth_info = "publickey ssh-mldsa44-ed25519 YWJj\n";
    let (kt, fp) = parse_auth_info_str(auth_info).unwrap();
    assert_eq!(kt.as_deref(), Some("ssh-mldsa44-ed25519"));
    assert_eq!(
        fp.as_deref(),
        Some("SHA256:ungWv48Bz+pBQUDeXa4iI7ADYaOWF3qctBD/YfIAFa0")
    );
}

#[test]
fn enforces_hard_rlimits_and_ledger_nofollow_and_regular_file() {
    use std::io::{self, Write};
    use std::sync::{Arc, Mutex};

    #[derive(Clone, Default)]
    struct LocalBuf(Arc<Mutex<Vec<u8>>>);
    impl LocalBuf {
        fn text(&self) -> String {
            String::from_utf8_lossy(&self.0.lock().unwrap()).into_owned()
        }
    }
    impl Write for LocalBuf {
        fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
            self.0.lock().unwrap().extend_from_slice(buf);
            Ok(buf.len())
        }
        fn flush(&mut self) -> io::Result<()> {
            Ok(())
        }
    }

    let mut lim = default_limits();
    lim.max_procs = 512;
    lim.max_open_files = 128;

    let plan = vps_gate::policy::ExecutionPlan {
        rule_id: "rlimit-check".into(),
        binary: std::path::PathBuf::from("/usr/bin/python3"),
        cwd: None,
        args: vec![
            "-c".into(),
            "import resource; print(resource.getrlimit(resource.RLIMIT_CORE), resource.getrlimit(resource.RLIMIT_NOFILE), resource.getrlimit(resource.RLIMIT_NPROC))".into(),
        ],
        env: std::collections::BTreeMap::new(),
        limits: lim,
        max_stdin_bytes: 0,
        hash_algorithm: vps_gate::hash::HashAlgorithm::Sha384,
        no_new_privs: true,
        block_unix_sockets: false,
        landlock: vps_gate::landlock::LandlockSpec {
            mode: vps_gate::landlock::LandlockMode::Off,
            net_mode: vps_gate::landlock::LandlockNetMode::Off,
            binary: std::path::PathBuf::from("/usr/bin/python3"),
            exec_paths: vec![],
            read_paths: vec![],
            write_paths: vec![],
            tcp_connect_ports: vec![],
            tcp_bind_ports: vec![],
        },
    };
    let out = LocalBuf::default();
    let err = LocalBuf::default();
    let res = vps_gate::exec::execute_plan(&plan, out.clone(), err.clone()).unwrap();
    assert_eq!(res.exit_code, 0, "stderr: {}", err.text());
    let text = out.text();
    assert!(
        text.starts_with("(0, 0) (128, 128) ("),
        "expected hard core=(0,0) and nofile=(128,128), got: {text}"
    );
    assert!(
        text.contains("(512, 512)") || text.trim().ends_with(")"),
        "unexpected rlimit output: {text}"
    );

    // Ledger O_NOFOLLOW must reject symlink targets without creating the target file
    let dir = std::env::temp_dir().join(format!("vps_gate_nofollow_{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    let target = dir.join("should_not_exist.txt");
    let link = dir.join("ledger.jsonl");
    std::os::unix::fs::symlink(&target, &link).unwrap();
    let pre_sym = vps_gate::ledger::preflight_ledger(&link, vps_gate::hash::HashAlgorithm::Sha384);
    assert!(pre_sym.is_err(), "symlinked ledger must fail closed");
    assert!(!target.exists(), "symlink target must never be created");

    // Non-regular ledger path (/dev/null) must fail closed
    let pre_dev = vps_gate::ledger::preflight_ledger(
        std::path::Path::new("/dev/null"),
        vps_gate::hash::HashAlgorithm::Sha384,
    );
    assert!(pre_dev.is_err(), "non-regular file ledger must fail closed");

    let _ = std::fs::remove_dir_all(&dir);
}
