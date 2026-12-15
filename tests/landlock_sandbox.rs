use std::collections::BTreeMap;
use std::fs;
use std::io::{self, Write};
use std::net::TcpListener;
use std::path::PathBuf;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::thread;

use vps_gate::exec::execute_plan;
use vps_gate::hash::HashAlgorithm;
use vps_gate::landlock::{kernel_abi_version, LandlockMode, LandlockNetMode, LandlockSpec};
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
        memory_mb: 0,
        max_output_bytes: 65_536,
        fsize_mb: 16,
        max_procs: 0,
        max_open_files: 256,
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

    let ok_plan = ExecutionPlan {
        rule_id: "ll-read-good".into(),
        binary: PathBuf::from("/usr/bin/cat"),
        cwd: None,
        args: vec![good_file.to_string_lossy().into_owned()],
        env: BTreeMap::new(),
        limits: limits(),
        max_stdin_bytes: 0,
        hash_algorithm: HashAlgorithm::Sha256,
        no_new_privs: true,
        block_unix_sockets: false,
        landlock: LandlockSpec {
            mode: LandlockMode::Enforce,
            net_mode: LandlockNetMode::Off,
            binary: PathBuf::from("/usr/bin/cat"),
            exec_paths: vec![],
            read_paths: vec![allowed.clone()],
            write_paths: vec![],
            tcp_connect_ports: vec![],
            tcp_bind_ports: vec![],
        },
    };
    let out = SharedBuf::default();
    let err = SharedBuf::default();
    let res = execute_plan(&ok_plan, out.clone(), err.clone()).unwrap();
    assert!(res.landlock_enforced);
    assert!(!res.landlock_net_enforced);
    assert_eq!(res.exit_code, 0, "stderr: {}", err.text());
    assert_eq!(out.text(), "healthy\n");

    let deny_read = ExecutionPlan {
        rule_id: "ll-read-secret".into(),
        binary: PathBuf::from("/usr/bin/cat"),
        cwd: None,
        args: vec![secret_file.to_string_lossy().into_owned()],
        env: BTreeMap::new(),
        limits: limits(),
        max_stdin_bytes: 0,
        hash_algorithm: HashAlgorithm::Sha256,
        no_new_privs: true,
        block_unix_sockets: false,
        landlock: LandlockSpec {
            mode: LandlockMode::Enforce,
            net_mode: LandlockNetMode::Off,
            binary: PathBuf::from("/usr/bin/cat"),
            exec_paths: vec![],
            read_paths: vec![allowed.clone()],
            write_paths: vec![],
            tcp_connect_ports: vec![],
            tcp_bind_ports: vec![],
        },
    };
    let out2 = SharedBuf::default();
    let err2 = SharedBuf::default();
    let res2 = execute_plan(&deny_read, out2.clone(), err2.clone()).unwrap();
    assert!(res2.landlock_enforced);
    assert_ne!(res2.exit_code, 0);
    assert!(out2.text().is_empty(), "secret leaked: {}", out2.text());
    assert!(err2.text().contains("Permission denied"));

    let target_write = allowed.join("pwn.txt");
    let deny_write = ExecutionPlan {
        rule_id: "ll-write-denied".into(),
        binary: PathBuf::from("/usr/bin/touch"),
        cwd: None,
        args: vec![target_write.to_string_lossy().into_owned()],
        env: BTreeMap::new(),
        limits: limits(),
        max_stdin_bytes: 0,
        hash_algorithm: HashAlgorithm::Sha256,
        no_new_privs: true,
        block_unix_sockets: false,
        landlock: LandlockSpec {
            mode: LandlockMode::Enforce,
            net_mode: LandlockNetMode::Off,
            binary: PathBuf::from("/usr/bin/touch"),
            exec_paths: vec![],
            read_paths: vec![allowed.clone()],
            write_paths: vec![],
            tcp_connect_ports: vec![],
            tcp_bind_ports: vec![],
        },
    };
    let err3 = SharedBuf::default();
    let res3 = execute_plan(&deny_write, SharedBuf::default(), err3.clone()).unwrap();
    assert!(res3.landlock_enforced);
    assert_ne!(res3.exit_code, 0);
    assert!(!target_write.exists());
    assert!(err3.text().contains("Permission denied"));

    let _ = fs::remove_dir_all(&base);
}

#[test]
fn landlock_v4_kernel_blocks_and_allows_tcp_ports() {
    let abi = kernel_abi_version().expect("expected Landlock kernel support");
    if abi < 4 {
        return;
    }

    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = listener.local_addr().unwrap().port();
    let srv = thread::spawn(move || {
        if let Ok((mut stream, _)) = listener.accept() {
            let _ = stream.write_all(b"OK_TCP\n");
        }
    });

    let py_connect = format!(
        "import socket, sys; s = socket.create_connection(('127.0.0.1', {port}), timeout=2); print(s.recv(32).decode().strip())"
    );

    // 1. DenyAll blocks outbound TCP connect at the Linux kernel level with EACCES
    let deny_tcp = ExecutionPlan {
        rule_id: "ll-net-deny".into(),
        binary: PathBuf::from("/usr/bin/python3"),
        cwd: None,
        args: vec!["-c".into(), py_connect.clone()],
        env: BTreeMap::new(),
        limits: limits(),
        max_stdin_bytes: 0,
        hash_algorithm: HashAlgorithm::Sha256,
        no_new_privs: true,
        block_unix_sockets: false,
        landlock: LandlockSpec {
            mode: LandlockMode::Off,
            net_mode: LandlockNetMode::DenyAll,
            binary: PathBuf::from("/usr/bin/python3"),
            exec_paths: vec![],
            read_paths: vec![],
            write_paths: vec![],
            tcp_connect_ports: vec![],
            tcp_bind_ports: vec![],
        },
    };
    let out_deny = SharedBuf::default();
    let err_deny = SharedBuf::default();
    let res_deny = execute_plan(&deny_tcp, out_deny.clone(), err_deny.clone()).unwrap();
    assert!(res_deny.landlock_net_enforced);
    assert_ne!(res_deny.exit_code, 0, "expected TCP connect blocked");
    assert!(
        err_deny.text().contains("PermissionError")
            || err_deny.text().contains("Permission denied"),
        "expected kernel EACCES on TCP connect, got: {}",
        err_deny.text()
    );

    // 2. AllowPorts with the exact target port permits the TCP connect
    let allow_tcp = ExecutionPlan {
        rule_id: "ll-net-allow".into(),
        binary: PathBuf::from("/usr/bin/python3"),
        cwd: None,
        args: vec!["-c".into(), py_connect],
        env: BTreeMap::new(),
        limits: limits(),
        max_stdin_bytes: 0,
        hash_algorithm: HashAlgorithm::Sha256,
        no_new_privs: true,
        block_unix_sockets: false,
        landlock: LandlockSpec {
            mode: LandlockMode::Off,
            net_mode: LandlockNetMode::AllowPorts,
            binary: PathBuf::from("/usr/bin/python3"),
            exec_paths: vec![],
            read_paths: vec![],
            write_paths: vec![],
            tcp_connect_ports: vec![port],
            tcp_bind_ports: vec![],
        },
    };
    let out_allow = SharedBuf::default();
    let err_allow = SharedBuf::default();
    let res_allow = execute_plan(&allow_tcp, out_allow.clone(), err_allow.clone()).unwrap();
    assert!(res_allow.landlock_net_enforced);
    assert_eq!(res_allow.exit_code, 0, "stderr: {}", err_allow.text());
    assert_eq!(out_allow.text().trim(), "OK_TCP");

    let _ = srv.join();
}

#[test]
fn landlock_blocks_symlink_creation_in_writable_dir() {
    let abi = kernel_abi_version().expect("expected Landlock kernel support");
    assert!(abi >= 1);

    let base = temp_dir("nosym");
    let writable = base.join("work");
    fs::create_dir_all(&writable).unwrap();

    let py = format!(
        "import os; os.symlink('/etc/passwd', '{}/evil_link')",
        writable.display()
    );
    let plan = ExecutionPlan {
        rule_id: "ll-nosym".into(),
        binary: PathBuf::from("/usr/bin/python3"),
        cwd: Some(writable.clone()),
        args: vec!["-c".into(), py],
        env: BTreeMap::new(),
        limits: limits(),
        max_stdin_bytes: 0,
        hash_algorithm: HashAlgorithm::Sha384,
        no_new_privs: true,
        block_unix_sockets: false,
        landlock: LandlockSpec {
            mode: LandlockMode::Enforce,
            net_mode: LandlockNetMode::Off,
            binary: PathBuf::from("/usr/bin/python3"),
            exec_paths: vec![],
            read_paths: vec![
                PathBuf::from("/usr/bin"),
                PathBuf::from("/usr/lib/python3"),
                PathBuf::from("/usr/lib/python3.12"),
                PathBuf::from("/usr/local/lib"),
            ],
            write_paths: vec![writable.clone()],
            tcp_connect_ports: vec![],
            tcp_bind_ports: vec![],
        },
    };
    let err = SharedBuf::default();
    let res = execute_plan(&plan, SharedBuf::default(), err.clone()).unwrap();
    assert_ne!(res.exit_code, 0, "symlink creation must be denied");
    assert!(
        err.text().contains("PermissionError") || err.text().contains("Permission denied"),
        "expected kernel EACCES on symlink, got: {}",
        err.text()
    );
    assert!(!writable.join("evil_link").exists());
    let _ = fs::remove_dir_all(&base);
}

#[test]
fn seccomp_blocks_udp_under_deny_all_and_abstract_unix_sockets() {
    // 1. UDP SOCK_DGRAM blocked by seccomp when net_mode = DenyAll
    let udp_plan = ExecutionPlan {
        rule_id: "sc-udp-deny".into(),
        binary: PathBuf::from("/usr/bin/python3"),
        cwd: None,
        args: vec![
            "-c".into(),
            "import socket; s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM); s.sendto(b'x', ('127.0.0.1', 9))".into(),
        ],
        env: BTreeMap::new(),
        limits: limits(),
        max_stdin_bytes: 0,
        hash_algorithm: HashAlgorithm::Sha384,
        no_new_privs: true,
        block_unix_sockets: false,
        landlock: LandlockSpec {
            mode: LandlockMode::Off,
            net_mode: LandlockNetMode::DenyAll,
            binary: PathBuf::from("/usr/bin/python3"),
            exec_paths: vec![],
            read_paths: vec![],
            write_paths: vec![],
            tcp_connect_ports: vec![],
            tcp_bind_ports: vec![],
        },
    };
    let err_udp = SharedBuf::default();
    let res_udp = execute_plan(&udp_plan, SharedBuf::default(), err_udp.clone()).unwrap();
    assert_ne!(res_udp.exit_code, 0, "UDP socket must be blocked");
    assert!(
        err_udp.text().contains("PermissionError") || err_udp.text().contains("Permission denied"),
        "expected EACCES on UDP socket, got: {}",
        err_udp.text()
    );

    // 2. Abstract AF_UNIX blocked by seccomp when block_unix_sockets = true
    let unix_plan = ExecutionPlan {
        rule_id: "sc-unix-deny".into(),
        binary: PathBuf::from("/usr/bin/python3"),
        cwd: None,
        args: vec![
            "-c".into(),
            "import os, socket; s = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM); s.bind(bytes([0]) + b'vpsgate_sc_test_' + str(os.getpid()).encode())".into(),
        ],
        env: BTreeMap::new(),
        limits: limits(),
        max_stdin_bytes: 0,
        hash_algorithm: HashAlgorithm::Sha384,
        no_new_privs: true,
        block_unix_sockets: true,
        landlock: LandlockSpec {
            mode: LandlockMode::Off,
            net_mode: LandlockNetMode::DenyAll,
            binary: PathBuf::from("/usr/bin/python3"),
            exec_paths: vec![],
            read_paths: vec![],
            write_paths: vec![],
            tcp_connect_ports: vec![],
            tcp_bind_ports: vec![],
        },
    };
    let err_unix = SharedBuf::default();
    let res_unix = execute_plan(&unix_plan, SharedBuf::default(), err_unix.clone()).unwrap();
    assert_ne!(res_unix.exit_code, 0, "AF_UNIX socket must be blocked");
    assert!(
        err_unix.text().contains("PermissionError")
            || err_unix.text().contains("Permission denied"),
        "expected EACCES on AF_UNIX socket, got: {}",
        err_unix.text()
    );
}

#[test]
fn seccomp_blocks_io_uring_netlink_and_non_allowlisted_socket_families() {
    let dir = std::env::temp_dir().join(format!("vps_gate_seccomp_iouring_{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();

    let script = dir.join("probe.py");
    std::fs::write(
        &script,
        r#"import ctypes, errno, os, socket, sys

expect_unix_allowed = sys.argv[1] == "unix_ok"
libc = ctypes.CDLL(None, use_errno=True)

# 1. SYS_io_uring_setup (425) MUST return EACCES
params = ctypes.create_string_buffer(120)
fd = libc.syscall(425, 8, params)
assert fd < 0 and ctypes.get_errno() == errno.EACCES, f"io_uring_setup unexpected fd={fd} errno={ctypes.get_errno()}"

# 2. AF_NETLINK MUST return EACCES
try:
    s = socket.socket(socket.AF_NETLINK, socket.SOCK_RAW, 0)
    s.close()
    raise AssertionError("AF_NETLINK unexpectedly succeeded")
except OSError as e:
    assert e.errno == errno.EACCES, f"AF_NETLINK expected EACCES, got {e}"

# 3. AF_ALG (38) MUST return EACCES
try:
    s = socket.socket(38, socket.SOCK_SEQPACKET, 0)
    s.close()
    raise AssertionError("AF_ALG unexpectedly succeeded")
except OSError as e:
    assert e.errno == errno.EACCES, f"AF_ALG expected EACCES, got {e}"

# 4. AF_UNIX behavior matches block_unix_sockets setting
try:
    s = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    s.close()
    assert expect_unix_allowed, "AF_UNIX succeeded when block_unix_sockets=true"
except OSError as e:
    assert not expect_unix_allowed and e.errno == errno.EACCES, f"AF_UNIX unexpected error {e}"

# 5. x32/high-bit syscall spoofing (0x4000_0000 | 41) MUST trigger SECCOMP_RET_KILL_PROCESS (SIGSYS)
import signal
pid = os.fork()
if pid == 0:
    libc.syscall(0x40000000 | 41, socket.AF_INET, socket.SOCK_STREAM, 0)
    os._exit(99)
_, status = os.waitpid(pid, 0)
assert os.WIFSIGNALED(status) and os.WTERMSIG(status) == signal.SIGSYS, f"x32 spoof expected SIGSYS, got status={status}"

print("SECCOMP_KERNEL_OK")
"#,
    )
    .unwrap();

    let py_bin = ["/usr/bin/python3", "/bin/python3"]
        .into_iter()
        .find(|p| std::path::Path::new(p).exists())
        .expect("python3 required for seccomp kernel test");

    for (block_unix, mode_arg) in [(false, "unix_ok"), (true, "unix_denied")] {
        let ledger = dir.join(format!("ledger_{mode_arg}.jsonl"));
        let policy_path = dir.join(format!("policy_{mode_arg}.toml"));
        let toml_text = format!(
            r#"[policy]
version = 1
name = "seccomp-iouring-test"
ledger_path = "{}"
no_new_privs = true
landlock_net = "deny_all"

[[rule]]
id = "run-probe"
binary = "{py_bin}"
block_unix_sockets = {block_unix}
landlock_exec_paths = ["/usr", "/lib", "/lib64"]
landlock_read_paths = ["/usr", "/lib", "/lib64", "/etc/ld.so.cache", "{}"]
args = [
  {{ kind = "path_under", roots = ["{}"], allow_symlinks = false }},
  {{ kind = "enum", values = ["unix_ok", "unix_denied"] }}
]
"#,
            ledger.display(),
            dir.display(),
            dir.display()
        );
        std::fs::write(&policy_path, toml_text).unwrap();

        let out = std::process::Command::new(env!("CARGO_BIN_EXE_vps-gate"))
            .arg("--profile")
            .arg(&policy_path)
            .env(
                "SSH_ORIGINAL_COMMAND",
                format!("python3 {} {mode_arg}", script.display()),
            )
            .output()
            .unwrap();
        assert!(
            out.status.success(),
            "probe ({mode_arg}) failed: rc={:?} stdout={} stderr={}",
            out.status.code(),
            String::from_utf8_lossy(&out.stdout),
            String::from_utf8_lossy(&out.stderr)
        );
        assert!(
            String::from_utf8_lossy(&out.stdout).contains("SECCOMP_KERNEL_OK"),
            "missing sentinel in stdout"
        );
    }

    let _ = std::fs::remove_dir_all(&dir);
}
