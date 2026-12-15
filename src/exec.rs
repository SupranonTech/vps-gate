use std::fmt;
use std::io::{self, Read, Write};
use std::os::unix::process::{CommandExt, ExitStatusExt};
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::atomic::{AtomicBool, AtomicI32, AtomicUsize, Ordering};
use std::sync::Arc;
use std::thread;
use std::time::{Duration, Instant};

pub use crate::hash::hex_encode;
use crate::hash::{HashAlgorithm, StreamHasher};
use crate::landlock::{prepare_ruleset, restrict_self_pre_exec, LandlockNetMode};
use crate::policy::ExecutionPlan;
use crate::seccomp::{apply_pre_exec as apply_seccomp_pre_exec, prepare_filter, SeccompSpec};

pub const SAFE_PATH: &str = "/usr/sbin:/usr/bin:/sbin:/bin";
const POLL_INTERVAL: Duration = Duration::from_millis(10);

static TERM_SIGNAL: AtomicI32 = AtomicI32::new(0);

extern "C" fn handle_term_signal(sig: libc::c_int) {
    TERM_SIGNAL.store(sig, Ordering::SeqCst);
}

/// Installs async-signal-safe SIGHUP/SIGTERM handlers so sudden SSH client disconnects
/// kill the child process group (-pgid) and still flush a valid receipt instead of orphaning.
pub fn install_disconnect_handlers() {
    unsafe {
        let mut sa: libc::sigaction = std::mem::zeroed();
        sa.sa_sigaction = handle_term_signal as *const () as libc::sighandler_t;
        libc::sigemptyset(&mut sa.sa_mask);
        sa.sa_flags = 0;
        libc::sigaction(libc::SIGHUP, &sa, std::ptr::null_mut());
        libc::sigaction(libc::SIGTERM, &sa, std::ptr::null_mut());
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ExecOutcome {
    pub exit_code: i32,
    pub signal: Option<i32>,
    pub timed_out: bool,
    pub output_truncated: bool,
    pub stdin_truncated: bool,
    pub client_disconnected: bool,
    pub landlock_enforced: bool,
    pub landlock_net_enforced: bool,
    pub duration_ms: u64,
    pub stdin_bytes: usize,
    pub stdout_bytes: usize,
    pub stderr_bytes: usize,
    pub stdin_digest: Option<String>,
    pub stdout_digest: String,
    pub stderr_digest: String,
}

#[derive(Debug)]
pub enum ExecError {
    Landlock(String),
    Stdin(String),
    Spawn(String),
    Wait(String),
}

impl fmt::Display for ExecError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            ExecError::Landlock(msg) => write!(f, "failed to prepare landlock ruleset: {msg}"),
            ExecError::Stdin(msg) => write!(f, "failed to read bounded stdin: {msg}"),
            ExecError::Spawn(msg) => write!(f, "failed to spawn child process: {msg}"),
            ExecError::Wait(msg) => write!(f, "failed while waiting on child process: {msg}"),
        }
    }
}

impl std::error::Error for ExecError {}

macro_rules! tighten_rlimit {
    ($res:expr, $desired:expr) => {{
        let mut cur = libc::rlimit {
            rlim_cur: 0,
            rlim_max: 0,
        };
        if libc::getrlimit($res, &mut cur) != 0 {
            return Err(io::Error::last_os_error());
        }
        let target = ($desired as libc::rlim_t).min(cur.rlim_max);
        let next = libc::rlimit {
            rlim_cur: target,
            rlim_max: target,
        };
        if libc::setrlimit($res, &next) != 0 {
            return Err(io::Error::last_os_error());
        }
    }};
}

pub fn resolve_in_safe_path(program: &str) -> Option<PathBuf> {
    let p = Path::new(program);
    if p.is_absolute() {
        return p.is_file().then(|| p.to_path_buf());
    }
    if program.contains('/') {
        return None;
    }
    for dir in SAFE_PATH.split(':') {
        let candidate = Path::new(dir).join(program);
        if candidate.is_file() {
            return Some(candidate);
        }
    }
    None
}

pub fn execute_plan<W1, W2>(
    plan: &ExecutionPlan,
    stdout_sink: W1,
    stderr_sink: W2,
) -> Result<ExecOutcome, ExecError>
where
    W1: Write + Send + 'static,
    W2: Write + Send + 'static,
{
    execute_plan_with_stdin(plan, Option::<io::Empty>::None, stdout_sink, stderr_sink)
}

pub fn execute_plan_with_stdin<R, W1, W2>(
    plan: &ExecutionPlan,
    stdin_src: Option<R>,
    stdout_sink: W1,
    stderr_sink: W2,
) -> Result<ExecOutcome, ExecError>
where
    R: Read,
    W1: Write + Send + 'static,
    W2: Write + Send + 'static,
{
    let start = Instant::now();
    let alg = plan.hash_algorithm;

    // Read & hash bounded stdin BEFORE spawning child so an oversized payload never executes.
    let (stdin_payload, stdin_digest) = if plan.max_stdin_bytes > 0 {
        if let Some(src) = stdin_src {
            let mut buf = Vec::new();
            src.take((plan.max_stdin_bytes + 1) as u64)
                .read_to_end(&mut buf)
                .map_err(|e| ExecError::Stdin(e.to_string()))?;

            if buf.len() > plan.max_stdin_bytes {
                let capped = &buf[..plan.max_stdin_bytes];
                let empty_digest = alg.digest_bytes(&[]);
                return Ok(ExecOutcome {
                    exit_code: 125,
                    signal: None,
                    timed_out: false,
                    output_truncated: false,
                    stdin_truncated: true,
                    client_disconnected: false,
                    landlock_enforced: false,
                    landlock_net_enforced: false,
                    duration_ms: start.elapsed().as_millis() as u64,
                    stdin_bytes: capped.len(),
                    stdout_bytes: 0,
                    stderr_bytes: 0,
                    stdin_digest: Some(alg.digest_bytes(capped)),
                    stdout_digest: empty_digest.clone(),
                    stderr_digest: empty_digest,
                });
            }
            let digest = alg.digest_bytes(&buf);
            (Some(buf), Some(digest))
        } else {
            (None, None)
        }
    } else {
        (None, None)
    };
    let stdin_bytes = stdin_payload.as_ref().map_or(0, Vec::len);

    let prepared_ll =
        prepare_ruleset(&plan.landlock).map_err(|e| ExecError::Landlock(e.to_string()))?;
    let ll_raw_fd = prepared_ll.as_ref().map(|ll| ll.raw_fd());
    let landlock_enforced = prepared_ll.as_ref().is_some_and(|ll| ll.fs_enforced);
    let landlock_net_enforced = prepared_ll.as_ref().is_some_and(|ll| ll.net_enforced);

    let prepared_seccomp = prepare_filter(SeccompSpec {
        deny_ip_sockets: plan.landlock.net_mode == LandlockNetMode::DenyAll,
        deny_unix_sockets: plan.block_unix_sockets,
    });
    let cpu_secs = plan.limits.cpu_secs;
    let mem_bytes = plan.limits.memory_mb.saturating_mul(1024 * 1024);
    let fsize_bytes = plan.limits.fsize_mb.saturating_mul(1024 * 1024);
    let max_procs = plan.limits.max_procs;
    let max_open_files = plan.limits.max_open_files;
    let no_new_privs = plan.no_new_privs || ll_raw_fd.is_some() || prepared_seccomp.is_some();

    let mut cmd = Command::new(&plan.binary);
    cmd.args(&plan.args)
        .env_clear()
        .env("PATH", SAFE_PATH)
        .env("LANG", "C.UTF-8")
        .env("LC_ALL", "C.UTF-8")
        .stdin(if stdin_payload.is_some() {
            Stdio::piped()
        } else {
            Stdio::null()
        })
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());

    if let Some(cwd) = &plan.cwd {
        cmd.current_dir(cwd);
    }
    for (k, v) in &plan.env {
        cmd.env(k, v);
    }

    // SAFETY: Only async-signal-safe syscalls are invoked in pre_exec.
    unsafe {
        cmd.pre_exec(move || {
            if libc::setpgid(0, 0) != 0 {
                return Err(io::Error::last_os_error());
            }
            if no_new_privs && libc::prctl(libc::PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0) != 0 {
                return Err(io::Error::last_os_error());
            }
            if let Some(fd) = ll_raw_fd {
                restrict_self_pre_exec(fd)?;
            }
            tighten_rlimit!(libc::RLIMIT_CORE, 0u64);
            tighten_rlimit!(libc::RLIMIT_CPU, cpu_secs);
            if mem_bytes > 0 {
                tighten_rlimit!(libc::RLIMIT_AS, mem_bytes);
            }
            tighten_rlimit!(libc::RLIMIT_FSIZE, fsize_bytes);
            if max_procs > 0 {
                tighten_rlimit!(libc::RLIMIT_NPROC, max_procs);
            }
            if max_open_files > 0 {
                tighten_rlimit!(libc::RLIMIT_NOFILE, max_open_files);
            }
            if let Some(ref sc) = prepared_seccomp {
                apply_seccomp_pre_exec(sc)?;
            }
            Ok(())
        });
    }

    let mut child = cmd
        .spawn()
        .map_err(|e| ExecError::Spawn(format!("{}: {e}", plan.binary.display())))?;
    drop(prepared_ll);

    let stdin_handle =
        if let (Some(payload), Some(mut child_in)) = (stdin_payload, child.stdin.take()) {
            Some(thread::spawn(move || {
                let _ = child_in.write_all(&payload);
                let _ = child_in.flush();
            }))
        } else {
            None
        };

    let pgid = child.id() as libc::pid_t;
    let child_stdout = child
        .stdout
        .take()
        .ok_or_else(|| ExecError::Spawn("missing piped stdout".into()))?;
    let child_stderr = child
        .stderr
        .take()
        .ok_or_else(|| ExecError::Spawn("missing piped stderr".into()))?;

    let remaining = Arc::new(AtomicUsize::new(plan.limits.max_output_bytes));
    let overflowed = Arc::new(AtomicBool::new(false));
    let disconnected = Arc::new(AtomicBool::new(false));

    let out_handle = spawn_pump(
        child_stdout,
        stdout_sink,
        Arc::clone(&remaining),
        Arc::clone(&overflowed),
        Arc::clone(&disconnected),
        pgid,
        alg,
    );
    let err_handle = spawn_pump(
        child_stderr,
        stderr_sink,
        Arc::clone(&remaining),
        Arc::clone(&overflowed),
        Arc::clone(&disconnected),
        pgid,
        alg,
    );

    let timeout = Duration::from_secs(plan.limits.timeout_secs);
    let mut timed_out = false;
    let status = loop {
        match child.try_wait() {
            Ok(Some(st)) => break st,
            Ok(None) => {
                if TERM_SIGNAL.load(Ordering::SeqCst) != 0 || disconnected.load(Ordering::SeqCst) {
                    kill_process_group(pgid);
                    break child.wait().map_err(|e| ExecError::Wait(e.to_string()))?;
                }
                if overflowed.load(Ordering::SeqCst) {
                    kill_process_group(pgid);
                    break child.wait().map_err(|e| ExecError::Wait(e.to_string()))?;
                }
                if start.elapsed() >= timeout {
                    timed_out = true;
                    kill_process_group(pgid);
                    break child.wait().map_err(|e| ExecError::Wait(e.to_string()))?;
                }
                thread::sleep(POLL_INTERVAL);
            }
            Err(e) => {
                kill_process_group(pgid);
                let _ = child.wait();
                return Err(ExecError::Wait(e.to_string()));
            }
        }
    };

    kill_process_group(pgid);
    if let Some(h) = stdin_handle {
        let _ = h.join();
    }

    let empty_digest = alg.digest_bytes(&[]);
    let (stdout_bytes, stdout_digest) = out_handle
        .join()
        .unwrap_or_else(|_| (0, empty_digest.clone()));
    let (stderr_bytes, stderr_digest) = err_handle.join().unwrap_or((0, empty_digest));

    let output_truncated = overflowed.load(Ordering::SeqCst);
    let term_sig = TERM_SIGNAL.load(Ordering::SeqCst);
    let client_disconnected = disconnected.load(Ordering::SeqCst) || term_sig != 0;
    let signal = status.signal();
    let exit_code = if timed_out {
        124
    } else if output_truncated {
        125
    } else if term_sig != 0 {
        128 + term_sig
    } else if client_disconnected {
        141
    } else if let Some(code) = status.code() {
        code
    } else if let Some(sig) = signal {
        128 + sig
    } else {
        1
    };

    Ok(ExecOutcome {
        exit_code,
        signal,
        timed_out,
        output_truncated,
        stdin_truncated: false,
        client_disconnected,
        landlock_enforced,
        landlock_net_enforced,
        duration_ms: start.elapsed().as_millis() as u64,
        stdin_bytes,
        stdout_bytes,
        stderr_bytes,
        stdin_digest,
        stdout_digest,
        stderr_digest,
    })
}

fn spawn_pump<R, W>(
    mut reader: R,
    mut writer: W,
    remaining: Arc<AtomicUsize>,
    overflowed: Arc<AtomicBool>,
    disconnected: Arc<AtomicBool>,
    pgid: libc::pid_t,
    alg: HashAlgorithm,
) -> thread::JoinHandle<(usize, String)>
where
    R: Read + Send + 'static,
    W: Write + Send + 'static,
{
    thread::spawn(move || {
        let mut hasher = StreamHasher::new(alg);
        let mut written_total: usize = 0;
        let mut buf = [0u8; 8192];

        loop {
            match reader.read(&mut buf) {
                Ok(0) => break,
                Ok(n) => {
                    let granted = take_budget(&remaining, n);
                    if granted > 0 {
                        let slice = &buf[..granted];
                        hasher.update(slice);
                        if let Err(e) = writer.write_all(slice) {
                            if e.kind() == io::ErrorKind::BrokenPipe {
                                disconnected.store(true, Ordering::SeqCst);
                                kill_process_group(pgid);
                                break;
                            }
                        }
                        if let Err(e) = writer.flush() {
                            if e.kind() == io::ErrorKind::BrokenPipe {
                                disconnected.store(true, Ordering::SeqCst);
                                kill_process_group(pgid);
                                break;
                            }
                        }
                        written_total += granted;
                    }
                    if granted < n {
                        overflowed.store(true, Ordering::SeqCst);
                        kill_process_group(pgid);
                        break;
                    }
                }
                Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
                Err(_) => break,
            }
        }

        let _ = writer.flush();
        (written_total, hasher.finalize_hex())
    })
}

fn take_budget(remaining: &AtomicUsize, wanted: usize) -> usize {
    let mut cur = remaining.load(Ordering::SeqCst);
    loop {
        if cur == 0 {
            return 0;
        }
        let grant = cur.min(wanted);
        match remaining.compare_exchange_weak(cur, cur - grant, Ordering::SeqCst, Ordering::SeqCst)
        {
            Ok(_) => return grant,
            Err(observed) => cur = observed,
        }
    }
}

fn kill_process_group(pgid: libc::pid_t) {
    if pgid > 0 {
        unsafe {
            libc::kill(-pgid, libc::SIGKILL);
        }
    }
}
