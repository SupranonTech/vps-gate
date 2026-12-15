use std::fmt;
use std::io::{self, Read, Write};
use std::os::unix::process::{CommandExt, ExitStatusExt};
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::Arc;
use std::thread;
use std::time::{Duration, Instant};

use sha2::{Digest, Sha256};

use crate::landlock::{prepare_ruleset, restrict_self_pre_exec};
use crate::policy::ExecutionPlan;

pub const SAFE_PATH: &str = "/usr/sbin:/usr/bin:/sbin:/bin";
const POLL_INTERVAL: Duration = Duration::from_millis(10);

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ExecOutcome {
    pub exit_code: i32,
    pub signal: Option<i32>,
    pub timed_out: bool,
    pub output_truncated: bool,
    pub landlock_enforced: bool,
    pub duration_ms: u64,
    pub stdout_bytes: usize,
    pub stderr_bytes: usize,
    pub stdout_sha256: String,
    pub stderr_sha256: String,
}

#[derive(Debug)]
pub enum ExecError {
    Landlock(String),
    Spawn(String),
    Wait(String),
}

impl fmt::Display for ExecError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            ExecError::Landlock(msg) => write!(f, "failed to prepare landlock ruleset: {msg}"),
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
    let start = Instant::now();
    let prepared_ll =
        prepare_ruleset(&plan.landlock).map_err(|e| ExecError::Landlock(e.to_string()))?;
    let ll_raw_fd = prepared_ll.as_ref().map(|ll| ll.raw_fd());
    let landlock_enforced = ll_raw_fd.is_some();

    let cpu_secs = plan.limits.cpu_secs;
    let mem_bytes = plan.limits.memory_mb.saturating_mul(1024 * 1024);
    let fsize_bytes = plan.limits.fsize_mb.saturating_mul(1024 * 1024);
    let no_new_privs = plan.no_new_privs || landlock_enforced;

    let mut cmd = Command::new(&plan.binary);
    cmd.args(&plan.args)
        .env_clear()
        .env("PATH", SAFE_PATH)
        .env("LANG", "C.UTF-8")
        .env("LC_ALL", "C.UTF-8")
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());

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
            tighten_rlimit!(libc::RLIMIT_CPU, cpu_secs);
            tighten_rlimit!(libc::RLIMIT_AS, mem_bytes);
            tighten_rlimit!(libc::RLIMIT_FSIZE, fsize_bytes);
            Ok(())
        });
    }

    let mut child = cmd
        .spawn()
        .map_err(|e| ExecError::Spawn(format!("{}: {e}", plan.binary.display())))?;
    // Parent no longer needs the Landlock ruleset FD once the child has forked/exec'd.
    drop(prepared_ll);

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

    let out_handle = spawn_pump(
        child_stdout,
        stdout_sink,
        Arc::clone(&remaining),
        Arc::clone(&overflowed),
        pgid,
    );
    let err_handle = spawn_pump(
        child_stderr,
        stderr_sink,
        Arc::clone(&remaining),
        Arc::clone(&overflowed),
        pgid,
    );

    let timeout = Duration::from_secs(plan.limits.timeout_secs);
    let mut timed_out = false;
    let status = loop {
        match child.try_wait() {
            Ok(Some(st)) => break st,
            Ok(None) => {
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

    let (stdout_bytes, stdout_sha256) = out_handle
        .join()
        .unwrap_or_else(|_| (0, hex_encode(&Sha256::digest([]))));
    let (stderr_bytes, stderr_sha256) = err_handle
        .join()
        .unwrap_or_else(|_| (0, hex_encode(&Sha256::digest([]))));

    let output_truncated = overflowed.load(Ordering::SeqCst);
    let signal = status.signal();
    let exit_code = if timed_out {
        124
    } else if output_truncated {
        125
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
        landlock_enforced,
        duration_ms: start.elapsed().as_millis() as u64,
        stdout_bytes,
        stderr_bytes,
        stdout_sha256,
        stderr_sha256,
    })
}

fn spawn_pump<R, W>(
    mut reader: R,
    mut writer: W,
    remaining: Arc<AtomicUsize>,
    overflowed: Arc<AtomicBool>,
    pgid: libc::pid_t,
) -> thread::JoinHandle<(usize, String)>
where
    R: Read + Send + 'static,
    W: Write + Send + 'static,
{
    thread::spawn(move || {
        let mut hasher = Sha256::new();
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
                        let _ = writer.write_all(slice);
                        let _ = writer.flush();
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
        (written_total, hex_encode(&hasher.finalize()))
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

pub fn hex_encode(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(bytes.len() * 2);
    for &b in bytes {
        out.push(HEX[(b >> 4) as usize] as char);
        out.push(HEX[(b & 0x0f) as usize] as char);
    }
    out
}
