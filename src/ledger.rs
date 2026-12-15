use std::fmt;
use std::fs::{self, File, OpenOptions};
use std::io::{BufRead, BufReader, Read, Seek, SeekFrom, Write};
use std::os::unix::fs::OpenOptionsExt;
use std::os::unix::io::AsRawFd;
use std::path::Path;
use std::time::{SystemTime, UNIX_EPOCH};

use serde::{Deserialize, Serialize};

pub use crate::hash::{HashAlgorithm, GENESIS_SHA256 as GENESIS_HASH};
use crate::policy::PolicyMode;

pub const RECEIPT_SCHEMA_VERSION: &str = "vps-gate.receipt.v1";
const TAIL_WINDOW_BYTES: u64 = 65_536;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Verdict {
    Allow,
    Deny,
    WouldDeny,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ReceiptInput {
    pub policy_name: String,
    pub mode: PolicyMode,
    pub hash_algorithm: HashAlgorithm,
    pub landlock_enforced: bool,
    pub landlock_net_enforced: bool,
    pub client_ip: Option<String>,
    pub ssh_user: Option<String>,
    pub key_type: Option<String>,
    pub key_fingerprint: Option<String>,
    pub raw_command: String,
    pub verdict: Verdict,
    pub rule_id: Option<String>,
    pub deny_code: Option<String>,
    pub deny_reason: Option<String>,
    pub exit_code: Option<i32>,
    pub timed_out: bool,
    pub output_truncated: bool,
    pub stdin_truncated: bool,
    pub duration_ms: u64,
    pub stdin_bytes: usize,
    pub stdout_bytes: usize,
    pub stderr_bytes: usize,
    pub stdin_digest: Option<String>,
    pub stdout_digest: Option<String>,
    pub stderr_digest: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ReceiptPayload {
    pub schema_version: String,
    pub hash_algorithm: HashAlgorithm,
    pub seq: u64,
    pub ts_unix_ms: u64,
    pub policy_name: String,
    pub mode: PolicyMode,
    pub landlock_enforced: bool,
    pub landlock_net_enforced: bool,
    pub client_ip: Option<String>,
    pub ssh_user: Option<String>,
    pub key_type: Option<String>,
    pub key_fingerprint: Option<String>,
    pub raw_command: String,
    pub verdict: Verdict,
    pub rule_id: Option<String>,
    pub deny_code: Option<String>,
    pub deny_reason: Option<String>,
    pub exit_code: Option<i32>,
    pub timed_out: bool,
    pub output_truncated: bool,
    pub stdin_truncated: bool,
    pub duration_ms: u64,
    pub stdin_bytes: usize,
    pub stdout_bytes: usize,
    pub stderr_bytes: usize,
    pub stdin_digest: Option<String>,
    pub stdout_digest: Option<String>,
    pub stderr_digest: Option<String>,
    pub prev_hash: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ReceiptRecord {
    #[serde(flatten)]
    pub payload: ReceiptPayload,
    pub entry_hash: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LedgerVerification {
    pub entries: u64,
    pub hash_algorithm: Option<HashAlgorithm>,
    pub head_hash: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum LedgerError {
    Io(String),
    CorruptedTail(String),
    VerifyFailed { line: usize, reason: String },
}

impl fmt::Display for LedgerError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            LedgerError::Io(msg) => write!(f, "ledger IO error: {msg}"),
            LedgerError::CorruptedTail(msg) => write!(f, "ledger tail corrupted: {msg}"),
            LedgerError::VerifyFailed { line, reason } => {
                write!(f, "ledger verification failed at line {line}: {reason}")
            }
        }
    }
}

impl std::error::Error for LedgerError {}

struct LockedFile {
    file: File,
}

impl LockedFile {
    fn lock_exclusive(file: File) -> Result<Self, LedgerError> {
        loop {
            let rc = unsafe { libc::flock(file.as_raw_fd(), libc::LOCK_EX) };
            if rc == 0 {
                return Ok(Self { file });
            }
            let err = std::io::Error::last_os_error();
            if err.kind() == std::io::ErrorKind::Interrupted {
                continue;
            }
            return Err(LedgerError::Io(format!("flock(LOCK_EX) failed: {err}")));
        }
    }
}

impl Drop for LockedFile {
    fn drop(&mut self) {
        unsafe {
            libc::flock(self.file.as_raw_fd(), libc::LOCK_UN);
        }
    }
}

pub fn compute_entry_hash(payload: &ReceiptPayload) -> Result<String, LedgerError> {
    let canonical = serde_json::to_string(payload)
        .map_err(|e| LedgerError::Io(format!("json serialize error: {e}")))?;
    Ok(payload.hash_algorithm.digest_bytes(canonical.as_bytes()))
}

const MIN_LEDGER_FREE_BYTES: u128 = 16 * 1024;

fn open_ledger_rw(path: &Path) -> Result<File, LedgerError> {
    if let Some(parent) = path.parent() {
        if !parent.as_os_str().is_empty() {
            fs::create_dir_all(parent)
                .map_err(|e| LedgerError::Io(format!("{}: {e}", parent.display())))?;
        }
    }
    let file = OpenOptions::new()
        .read(true)
        .write(true)
        .create(true)
        .truncate(false)
        .mode(0o600)
        .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC)
        .open(path)
        .map_err(|e| LedgerError::Io(format!("{}: {e}", path.display())))?;
    let meta = file
        .metadata()
        .map_err(|e| LedgerError::Io(format!("{}: {e}", path.display())))?;
    if !meta.file_type().is_file() {
        return Err(LedgerError::Io(format!(
            "{}: ledger path must be a regular file",
            path.display()
        )));
    }
    Ok(file)
}

fn check_ledger_free_space(file: &File, path: &Path) -> Result<(), LedgerError> {
    let mut vfs: libc::statvfs = unsafe { std::mem::zeroed() };
    let rc = unsafe { libc::fstatvfs(file.as_raw_fd(), &mut vfs) };
    if rc != 0 {
        let err = std::io::Error::last_os_error();
        return Err(LedgerError::Io(format!(
            "{}: fstatvfs failed: {err}",
            path.display()
        )));
    }
    let block_size = if vfs.f_frsize > 0 {
        vfs.f_frsize
    } else {
        vfs.f_bsize
    };
    let avail_bytes = (vfs.f_bavail as u128).saturating_mul(block_size as u128);
    if avail_bytes < MIN_LEDGER_FREE_BYTES {
        return Err(LedgerError::Io(format!(
            "{}: insufficient free space on ledger filesystem ({avail_bytes} bytes available, require at least {MIN_LEDGER_FREE_BYTES})",
            path.display()
        )));
    }
    Ok(())
}

pub fn preflight_ledger(path: &Path, expected_alg: HashAlgorithm) -> Result<(), LedgerError> {
    let file = open_ledger_rw(path)?;
    let mut locked = LockedFile::lock_exclusive(file)?;
    check_ledger_free_space(&locked.file, path)?;
    let _ = read_tail_state(&mut locked.file, expected_alg)?;
    Ok(())
}

pub fn append_receipt(path: &Path, input: ReceiptInput) -> Result<ReceiptRecord, LedgerError> {
    let file = open_ledger_rw(path)?;
    let mut locked = LockedFile::lock_exclusive(file)?;
    let (next_seq, prev_hash) = read_tail_state(&mut locked.file, input.hash_algorithm)?;

    let ts_unix_ms = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_millis() as u64)
        .unwrap_or(0);

    let payload = ReceiptPayload {
        schema_version: RECEIPT_SCHEMA_VERSION.to_string(),
        hash_algorithm: input.hash_algorithm,
        seq: next_seq,
        ts_unix_ms,
        policy_name: input.policy_name,
        mode: input.mode,
        landlock_enforced: input.landlock_enforced,
        landlock_net_enforced: input.landlock_net_enforced,
        client_ip: input.client_ip,
        ssh_user: input.ssh_user,
        key_type: input.key_type,
        key_fingerprint: input.key_fingerprint,
        raw_command: input.raw_command,
        verdict: input.verdict,
        rule_id: input.rule_id,
        deny_code: input.deny_code,
        deny_reason: input.deny_reason,
        exit_code: input.exit_code,
        timed_out: input.timed_out,
        output_truncated: input.output_truncated,
        stdin_truncated: input.stdin_truncated,
        duration_ms: input.duration_ms,
        stdin_bytes: input.stdin_bytes,
        stdout_bytes: input.stdout_bytes,
        stderr_bytes: input.stderr_bytes,
        stdin_digest: input.stdin_digest,
        stdout_digest: input.stdout_digest,
        stderr_digest: input.stderr_digest,
        prev_hash,
    };

    let entry_hash = compute_entry_hash(&payload)?;
    let record = ReceiptRecord {
        payload,
        entry_hash,
    };

    let mut line = serde_json::to_string(&record)
        .map_err(|e| LedgerError::Io(format!("json serialize error: {e}")))?;
    line.push('\n');

    locked
        .file
        .seek(SeekFrom::End(0))
        .map_err(|e| LedgerError::Io(e.to_string()))?;
    locked
        .file
        .write_all(line.as_bytes())
        .map_err(|e| LedgerError::Io(e.to_string()))?;
    locked
        .file
        .flush()
        .map_err(|e| LedgerError::Io(e.to_string()))?;
    locked
        .file
        .sync_data()
        .map_err(|e| LedgerError::Io(e.to_string()))?;

    Ok(record)
}

fn read_tail_state(
    file: &mut File,
    expected_alg: HashAlgorithm,
) -> Result<(u64, String), LedgerError> {
    let len = file
        .seek(SeekFrom::End(0))
        .map_err(|e| LedgerError::Io(e.to_string()))?;
    if len == 0 {
        return Ok((1, expected_alg.genesis_hash().to_string()));
    }

    let start = len.saturating_sub(TAIL_WINDOW_BYTES);
    file.seek(SeekFrom::Start(start))
        .map_err(|e| LedgerError::Io(e.to_string()))?;
    let mut buf = Vec::with_capacity((len - start) as usize);
    file.read_to_end(&mut buf)
        .map_err(|e| LedgerError::Io(e.to_string()))?;

    let text = String::from_utf8(buf)
        .map_err(|e| LedgerError::CorruptedTail(format!("invalid utf-8 in ledger tail: {e}")))?;
    let last_line = text
        .lines()
        .rev()
        .find(|l| !l.trim().is_empty())
        .ok_or_else(|| LedgerError::CorruptedTail("non-empty ledger has no valid lines".into()))?;

    let last: ReceiptRecord = serde_json::from_str(last_line)
        .map_err(|e| LedgerError::CorruptedTail(format!("failed to parse last record: {e}")))?;
    if last.payload.hash_algorithm != expected_alg {
        return Err(LedgerError::CorruptedTail(format!(
            "ledger hash_algorithm mismatch: file uses {}, policy requires {} (rotate ledger before changing hash_algorithm)",
            last.payload.hash_algorithm, expected_alg
        )));
    }
    let recomputed = compute_entry_hash(&last.payload)?;
    if recomputed != last.entry_hash {
        return Err(LedgerError::CorruptedTail(format!(
            "tail entry_hash mismatch on seq {} (expected {recomputed}, found {})",
            last.payload.seq, last.entry_hash
        )));
    }

    Ok((last.payload.seq + 1, last.entry_hash))
}

pub fn read_verified_ledger(
    path: &Path,
) -> Result<(LedgerVerification, Vec<ReceiptRecord>), LedgerError> {
    let file = File::open(path).map_err(|e| LedgerError::Io(format!("{}: {e}", path.display())))?;
    let reader = BufReader::new(file);

    let mut expected_seq: u64 = 1;
    let mut ledger_alg: Option<HashAlgorithm> = None;
    let mut expected_prev: Option<String> = None;
    let mut entries: u64 = 0;
    let mut records = Vec::new();

    for (idx, line_res) in reader.lines().enumerate() {
        let line_no = idx + 1;
        let line = line_res.map_err(|e| LedgerError::Io(e.to_string()))?;
        if line.trim().is_empty() {
            continue;
        }

        let record: ReceiptRecord =
            serde_json::from_str(&line).map_err(|e| LedgerError::VerifyFailed {
                line: line_no,
                reason: format!("invalid JSON receipt: {e}"),
            })?;

        let alg = match ledger_alg {
            Some(existing) if existing != record.payload.hash_algorithm => {
                return Err(LedgerError::VerifyFailed {
                    line: line_no,
                    reason: format!(
                        "hash_algorithm changed mid-ledger from {} to {}",
                        existing, record.payload.hash_algorithm
                    ),
                });
            }
            Some(existing) => existing,
            None => {
                ledger_alg = Some(record.payload.hash_algorithm);
                expected_prev = Some(record.payload.hash_algorithm.genesis_hash().to_string());
                record.payload.hash_algorithm
            }
        };

        if record.payload.seq != expected_seq {
            return Err(LedgerError::VerifyFailed {
                line: line_no,
                reason: format!(
                    "sequence mismatch: expected {}, got {}",
                    expected_seq, record.payload.seq
                ),
            });
        }

        let want_prev = expected_prev.as_deref().unwrap_or(alg.genesis_hash());
        if record.payload.prev_hash != want_prev {
            return Err(LedgerError::VerifyFailed {
                line: line_no,
                reason: format!(
                    "chain broken: expected prev_hash {}, got {}",
                    want_prev, record.payload.prev_hash
                ),
            });
        }

        let recomputed = compute_entry_hash(&record.payload)?;
        if recomputed != record.entry_hash {
            return Err(LedgerError::VerifyFailed {
                line: line_no,
                reason: format!(
                    "entry_hash mismatch: expected {}, got {}",
                    recomputed, record.entry_hash
                ),
            });
        }

        expected_prev = Some(record.entry_hash.clone());
        expected_seq += 1;
        entries += 1;
        records.push(record);
    }

    Ok((
        LedgerVerification {
            entries,
            hash_algorithm: ledger_alg,
            head_hash: expected_prev.unwrap_or_else(|| GENESIS_HASH.to_string()),
        },
        records,
    ))
}

pub fn verify_ledger(path: &Path) -> Result<LedgerVerification, LedgerError> {
    let (v, _) = read_verified_ledger(path)?;
    Ok(v)
}
