use std::collections::BTreeSet;
use std::fmt;
use std::fs::{self, File, OpenOptions};
use std::io::{Read, Write};
use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
use std::path::{Component, Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::atomic::{AtomicUsize, Ordering};

use serde::Serialize;

use crate::exec::{resolve_in_safe_path, SAFE_PATH};
use crate::hash::HashAlgorithm;
use crate::ledger::{compute_entry_hash, ReceiptRecord, Verdict};
use crate::policy::PolicyMode;

const MAX_LEDGER_BYTES: usize = 64 * 1024 * 1024;
const MAX_BUNDLE_BYTES: usize = 64 * 1024 * 1024;

static SCRATCH_COUNTER: AtomicUsize = AtomicUsize::new(0);

#[derive(Debug, Clone)]
pub struct CustodyOptions {
    pub bundle_path: PathBuf,
    pub ledger_path: PathBuf,
    pub base_rev: String,
    pub base_repo: Option<PathBuf>,
    pub allow_prefixes: Vec<String>,
    pub expected_policy: Option<String>,
    pub expected_key_fingerprint: Option<String>,
    pub patch_rule: Option<String>,
    pub test_rule: Option<String>,
    pub commit_rule: String,
    pub head_rule: String,
    pub status_rule: String,
    pub max_commits: usize,
    pub max_diff_bytes: usize,
    pub max_blob_bytes: usize,
    pub max_extracted_bytes: usize,
    pub max_extracted_files: usize,
    pub allow_executable: bool,
    pub allow_binary: bool,
    pub extract_clean_dir: Option<PathBuf>,
}

impl CustodyOptions {
    pub fn new(bundle_path: PathBuf, ledger_path: PathBuf, base_rev: String) -> Self {
        Self {
            bundle_path,
            ledger_path,
            base_rev,
            base_repo: None,
            allow_prefixes: Vec::new(),
            expected_policy: None,
            expected_key_fingerprint: None,
            patch_rule: Some("git-apply-patch".to_string()),
            test_rule: Some("python-unittest-offline".to_string()),
            commit_rule: "git-commit".to_string(),
            head_rule: "git-head-rev".to_string(),
            status_rule: "git-readonly".to_string(),
            max_commits: 32,
            max_diff_bytes: 1_048_576,
            max_blob_bytes: 8 * 1024 * 1024,
            max_extracted_bytes: 64 * 1024 * 1024,
            max_extracted_files: 4096,
            allow_executable: false,
            allow_binary: false,
            extract_clean_dir: None,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct CustodyAttestation {
    pub verdict: &'static str,
    pub hash_algorithm: HashAlgorithm,
    pub ledger_entries: u64,
    pub ledger_head_hash: String,
    pub bundle_digest: String,
    pub base_rev: String,
    pub head_rev: String,
    pub tree_rev: String,
    pub commit_count: usize,
    pub changed_files: Vec<String>,
    pub sealed_head_seq: u64,
    pub clean_status_seq: u64,
    pub last_patch_seq: Option<u64>,
    pub last_commit_seq: u64,
    pub last_test_seq: Option<u64>,
    pub extracted_dir: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct CustodyFailure {
    pub code: &'static str,
    pub reason: String,
}

impl CustodyFailure {
    fn new(code: &'static str, reason: impl Into<String>) -> Self {
        Self {
            code,
            reason: reason.into(),
        }
    }
}

impl fmt::Display for CustodyFailure {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}: {}", self.code, self.reason)
    }
}

impl std::error::Error for CustodyFailure {}

struct ScratchDir(PathBuf);

impl ScratchDir {
    fn create() -> Result<Self, CustodyFailure> {
        let n = SCRATCH_COUNTER.fetch_add(1, Ordering::SeqCst);
        let dir =
            std::env::temp_dir().join(format!("vps_gate_custody_{}_{}", std::process::id(), n));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir)
            .map_err(|e| CustodyFailure::new("CUSTODY_IO_ERROR", format!("mkdir scratch: {e}")))?;
        fs::set_permissions(&dir, fs::Permissions::from_mode(0o700))
            .map_err(|e| CustodyFailure::new("CUSTODY_IO_ERROR", format!("chmod scratch: {e}")))?;
        Ok(Self(dir))
    }

    fn path(&self) -> &Path {
        &self.0
    }
}

impl Drop for ScratchDir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

fn is_valid_hex_sha(s: &str) -> bool {
    (s.len() == 40 || s.len() == 64)
        && s.bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}

fn read_regular_nofollow(
    path: &Path,
    max_bytes: usize,
    label: &str,
) -> Result<Vec<u8>, CustodyFailure> {
    let mut file = OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC)
        .open(path)
        .map_err(|e| {
            CustodyFailure::new(
                "CUSTODY_FILE_OPEN_FAILED",
                format!("failed to open {label} '{}': {e}", path.display()),
            )
        })?;
    let meta = file.metadata().map_err(|e| {
        CustodyFailure::new(
            "CUSTODY_FILE_OPEN_FAILED",
            format!("metadata for {label} '{}': {e}", path.display()),
        )
    })?;
    if !meta.file_type().is_file() {
        return Err(CustodyFailure::new(
            "CUSTODY_NON_REGULAR_FILE",
            format!("{label} '{}' must be a regular file", path.display()),
        ));
    }
    let mut buf = Vec::new();
    Read::by_ref(&mut file)
        .take((max_bytes + 1) as u64)
        .read_to_end(&mut buf)
        .map_err(|e| {
            CustodyFailure::new(
                "CUSTODY_IO_ERROR",
                format!("failed reading {label} '{}': {e}", path.display()),
            )
        })?;
    if buf.len() > max_bytes {
        return Err(CustodyFailure::new(
            "CUSTODY_FILE_TOO_LARGE",
            format!("{label} exceeds maximum size budget ({max_bytes} bytes)"),
        ));
    }
    Ok(buf)
}

struct VerifiedLedgerData {
    alg: HashAlgorithm,
    head_hash: String,
    records: Vec<ReceiptRecord>,
}

fn parse_and_verify_ledger(bytes: &[u8]) -> Result<VerifiedLedgerData, CustodyFailure> {
    let text = std::str::from_utf8(bytes).map_err(|e| {
        CustodyFailure::new(
            "CUSTODY_LEDGER_INVALID",
            format!("ledger is not valid UTF-8: {e}"),
        )
    })?;

    let mut records = Vec::new();
    let mut expected_seq: u64 = 1;
    let mut expected_alg: Option<HashAlgorithm> = None;
    let mut prev_hash = String::new();

    for (idx, raw_line) in text.lines().enumerate() {
        let line_no = idx + 1;
        let line = raw_line.trim();
        if line.is_empty() {
            continue;
        }
        let rec: ReceiptRecord = serde_json::from_str(line).map_err(|e| {
            CustodyFailure::new(
                "CUSTODY_LEDGER_INVALID",
                format!("ledger JSON parse error at line {line_no}: {e}"),
            )
        })?;

        let alg = match expected_alg {
            None => {
                expected_alg = Some(rec.payload.hash_algorithm);
                prev_hash = rec.payload.hash_algorithm.genesis_hash().to_string();
                rec.payload.hash_algorithm
            }
            Some(a) => {
                if rec.payload.hash_algorithm != a {
                    return Err(CustodyFailure::new(
                        "CUSTODY_LEDGER_INVALID",
                        format!("hash algorithm changed at line {line_no}"),
                    ));
                }
                a
            }
        };

        if rec.payload.seq != expected_seq {
            return Err(CustodyFailure::new(
                "CUSTODY_LEDGER_INVALID",
                format!(
                    "non-monotonic sequence at line {line_no}: expected {expected_seq}, got {}",
                    rec.payload.seq
                ),
            ));
        }
        if rec.payload.prev_hash != prev_hash {
            return Err(CustodyFailure::new(
                "CUSTODY_LEDGER_CHAIN_BROKEN",
                format!("prev_hash mismatch at line {line_no}"),
            ));
        }
        let computed = compute_entry_hash(&rec.payload).map_err(|e| {
            CustodyFailure::new(
                "CUSTODY_LEDGER_INVALID",
                format!("failed computing entry_hash at line {line_no}: {e}"),
            )
        })?;
        if computed != rec.entry_hash {
            return Err(CustodyFailure::new(
                "CUSTODY_LEDGER_TAMPERED",
                format!("entry_hash mismatch at line {line_no}"),
            ));
        }
        let _ = alg;
        prev_hash = rec.entry_hash.clone();
        expected_seq += 1;
        records.push(rec);
    }

    let alg = expected_alg.ok_or_else(|| {
        CustodyFailure::new("CUSTODY_LEDGER_EMPTY", "ledger contains zero receipts")
    })?;

    Ok(VerifiedLedgerData {
        alg,
        head_hash: prev_hash,
        records,
    })
}

fn run_git(
    git_bin: &Path,
    git_dir: &Path,
    args: &[&str],
    allow_file_protocol: bool,
) -> Result<Vec<u8>, CustodyFailure> {
    let mut cmd = Command::new(git_bin);
    cmd.env_clear()
        .env("PATH", SAFE_PATH)
        .env("LANG", "C.UTF-8")
        .env("LC_ALL", "C.UTF-8")
        .env("GIT_CONFIG_NOSYSTEM", "1")
        .env("GIT_CONFIG_GLOBAL", "/dev/null")
        .env("GIT_TERMINAL_PROMPT", "0")
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .arg("--git-dir")
        .arg(git_dir)
        .args(["-c", "core.hooksPath=/dev/null"])
        .args(["-c", "core.fsmonitor=false"])
        .args(["-c", "core.autocrlf=false"])
        .args(["-c", "core.symlinks=false"])
        .args(["-c", "transfer.fsckObjects=true"])
        .args(["-c", "fetch.fsckObjects=true"]);

    if allow_file_protocol {
        cmd.args(["-c", "protocol.allow=never"])
            .args(["-c", "protocol.file.allow=always"]);
    } else {
        cmd.args(["-c", "protocol.allow=never"]);
    }
    cmd.args(args);

    let out = cmd.output().map_err(|e| {
        CustodyFailure::new(
            "CUSTODY_GIT_EXEC_FAILED",
            format!("failed executing git {:?}: {e}", args),
        )
    })?;
    if !out.status.success() {
        let stderr = String::from_utf8_lossy(&out.stderr).trim().to_string();
        return Err(CustodyFailure::new(
            "CUSTODY_GIT_FAILED",
            format!(
                "git {:?} failed (rc={:?}): {stderr}",
                args,
                out.status.code()
            ),
        ));
    }
    Ok(out.stdout)
}

fn normalize_prefix(p: &str) -> Result<String, CustodyFailure> {
    let trimmed = p.trim();
    if trimmed.is_empty()
        || trimmed.starts_with('/')
        || trimmed.contains("..")
        || trimmed.contains('\0')
    {
        return Err(CustodyFailure::new(
            "CUSTODY_INVALID_OPTION",
            format!("invalid --allow-prefix '{p}'"),
        ));
    }
    let clean = trimmed.trim_start_matches("./").to_string();
    Ok(clean)
}

fn validate_repo_path(path: &str, allow_prefixes: &[String]) -> Result<(), CustodyFailure> {
    if path.is_empty() || path.starts_with('/') || path.contains('\0') || path.contains('\\') {
        return Err(CustodyFailure::new(
            "BUNDLE_PATH_FORBIDDEN",
            format!("malformed or absolute path '{path}'"),
        ));
    }
    let p = Path::new(path);
    for comp in p.components() {
        match comp {
            Component::Normal(seg) => {
                let s = seg.to_string_lossy();
                if s == ".git" || s == ".gitmodules" || s == ".gitattributes" {
                    return Err(CustodyFailure::new(
                        "BUNDLE_PATH_FORBIDDEN",
                        format!("sensitive git metadata path forbidden: '{path}'"),
                    ));
                }
            }
            _ => {
                return Err(CustodyFailure::new(
                    "BUNDLE_PATH_FORBIDDEN",
                    format!("non-normal path component forbidden: '{path}'"),
                ));
            }
        }
    }
    if path.starts_with(".github/workflows/") || path == ".github/workflows" {
        return Err(CustodyFailure::new(
            "BUNDLE_PATH_FORBIDDEN",
            format!("CI workflow modification forbidden: '{path}'"),
        ));
    }
    if !allow_prefixes.is_empty() {
        let permitted = allow_prefixes.iter().any(|pref| {
            if pref.ends_with('/') {
                path.starts_with(pref)
            } else {
                path == pref || path.starts_with(&format!("{pref}/"))
            }
        });
        if !permitted {
            return Err(CustodyFailure::new(
                "BUNDLE_PATH_FORBIDDEN",
                format!(
                    "path '{path}' is outside allowed prefixes {:?}",
                    allow_prefixes
                ),
            ));
        }
    }
    Ok(())
}

fn contains_bidi_or_nul(s: &str) -> Option<char> {
    for ch in s.chars() {
        let cp = ch as u32;
        if cp == 0
            || (0x202A..=0x202E).contains(&cp)
            || (0x2066..=0x2069).contains(&cp)
            || cp == 0x200E
            || cp == 0x200F
            || cp == 0x061C
            || cp == 0xFEFF
        {
            return Some(ch);
        }
    }
    None
}

fn scan_for_secrets(text: &str) -> Option<&'static str> {
    if text.contains("-----BEGIN ") && text.contains("PRIVATE KEY-----") {
        return Some("PEM private key header");
    }
    if text.contains("LS0tLS1CRUdJTi") {
        return Some("base64-encoded PEM header");
    }
    const LITERAL_SIGNATURES: &[(&str, &str)] = &[
        ("ghp_", "GitHub personal access token"),
        ("gho_", "GitHub OAuth token"),
        ("ghu_", "GitHub user-to-server token"),
        ("ghs_", "GitHub server-to-server token"),
        ("ghr_", "GitHub refresh token"),
        ("github_pat_", "GitHub fine-grained PAT"),
        ("xoxb-", "Slack bot token"),
        ("xoxp-", "Slack user token"),
        ("xoxa-", "Slack app token"),
        ("xoxr-", "Slack refresh token"),
        ("xoxs-", "Slack session token"),
        ("sk_live_", "Stripe live secret key"),
        ("rk_live_", "Stripe restricted live key"),
        ("sk-proj-", "OpenAI project API key"),
        ("sk-ant-", "Anthropic API key"),
        ("AIzaSy", "Google API key"),
    ];
    for &(sig, label) in LITERAL_SIGNATURES {
        if text.contains(sig) {
            return Some(label);
        }
    }
    // AWS Access Key ID: AKIA or ASIA followed by 16 uppercase alphanumeric chars
    let bytes = text.as_bytes();
    for i in 0..bytes.len().saturating_sub(19) {
        if (&bytes[i..i + 4] == b"AKIA" || &bytes[i..i + 4] == b"ASIA")
            && bytes[i + 4..i + 20]
                .iter()
                .all(|b| b.is_ascii_uppercase() || b.is_ascii_digit())
        {
            let before_ok = i == 0 || !bytes[i - 1].is_ascii_alphanumeric();
            let after_ok = i + 20 == bytes.len() || !bytes[i + 20].is_ascii_alphanumeric();
            if before_ok && after_ok {
                return Some("AWS access key ID");
            }
        }
    }
    None
}

fn inspect_commit_modes_and_paths(
    raw_z: &[u8],
    allow_prefixes: &[String],
    allow_executable: bool,
    changed_files: &mut BTreeSet<String>,
    introduced_oids: &mut BTreeSet<String>,
) -> Result<(), CustodyFailure> {
    let mut parts = raw_z.split(|&b| b == 0).filter(|s| !s.is_empty());
    while let Some(meta_bytes) = parts.next() {
        let path_bytes = parts.next().ok_or_else(|| {
            CustodyFailure::new(
                "CUSTODY_GIT_PARSE_ERROR",
                "malformed NUL-delimited git diff-tree output",
            )
        })?;
        let meta_str = std::str::from_utf8(meta_bytes).map_err(|_| {
            CustodyFailure::new("CUSTODY_GIT_PARSE_ERROR", "non-UTF-8 diff-tree metadata")
        })?;
        let path_str = std::str::from_utf8(path_bytes).map_err(|_| {
            CustodyFailure::new("BUNDLE_PATH_FORBIDDEN", "non-UTF-8 filename in bundle")
        })?;
        if let Some(ch) = contains_bidi_or_nul(path_str) {
            return Err(CustodyFailure::new(
                "BUNDLE_BIDI_UNICODE_FORBIDDEN",
                format!(
                    "forbidden Unicode control U+{:04X} in path '{path_str}'",
                    ch as u32
                ),
            ));
        }

        let fields: Vec<&str> = meta_str
            .trim_start_matches(':')
            .split_whitespace()
            .collect();
        if fields.len() < 5 {
            return Err(CustodyFailure::new(
                "CUSTODY_GIT_PARSE_ERROR",
                format!("unexpected diff-tree header '{meta_str}'"),
            ));
        }
        let new_mode = fields[1];
        let new_oid = fields[3];
        let status = fields[4];

        validate_repo_path(path_str, allow_prefixes)?;
        changed_files.insert(path_str.to_string());

        if status != "D" {
            if is_valid_hex_sha(new_oid) && !new_oid.bytes().all(|b| b == b'0') {
                introduced_oids.insert(new_oid.to_string());
            }
            match new_mode {
                "100644" => {}
                "100755" => {
                    if !allow_executable {
                        return Err(CustodyFailure::new(
                            "BUNDLE_EXECUTABLE_FORBIDDEN",
                            format!("executable mode 100755 rejected for '{path_str}'"),
                        ));
                    }
                }
                "120000" => {
                    return Err(CustodyFailure::new(
                        "BUNDLE_SYMLINK_FORBIDDEN",
                        format!("symlink mode 120000 rejected for '{path_str}'"),
                    ));
                }
                "160000" => {
                    return Err(CustodyFailure::new(
                        "BUNDLE_SUBMODULE_FORBIDDEN",
                        format!("gitlink/submodule mode 160000 rejected for '{path_str}'"),
                    ));
                }
                other => {
                    return Err(CustodyFailure::new(
                        "BUNDLE_MODE_FORBIDDEN",
                        format!("unsupported git mode '{other}' for '{path_str}'"),
                    ));
                }
            }
        }
    }
    Ok(())
}

fn inspect_numstat_for_binary(numstat_z: &[u8]) -> Result<(), CustodyFailure> {
    for entry in numstat_z.split(|&b| b == 0).filter(|s| !s.is_empty()) {
        if entry.starts_with(b"-\t-\t") {
            let path = String::from_utf8_lossy(&entry[4..]);
            return Err(CustodyFailure::new(
                "BUNDLE_BINARY_FORBIDDEN",
                format!("binary blob modification rejected for '{path}'"),
            ));
        }
    }
    Ok(())
}

fn extract_clean_tree(
    git_bin: &Path,
    git_dir: &Path,
    head_rev: &str,
    dest_dir: &Path,
    opts: &CustodyOptions,
) -> Result<(), CustodyFailure> {
    let allow_executable = opts.allow_executable;
    let max_blob_bytes = opts.max_blob_bytes;
    let max_extracted_bytes = opts.max_extracted_bytes;
    let max_extracted_files = opts.max_extracted_files;
    if dest_dir.exists() {
        let mut rd = fs::read_dir(dest_dir).map_err(|e| {
            CustodyFailure::new(
                "CUSTODY_EXTRACT_FAILED",
                format!("failed reading extract dir '{}': {e}", dest_dir.display()),
            )
        })?;
        if rd.next().is_some() {
            return Err(CustodyFailure::new(
                "CUSTODY_EXTRACT_DIR_NOT_EMPTY",
                format!(
                    "extract destination '{}' already exists and is not empty",
                    dest_dir.display()
                ),
            ));
        }
    }

    // Pass 1: validate EVERY entry's mode, path, file count, and uncompressed blob size BEFORE writing disk.
    let ls = run_git(
        git_bin,
        git_dir,
        &["ls-tree", "-r", "-l", "-z", head_rev],
        false,
    )?;
    let mut plan: Vec<(String, String, String, usize)> = Vec::new();
    let mut total_bytes: usize = 0;

    for entry in ls.split(|&b| b == 0).filter(|s| !s.is_empty()) {
        if plan.len() >= max_extracted_files {
            return Err(CustodyFailure::new(
                "CUSTODY_EXTRACT_TOO_MANY_FILES",
                format!("HEAD tree exceeds max_extracted_files={max_extracted_files}"),
            ));
        }
        let tab = entry.iter().position(|&b| b == b'\t').ok_or_else(|| {
            CustodyFailure::new("CUSTODY_GIT_PARSE_ERROR", "malformed ls-tree entry")
        })?;
        let header = std::str::from_utf8(&entry[..tab]).map_err(|_| {
            CustodyFailure::new("CUSTODY_GIT_PARSE_ERROR", "non-UTF-8 ls-tree header")
        })?;
        let rel = std::str::from_utf8(&entry[tab + 1..]).map_err(|_| {
            CustodyFailure::new("BUNDLE_PATH_FORBIDDEN", "non-UTF-8 path in HEAD tree")
        })?;
        let parts: Vec<&str> = header.split_whitespace().collect();
        if parts.len() != 4 {
            return Err(CustodyFailure::new(
                "CUSTODY_GIT_PARSE_ERROR",
                format!("unexpected ls-tree -l header '{header}'"),
            ));
        }
        let (mode, kind, oid, size_str) = (parts[0], parts[1], parts[2], parts[3]);
        if kind != "blob" {
            return Err(CustodyFailure::new(
                "BUNDLE_MODE_FORBIDDEN",
                format!("non-blob tree entry '{kind}' ({mode}) at '{rel}'"),
            ));
        }
        let size: usize = size_str.parse().map_err(|_| {
            CustodyFailure::new(
                "CUSTODY_GIT_PARSE_ERROR",
                format!("invalid blob size '{size_str}' for '{rel}'"),
            )
        })?;
        if size > max_blob_bytes {
            return Err(CustodyFailure::new(
                "BUNDLE_BLOB_TOO_LARGE",
                format!(
                    "HEAD tree blob '{rel}' is {size} bytes, exceeding max_blob_bytes={max_blob_bytes}"
                ),
            ));
        }
        total_bytes = total_bytes.saturating_add(size);
        if total_bytes > max_extracted_bytes {
            return Err(CustodyFailure::new(
                "BUNDLE_EXPANSION_TOO_LARGE",
                format!(
                    "HEAD tree uncompressed size ({total_bytes} bytes) exceeds max_extracted_bytes={max_extracted_bytes}"
                ),
            ));
        }
        match mode {
            "100644" => {}
            "100755" if allow_executable => {}
            "120000" => {
                return Err(CustodyFailure::new(
                    "BUNDLE_SYMLINK_FORBIDDEN",
                    format!("HEAD tree contains symlink '{rel}'"),
                ));
            }
            "160000" => {
                return Err(CustodyFailure::new(
                    "BUNDLE_SUBMODULE_FORBIDDEN",
                    format!("HEAD tree contains submodule '{rel}'"),
                ));
            }
            other => {
                return Err(CustodyFailure::new(
                    "BUNDLE_MODE_FORBIDDEN",
                    format!("HEAD tree entry '{rel}' has forbidden mode '{other}'"),
                ));
            }
        }
        if rel.is_empty() || rel.starts_with('/') || rel.contains('\0') || rel.contains('\\') {
            return Err(CustodyFailure::new(
                "BUNDLE_PATH_FORBIDDEN",
                format!("unsafe path in HEAD tree: '{rel}'"),
            ));
        }
        for comp in Path::new(rel).components() {
            match comp {
                Component::Normal(seg) if seg != ".git" => {}
                _ => {
                    return Err(CustodyFailure::new(
                        "BUNDLE_PATH_FORBIDDEN",
                        format!("unsafe path component in HEAD tree: '{rel}'"),
                    ));
                }
            }
        }
        plan.push((mode.to_string(), oid.to_string(), rel.to_string(), size));
    }

    if !dest_dir.exists() {
        fs::create_dir_all(dest_dir).map_err(|e| {
            CustodyFailure::new(
                "CUSTODY_EXTRACT_FAILED",
                format!("failed creating extract dir '{}': {e}", dest_dir.display()),
            )
        })?;
    }

    // Pass 2: materialize validated blobs into dest_dir with O_NOFOLLOW + O_EXCL.
    for (mode, oid, rel, expected_size) in plan {
        let target = dest_dir.join(&rel);
        if let Some(parent) = target.parent() {
            fs::create_dir_all(parent).map_err(|e| {
                CustodyFailure::new(
                    "CUSTODY_EXTRACT_FAILED",
                    format!("mkdir '{}': {e}", parent.display()),
                )
            })?;
        }
        let blob = run_git(git_bin, git_dir, &["cat-file", "blob", &oid], false)?;
        if blob.len() != expected_size || blob.len() > max_blob_bytes {
            return Err(CustodyFailure::new(
                "BUNDLE_BLOB_TOO_LARGE",
                format!(
                    "blob '{rel}' inflated to {} bytes (expected {expected_size}, cap {max_blob_bytes})",
                    blob.len()
                ),
            ));
        }
        let mut f = OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(if mode == "100755" { 0o755 } else { 0o644 })
            .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC)
            .open(&target)
            .map_err(|e| {
                CustodyFailure::new(
                    "CUSTODY_EXTRACT_FAILED",
                    format!("create '{}': {e}", target.display()),
                )
            })?;
        f.write_all(&blob).map_err(|e| {
            CustodyFailure::new(
                "CUSTODY_EXTRACT_FAILED",
                format!("write '{}': {e}", target.display()),
            )
        })?;
    }
    Ok(())
}

pub fn verify_custody(opts: &CustodyOptions) -> Result<CustodyAttestation, CustodyFailure> {
    if !is_valid_hex_sha(&opts.base_rev) {
        return Err(CustodyFailure::new(
            "CUSTODY_INVALID_BASE_REV",
            format!(
                "--base-rev '{}' must be a 40- or 64-character lowercase hex SHA",
                opts.base_rev
            ),
        ));
    }

    let allow_prefixes: Vec<String> = opts
        .allow_prefixes
        .iter()
        .map(|p| normalize_prefix(p))
        .collect::<Result<Vec<_>, _>>()?;

    let git_bin = resolve_in_safe_path("git").ok_or_else(|| {
        CustodyFailure::new("CUSTODY_GIT_MISSING", "git binary not found in SAFE_PATH")
    })?;

    // 1. Single-pass TOCTOU-free ingestion & verification of the ledger
    let ledger_bytes = read_regular_nofollow(&opts.ledger_path, MAX_LEDGER_BYTES, "ledger")?;
    let ledger = parse_and_verify_ledger(&ledger_bytes)?;

    // 2. Enforce ledger-wide security invariants (enforce mode, policy, pubkey, kernel sandbox)
    for rec in &ledger.records {
        let p = &rec.payload;
        if p.mode != PolicyMode::Enforce {
            return Err(CustodyFailure::new(
                "CUSTODY_AUDIT_MODE_FORBIDDEN",
                format!(
                    "receipt seq={} ran in non-enforce mode ({:?})",
                    p.seq, p.mode
                ),
            ));
        }
        if let Some(ref exp_pol) = opts.expected_policy {
            if &p.policy_name != exp_pol {
                return Err(CustodyFailure::new(
                    "CUSTODY_POLICY_MISMATCH",
                    format!(
                        "receipt seq={} policy '{}' != expected '{}'",
                        p.seq, p.policy_name, exp_pol
                    ),
                ));
            }
        }
        if let Some(ref exp_fp) = opts.expected_key_fingerprint {
            if p.key_fingerprint.as_deref() != Some(exp_fp.as_str()) {
                return Err(CustodyFailure::new(
                    "CUSTODY_KEY_FINGERPRINT_MISMATCH",
                    format!(
                        "receipt seq={} key_fingerprint {:?} != expected '{}'",
                        p.seq, p.key_fingerprint, exp_fp
                    ),
                ));
            }
        }
        if p.verdict == Verdict::Allow && p.rule_id.as_deref() != Some("builtin-capabilities") {
            if !p.landlock_enforced || !p.landlock_net_enforced {
                return Err(CustodyFailure::new(
                    "CUSTODY_SANDBOX_NOT_ENFORCED",
                    format!(
                        "receipt seq={} (rule={:?}) executed without both Landlock FS and network confinement",
                        p.seq, p.rule_id
                    ),
                ));
            }
            if p.timed_out || p.output_truncated || p.stdin_truncated {
                return Err(CustodyFailure::new(
                    "CUSTODY_TRUNCATED_RECEIPT",
                    format!(
                        "receipt seq={} was timed_out or truncated; refusing incomplete execution proof",
                        p.seq
                    ),
                ));
            }
        }
    }

    // 3. Single-pass TOCTOU-free ingestion & hashing of the git bundle into isolated scratch dir
    let bundle_bytes = read_regular_nofollow(&opts.bundle_path, MAX_BUNDLE_BYTES, "bundle")?;
    let bundle_digest = ledger.alg.digest_bytes(&bundle_bytes);

    let scratch = ScratchDir::create()?;
    let scratch_bundle = scratch.path().join("input.bundle");
    {
        let mut f = File::create(&scratch_bundle).map_err(|e| {
            CustodyFailure::new("CUSTODY_IO_ERROR", format!("write scratch bundle: {e}"))
        })?;
        f.write_all(&bundle_bytes).map_err(|e| {
            CustodyFailure::new("CUSTODY_IO_ERROR", format!("write scratch bundle: {e}"))
        })?;
    }
    let scratch_bundle_str = scratch_bundle.to_string_lossy().into_owned();
    let scratch_repo = scratch.path().join("repo.git");
    fs::create_dir_all(&scratch_repo)
        .map_err(|e| CustodyFailure::new("CUSTODY_IO_ERROR", format!("mkdir repo.git: {e}")))?;

    run_git(
        &git_bin,
        &scratch_repo,
        &["init", "--bare", "--quiet"],
        false,
    )?;

    // Optional trusted base repository for incremental bundles (base_rev..HEAD)
    if let Some(ref base_repo) = opts.base_repo {
        let base_str = base_repo.to_string_lossy().into_owned();
        run_git(
            &git_bin,
            &scratch_repo,
            &[
                "fetch",
                "--no-tags",
                "--quiet",
                &base_str,
                "+refs/heads/*:refs/base/*",
                "+HEAD:refs/base/_HEAD",
            ],
            true,
        )?;
    }

    // 4. Inspect bundle refs: require exactly 1 ref head
    let heads_out = run_git(
        &git_bin,
        &scratch_repo,
        &["bundle", "list-heads", &scratch_bundle_str],
        false,
    )?;
    let heads_text = String::from_utf8_lossy(&heads_out);
    let heads: Vec<(&str, &str)> = heads_text
        .lines()
        .filter_map(|line| {
            let mut it = line.split_whitespace();
            Some((it.next()?, it.next()?))
        })
        .collect();
    if heads.is_empty() {
        return Err(CustodyFailure::new(
            "BUNDLE_EMPTY_REFS",
            "git bundle contains zero refs",
        ));
    }
    if heads.len() != 1 {
        return Err(CustodyFailure::new(
            "BUNDLE_MULTIPLE_REFS_FORBIDDEN",
            format!(
                "git bundle must contain exactly 1 ref head, found {}",
                heads.len()
            ),
        ));
    }
    let head_rev = heads[0].0.to_string();
    if !is_valid_hex_sha(&head_rev) {
        return Err(CustodyFailure::new(
            "BUNDLE_INVALID_HEAD",
            format!("bundle head '{head_rev}' is not a valid hex SHA"),
        ));
    }

    // Verify prerequisites & unpack bundle objects without network/transport helpers
    run_git(
        &git_bin,
        &scratch_repo,
        &["bundle", "verify", "--quiet", &scratch_bundle_str],
        false,
    )
    .map_err(|e| CustodyFailure::new("BUNDLE_VERIFY_FAILED", e.reason))?;
    run_git(
        &git_bin,
        &scratch_repo,
        &["bundle", "unbundle", &scratch_bundle_str],
        false,
    )
    .map_err(|e| CustodyFailure::new("BUNDLE_UNBUNDLE_FAILED", e.reason))?;

    // 5. Verify strict linear ancestry: base_rev < head_rev, zero merges, bounded commit count
    let base_commit_ref = format!("{}^{{commit}}", opts.base_rev);
    let head_commit_ref = format!("{head_rev}^{{commit}}");
    run_git(
        &git_bin,
        &scratch_repo,
        &["rev-parse", "--verify", "--quiet", &base_commit_ref],
        false,
    )
    .map_err(|_| {
        CustodyFailure::new(
            "BUNDLE_BASE_ANCESTRY_FAILED",
            format!(
                "base_rev '{}' not found in bundle or --base-repo",
                opts.base_rev
            ),
        )
    })?;
    run_git(
        &git_bin,
        &scratch_repo,
        &["rev-parse", "--verify", "--quiet", &head_commit_ref],
        false,
    )
    .map_err(|_| {
        CustodyFailure::new(
            "BUNDLE_INVALID_HEAD",
            format!("head_rev '{head_rev}' is not a valid commit object"),
        )
    })?;
    if head_rev == opts.base_rev {
        return Err(CustodyFailure::new(
            "BUNDLE_NO_NEW_COMMITS",
            "bundle HEAD equals base_rev (zero new commits)",
        ));
    }
    run_git(
        &git_bin,
        &scratch_repo,
        &["merge-base", "--is-ancestor", &opts.base_rev, &head_rev],
        false,
    )
    .map_err(|_| {
        CustodyFailure::new(
            "BUNDLE_BASE_ANCESTRY_FAILED",
            format!(
                "base_rev '{}' is not an ancestor of bundle HEAD '{head_rev}'",
                opts.base_rev
            ),
        )
    })?;

    let range = format!("{}..{}", opts.base_rev, head_rev);
    let merges_out = run_git(
        &git_bin,
        &scratch_repo,
        &["rev-list", "--merges", "--count", &range],
        false,
    )?;
    let merge_count: usize = String::from_utf8_lossy(&merges_out)
        .trim()
        .parse()
        .unwrap_or(1);
    if merge_count > 0 {
        return Err(CustodyFailure::new(
            "BUNDLE_MERGE_COMMIT_FORBIDDEN",
            format!(
                "range {range} contains {merge_count} merge commit(s); linear history required"
            ),
        ));
    }

    let rev_list_out = run_git(
        &git_bin,
        &scratch_repo,
        &["rev-list", "--reverse", &range],
        false,
    )?;
    let commits: Vec<String> = String::from_utf8_lossy(&rev_list_out)
        .lines()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(ToOwned::to_owned)
        .collect();
    if commits.is_empty() {
        return Err(CustodyFailure::new(
            "BUNDLE_NO_NEW_COMMITS",
            format!("no commits in range {range}"),
        ));
    }
    if commits.len() > opts.max_commits {
        return Err(CustodyFailure::new(
            "BUNDLE_TOO_MANY_COMMITS",
            format!(
                "bundle contains {} commits, exceeding max_commits={}",
                commits.len(),
                opts.max_commits
            ),
        ));
    }

    let tree_rev = String::from_utf8_lossy(&run_git(
        &git_bin,
        &scratch_repo,
        &["rev-parse", &format!("{head_rev}^{{tree}}")],
        false,
    )?)
    .trim()
    .to_string();

    // 6. Cryptographic binding & causal timeline check against verified ledger receipts
    let expected_head_digest = ledger.alg.digest_bytes(format!("{head_rev}\n").as_bytes());
    let empty_digest = ledger.alg.digest_bytes(&[]);

    let mut last_patch_seq: Option<u64> = None;
    let mut last_test_seq: Option<u64> = None;
    let mut last_commit_seq: Option<u64> = None;
    let mut sealed_head_seq: Option<u64> = None;
    let mut any_head_seal_seen = false;
    let mut clean_status_seq: Option<u64> = None;

    for rec in &ledger.records {
        let p = &rec.payload;
        if p.verdict != Verdict::Allow || p.exit_code != Some(0) {
            continue;
        }
        let rule = p.rule_id.as_deref().unwrap_or("");
        if let Some(ref pr) = opts.patch_rule {
            if rule == pr {
                let mut dry_run = false;
                let mut force_apply = false;
                for tok in p.raw_command.split_whitespace() {
                    if tok == "--check" || tok == "--stat" {
                        dry_run = true;
                    } else if tok == "--apply" {
                        force_apply = true;
                    }
                }
                if !(dry_run && !force_apply) {
                    last_patch_seq = Some(p.seq);
                }
            }
        }
        if let Some(ref tr) = opts.test_rule {
            if rule == tr {
                last_test_seq = Some(p.seq);
            }
        }
        if rule == opts.commit_rule {
            last_commit_seq = Some(p.seq);
        }
        if rule == opts.head_rule {
            any_head_seal_seen = true;
            if p.stdout_digest.as_deref() == Some(expected_head_digest.as_str()) {
                sealed_head_seq = Some(p.seq);
            }
        }
        if rule == opts.status_rule
            && p.raw_command.trim() == "git status --short"
            && p.stdout_bytes == 0
            && p.stdout_digest.as_deref() == Some(empty_digest.as_str())
        {
            clean_status_seq = Some(p.seq);
        }
    }

    let last_commit_seq = last_commit_seq.ok_or_else(|| {
        CustodyFailure::new(
            "CUSTODY_MISSING_COMMIT_RECEIPT",
            format!("no successful '{}' receipt in ledger", opts.commit_rule),
        )
    })?;

    if let Some(ref pr) = opts.patch_rule {
        let ps = last_patch_seq.ok_or_else(|| {
            CustodyFailure::new(
                "CUSTODY_MISSING_PATCH_RECEIPT",
                format!("no successful non-dry-run '{pr}' receipt in ledger"),
            )
        })?;
        if last_commit_seq <= ps {
            return Err(CustodyFailure::new(
                "CUSTODY_UNCOMMITTED_PATCH",
                format!("patch seq={ps} occurred after last commit seq={last_commit_seq}"),
            ));
        }
    }

    if let Some(ref tr) = opts.test_rule {
        let ts = last_test_seq.ok_or_else(|| {
            CustodyFailure::new(
                "CUSTODY_UNTESTED_CHANGES",
                format!("no passing test receipt for rule '{tr}' in ledger"),
            )
        })?;
        if let Some(ps) = last_patch_seq {
            if ts <= ps {
                return Err(CustodyFailure::new(
                    "CUSTODY_UNTESTED_CHANGES",
                    format!("last passing test seq={ts} predates last patch seq={ps}"),
                ));
            }
        }
    }

    let sealed_head_seq = match sealed_head_seq {
        Some(seq) if seq > last_commit_seq => seq,
        Some(seq) => {
            return Err(CustodyFailure::new(
                "CUSTODY_STALE_HEAD_SEAL",
                format!(
                    "sealed HEAD receipt seq={seq} predates final commit seq={last_commit_seq}"
                ),
            ));
        }
        None if any_head_seal_seen => {
            return Err(CustodyFailure::new(
                "CUSTODY_HEAD_DIGEST_MISMATCH",
                format!(
                    "bundle HEAD '{head_rev}' does not match any sealed '{}' stdout_digest in ledger",
                    opts.head_rule
                ),
            ));
        }
        None => {
            return Err(CustodyFailure::new(
                "CUSTODY_MISSING_HEAD_SEAL",
                format!(
                    "ledger lacks a post-commit '{}' receipt binding bundle HEAD '{head_rev}'",
                    opts.head_rule
                ),
            ));
        }
    };

    let clean_status_seq = match clean_status_seq {
        Some(seq) if seq > last_commit_seq => seq,
        _ => {
            return Err(CustodyFailure::new(
                "CUSTODY_DIRTY_WORKTREE",
                format!(
                    "ledger lacks a clean (0-byte stdout) 'git status --short' receipt after commit seq={last_commit_seq}"
                ),
            ));
        }
    };

    // 7. Inspect EVERY commit in base_rev..HEAD (prevents smuggling hidden in intermediate commits)
    let mut changed_files: BTreeSet<String> = BTreeSet::new();
    let mut checked_blob_oids: BTreeSet<String> = BTreeSet::new();
    let mut total_introduced_blob_bytes: usize = 0;
    let mut total_diff_bytes: usize = 0;

    for commit in &commits {
        let parent = format!("{commit}^");

        let raw_z = run_git(
            &git_bin,
            &scratch_repo,
            &[
                "diff-tree",
                "-r",
                "--raw",
                "-z",
                "--no-renames",
                &parent,
                commit,
            ],
            false,
        )?;
        let mut commit_oids: BTreeSet<String> = BTreeSet::new();
        inspect_commit_modes_and_paths(
            &raw_z,
            &allow_prefixes,
            opts.allow_executable,
            &mut changed_files,
            &mut commit_oids,
        )?;

        // Bound uncompressed blob expansion BEFORE running `git diff` (prevents git zip-bomb OOM/DoS)
        for oid in commit_oids {
            if !checked_blob_oids.insert(oid.clone()) {
                continue;
            }
            let sz_raw = run_git(&git_bin, &scratch_repo, &["cat-file", "-s", &oid], false)?;
            let sz: usize = String::from_utf8_lossy(&sz_raw)
                .trim()
                .parse()
                .map_err(|_| {
                    CustodyFailure::new(
                        "CUSTODY_GIT_PARSE_ERROR",
                        format!("invalid git cat-file -s output for blob {oid}"),
                    )
                })?;
            if sz > opts.max_blob_bytes {
                return Err(CustodyFailure::new(
                    "BUNDLE_BLOB_TOO_LARGE",
                    format!(
                        "commit {commit} introduces blob {oid} ({sz} bytes), exceeding max_blob_bytes={}",
                        opts.max_blob_bytes
                    ),
                ));
            }
            total_introduced_blob_bytes = total_introduced_blob_bytes.saturating_add(sz);
            if total_introduced_blob_bytes > opts.max_extracted_bytes {
                return Err(CustodyFailure::new(
                    "BUNDLE_EXPANSION_TOO_LARGE",
                    format!(
                        "cumulative introduced blob size ({total_introduced_blob_bytes} bytes) exceeds max_extracted_bytes={}",
                        opts.max_extracted_bytes
                    ),
                ));
            }
        }

        if !opts.allow_binary {
            let numstat_z = run_git(
                &git_bin,
                &scratch_repo,
                &["diff", "--numstat", "-z", "--no-renames", &parent, commit],
                false,
            )?;
            inspect_numstat_for_binary(&numstat_z)?;
        }

        let msg_bytes = run_git(
            &git_bin,
            &scratch_repo,
            &["log", "-1", "--format=%B", commit],
            false,
        )?;
        let msg = String::from_utf8_lossy(&msg_bytes);
        if let Some(ch) = contains_bidi_or_nul(&msg) {
            return Err(CustodyFailure::new(
                "BUNDLE_BIDI_UNICODE_FORBIDDEN",
                format!(
                    "commit {commit} message contains forbidden Unicode U+{:04X}",
                    ch as u32
                ),
            ));
        }
        if let Some(sig) = scan_for_secrets(&msg) {
            return Err(CustodyFailure::new(
                "BUNDLE_SECRET_DETECTED",
                format!("commit {commit} message matched secret pattern: {sig}"),
            ));
        }

        let diff_bytes = run_git(
            &git_bin,
            &scratch_repo,
            &["diff", "--no-renames", "--unified=0", &parent, commit],
            false,
        )?;
        total_diff_bytes = total_diff_bytes.saturating_add(diff_bytes.len());
        if total_diff_bytes > opts.max_diff_bytes {
            return Err(CustodyFailure::new(
                "BUNDLE_DIFF_TOO_LARGE",
                format!(
                    "total diff bytes ({total_diff_bytes}) exceed max_diff_bytes={}",
                    opts.max_diff_bytes
                ),
            ));
        }
        if !opts.allow_binary && diff_bytes.contains(&0u8) {
            return Err(CustodyFailure::new(
                "BUNDLE_BINARY_FORBIDDEN",
                format!("commit {commit} diff contains NUL byte"),
            ));
        }
        let diff_text = String::from_utf8_lossy(&diff_bytes);
        for line in diff_text.lines() {
            if let Some(added) = line.strip_prefix('+') {
                if line.starts_with("+++ ") {
                    continue;
                }
                if let Some(ch) = contains_bidi_or_nul(added) {
                    return Err(CustodyFailure::new(
                        "BUNDLE_BIDI_UNICODE_FORBIDDEN",
                        format!(
                            "commit {commit} added line contains Trojan Source / BiDi control U+{:04X}",
                            ch as u32
                        ),
                    ));
                }
                if let Some(sig) = scan_for_secrets(added) {
                    return Err(CustodyFailure::new(
                        "BUNDLE_SECRET_DETECTED",
                        format!("commit {commit} added line matched secret pattern: {sig}"),
                    ));
                }
            }
        }
    }

    // 8. Optional clean tree extraction (only after ALL checks pass)
    let extracted_dir = if let Some(ref dest) = opts.extract_clean_dir {
        extract_clean_tree(&git_bin, &scratch_repo, &head_rev, dest, opts)?;
        Some(dest.to_string_lossy().into_owned())
    } else {
        None
    };

    Ok(CustodyAttestation {
        verdict: "pass",
        hash_algorithm: ledger.alg,
        ledger_entries: ledger.records.len() as u64,
        ledger_head_hash: ledger.head_hash,
        bundle_digest,
        base_rev: opts.base_rev.clone(),
        head_rev,
        tree_rev,
        commit_count: commits.len(),
        changed_files: changed_files.into_iter().collect(),
        sealed_head_seq,
        clean_status_seq,
        last_patch_seq,
        last_commit_seq,
        last_test_seq,
        extracted_dir,
    })
}
