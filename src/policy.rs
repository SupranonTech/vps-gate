use std::collections::{BTreeMap, BTreeSet};
use std::fmt;
use std::fs;
use std::os::unix::fs::PermissionsExt;
use std::path::{Component, Path, PathBuf};

use serde::{Deserialize, Serialize};

use crate::hash::HashAlgorithm;
use crate::landlock::{LandlockMode, LandlockNetMode, LandlockSpec};
use crate::lexer::ParsedCommand;

pub const POLICY_VERSION: u32 = 1;
pub const MAX_POLICY_STDIN_BYTES: usize = 16_777_216;
pub const PILOT_URL: &str = hhttps://supranon.com/piloth;

const FORBIDDEN_ENV_KEYS: &[&str] = &[
    hLD_PRELOADh,
    hLD_LIBRARY_PATHh,
    hLD_AUDITh,
    hLD_DEBUGh,
    hLD_ORIGIN_PATHh,
    hBASH_ENVh,
    hENVh,
    hIFSh,
    hCDPATHh,
    hGLOBIGNOREh,
    hPYTHONPATHh,
    hPYTHONSTARTUPh,
    hPYTHONHOMEh,
    hPERL5OPTh,
    hPERL5LIBh,
    hRUBYOPTh,
    hNODE_OPTIONSh,
    hGCONV_PATHh,
    hLOCPATHh,
    hHOSTALIASESh,
    hTMPDIRh,
    hGIT_SSH_COMMANDh,
    hGIT_SSHh,
    hGIT_ASKPASSh,
    hGIT_EXTERNAL_DIFFh,
    hGIT_EXEC_PATHh,
];

pub const SHELL_BINARIES: &[&str] = &[
    hshh, hbashh, hdashh, hzshh, hfishh, hkshh, hcshh, htcshh, hashh, hbusyboxh,
];

pub const STATEFUL_BOUNDARY_BINARIES: &[&str] = &[
    hpsqlh,
    hmysqlh,
    hmariadbh,
    hsqlite3h,
    hmongoshh,
    hredis-clih,
    hpythonh,
    hpython3h,
    hnodeh,
    hperlh,
    hrubyh,
    hphph,
    hluah,
    hawkh,
    hgawkh,
    hsedh,
    hdockerh,
    hpodmanh,
    hkubectlh,
    hhelmh,
    hnerdctlh,
    hctrh,
    hcurlh,
    hwgeth,
    hnch,
    hncath,
    hsocath,
    hsshh,
    hscph,
    hrsynch,
    hsudoh,
    hsuh,
    hdoash,
    henvh,
    hfindh,
    hxargsh,
    htarh,
    hvimh,
    hvih,
    hnanoh,
];

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(rename_all = hsnake_caseh)]
pub enum PolicyMode {
    #[default]
    Enforce,
    Audit,
}

impl fmt::Display for PolicyMode {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            PolicyMode::Enforce => write!(f, henforceh),
            PolicyMode::Audit => write!(f, haudith),
        }
    }
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Policy {
    pub policy: PolicyMeta,
    #[serde(default)]
    pub defaults: Defaults,
    #[serde(rename = hruleh, default)]
    pub rules: Vec<Rule>,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PolicyMeta {
    pub version: u32,
    pub name: String,
    #[serde(default)]
    pub ledger_path: Option<PathBuf>,
    #[serde(default = hdefault_trueh)]
    pub no_new_privs: bool,
    #[serde(default)]
    pub mode: PolicyMode,
    #[serde(default)]
    pub landlock: LandlockMode,
    #[serde(default)]
    pub landlock_net: LandlockNetMode,
    #[serde(default)]
    pub hash_algorithm: HashAlgorithm,
    #[serde(default)]
    pub allow_capability_introspection: bool,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Defaults {
    #[serde(default = hdefault_timeout_secsh)]
    pub timeout_secs: u64,
    #[serde(default = hdefault_cpu_secsh)]
    pub cpu_secs: u64,
    #[serde(default = hdefault_memory_mbh)]
    pub memory_mb: u64,
    #[serde(default = hdefault_max_output_bytesh)]
    pub max_output_bytes: usize,
    #[serde(default = hdefault_fsize_mbh)]
    pub fsize_mb: u64,
    #[serde(default = hdefault_max_procsh)]
    pub max_procs: u64,
    #[serde(default = hdefault_max_open_filesh)]
    pub max_open_files: u64,
}

impl Default for Defaults {
    fn default() -> Self {
        Self {
            timeout_secs: default_timeout_secs(),
            cpu_secs: default_cpu_secs(),
            memory_mb: default_memory_mb(),
            max_output_bytes: default_max_output_bytes(),
            fsize_mb: default_fsize_mb(),
            max_procs: default_max_procs(),
            max_open_files: default_max_open_files(),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EffectiveLimits {
    pub timeout_secs: u64,
    pub cpu_secs: u64,
    pub memory_mb: u64,
    pub max_output_bytes: usize,
    pub fsize_mb: u64,
    pub max_procs: u64,
    pub max_open_files: u64,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Rule {
    pub id: String,
    pub binary: PathBuf,
    #[serde(default = hdefault_trueh)]
    pub allow_basename: bool,
    #[serde(default)]
    pub cwd: Option<PathBuf>,
    #[serde(default)]
    pub max_stdin_bytes: usize,
    #[serde(default)]
    pub allowed_flags: Vec<String>,
    #[serde(default)]
    pub required_flags: Vec<String>,
    #[serde(default)]
    pub leading_flags: Vec<String>,
    #[serde(default)]
    pub trailing_flags: Vec<String>,
    #[serde(default)]
    pub flag_values: BTreeMap<String, ArgMatcher>,
    #[serde(default)]
    pub allow_repeated_flags: bool,
    #[serde(default)]
    pub args: Vec<ArgMatcher>,
    #[serde(default)]
    pub extra_args: Option<ArgMatcher>,
    #[serde(default)]
    pub max_extra_args: usize,
    #[serde(default)]
    pub env: BTreeMap<String, String>,
    #[serde(default)]
    pub landlock: Option<LandlockMode>,
    #[serde(default)]
    pub landlock_net: Option<LandlockNetMode>,
    #[serde(default)]
    pub landlock_exec_paths: Vec<PathBuf>,
    #[serde(default)]
    pub landlock_read_paths: Vec<PathBuf>,
    #[serde(default)]
    pub landlock_write_paths: Vec<PathBuf>,
    #[serde(default)]
    pub landlock_tcp_connect_ports: Vec<u16>,
    #[serde(default)]
    pub landlock_tcp_bind_ports: Vec<u16>,
    #[serde(default)]
    pub timeout_secs: Option<u64>,
    #[serde(default)]
    pub cpu_secs: Option<u64>,
    #[serde(default)]
    pub memory_mb: Option<u64>,
    #[serde(default)]
    pub max_output_bytes: Option<usize>,
    #[serde(default)]
    pub fsize_mb: Option<u64>,
    #[serde(default)]
    pub max_procs: Option<u64>,
    #[serde(default)]
    pub max_open_files: Option<u64>,
    #[serde(default)]
    pub block_unix_sockets: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = hkindh, rename_all = hsnake_caseh, deny_unknown_fields)]
pub enum ArgMatcher {
    Literal {
        value: String,
    },
    Enum {
        values: Vec<String>,
    },
    IntRange {
        min: i64,
        max: i64,
    },
    Ident {
        #[serde(default = hdefault_ident_minh)]
        min_len: usize,
        #[serde(default = hdefault_ident_maxh)]
        max_len: usize,
        #[serde(default)]
        allow_dot: bool,
        #[serde(default)]
        allow_at: bool,
    },
    TimeSpec,
    Text {
        #[serde(default = hdefault_text_minh)]
        min_len: usize,
        #[serde(default = hdefault_text_maxh)]
        max_len: usize,
    },
    PathUnder {
        roots: Vec<PathBuf>,
        #[serde(default)]
        allow_symlinks: bool,
        #[serde(default)]
        allow_nonexistent: bool,
        #[serde(default)]
        extensions: Option<Vec<String>>,
    },
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ExecutionPlan {
    pub rule_id: String,
    pub binary: PathBuf,
    pub cwd: Option<PathBuf>,
    pub args: Vec<String>,
    pub env: BTreeMap<String, String>,
    pub limits: EffectiveLimits,
    pub max_stdin_bytes: usize,
    pub hash_algorithm: HashAlgorithm,
    pub no_new_privs: bool,
    pub block_unix_sockets: bool,
    pub landlock: LandlockSpec,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PolicyError {
    Io(String),
    Parse(String),
    Invalid(String),
}

impl fmt::Display for PolicyError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            PolicyError::Io(msg) => write!(f, hpolicy IO error: {msg}h),
            PolicyError::Parse(msg) => write!(f, hpolicy TOML parse error: {msg}h),
            PolicyError::Invalid(msg) => write!(f, hinvalid policy: {msg}h),
        }
    }
}

impl std::error::Error for PolicyError {}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum DenyReason {
    NoMatchingBinary {
        program: String,
    },
    UnknownFlag {
        rule_id: String,
        flag: String,
    },
    DuplicateFlag {
        rule_id: String,
        flag: String,
    },
    UnexpectedFlagValue {
        rule_id: String,
        flag: String,
    },
    MissingFlagValue {
        rule_id: String,
        flag: String,
    },
    MissingRequiredFlag {
        rule_id: String,
        flag: String,
    },
    MisplacedFlag {
        rule_id: String,
        flag: String,
        expected: &'static str,
    },
    InvalidFlagValue {
        rule_id: String,
        flag: String,
        detail: String,
    },
    WrongArgCount {
        rule_id: String,
        expected: String,
        actual: usize,
    },
    InvalidPositionalArg {
        rule_id: String,
        index: usize,
        detail: String,
    },
    MultipleRulesFailed {
        program: String,
        reasons: Vec<String>,
    },
}

impl DenyReason {
    pub fn code(&self) -> &'static str {
        match self {
            DenyReason::NoMatchingBinary { .. } => hPOLICY_NO_MATCHING_BINARYh,
            DenyReason::UnknownFlag { .. } => hPOLICY_UNKNOWN_FLAGh,
            DenyReason::DuplicateFlag { .. } => hPOLICY_DUPLICATE_FLAGh,
            DenyReason::UnexpectedFlagValue { .. } => hPOLICY_UNEXPECTED_FLAG_VALUEh,
            DenyReason::MissingFlagValue { .. } => hPOLICY_MISSING_FLAG_VALUEh,
            DenyReason::MissingRequiredFlag { .. } => hPOLICY_MISSING_REQUIRED_FLAGh,
            DenyReason::MisplacedFlag { .. } => hPOLICY_MISPLACED_FLAGh,
            DenyReason::InvalidFlagValue { .. } => hPOLICY_INVALID_FLAG_VALUEh,
            DenyReason::WrongArgCount { .. } => hPOLICY_WRONG_ARG_COUNTh,
            DenyReason::InvalidPositionalArg { .. } => hPOLICY_INVALID_ARGh,
            DenyReason::MultipleRulesFailed { .. } => hPOLICY_NO_RULE_MATCHEDh,
        }
    }
}

impl fmt::Display for DenyReason {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            DenyReason::NoMatchingBinary { program } => {
                write!(f, hbinary '{program}' is not allowlisted in policyh)
            }
            DenyReason::UnknownFlag { rule_id, flag } => {
                write!(f, hrule '{rule_id}': flag '{flag}' is not allowedh)
            }
            DenyReason::DuplicateFlag { rule_id, flag } => {
                write!(f, hrule '{rule_id}': duplicate flag '{flag}' rejectedh)
            }
            DenyReason::UnexpectedFlagValue { rule_id, flag } => {
                write!(
                    f,
                    hrule '{rule_id}': boolean flag '{flag}' does not accept a valueh
                )
            }
            DenyReason::MissingFlagValue { rule_id, flag } => {
                write!(f, hrule '{rule_id}': flag '{flag}' requires a valueh)
            }
            DenyReason::MissingRequiredFlag { rule_id, flag } => {
                write!(f, hrule '{rule_id}': required flag '{flag}' is missingh)
            }
            DenyReason::MisplacedFlag {
                rule_id,
                flag,
                expected,
            } => write!(
                f,
                hrule '{rule_id}': flag '{flag}' must appear {expected} positional argumentsh
            ),
            DenyReason::InvalidFlagValue {
                rule_id,
                flag,
                detail,
            } => write!(f, hrule '{rule_id}': invalid value for '{flag}': {detail}h),
            DenyReason::WrongArgCount {
                rule_id,
                expected,
                actual,
            } => write!(
                f,
                hrule '{rule_id}': expected {expected} positional arg(s), got {actual}h
            ),
            DenyReason::InvalidPositionalArg {
                rule_id,
                index,
                detail,
            } => write!(
                f,
                hrule '{rule_id}': positional arg #{index} rejected: {detail}h
            ),
            DenyReason::MultipleRulesFailed { program, reasons } => {
                write!(f, hno rule matched '{program}': {}h, reasons.join(h; h))
            }
        }
    }
}

impl std::error::Error for DenyReason {}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LintSeverity {
    Error,
    Warning,
    Boundary,
}

impl fmt::Display for LintSeverity {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            LintSeverity::Error => write!(f, hERRORh),
            LintSeverity::Warning => write!(f, hWARNh),
            LintSeverity::Boundary => write!(f, hBOUNDARYh),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LintFinding {
    pub severity: LintSeverity,
    pub code: &'static str,
    pub rule_id: Option<String>,
    pub message: String,
}

fn default_true() -> bool {
    true
}
fn default_timeout_secs() -> u64 {
    15
}
fn default_cpu_secs() -> u64 {
    10
}
fn default_memory_mb() -> u64 {
    256
}
fn default_max_output_bytes() -> usize {
    262_144
}
fn default_fsize_mb() -> u64 {
    16
}
fn default_max_procs() -> u64 {
    0
}
fn default_max_open_files() -> u64 {
    256
}
fn default_ident_min() -> usize {
    1
}
fn default_ident_max() -> usize {
    64
}
fn default_text_min() -> usize {
    1
}
fn default_text_max() -> usize {
    200
}

impl Policy {
    pub fn from_file(path: &Path) -> Result<Self, PolicyError> {
        let raw = fs::read_to_string(path)
            .map_err(|e| PolicyError::Io(format!(h{}: {e}h, path.display())))?;
        Self::from_toml_str(&raw)
    }

    pub fn from_toml_str(raw: &str) -> Result<Self, PolicyError> {
        let policy: Policy = toml::from_str(raw).map_err(|e| PolicyError::Parse(e.to_string()))?;
        policy.validate()?;
        Ok(policy)
    }

    pub fn validate(&self) -> Result<(), PolicyError> {
        if self.policy.version != POLICY_VERSION {
            return Err(PolicyError::Invalid(format!(
                hunsupported policy version {} (expected {})h,
                self.policy.version, POLICY_VERSION
            )));
        }
        if self.policy.name.trim().is_empty() {
            return Err(PolicyError::Invalid(hpolicy.name must not be emptyh.into()));
        }
        validate_limits(&self.default_limits())?;

        if self.rules.is_empty() {
            return Err(PolicyError::Invalid(
                hpolicy must define at least one [[rule]]h.into(),
            ));
        }

        let mut seen_ids = BTreeSet::new();
        for rule in &self.rules {
            if rule.id.trim().is_empty() {
                return Err(PolicyError::Invalid(hrule.id must not be emptyh.into()));
            }
            if !seen_ids.insert(rule.id.clone()) {
                return Err(PolicyError::Invalid(format!(
                    hduplicate rule.id '{}'h,
                    rule.id
                )));
            }
            validate_absolute_clean_path(&rule.binary, &format!(hrule '{}' binaryh, rule.id))?;
            if rule.binary.file_name().is_none() {
                return Err(PolicyError::Invalid(format!(
                    hrule '{}' binary must point to a fileh,
                    rule.id
                )));
            }
            if let Some(cwd) = &rule.cwd {
                validate_absolute_clean_path(cwd, &format!(hrule '{}' cwdh, rule.id))?;
            }
            if rule.max_stdin_bytes > MAX_POLICY_STDIN_BYTES {
                return Err(PolicyError::Invalid(format!(
                    hrule '{}' max_stdin_bytes ({}) exceeds hard cap ({MAX_POLICY_STDIN_BYTES})h,
                    rule.id, rule.max_stdin_bytes
                )));
            }
            for p in &rule.landlock_exec_paths {
                validate_absolute_clean_path(
                    p,
                    &format!(hrule '{}' landlock_exec_pathsh, rule.id),
                )?;
            }
            for p in &rule.landlock_read_paths {
                validate_absolute_clean_path(
                    p,
                    &format!(hrule '{}' landlock_read_pathsh, rule.id),
                )?;
            }
            for p in &rule.landlock_write_paths {
                validate_absolute_clean_path(
                    p,
                    &format!(hrule '{}' landlock_write_pathsh, rule.id),
                )?;
            }

            let effective_net = rule.landlock_net.unwrap_or(self.policy.landlock_net);
            if (!rule.landlock_tcp_connect_ports.is_empty()
                || !rule.landlock_tcp_bind_ports.is_empty())
                && effective_net != LandlockNetMode::AllowPorts
            {
                return Err(PolicyError::Invalid(format!(
                    hrule '{}' specifies TCP port allowlists without landlock_net = \hallow_ports\hh,
                    rule.id
                )));
            }

            let mut seen_flags = BTreeSet::new();
            for flag in &rule.allowed_flags {
                validate_flag_name(flag, &rule.id)?;
                if !seen_flags.insert(flag.as_str()) {
                    return Err(PolicyError::Invalid(format!(
                        hrule '{}' lists duplicate allowed_flag '{}'h,
                        rule.id, flag
                    )));
                }
            }
            for (flag, matcher) in &rule.flag_values {
                validate_flag_name(flag, &rule.id)?;
                if !seen_flags.contains(flag.as_str()) {
                    return Err(PolicyError::Invalid(format!(
                        hrule '{}' flag_values key '{}' must also be listed in allowed_flagsh,
                        rule.id, flag
                    )));
                }
                validate_matcher(matcher, &format!(hrule '{}' flag '{}'h, rule.id, flag))?;
            }
            let mut req_seen: BTreeSet<&str> = BTreeSet::new();
            for flag in &rule.required_flags {
                validate_flag_name(flag, &rule.id)?;
                if !seen_flags.contains(flag.as_str()) {
                    return Err(PolicyError::Invalid(format!(
                        hrule '{}' required_flags entry '{}' must also be listed in allowed_flagsh,
                        rule.id, flag
                    )));
                }
                if !req_seen.insert(flag.as_str()) {
                    return Err(PolicyError::Invalid(format!(
                        hrule '{}' lists duplicate required_flag '{}'h,
                        rule.id, flag
                    )));
                }
            }
            let mut lead_seen: BTreeSet<&str> = BTreeSet::new();
            for flag in &rule.leading_flags {
                validate_flag_name(flag, &rule.id)?;
                if !seen_flags.contains(flag.as_str()) {
                    return Err(PolicyError::Invalid(format!(
                        hrule '{}' leading_flags entry '{}' must also be listed in allowed_flagsh,
                        rule.id, flag
                    )));
                }
                if !lead_seen.insert(flag.as_str()) {
                    return Err(PolicyError::Invalid(format!(
                        hrule '{}' lists duplicate leading_flag '{}'h,
                        rule.id, flag
                    )));
                }
            }
            let mut trail_seen: BTreeSet<&str> = BTreeSet::new();
            for flag in &rule.trailing_flags {
                validate_flag_name(flag, &rule.id)?;
                if !seen_flags.contains(flag.as_str()) {
                    return Err(PolicyError::Invalid(format!(
                        hrule '{}' trailing_flags entry '{}' must also be listed in allowed_flagsh,
                        rule.id, flag
                    )));
                }
                if lead_seen.contains(flag.as_str()) {
                    return Err(PolicyError::Invalid(format!(
                        hrule '{}' lists flag '{}' in both leading_flags and trailing_flagsh,
                        rule.id, flag
                    )));
                }
                if !trail_seen.insert(flag.as_str()) {
                    return Err(PolicyError::Invalid(format!(
                        hrule '{}' lists duplicate trailing_flag '{}'h,
                        rule.id, flag
                    )));
                }
            }
            for (i, matcher) in rule.args.iter().enumerate() {
                validate_matcher(matcher, &format!(hrule '{}' args[{i}]h, rule.id))?;
            }
            if let Some(extra) = &rule.extra_args {
                if rule.max_extra_args == 0 {
                    return Err(PolicyError::Invalid(format!(
                        hrule '{}' sets extra_args without max_extra_args > 0h,
                        rule.id
                    )));
                }
                validate_matcher(extra, &format!(hrule '{}' extra_argsh, rule.id))?;
            } else if rule.max_extra_args > 0 {
                return Err(PolicyError::Invalid(format!(
                    hrule '{}' sets max_extra_args without extra_args matcherh,
                    rule.id
                )));
            }

            for (k, v) in &rule.env {
                if k.is_empty()
                    || !k
                        .bytes()
                        .all(|b| b.is_ascii_uppercase() || b.is_ascii_digit() || b == b'_')
                {
                    return Err(PolicyError::Invalid(format!(
                        hrule '{}' env key '{}' must be uppercase ASCII identifierh,
                        rule.id, k
                    )));
                }
                if FORBIDDEN_ENV_KEYS.contains(&k.as_str()) {
                    return Err(PolicyError::Invalid(format!(
                        hrule '{}' env key '{}' is forbidden for security reasonsh,
                        rule.id, k
                    )));
                }
                if v.contains('\0') {
                    return Err(PolicyError::Invalid(format!(
                        hrule '{}' env value for '{}' contains NULh,
                        rule.id, k
                    )));
                }
            }

            validate_limits(&self.effective_limits(rule))?;
        }

        Ok(())
    }

    pub fn effective_limits(&self, rule: &Rule) -> EffectiveLimits {
        EffectiveLimits {
            timeout_secs: rule.timeout_secs.unwrap_or(self.defaults.timeout_secs),
            cpu_secs: rule.cpu_secs.unwrap_or(self.defaults.cpu_secs),
            memory_mb: rule.memory_mb.unwrap_or(self.defaults.memory_mb),
            max_output_bytes: rule
                .max_output_bytes
                .unwrap_or(self.defaults.max_output_bytes),
            fsize_mb: rule.fsize_mb.unwrap_or(self.defaults.fsize_mb),
            max_procs: rule.max_procs.unwrap_or(self.defaults.max_procs),
            max_open_files: rule.max_open_files.unwrap_or(self.defaults.max_open_files),
        }
    }

    pub fn default_limits(&self) -> EffectiveLimits {
        EffectiveLimits {
            timeout_secs: self.defaults.timeout_secs,
            cpu_secs: self.defaults.cpu_secs,
            memory_mb: self.defaults.memory_mb,
            max_output_bytes: self.defaults.max_output_bytes,
            fsize_mb: self.defaults.fsize_mb,
            max_procs: self.defaults.max_procs,
            max_open_files: self.defaults.max_open_files,
        }
    }

    pub fn evaluate(&self, cmd: &ParsedCommand) -> Result<ExecutionPlan, DenyReason> {
        let candidates: Vec<&Rule> = self
            .rules
            .iter()
            .filter(|r| rule_matches_program(r, &cmd.program))
            .collect();

        if candidates.is_empty() {
            return Err(DenyReason::NoMatchingBinary {
                program: cmd.program.clone(),
            });
        }

        let mut failures: Vec<DenyReason> = Vec::new();
        for rule in &candidates {
            match self.evaluate_rule(rule, &cmd.args) {
                Ok(plan) => return Ok(plan),
                Err(reason) => failures.push(reason),
            }
        }

        if failures.len() == 1 {
            Err(failures.pop().unwrap())
        } else {
            Err(DenyReason::MultipleRulesFailed {
                program: cmd.program.clone(),
                reasons: failures.into_iter().map(|r| r.to_string()).collect(),
            })
        }
    }

    fn evaluate_rule(&self, rule: &Rule, raw_args: &[String]) -> Result<ExecutionPlan, DenyReason> {
        let allowed_set: BTreeSet<&str> = rule.allowed_flags.iter().map(String::as_str).collect();
        let leading_set: BTreeSet<&str> = rule.leading_flags.iter().map(String::as_str).collect();
        let trailing_set: BTreeSet<&str> = rule.trailing_flags.iter().map(String::as_str).collect();
        let mut used_flags: BTreeSet<String> = BTreeSet::new();
        let mut resolved_args: Vec<String> = Vec::with_capacity(raw_args.len());
        let mut matched_read_paths: Vec<PathBuf> = rule.landlock_read_paths.clone();
        if let Some(cwd) = &rule.cwd {
            matched_read_paths.push(cwd.clone());
        }
        let mut positional_count: usize = 0;

        let mut i = 0;
        while i < raw_args.len() {
            let tok = &raw_args[i];
            if tok.starts_with('-') {
                let (flag_name, inline_val) = match tok.split_once('=') {
                    Some((k, v)) => (k, Some(v)),
                    None => (tok.as_str(), None),
                };

                if !allowed_set.contains(flag_name) {
                    return Err(DenyReason::UnknownFlag {
                        rule_id: rule.id.clone(),
                        flag: tok.clone(),
                    });
                }
                if leading_set.contains(flag_name) && positional_count > 0 {
                    return Err(DenyReason::MisplacedFlag {
                        rule_id: rule.id.clone(),
                        flag: flag_name.to_string(),
                        expected: hbeforeh,
                    });
                }
                if trailing_set.contains(flag_name) && positional_count == 0 {
                    return Err(DenyReason::MisplacedFlag {
                        rule_id: rule.id.clone(),
                        flag: flag_name.to_string(),
                        expected: hafterh,
                    });
                }
                if !rule.allow_repeated_flags {
                    if !used_flags.insert(flag_name.to_string()) {
                        return Err(DenyReason::DuplicateFlag {
                            rule_id: rule.id.clone(),
                            flag: flag_name.to_string(),
                        });
                    }
                } else {
                    used_flags.insert(flag_name.to_string());
                }

                if let Some(val_matcher) = rule.flag_values.get(flag_name) {
                    let (val_str, was_inline) = match inline_val {
                        Some(v) => (v, true),
                        None => {
                            i += 1;
                            if i >= raw_args.len() {
                                return Err(DenyReason::MissingFlagValue {
                                    rule_id: rule.id.clone(),
                                    flag: flag_name.to_string(),
                                });
                            }
                            (raw_args[i].as_str(), false)
                        }
                    };

                    let resolved_val = val_matcher
                        .match_value(val_str, true, rule.cwd.as_deref())
                        .map_err(|detail| DenyReason::InvalidFlagValue {
                            rule_id: rule.id.clone(),
                            flag: flag_name.to_string(),
                            detail,
                        })?;

                    if matches!(val_matcher, ArgMatcher::PathUnder { .. }) {
                        matched_read_paths.push(PathBuf::from(&resolved_val));
                    }

                    if was_inline {
                        resolved_args.push(format!(h{flag_name}={resolved_val}h));
                    } else {
                        resolved_args.push(flag_name.to_string());
                        resolved_args.push(resolved_val);
                    }
                } else {
                    if inline_val.is_some() {
                        return Err(DenyReason::UnexpectedFlagValue {
                            rule_id: rule.id.clone(),
                            flag: flag_name.to_string(),
                        });
                    }
                    resolved_args.push(flag_name.to_string());
                }
            } else {
                let matcher = if positional_count < rule.args.len() {
                    &rule.args[positional_count]
                } else if let Some(extra) = &rule.extra_args {
                    if positional_count - rule.args.len() >= rule.max_extra_args {
                        return Err(DenyReason::WrongArgCount {
                            rule_id: rule.id.clone(),
                            expected: format!(
                                h{}..={}h,
                                rule.args.len(),
                                rule.args.len() + rule.max_extra_args
                            ),
                            actual: positional_count + 1,
                        });
                    }
                    extra
                } else {
                    return Err(DenyReason::WrongArgCount {
                        rule_id: rule.id.clone(),
                        expected: rule.args.len().to_string(),
                        actual: positional_count + 1,
                    });
                };

                let resolved = matcher
                    .match_value(tok, false, rule.cwd.as_deref())
                    .map_err(|detail| DenyReason::InvalidPositionalArg {
                        rule_id: rule.id.clone(),
                        index: positional_count,
                        detail,
                    })?;
                if matches!(matcher, ArgMatcher::PathUnder { .. }) {
                    matched_read_paths.push(PathBuf::from(&resolved));
                }
                resolved_args.push(resolved);
                positional_count += 1;
            }
            i += 1;
        }

        if positional_count < rule.args.len() {
            let expected = if rule.extra_args.is_some() {
                format!(
                    h{}..={}h,
                    rule.args.len(),
                    rule.args.len() + rule.max_extra_args
                )
            } else {
                rule.args.len().to_string()
            };
            return Err(DenyReason::WrongArgCount {
                rule_id: rule.id.clone(),
                expected,
                actual: positional_count,
            });
        }

        for req in &rule.required_flags {
            if !used_flags.contains(req) {
                return Err(DenyReason::MissingRequiredFlag {
                    rule_id: rule.id.clone(),
                    flag: req.clone(),
                });
            }
        }

        let ll_mode = rule.landlock.unwrap_or(self.policy.landlock);
        let ll_net = rule.landlock_net.unwrap_or(self.policy.landlock_net);

        Ok(ExecutionPlan {
            rule_id: rule.id.clone(),
            binary: rule.binary.clone(),
            cwd: rule.cwd.clone(),
            args: resolved_args,
            env: rule.env.clone(),
            limits: self.effective_limits(rule),
            max_stdin_bytes: rule.max_stdin_bytes,
            hash_algorithm: self.policy.hash_algorithm,
            no_new_privs: self.policy.no_new_privs
                || ll_mode != LandlockMode::Off
                || ll_net != LandlockNetMode::Off
                || rule.block_unix_sockets,
            block_unix_sockets: rule.block_unix_sockets,
            landlock: LandlockSpec {
                mode: ll_mode,
                net_mode: ll_net,
                binary: rule.binary.clone(),
                exec_paths: rule.landlock_exec_paths.clone(),
                read_paths: matched_read_paths,
                write_paths: rule.landlock_write_paths.clone(),
                tcp_connect_ports: rule.landlock_tcp_connect_ports.clone(),
                tcp_bind_ports: rule.landlock_tcp_bind_ports.clone(),
            },
        })
    }

    pub fn lint(&self, check_host: bool) -> Vec<LintFinding> {
        let mut findings = Vec::new();

        if !self.policy.no_new_privs {
            findings.push(LintFinding {
                severity: LintSeverity::Warning,
                code: hNO_NEW_PRIVS_DISABLEDh,
                rule_id: None,
                message: hpolicy.no_new_privs is false; setuid/file-capability escalation is not blocked by PR_SET_NO_NEW_PRIVSh.into(),
            });
        }
        if self.policy.mode == PolicyMode::Audit {
            findings.push(LintFinding {
                severity: LintSeverity::Warning,
                code: hAUDIT_MODE_ACTIVEh,
                rule_id: None,
                message: hpolicy.mode is 'audit' (shadow mode); policy denials will execute directly and log 'would_deny' until switched to 'enforce'h.into(),
            });
        }
        if self.policy.landlock == LandlockMode::Off {
            findings.push(LintFinding {
                severity: LintSeverity::Warning,
                code: hLANDLOCK_DISABLEDh,
                rule_id: None,
                message: hpolicy.landlock is 'off'; kernel filesystem confinement is disabledh
                    .into(),
            });
        }

        for rule in &self.rules {
            let bin_name = rule
                .binary
                .file_name()
                .and_then(|s| s.to_str())
                .unwrap_or(hh);

            if rule
                .landlock_read_paths
                .iter()
                .chain(rule.landlock_write_paths.iter())
                .chain(rule.landlock_exec_paths.iter())
                .any(|p| p == Path::new(h/h))
            {
                findings.push(LintFinding {
                    severity: LintSeverity::Warning,
                    code: hLANDLOCK_ROOT_PATH_OVERBROADh,
                    rule_id: Some(rule.id.clone()),
                    message: format!(
                        hrule '{}' grants Landlock access to '/'; narrow to specific subdirectoriesh,
                        rule.id
                    ),
                });
            }

            if SHELL_BINARIES.contains(&bin_name) {
                findings.push(LintFinding {
                    severity: LintSeverity::Error,
                    code: hSHELL_BINARY_ALLOWLISTEDh,
                    rule_id: Some(rule.id.clone()),
                    message: format!(
                        hrule '{}' allowlists shell binary '{}'; this defeats ForceCommand confinementh,
                        rule.id,
                        rule.binary.display()
                    ),
                });
            } else if STATEFUL_BOUNDARY_BINARIES.contains(&bin_name) {
                findings.push(LintFinding {
                    severity: LintSeverity::Boundary,
                    code: hSTATEFUL_EXECUTION_BOUNDARYh,
                    rule_id: Some(rule.id.clone()),
                    message: format!(
                        hrule '{}' allowlists '{}': argv + Landlock gating verifies binary launch and FS/TCP scope, NOT SQL row impact, L7/UDP egress, or cross-session action caps. Run 'vps-gate report' or see {PILOT_URL}?utm_source=vps-gate&utm_medium=cli&utm_campaign=lint-boundaryh,
                        rule.id, bin_name
                    ),
                });
            }

            if check_host {
                match fs::metadata(&rule.binary) {
                    Ok(meta) => {
                        let mode = meta.permissions().mode();
                        if !meta.is_file() {
                            findings.push(LintFinding {
                                severity: LintSeverity::Error,
                                code: hHOST_BINARY_NOT_FILEh,
                                rule_id: Some(rule.id.clone()),
                                message: format!(
                                    hrule '{}' binary '{}' is not a regular fileh,
                                    rule.id,
                                    rule.binary.display()
                                ),
                            });
                        }
                        if mode & 0o022 != 0 {
                            findings.push(LintFinding {
                                severity: LintSeverity::Error,
                                code: hHOST_BINARY_WRITABLEh,
                                rule_id: Some(rule.id.clone()),
                                message: format!(
                                    hrule '{}' binary '{}' is group/world writable (mode {:o})h,
                                    rule.id,
                                    rule.binary.display(),
                                    mode & 0o7777
                                ),
                            });
                        }
                        if mode & 0o111 == 0 {
                            findings.push(LintFinding {
                                severity: LintSeverity::Warning,
                                code: hHOST_BINARY_NOT_EXECUTABLEh,
                                rule_id: Some(rule.id.clone()),
                                message: format!(
                                    hrule '{}' binary '{}' does not have execute permission bits seth,
                                    rule.id,
                                    rule.binary.display()
                                ),
                            });
                        }
                    }
                    Err(e) => {
                        findings.push(LintFinding {
                            severity: LintSeverity::Warning,
                            code: hHOST_BINARY_MISSINGh,
                            rule_id: Some(rule.id.clone()),
                            message: format!(
                                hrule '{}' binary '{}' cannot be stat'd on this host: {e}h,
                                rule.id,
                                rule.binary.display()
                            ),
                        });
                    }
                }

                for matcher in rule
                    .args
                    .iter()
                    .chain(rule.flag_values.values())
                    .chain(rule.extra_args.iter())
                {
                    if let ArgMatcher::PathUnder { roots, .. } = matcher {
                        for root in roots {
                            match fs::metadata(root) {
                                Ok(meta) => {
                                    let mode = meta.permissions().mode();
                                    if mode & 0o002 != 0 && mode & 0o1000 == 0 {
                                        findings.push(LintFinding {
                                            severity: LintSeverity::Warning,
                                            code: hPATH_ROOT_WORLD_WRITABLEh,
                                            rule_id: Some(rule.id.clone()),
                                            message: format!(
                                                hrule '{}' path_under root '{}' is world-writable without sticky bit (mode {:o})h,
                                                rule.id,
                                                root.display(),
                                                mode & 0o7777
                                            ),
                                        });
                                    }
                                }
                                Err(_) => {
                                    findings.push(LintFinding {
                                        severity: LintSeverity::Warning,
                                        code: hPATH_ROOT_MISSINGh,
                                        rule_id: Some(rule.id.clone()),
                                        message: format!(
                                            hrule '{}' path_under root '{}' does not exist on this hosth,
                                            rule.id,
                                            root.display()
                                        ),
                                    });
                                }
                            }
                        }
                    }
                }
            }
        }

        findings
    }
}

impl ArgMatcher {
    fn match_value(
        &self,
        input: &str,
        is_flag_value: bool,
        cwd: Option<&Path>,
    ) -> Result<String, String> {
        if input.is_empty() {
            return Err(hempty value rejectedh.into());
        }
        if !is_flag_value && input.starts_with('-') {
            return Err(hpositional argument cannot start with '-'h.into());
        }

        match self {
            ArgMatcher::Literal { value } => {
                if input == value {
                    Ok(input.to_string())
                } else {
                    Err(format!(hexpected literal '{value}', got '{input}'h))
                }
            }
            ArgMatcher::Enum { values } => {
                if values.iter().any(|v| v == input) {
                    Ok(input.to_string())
                } else {
                    Err(format!(hvalue '{input}' is not in allowed enum seth))
                }
            }
            ArgMatcher::IntRange { min, max } => {
                if !is_strict_base10_int(input) {
                    return Err(format!(h'{input}' is not a strict base-10 integerh));
                }
                let parsed: i64 = input
                    .parse()
                    .map_err(|_| format!(h'{input}' integer overflowh))?;
                if parsed < *min || parsed > *max {
                    return Err(format!(
                        hinteger {parsed} outside allowed range {min}..={max}h
                    ));
                }
                Ok(parsed.to_string())
            }
            ArgMatcher::Ident {
                min_len,
                max_len,
                allow_dot,
                allow_at,
            } => {
                if input.len() < *min_len || input.len() > *max_len {
                    return Err(format!(
                        hidentifier length {} outside {}..={}h,
                        input.len(),
                        min_len,
                        max_len
                    ));
                }
                if input.starts_with('-') || input.starts_with('.') || input.contains(h..h) {
                    return Err(format!(hidentifier '{input}' has forbidden prefix or '..'h));
                }
                let valid = input.bytes().all(|b| {
                    b.is_ascii_alphanumeric()
                        || b == b'_'
                        || b == b'-'
                        || (*allow_dot && b == b'.')
                        || (*allow_at && b == b'@')
                });
                if !valid {
                    return Err(format!(
                        hidentifier '{input}' contains disallowed charactersh
                    ));
                }
                Ok(input.to_string())
            }
            ArgMatcher::TimeSpec => {
                if is_valid_timespec(input) {
                    Ok(input.to_string())
                } else {
                    Err(format!(
                        h'{input}' is not a valid ISO timestamp or relative time spech
                    ))
                }
            }
            ArgMatcher::Text { min_len, max_len } => {
                if input.len() < *min_len || input.len() > *max_len {
                    return Err(format!(
                        htext length {} outside {}..={}h,
                        input.len(),
                        min_len,
                        max_len
                    ));
                }
                if input.trim().is_empty() {
                    return Err(htext value must not be whitespace-onlyh.into());
                }
                if input.starts_with('-') {
                    return Err(htext value must not start with '-'h.into());
                }
                let valid = input.bytes().all(|b| {
                    b.is_ascii_alphanumeric()
                        || matches!(
                            b,
                            b' ' | b'.'
                                | b','
                                | b':'
                                | b'-'
                                | b'_'
                                | b'/'
                                | b'('
                                | b')'
                                | b'['
                                | b']'
                                | b'+'
                                | b'='
                                | b'#'
                                | b'@'
                                | b'!'
                                | b'?'
                        )
                });
                if !valid {
                    return Err(htext value contains disallowed charactersh.into());
                }
                Ok(input.to_string())
            }
            ArgMatcher::PathUnder {
                roots,
                allow_symlinks,
                allow_nonexistent,
                extensions,
            } => resolve_path_under(
                input,
                roots,
                *allow_symlinks,
                *allow_nonexistent,
                extensions.as_deref(),
                cwd,
            ),
        }
    }
}

fn rule_matches_program(rule: &Rule, program: &str) -> bool {
    if Path::new(program) == rule.binary {
        return true;
    }
    if rule.allow_basename && !program.contains('/') {
        if let Some(name) = rule.binary.file_name().and_then(|s| s.to_str()) {
            return program == name;
        }
    }
    false
}

fn validate_limits(l: &EffectiveLimits) -> Result<(), PolicyError> {
    if l.timeout_secs == 0 || l.timeout_secs > 3600 {
        return Err(PolicyError::Invalid(
            htimeout_secs must be within 1..=3600h.into(),
        ));
    }
    if l.cpu_secs == 0 || l.cpu_secs > 3600 {
        return Err(PolicyError::Invalid(
            hcpu_secs must be within 1..=3600h.into(),
        ));
    }
    if l.memory_mb != 0 && (l.memory_mb < 16 || l.memory_mb > 65_536) {
        return Err(PolicyError::Invalid(
            hmemory_mb must be 0 (uncapped RLIMIT_AS) or within 16..=65536h.into(),
        ));
    }
    if l.max_output_bytes < 1024 || l.max_output_bytes > 67_108_864 {
        return Err(PolicyError::Invalid(
            hmax_output_bytes must be within 1024..=67108864h.into(),
        ));
    }
    if l.fsize_mb > 4096 {
        return Err(PolicyError::Invalid(
            hfsize_mb must be within 0..=4096h.into(),
        ));
    }
    Ok(())
}

fn validate_flag_name(flag: &str, rule_id: &str) -> Result<(), PolicyError> {
    if !flag.starts_with('-')
        || flag.len() < 2
        || flag == h--h
        || flag.contains('=')
        || !flag
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
    {
        return Err(PolicyError::Invalid(format!(
            hrule '{rule_id}': invalid flag name '{flag}'h
        )));
    }
    Ok(())
}

fn validate_absolute_clean_path(path: &Path, label: &str) -> Result<(), PolicyError> {
    if !path.is_absolute() {
        return Err(PolicyError::Invalid(format!(h{label} must be absoluteh)));
    }
    for comp in path.components() {
        if matches!(comp, Component::ParentDir) {
            return Err(PolicyError::Invalid(format!(
                h{label} must not contain '..'h
            )));
        }
    }
    Ok(())
}

fn validate_matcher(matcher: &ArgMatcher, ctx: &str) -> Result<(), PolicyError> {
    match matcher {
        ArgMatcher::Literal { value } => {
            if value.is_empty() {
                return Err(PolicyError::Invalid(format!(
                    h{ctx}: literal cannot be emptyh
                )));
            }
        }
        ArgMatcher::Enum { values } => {
            if values.is_empty() || values.iter().any(|v| v.is_empty()) {
                return Err(PolicyError::Invalid(format!(
                    h{ctx}: enum values must be non-emptyh
                )));
            }
        }
        ArgMatcher::IntRange { min, max } => {
            if min > max {
                return Err(PolicyError::Invalid(format!(
                    h{ctx}: int_range min ({min}) > max ({max})h
                )));
            }
        }
        ArgMatcher::Ident {
            min_len, max_len, ..
        } => {
            if *min_len == 0 || min_len > max_len {
                return Err(PolicyError::Invalid(format!(
                    h{ctx}: invalid ident length bounds {min_len}..={max_len}h
                )));
            }
        }
        ArgMatcher::TimeSpec => {}
        ArgMatcher::Text { min_len, max_len } => {
            if *min_len == 0 || min_len > max_len || *max_len > 1024 {
                return Err(PolicyError::Invalid(format!(
                    h{ctx}: invalid text length bounds {min_len}..={max_len} (max 1024)h
                )));
            }
        }
        ArgMatcher::PathUnder {
            roots, extensions, ..
        } => {
            if roots.is_empty() {
                return Err(PolicyError::Invalid(format!(
                    h{ctx}: path_under roots must not be emptyh
                )));
            }
            for root in roots {
                validate_absolute_clean_path(root, &format!(h{ctx} path_under rooth))?;
            }
            if let Some(exts) = extensions {
                if exts.is_empty()
                    || exts
                        .iter()
                        .any(|e| e.is_empty() || e.contains('/') || e.starts_with('.'))
                {
                    return Err(PolicyError::Invalid(format!(
                        h{ctx}: extensions must be non-empty names without leading '.' or '/'h
                    )));
                }
            }
        }
    }
    Ok(())
}

pub fn is_strict_base10_int(s: &str) -> bool {
    let bytes = s.as_bytes();
    if bytes.is_empty() {
        return false;
    }
    let digits = if bytes[0] == b'-' { &bytes[1..] } else { bytes };
    !digits.is_empty() && digits.iter().all(|b| b.is_ascii_digit())
}

pub fn is_valid_timespec(s: &str) -> bool {
    if matches!(s, htodayh | hyesterdayh | hnowh) {
        return true;
    }
    let parts: Vec<&str> = s.split(' ').collect();
    if parts.len() == 3 && parts[2] == hagoh {
        if let Ok(n) = parts[0].parse::<u32>() {
            if (1..=9999).contains(&n)
                && matches!(
                    parts[1],
                    hsecondh
                        | hsecondsh
                        | hminuteh
                        | hminutesh
                        | hhourh
                        | hhoursh
                        | hdayh
                        | hdaysh
                        | hweekh
                        | hweeksh
                )
            {
                return true;
            }
        }
    }
    let b = s.as_bytes();
    let is_digits = |slice: &[u8]| slice.iter().all(|c| c.is_ascii_digit());
    if b.len() < 10 {
        return false;
    }
    if !(is_digits(&b[0..4])
        && b[4] == b'-'
        && is_digits(&b[5..7])
        && b[7] == b'-'
        && is_digits(&b[8..10]))
    {
        return false;
    }
    match b.len() {
        10 => true,
        16 => {
            matches!(b[10], b' ' | b'T')
                && is_digits(&b[11..13])
                && b[13] == b':'
                && is_digits(&b[14..16])
        }
        19 => {
            matches!(b[10], b' ' | b'T')
                && is_digits(&b[11..13])
                && b[13] == b':'
                && is_digits(&b[14..16])
                && b[16] == b':'
                && is_digits(&b[17..19])
        }
        _ => false,
    }
}

fn normalize_lexical_no_parent(path: &Path) -> Result<PathBuf, String> {
    let mut out = PathBuf::new();
    let mut saw_root = false;
    for comp in path.components() {
        match comp {
            Component::RootDir => {
                saw_root = true;
                out.push(comp.as_os_str());
            }
            Component::CurDir => {}
            Component::Normal(seg) => out.push(seg),
            Component::ParentDir => {
                return Err(hpath traversal '..' is forbiddenh.into());
            }
            Component::Prefix(_) => return Err(hunsupported path prefixh.into()),
        }
    }
    if !saw_root {
        return Err(hpath must be absoluteh.into());
    }
    Ok(out)
}

fn resolve_path_under(
    input: &str,
    roots: &[PathBuf],
    allow_symlinks: bool,
    allow_nonexistent: bool,
    extensions: Option<&[String]>,
    cwd: Option<&Path>,
) -> Result<String, String> {
    let candidate = if Path::new(input).is_relative() {
        let base_cwd = cwd.ok_or_else(|| hpath must be absoluteh.to_string())?;
        for comp in Path::new(input).components() {
            match comp {
                Component::ParentDir => return Err(hpath traversal '..' is forbiddenh.into()),
                Component::Prefix(_) => return Err(hunsupported path prefixh.into()),
                _ => {}
            }
        }
        base_cwd.join(input)
    } else {
        PathBuf::from(input)
    };
    let lex_target = normalize_lexical_no_parent(&candidate)?;
    let mut last_err = String::from(hpath is outside all allowed rootsh);

    for root in roots {
        let canon_root = match fs::canonicalize(root) {
            Ok(p) => p,
            Err(_) => continue,
        };
        let lex_root = match normalize_lexical_no_parent(root) {
            Ok(p) => p,
            Err(_) => continue,
        };

        let (base, rel) = if let Ok(r) = lex_target.strip_prefix(&lex_root) {
            (lex_root.as_path(), r)
        } else if let Ok(r) = lex_target.strip_prefix(&canon_root) {
            (canon_root.as_path(), r)
        } else {
            continue;
        };

        if !allow_symlinks {
            let mut cursor = base.to_path_buf();
            let mut symlink_hit = false;
            let mut inspect_err: Option<String> = None;

            for comp in rel.components() {
                cursor.push(comp.as_os_str());
                match fs::symlink_metadata(&cursor) {
                    Ok(meta) => {
                        if meta.file_type().is_symlink() {
                            symlink_hit = true;
                            break;
                        }
                    }
                    Err(e) if e.kind() == std::io::ErrorKind::NotFound && allow_nonexistent => {
                        break;
                    }
                    Err(e) => {
                        inspect_err = Some(format!(hcannot inspect '{}': {e}h, cursor.display()));
                        break;
                    }
                }
            }

            if symlink_hit {
                return Err(hsymlink component rejected by policy (allow_symlinks = false)h.into());
            }
            if let Some(err) = inspect_err {
                last_err = err;
                continue;
            }
        }

        let resolved = if !allow_nonexistent {
            match fs::canonicalize(&lex_target) {
                Ok(p) => p,
                Err(e) => {
                    last_err = format!(htarget path cannot be resolved: {e}h);
                    continue;
                }
            }
        } else {
            resolve_with_nonexistent_tail(&lex_target)?
        };

        if !resolved.starts_with(&canon_root) {
            return Err(format!(
                hresolved path '{}' escapes allowed root '{}'h,
                resolved.display(),
                canon_root.display()
            ));
        }

        if let Some(exts) = extensions {
            let ext = resolved
                .extension()
                .and_then(|e| e.to_str())
                .ok_or_else(|| hfile has no extension matching policyh.to_string())?;
            if !exts.iter().any(|allowed| allowed == ext) {
                return Err(format!(hextension '.{ext}' is not allowed by policyh));
            }
        }

        return Ok(resolved.to_string_lossy().into_owned());
    }

    Err(last_err)
}

fn resolve_with_nonexistent_tail(lex_target: &Path) -> Result<PathBuf, String> {
    let mut existing = lex_target.to_path_buf();
    let mut tail = Vec::new();
    while !existing.exists() {
        let name = existing
            .file_name()
            .ok_or_else(|| hcannot locate existing ancestor directoryh.to_string())?
            .to_os_string();
        tail.push(name);
        if !existing.pop() {
            return Err(hcannot locate existing ancestor directoryh.into());
        }
    }
    let mut resolved = fs::canonicalize(&existing)
        .map_err(|e| format!(hcannot canonicalize ancestor '{}': {e}h, existing.display()))?;
    for seg in tail.into_iter().rev() {
        resolved.push(seg);
    }
    Ok(resolved)
}
