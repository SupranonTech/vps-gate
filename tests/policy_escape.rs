use std::fs;
use std::os::unix::fs::symlink;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicUsize, Ordering};

use vps_gate::lexer::parse_command;
use vps_gate::policy::{DenyReason, LintSeverity, Policy, PolicyError};

static COUNTER: AtomicUsize = AtomicUsize::new(0);

fn temp_dir(label: &str) -> PathBuf {
    let id = COUNTER.fetch_add(1, Ordering::SeqCst);
    let dir = std::env::temp_dir().join(format!(
        "vps_gate_test_{}_{}_{}",
        std::process::id(),
        label,
        id
    ));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).unwrap();
    dir
}

fn sample_policy(log_root: &Path, allow_symlinks: bool) -> Policy {
    let toml = format!(
        r#"
[policy]
version = 1
name = "test-ops-policy"
no_new_privs = true

[defaults]
timeout_secs = 15
cpu_secs = 10
memory_mb = 256
max_output_bytes = 262144

[[rule]]
id = "systemctl-ops"
binary = "/usr/bin/systemctl"
allowed_flags = ["--no-pager"]
args = [
  {{ kind = "enum", values = ["status", "restart", "is-active"] }},
  {{ kind = "enum", values = ["nginx", "app.service"] }},
]

[[rule]]
id = "journalctl-logs"
binary = "/usr/bin/journalctl"
allowed_flags = ["--no-pager", "-u", "-n", "--since"]
flag_values = {{ "-u" = {{ kind = "ident", min_len = 2, max_len = 64, allow_dot = true, allow_at = true }}, "-n" = {{ kind = "int_range", min = 1, max = 500 }}, "--since" = {{ kind = "time_spec" }} }}
args = []

[[rule]]
id = "tail-logs"
binary = "/usr/bin/tail"
allowed_flags = ["-n"]
flag_values = {{ "-n" = {{ kind = "int_range", min = 1, max = 500 }} }}
args = [
  {{ kind = "path_under", roots = ["{root}"], allow_symlinks = {allow_symlinks}, extensions = ["log"] }},
]
"#,
        root = log_root.display(),
        allow_symlinks = allow_symlinks
    );
    Policy::from_toml_str(&toml).unwrap()
}

#[test]
fn example_profile_loads_cleanly() {
    let raw = fs::read_to_string("profiles/ops-agent.example.toml").unwrap();
    let policy = Policy::from_toml_str(&raw).unwrap();
    assert_eq!(policy.rules.len(), 3);
}

#[test]
fn allows_valid_commands_and_pins_absolute_binary() {
    let dir = temp_dir("valid");
    let log_file = dir.join("app.log");
    fs::write(&log_file, "ok\n").unwrap();
    let policy = sample_policy(&dir, false);

    let cmd = parse_command("systemctl --no-pager status nginx").unwrap();
    let plan = policy.evaluate(&cmd).unwrap();
    assert_eq!(plan.rule_id, "systemctl-ops");
    assert_eq!(plan.binary, PathBuf::from("/usr/bin/systemctl"));
    assert_eq!(plan.args, vec!["--no-pager", "status", "nginx"]);

    let cmd =
        parse_command("journalctl -u app@1.service --since=\"10 minutes ago\" -n 50").unwrap();
    let plan = policy.evaluate(&cmd).unwrap();
    assert_eq!(plan.rule_id, "journalctl-logs");
    assert_eq!(plan.binary, PathBuf::from("/usr/bin/journalctl"));

    let cmd = parse_command(&format!("tail -n=25 {}", log_file.display())).unwrap();
    let plan = policy.evaluate(&cmd).unwrap();
    assert_eq!(plan.rule_id, "tail-logs");
    assert_eq!(
        plan.args,
        vec![
            "-n=25".to_string(),
            fs::canonicalize(&log_file)
                .unwrap()
                .to_string_lossy()
                .into_owned()
        ]
    );

    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn rejects_unlisted_binary_and_disallowed_enum_values() {
    let dir = temp_dir("enum");
    let policy = sample_policy(&dir, false);

    let cmd = parse_command("cat /etc/passwd").unwrap();
    assert!(matches!(
        policy.evaluate(&cmd),
        Err(DenyReason::NoMatchingBinary { .. })
    ));

    let cmd = parse_command("systemctl edit nginx").unwrap();
    assert!(matches!(
        policy.evaluate(&cmd),
        Err(DenyReason::InvalidPositionalArg { index: 0, .. })
    ));

    let cmd = parse_command("systemctl restart sshd").unwrap();
    assert!(matches!(
        policy.evaluate(&cmd),
        Err(DenyReason::InvalidPositionalArg { index: 1, .. })
    ));

    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn rejects_option_injection_duplicate_flags_and_combined_short_flags() {
    let dir = temp_dir("flags");
    let log_file = dir.join("app.log");
    fs::write(&log_file, "ok\n").unwrap();
    let policy = sample_policy(&dir, false);

    // Option injection where positional filename is expected
    let cmd = parse_command("tail -n 10 --follow").unwrap();
    assert!(matches!(
        policy.evaluate(&cmd),
        Err(DenyReason::UnknownFlag { .. })
    ));

    // Duplicate flag smuggling
    let cmd = parse_command(&format!("tail -n 10 -n 500 {}", log_file.display())).unwrap();
    assert!(matches!(
        policy.evaluate(&cmd),
        Err(DenyReason::DuplicateFlag { .. })
    ));

    // Combined short flag smuggling
    let cmd = parse_command(&format!("tail -n10 {}", log_file.display())).unwrap();
    assert!(matches!(
        policy.evaluate(&cmd),
        Err(DenyReason::UnknownFlag { .. })
    ));

    // Boolean flag given a value
    let cmd = parse_command("systemctl --no-pager=false status nginx").unwrap();
    assert!(matches!(
        policy.evaluate(&cmd),
        Err(DenyReason::UnexpectedFlagValue { .. })
    ));

    // Value flag missing its value
    let cmd = parse_command("tail -n").unwrap();
    assert!(matches!(
        policy.evaluate(&cmd),
        Err(DenyReason::MissingFlagValue { .. })
    ));

    // End-of-options '--' smuggling
    let cmd = parse_command(&format!("tail -n 10 -- {}", log_file.display())).unwrap();
    assert!(matches!(
        policy.evaluate(&cmd),
        Err(DenyReason::UnknownFlag { .. })
    ));

    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn rejects_int_range_and_timespec_abuses() {
    let dir = temp_dir("range");
    let log_file = dir.join("app.log");
    fs::write(&log_file, "ok\n").unwrap();
    let policy = sample_policy(&dir, false);

    for bad in ["0", "501", "-5", "+10", "0x10", "10abc"] {
        let cmd = parse_command(&format!("tail -n {bad} {}", log_file.display())).unwrap();
        assert!(
            matches!(
                policy.evaluate(&cmd),
                Err(DenyReason::InvalidFlagValue { .. })
            ),
            "expected InvalidFlagValue for -n {bad}"
        );
    }

    let cmd = parse_command("journalctl --since='evil;id'").unwrap();
    assert!(matches!(
        policy.evaluate(&cmd),
        Err(DenyReason::InvalidFlagValue { .. })
    ));

    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn blocks_path_traversal_and_symlink_escapes() {
    let base = temp_dir("symlinks");
    let allowed = base.join("logs");
    let secret_dir = base.join("secret");
    fs::create_dir_all(&allowed).unwrap();
    fs::create_dir_all(&secret_dir).unwrap();

    let good_log = allowed.join("good.log");
    let secret_file = secret_dir.join("prod.log");
    fs::write(&good_log, "good\n").unwrap();
    fs::write(&secret_file, "SECRET_KEY=123\n").unwrap();

    // 1. Direct symlink inside allowed root -> outside secret
    let evil_leaf = allowed.join("evil.log");
    symlink(&secret_file, &evil_leaf).unwrap();

    // 2. Intermediate directory symlink inside allowed root -> outside secret dir
    let evil_subdir = allowed.join("sub");
    symlink(&secret_dir, &evil_subdir).unwrap();

    // 3. Internal symlink inside allowed root -> good.log
    let internal_link = allowed.join("alias.log");
    symlink(&good_log, &internal_link).unwrap();

    // 4. Wrong extension inside allowed root
    let wrong_ext = allowed.join("config.env");
    fs::write(&wrong_ext, "DB_PASS=secret\n").unwrap();

    let strict_policy = sample_policy(&allowed, false);

    // Traversal with ..
    let cmd = parse_command(&format!(
        "tail -n 10 {}/../secret/prod.log",
        allowed.display()
    ))
    .unwrap();
    assert!(matches!(
        strict_policy.evaluate(&cmd),
        Err(DenyReason::InvalidPositionalArg { .. })
    ));

    // Direct escape symlink
    let cmd = parse_command(&format!("tail -n 10 {}", evil_leaf.display())).unwrap();
    assert!(matches!(
        strict_policy.evaluate(&cmd),
        Err(DenyReason::InvalidPositionalArg { .. })
    ));

    // Intermediate directory escape symlink
    let cmd = parse_command(&format!("tail -n 10 {}/prod.log", evil_subdir.display())).unwrap();
    assert!(matches!(
        strict_policy.evaluate(&cmd),
        Err(DenyReason::InvalidPositionalArg { .. })
    ));

    // Internal symlink rejected when allow_symlinks = false
    let cmd = parse_command(&format!("tail -n 10 {}", internal_link.display())).unwrap();
    assert!(matches!(
        strict_policy.evaluate(&cmd),
        Err(DenyReason::InvalidPositionalArg { .. })
    ));

    // Wrong extension rejected
    let cmd = parse_command(&format!("tail -n 10 {}", wrong_ext.display())).unwrap();
    assert!(matches!(
        strict_policy.evaluate(&cmd),
        Err(DenyReason::InvalidPositionalArg { .. })
    ));

    // When allow_symlinks = true: internal symlink works, external escapes STILL blocked!
    let relaxed_policy = sample_policy(&allowed, true);
    let cmd = parse_command(&format!("tail -n 10 {}", internal_link.display())).unwrap();
    assert!(relaxed_policy.evaluate(&cmd).is_ok());

    let cmd = parse_command(&format!("tail -n 10 {}", evil_leaf.display())).unwrap();
    assert!(matches!(
        relaxed_policy.evaluate(&cmd),
        Err(DenyReason::InvalidPositionalArg { .. })
    ));

    let cmd = parse_command(&format!("tail -n 10 {}/prod.log", evil_subdir.display())).unwrap();
    assert!(matches!(
        relaxed_policy.evaluate(&cmd),
        Err(DenyReason::InvalidPositionalArg { .. })
    ));

    let _ = fs::remove_dir_all(&base);
}

#[test]
fn rejects_unknown_toml_fields_and_dangerous_env_vars() {
    let bad_field = r#"
[policy]
version = 1
name = "bad"
typo_field = true

[[rule]]
id = "r1"
binary = "/usr/bin/id"
"#;
    assert!(matches!(
        Policy::from_toml_str(bad_field),
        Err(PolicyError::Parse(_))
    ));

    let bad_env = r#"
[policy]
version = 1
name = "bad-env"

[[rule]]
id = "r1"
binary = "/usr/bin/id"
env = { LD_PRELOAD = "/tmp/evil.so" }
"#;
    assert!(matches!(
        Policy::from_toml_str(bad_env),
        Err(PolicyError::Invalid(_))
    ));
}

#[test]
fn lint_flags_shells_and_stateful_boundaries() {
    let raw = r#"
[policy]
version = 1
name = "risky"
no_new_privs = false

[[rule]]
id = "bad-shell"
binary = "/bin/bash"

[[rule]]
id = "db-client"
binary = "/usr/bin/psql"
"#;
    let policy = Policy::from_toml_str(raw).unwrap();
    let findings = policy.lint(false);

    assert!(findings
        .iter()
        .any(|f| f.code == "NO_NEW_PRIVS_DISABLED" && f.severity == LintSeverity::Warning));
    assert!(findings
        .iter()
        .any(|f| f.code == "SHELL_BINARY_ALLOWLISTED" && f.severity == LintSeverity::Error));
    assert!(findings.iter().any(|f| {
        f.code == "STATEFUL_EXECUTION_BOUNDARY"
            && f.severity == LintSeverity::Boundary
            && f.message.contains("supranon.com")
    }));
}
