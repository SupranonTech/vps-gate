use std::fs;
use std::path::PathBuf;
use std::process::Command;
use std::sync::atomic::{AtomicUsize, Ordering};

use vps_gate::policy::Policy;

static COUNTER: AtomicUsize = AtomicUsize::new(0);

fn bin() -> &'static str {
    env!("CARGO_BIN_EXE_vps-gate")
}

fn temp_dir(label: &str) -> PathBuf {
    let id = COUNTER.fetch_add(1, Ordering::SeqCst);
    let dir = std::env::temp_dir().join(format!(
        "vps_gate_cli_{}_{}_{}",
        std::process::id(),
        label,
        id
    ));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).unwrap();
    dir
}

#[test]
fn cli_forcecommand_lifecycle_ledger_and_fail_closed_tamper() {
    let dir = temp_dir("lifecycle");
    let logs = dir.join("logs");
    fs::create_dir_all(&logs).unwrap();
    let app_log = logs.join("app.log");
    fs::write(&app_log, "line1\nline2\nline3\n").unwrap();

    let ledger = dir.join("receipts.jsonl");
    let profile = dir.join("agent.toml");
    let auth_info = dir.join("auth_info");
    fs::write(&auth_info, "publickey ssh-ed25519 YWJj\n").unwrap();

    fs::write(
        &profile,
        format!(
            r#"
[policy]
version = 1
name = "cli-e2e-agent"
ledger_path = "{ledger}"
landlock = "enforce"
no_new_privs = true

[[rule]]
id = "tail-app-log"
binary = "/usr/bin/tail"
allowed_flags = ["-n"]
flag_values = {{ "-n" = {{ kind = "int_range", min = 1, max = 100 }} }}
args = [
  {{ kind = "path_under", roots = ["{logs}"], allow_symlinks = false, extensions = ["log"] }},
]
"#,
            ledger = ledger.display(),
            logs = logs.display()
        ),
    )
    .unwrap();

    let ok = Command::new(bin())
        .args(["--profile", profile.to_str().unwrap()])
        .env(
            "SSH_ORIGINAL_COMMAND",
            format!("tail -n 2 {}", app_log.display()),
        )
        .env("SSH_CONNECTION", "198.51.100.9 55000 203.0.113.1 22")
        .env("SSH_USER_AUTH", &auth_info)
        .output()
        .unwrap();
    assert_eq!(
        ok.status.code(),
        Some(0),
        "stderr: {}",
        String::from_utf8_lossy(&ok.stderr)
    );
    assert_eq!(String::from_utf8_lossy(&ok.stdout), "line2\nline3\n");

    let denied = Command::new(bin())
        .args(["--profile", profile.to_str().unwrap()])
        .env(
            "SSH_ORIGINAL_COMMAND",
            format!("tail -n 2 {}; id", app_log.display()),
        )
        .env("SSH_CONNECTION", "198.51.100.9 55001 203.0.113.1 22")
        .env("SSH_USER_AUTH", &auth_info)
        .output()
        .unwrap();
    assert_eq!(denied.status.code(), Some(126));
    assert!(String::from_utf8_lossy(&denied.stderr).contains("LEX_SHELL_META"));

    let interactive = Command::new(bin())
        .args(["--profile", profile.to_str().unwrap()])
        .env_remove("SSH_ORIGINAL_COMMAND")
        .output()
        .unwrap();
    assert_eq!(interactive.status.code(), Some(126));
    assert!(String::from_utf8_lossy(&interactive.stderr).contains("INTERACTIVE_SESSION_DENIED"));

    let verify = Command::new(bin())
        .args(["verify-ledger", ledger.to_str().unwrap()])
        .output()
        .unwrap();
    assert_eq!(verify.status.code(), Some(0));
    let verify_out = String::from_utf8_lossy(&verify.stdout);
    assert!(verify_out.contains("OK entries=3"), "got: {verify_out}");

    let ledger_text = fs::read_to_string(&ledger).unwrap();
    assert!(ledger_text.contains("\"schema_version\":\"vps-gate.receipt.v1\""));
    assert!(ledger_text.contains("\"landlock_enforced\":true"));
    assert!(ledger_text.contains("SHA256:ungWv48Bz+pBQUDeXa4iI7ADYaOWF3qctBD/YfIAFa0"));

    let tampered = ledger_text.replace("INTERACTIVE_SESSION_DENIED", "FORGED_CODE");
    fs::write(&ledger, tampered).unwrap();

    let blocked = Command::new(bin())
        .args(["--profile", profile.to_str().unwrap()])
        .env(
            "SSH_ORIGINAL_COMMAND",
            format!("tail -n 1 {}", app_log.display()),
        )
        .output()
        .unwrap();
    assert_eq!(blocked.status.code(), Some(74));
    assert!(blocked.stdout.is_empty());
    assert!(String::from_utf8_lossy(&blocked.stderr).contains("ledger preflight failed"));

    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn cli_audit_mode_suggest_roundtrip_and_boundary_report() {
    let dir = temp_dir("audit_suggest");
    let logs = dir.join("logs");
    fs::create_dir_all(&logs).unwrap();
    let app_log = logs.join("app.log");
    fs::write(&app_log, "ok1\nok2\n").unwrap();

    let ledger = dir.join("audit.jsonl");
    let profile = dir.join("base.toml");
    fs::write(
        &profile,
        format!(
            r#"
[policy]
version = 1
name = "audit-onboarding"
ledger_path = "{ledger}"
mode = "audit"
landlock = "best_effort"

[[rule]]
id = "placeholder-uname"
binary = "/usr/bin/uname"
allowed_flags = ["-s"]
"#,
            ledger = ledger.display()
        ),
    )
    .unwrap();

    // 1. Audit mode executes non-allowlisted safe binary and records would_deny
    let run1 = Command::new(bin())
        .args(["--profile", profile.to_str().unwrap()])
        .env(
            "SSH_ORIGINAL_COMMAND",
            format!("tail -n 1 {}", app_log.display()),
        )
        .output()
        .unwrap();
    assert_eq!(
        run1.status.code(),
        Some(0),
        "stderr: {}",
        String::from_utf8_lossy(&run1.stderr)
    );
    assert_eq!(String::from_utf8_lossy(&run1.stdout), "ok2\n");
    assert!(String::from_utf8_lossy(&run1.stderr).contains("would_deny"));

    // 2. Audit mode still blocks shell binaries and shell metacharacters!
    let shell_blocked = Command::new(bin())
        .args(["--profile", profile.to_str().unwrap()])
        .env("SSH_ORIGINAL_COMMAND", "bash -c id")
        .output()
        .unwrap();
    assert_eq!(shell_blocked.status.code(), Some(126));
    assert!(String::from_utf8_lossy(&shell_blocked.stderr).contains("AUDIT_SHELL_BLOCKED"));

    let meta_blocked = Command::new(bin())
        .args(["--profile", profile.to_str().unwrap()])
        .env("SSH_ORIGINAL_COMMAND", "uname -s; id")
        .output()
        .unwrap();
    assert_eq!(meta_blocked.status.code(), Some(126));

    // 3. Also run an allowed command
    let run2 = Command::new(bin())
        .args(["--profile", profile.to_str().unwrap()])
        .env("SSH_ORIGINAL_COMMAND", "uname -s")
        .output()
        .unwrap();
    assert_eq!(run2.status.code(), Some(0));

    // 4. `vps-gate suggest` synthesizes a valid TOML policy that parses cleanly and skips bash
    let sug = Command::new(bin())
        .args([
            "suggest",
            ledger.to_str().unwrap(),
            "--name",
            "synthesized-ops",
        ])
        .output()
        .unwrap();
    assert_eq!(
        sug.status.code(),
        Some(0),
        "stderr: {}",
        String::from_utf8_lossy(&sug.stderr)
    );
    let suggested_toml = String::from_utf8_lossy(&sug.stdout);
    let parsed_policy = Policy::from_toml_str(&suggested_toml)
        .expect("suggested TOML must parse cleanly through strict Policy schema");
    assert_eq!(parsed_policy.policy.name, "synthesized-ops");
    assert_eq!(parsed_policy.rules.len(), 2);

    // 5. `vps-gate report` flags stateful boundary gaps and routes to supranon.com/pilot
    let stateful_profile = dir.join("stateful.toml");
    fs::write(
        &stateful_profile,
        r#"
[policy]
version = 1
name = "stateful-test"

[[rule]]
id = "db"
binary = "/usr/bin/psql"

[[rule]]
id = "http"
binary = "/usr/bin/curl"
"#,
    )
    .unwrap();

    let rep = Command::new(bin())
        .args([
            "report",
            "--profile",
            stateful_profile.to_str().unwrap(),
            "--ledger",
            ledger.to_str().unwrap(),
            "--json",
        ])
        .output()
        .unwrap();
    assert_eq!(
        rep.status.code(),
        Some(0),
        "stderr: {}",
        String::from_utf8_lossy(&rep.stderr)
    );
    let rep_out = String::from_utf8_lossy(&rep.stdout);
    assert!(rep_out.contains("database_wire_custody"));
    assert!(rep_out.contains("egress_and_credentials"));
    assert!(rep_out.contains("cross_session_budget"));
    assert!(rep_out.contains("https://supranon.com/pilot"));

    // 6. All shipped starter profiles parse cleanly
    for p in [
        "profiles/ops-agent.example.toml",
        "profiles/readonly-triage.toml",
        "profiles/openclaw-vps-ops.toml",
    ] {
        Policy::from_file(std::path::Path::new(p))
            .unwrap_or_else(|e| panic!("profile {p} failed to parse: {e}"));
    }

    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn cli_check_lint_and_authorized_keys_subcommands() {
    let dir = temp_dir("subcmds");
    let profile = dir.join("ops.toml");
    let pubkey = dir.join("agent.pub");
    fs::write(&pubkey, "ssh-ed25519 YWJj ops-agent@ci\n").unwrap();
    fs::write(
        &profile,
        r#"
[policy]
version = 1
name = "ops"

[[rule]]
id = "uname"
binary = "/usr/bin/uname"
allowed_flags = ["-s", "-r"]
"#,
    )
    .unwrap();

    let check_ok = Command::new(bin())
        .args([
            "check",
            "--profile",
            profile.to_str().unwrap(),
            "--cmd",
            "uname -s",
            "--json",
        ])
        .output()
        .unwrap();
    assert_eq!(check_ok.status.code(), Some(0));
    assert!(String::from_utf8_lossy(&check_ok.stdout).contains("\"verdict\":\"allow\""));

    let check_deny = Command::new(bin())
        .args([
            "check",
            "--profile",
            profile.to_str().unwrap(),
            "--cmd",
            "uname -a",
        ])
        .output()
        .unwrap();
    assert_eq!(check_deny.status.code(), Some(126));

    let lint = Command::new(bin())
        .args(["lint", "--profile", profile.to_str().unwrap()])
        .output()
        .unwrap();
    assert_eq!(lint.status.code(), Some(0));

    let authkeys = Command::new(bin())
        .args([
            "authorized-keys",
            "--profile",
            profile.to_str().unwrap(),
            "--pubkey",
            pubkey.to_str().unwrap(),
            "--mode",
            "audit",
        ])
        .output()
        .unwrap();
    assert_eq!(authkeys.status.code(), Some(0));
    let line = String::from_utf8_lossy(&authkeys.stdout);
    assert!(line.starts_with(&format!(
        "restrict,command=\"/usr/local/bin/vps-gate --profile {} --mode audit\" ssh-ed25519 YWJj ops-agent@ci",
        profile.display()
    )));

    let _ = fs::remove_dir_all(&dir);
}
