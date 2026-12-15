use std::fs;
use std::path::PathBuf;
use std::process::Command;
use std::sync::atomic::{AtomicUsize, Ordering};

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

    // 1. Allowed ForceCommand execution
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
    assert_eq!(ok.status.code(), Some(0), "stderr: {}", String::from_utf8_lossy(&ok.stderr));
    assert_eq!(String::from_utf8_lossy(&ok.stdout), "line2\nline3\n");

    // 2. Denied injection attempt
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

    // 3. Denied interactive login (SSH_ORIGINAL_COMMAND absent)
    let interactive = Command::new(bin())
        .args(["--profile", profile.to_str().unwrap()])
        .env_remove("SSH_ORIGINAL_COMMAND")
        .output()
        .unwrap();
    assert_eq!(interactive.status.code(), Some(126));
    assert!(String::from_utf8_lossy(&interactive.stderr).contains("INTERACTIVE_SESSION_DENIED"));

    // 4. Ledger verifies cleanly with 3 chained receipts
    let verify = Command::new(bin())
        .args(["verify-ledger", ledger.to_str().unwrap()])
        .output()
        .unwrap();
    assert_eq!(verify.status.code(), Some(0));
    let verify_out = String::from_utf8_lossy(&verify.stdout);
    assert!(verify_out.contains("OK entries=3"), "got: {verify_out}");

    // Confirm real fingerprint was recorded
    let ledger_text = fs::read_to_string(&ledger).unwrap();
    assert!(ledger_text.contains("SHA256:ungWv48Bz+pBQUDeXa4iI7ADYaOWF3qctBD/YfIAFa0"));

    // 5. Tamper with ledger tail -> ForceCommand must fail closed BEFORE running the command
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
    assert!(blocked.stdout.is_empty(), "command must not execute when ledger is tampered");
    assert!(String::from_utf8_lossy(&blocked.stderr).contains("ledger preflight failed"));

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
        ])
        .output()
        .unwrap();
    assert_eq!(authkeys.status.code(), Some(0));
    let line = String::from_utf8_lossy(&authkeys.stdout);
    assert!(line.starts_with(&format!(
        "restrict,command=\"/usr/local/bin/vps-gate --profile {}\" ssh-ed25519 YWJj ops-agent@ci",
        profile.display()
    )));

    let _ = fs::remove_dir_all(&dir);
}
