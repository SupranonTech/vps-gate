use std::collections::BTreeMap;
use std::env;
use std::fs;
use std::io;
use std::path::{Path, PathBuf};
use std::process;

use serde_json::json;

use vps_gate::custody::{verify_custody, CustodyOptions};
use vps_gate::exec::{execute_plan_with_stdin, install_disconnect_handlers, resolve_in_safe_path};
use vps_gate::hash::HashAlgorithm;
use vps_gate::landlock::{LandlockMode, LandlockNetMode, LandlockSpec};
use vps_gate::ledger::{
    append_receipt, preflight_ledger, read_verified_ledger, verify_ledger, ReceiptInput, Verdict,
};
use vps_gate::lexer::parse_command;
use vps_gate::policy::{ExecutionPlan, LintSeverity, Policy, PolicyMode, SHELL_BINARIES};
use vps_gate::report::{build_report, render_text};
use vps_gate::ssh::{openssh_sha256_fingerprint_from_b64, SshContext};
use vps_gate::suggest::synthesize_policy;

const EXIT_USAGE: i32 = 2;
const EXIT_LEDGER_IO: i32 = 74;
const EXIT_DENIED: i32 = 126;
const EXIT_EXEC_FAILED: i32 = 127;

fn main() {
    let args: Vec<String> = env::args().collect();
    let code = dispatch(&args);
    process::exit(code);
}

fn dispatch(args: &[String]) -> i32 {
    if args.len() < 2 {
        print_usage();
        return EXIT_USAGE;
    }

    match args[1].as_str() {
        "--help" | "-h" | "help" => {
            print_usage();
            0
        }
        "--version" | "-V" => {
            println!("vps-gate {}", env!("CARGO_PKG_VERSION"));
            0
        }
        "run" => cmd_run(&args[2..]),
        "--profile" | "-p" | "--ledger" | "--mode" => cmd_run(&args[1..]),
        "check" => cmd_check(&args[2..]),
        "lint" => cmd_lint(&args[2..]),
        "report" => cmd_report(&args[2..]),
        "suggest" => cmd_suggest(&args[2..]),
        "capabilities" => cmd_capabilities(&args[2..]),
        "verify-ledger" => cmd_verify_ledger(&args[2..]),
        "verify-custody" => cmd_verify_custody(&args[2..]),
        "authorized-keys" => cmd_authorized_keys(&args[2..]),
        other => {
            eprintln!("[vps-gate] unknown subcommand or flag: {other}");
            print_usage();
            EXIT_USAGE
        }
    }
}

fn print_usage() {
    eprintln!(
        "\
vps-gate {} - host-side OpenSSH ForceCommand capability gatekeeper

USAGE:
    vps-gate --profile <POLICY.toml> [--ledger <PATH>] [--mode enforce|audit]
    vps-gate run --profile <POLICY.toml> [--ledger <PATH>] [--mode enforce|audit]
    vps-gate check --profile <POLICY.toml> --cmd <COMMAND> [--json]
    vps-gate lint --profile <POLICY.toml> [--no-host-check]
    vps-gate report --profile <POLICY.toml> [--ledger <LEDGER.jsonl>] [--json]
    vps-gate suggest <LEDGER.jsonl> [--name <POLICY_NAME>]
    vps-gate capabilities --profile <POLICY.toml> [--json]
    vps-gate verify-ledger <LEDGER.jsonl>
    vps-gate verify-custody --bundle <AGENT.bundle> --ledger <LEDGER.jsonl> --base-rev <SHA> [--base-repo <PATH>] [--allow-prefix <DIR>]... [--expected-policy <NAME>] [--expected-key-fingerprint <FP>] [--patch-rule <ID>|--no-patch-rule] [--test-rule <ID>|--no-test-rule] [--max-blob-bytes <N>] [--max-extracted-bytes <N>] [--allow-executable] [--extract-clean-dir <DIR>] [--json]
    vps-gate authorized-keys --profile <POLICY.toml> --pubkey <KEY.pub> [--binary <PATH>] [--ledger <PATH>] [--mode enforce|audit]",
        env!("CARGO_PKG_VERSION")
    );
}

fn next_val<'a>(args: &'a [String], idx: &mut usize, flag: &str) -> Result<&'a str, String> {
    *idx += 1;
    args.get(*idx)
        .map(String::as_str)
        .ok_or_else(|| format!("missing value for {flag}"))
}

fn parse_mode(s: &str) -> Result<PolicyMode, String> {
    match s {
        "enforce" => Ok(PolicyMode::Enforce),
        "audit" => Ok(PolicyMode::Audit),
        other => Err(format!(
            "invalid mode '{other}' (expected 'enforce' or 'audit')"
        )),
    }
}

fn capabilities_json(policy: &Policy) -> serde_json::Value {
    let rules: Vec<serde_json::Value> = policy
        .rules
        .iter()
        .map(|r| {
            json!({
                "id": r.id,
                "binary": r.binary.to_string_lossy(),
                "allow_basename": r.allow_basename,
                "cwd": r.cwd.as_ref().map(|p| p.to_string_lossy().into_owned()),
                "max_stdin_bytes": r.max_stdin_bytes,
                "allowed_flags": r.allowed_flags,
                "required_flags": r.required_flags,
                "leading_flags": r.leading_flags,
                "trailing_flags": r.trailing_flags,
                "flag_values": r.flag_values,
                "args": r.args,
                "extra_args": r.extra_args,
                "max_extra_args": r.max_extra_args,
                "landlock": r.landlock.unwrap_or(policy.policy.landlock).to_string(),
                "landlock_net": r.landlock_net.unwrap_or(policy.policy.landlock_net).to_string(),
            })
        })
        .collect();
    json!({
        "policy": policy.policy.name,
        "mode": policy.policy.mode,
        "hash_algorithm": policy.policy.hash_algorithm,
        "rules": rules,
    })
}

fn cmd_run(args: &[String]) -> i32 {
    install_disconnect_handlers();
    let mut profile_path: Option<PathBuf> = None;
    let mut cli_ledger: Option<PathBuf> = None;
    let mut cli_mode: Option<PolicyMode> = None;

    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--profile" | "-p" => match next_val(args, &mut i, "--profile") {
                Ok(v) => profile_path = Some(PathBuf::from(v)),
                Err(e) => {
                    eprintln!("[vps-gate] {e}");
                    return EXIT_USAGE;
                }
            },
            "--ledger" => match next_val(args, &mut i, "--ledger") {
                Ok(v) => cli_ledger = Some(PathBuf::from(v)),
                Err(e) => {
                    eprintln!("[vps-gate] {e}");
                    return EXIT_USAGE;
                }
            },
            "--mode" => match next_val(args, &mut i, "--mode").and_then(parse_mode) {
                Ok(m) => cli_mode = Some(m),
                Err(e) => {
                    eprintln!("[vps-gate] {e}");
                    return EXIT_USAGE;
                }
            },
            other => {
                eprintln!("[vps-gate] unexpected argument in ForceCommand mode: {other}");
                return EXIT_USAGE;
            }
        }
        i += 1;
    }

    let Some(profile_path) = profile_path else {
        eprintln!("[vps-gate] --profile <POLICY.toml> is required");
        return EXIT_USAGE;
    };

    let policy = match Policy::from_file(&profile_path) {
        Ok(p) => p,
        Err(e) => {
            eprintln!("[vps-gate] fail-closed: {e}");
            return EXIT_DENIED;
        }
    };

    let effective_mode = cli_mode.unwrap_or(policy.policy.mode);
    let hash_alg = policy.policy.hash_algorithm;
    let ledger_path = cli_ledger.or_else(|| policy.policy.ledger_path.clone());
    let ctx = SshContext::from_env();

    let Some(raw_cmd) = ctx.original_command.as_deref() else {
        let reason = "interactive SSH sessions are disabled; pass an explicit command";
        record_deny(
            ledger_path.as_deref(),
            &policy.policy.name,
            effective_mode,
            hash_alg,
            &ctx,
            "",
            "INTERACTIVE_SESSION_DENIED",
            reason,
        );
        eprintln!("[vps-gate] denied (INTERACTIVE_SESSION_DENIED): {reason}");
        return EXIT_DENIED;
    };

    if policy.policy.allow_capability_introspection && raw_cmd.trim() == "vps-gate-capabilities" {
        if let Some(lp) = ledger_path.as_deref() {
            if let Err(e) = preflight_ledger(lp, hash_alg) {
                eprintln!("[vps-gate] fail-closed: ledger preflight failed: {e}");
                return EXIT_LEDGER_IO;
            }
        }
        let body = format!("{}\n", capabilities_json(&policy));
        print!("{body}");
        if let Some(lp) = ledger_path.as_deref() {
            let digest = hash_alg.digest_bytes(body.as_bytes());
            let empty = hash_alg.digest_bytes(&[]);
            if let Err(e) = append_receipt(
                lp,
                ReceiptInput {
                    policy_name: policy.policy.name.clone(),
                    mode: effective_mode,
                    hash_algorithm: hash_alg,
                    landlock_enforced: false,
                    landlock_net_enforced: false,
                    client_ip: ctx.client_ip.clone(),
                    ssh_user: ctx.ssh_user.clone(),
                    key_type: ctx.key_type.clone(),
                    key_fingerprint: ctx.key_fingerprint.clone(),
                    raw_command: raw_cmd.to_string(),
                    verdict: Verdict::Allow,
                    rule_id: Some("builtin-capabilities".to_string()),
                    deny_code: None,
                    deny_reason: None,
                    exit_code: Some(0),
                    timed_out: false,
                    output_truncated: false,
                    stdin_truncated: false,
                    duration_ms: 0,
                    stdin_bytes: 0,
                    stdout_bytes: body.len(),
                    stderr_bytes: 0,
                    stdin_digest: None,
                    stdout_digest: Some(digest),
                    stderr_digest: Some(empty),
                },
            ) {
                eprintln!("[vps-gate] error: failed to append receipt: {e}");
                return EXIT_LEDGER_IO;
            }
        }
        return 0;
    }

    // Lexer always fails closed even in audit mode — never allow shell syntax or control bytes.
    let parsed = match parse_command(raw_cmd) {
        Ok(c) => c,
        Err(err) => {
            let msg = err.to_string();
            record_deny(
                ledger_path.as_deref(),
                &policy.policy.name,
                effective_mode,
                hash_alg,
                &ctx,
                raw_cmd,
                err.code(),
                &msg,
            );
            eprintln!("[vps-gate] denied ({}): {msg}", err.code());
            return EXIT_DENIED;
        }
    };

    let (plan, verdict, deny_code, deny_reason) = match policy.evaluate(&parsed) {
        Ok(p) => (p, Verdict::Allow, None, None),
        Err(reason) => {
            let code = reason.code().to_string();
            let msg = reason.to_string();

            if effective_mode == PolicyMode::Audit {
                let bin_name = Path::new(&parsed.program)
                    .file_name()
                    .and_then(|s| s.to_str())
                    .unwrap_or(&parsed.program);
                if SHELL_BINARIES.contains(&bin_name) {
                    let shell_msg =
                        format!("shell binary '{bin_name}' is blocked even in audit mode");
                    record_deny(
                        ledger_path.as_deref(),
                        &policy.policy.name,
                        effective_mode,
                        hash_alg,
                        &ctx,
                        raw_cmd,
                        "AUDIT_SHELL_BLOCKED",
                        &shell_msg,
                    );
                    eprintln!("[vps-gate] denied (AUDIT_SHELL_BLOCKED): {shell_msg}");
                    return EXIT_DENIED;
                }

                let Some(resolved_bin) = resolve_in_safe_path(&parsed.program) else {
                    record_deny(
                        ledger_path.as_deref(),
                        &policy.policy.name,
                        effective_mode,
                        hash_alg,
                        &ctx,
                        raw_cmd,
                        &code,
                        &msg,
                    );
                    eprintln!("[vps-gate] denied ({code}): {msg}");
                    return EXIT_DENIED;
                };

                eprintln!("[vps-gate] audit-mode would_deny ({code}): {msg}");
                let audit_plan = ExecutionPlan {
                    rule_id: "audit-passthrough".to_string(),
                    binary: resolved_bin.clone(),
                    cwd: None,
                    args: parsed.args.clone(),
                    env: BTreeMap::new(),
                    limits: policy.default_limits(),
                    max_stdin_bytes: 0,
                    hash_algorithm: hash_alg,
                    no_new_privs: true,
                    block_unix_sockets: false,
                    landlock: LandlockSpec {
                        mode: LandlockMode::Off,
                        net_mode: LandlockNetMode::Off,
                        binary: resolved_bin,
                        exec_paths: vec![],
                        read_paths: vec![],
                        write_paths: vec![],
                        tcp_connect_ports: vec![],
                        tcp_bind_ports: vec![],
                    },
                };
                (audit_plan, Verdict::WouldDeny, Some(code), Some(msg))
            } else {
                record_deny(
                    ledger_path.as_deref(),
                    &policy.policy.name,
                    effective_mode,
                    hash_alg,
                    &ctx,
                    raw_cmd,
                    &code,
                    &msg,
                );
                eprintln!("[vps-gate] denied ({code}): {msg}");
                return EXIT_DENIED;
            }
        }
    };

    if let Some(lp) = ledger_path.as_deref() {
        if let Err(e) = preflight_ledger(lp, hash_alg) {
            eprintln!("[vps-gate] fail-closed: ledger preflight failed: {e}");
            return EXIT_LEDGER_IO;
        }
    }

    let stdin_reader = (plan.max_stdin_bytes > 0).then(io::stdin);
    match execute_plan_with_stdin(&plan, stdin_reader, io::stdout(), io::stderr()) {
        Ok(outcome) => {
            if outcome.stdin_truncated {
                eprintln!(
                    "[vps-gate] denied: stdin payload exceeded limit ({} bytes); command not executed",
                    plan.max_stdin_bytes
                );
            }
            if outcome.timed_out {
                eprintln!(
                    "[vps-gate] terminated: wall-clock timeout ({}s) exceeded",
                    plan.limits.timeout_secs
                );
            }
            if outcome.output_truncated {
                eprintln!(
                    "[vps-gate] terminated: output limit ({} bytes) exceeded",
                    plan.limits.max_output_bytes
                );
            }

            if let Some(lp) = ledger_path.as_deref() {
                let res = append_receipt(
                    lp,
                    ReceiptInput {
                        policy_name: policy.policy.name.clone(),
                        mode: effective_mode,
                        hash_algorithm: hash_alg,
                        landlock_enforced: outcome.landlock_enforced,
                        landlock_net_enforced: outcome.landlock_net_enforced,
                        client_ip: ctx.client_ip.clone(),
                        ssh_user: ctx.ssh_user.clone(),
                        key_type: ctx.key_type.clone(),
                        key_fingerprint: ctx.key_fingerprint.clone(),
                        raw_command: raw_cmd.to_string(),
                        verdict,
                        rule_id: if verdict == Verdict::Allow {
                            Some(plan.rule_id.clone())
                        } else {
                            None
                        },
                        deny_code,
                        deny_reason,
                        exit_code: Some(outcome.exit_code),
                        timed_out: outcome.timed_out,
                        output_truncated: outcome.output_truncated,
                        stdin_truncated: outcome.stdin_truncated,
                        duration_ms: outcome.duration_ms,
                        stdin_bytes: outcome.stdin_bytes,
                        stdout_bytes: outcome.stdout_bytes,
                        stderr_bytes: outcome.stderr_bytes,
                        stdin_digest: outcome.stdin_digest,
                        stdout_digest: Some(outcome.stdout_digest),
                        stderr_digest: Some(outcome.stderr_digest),
                    },
                );
                if let Err(e) = res {
                    eprintln!("[vps-gate] error: failed to append execution receipt: {e}");
                    return EXIT_LEDGER_IO;
                }
            }

            outcome.exit_code
        }
        Err(e) => {
            let msg = e.to_string();
            record_deny(
                ledger_path.as_deref(),
                &policy.policy.name,
                effective_mode,
                hash_alg,
                &ctx,
                raw_cmd,
                "EXEC_SPAWN_FAILED",
                &msg,
            );
            eprintln!("[vps-gate] exec error: {msg}");
            EXIT_EXEC_FAILED
        }
    }
}

#[allow(clippy::too_many_arguments)]
fn record_deny(
    ledger_path: Option<&Path>,
    policy_name: &str,
    mode: PolicyMode,
    hash_algorithm: HashAlgorithm,
    ctx: &SshContext,
    raw_cmd: &str,
    code: &str,
    reason: &str,
) {
    let Some(lp) = ledger_path else {
        return;
    };
    let res = append_receipt(
        lp,
        ReceiptInput {
            policy_name: policy_name.to_string(),
            mode,
            hash_algorithm,
            landlock_enforced: false,
            landlock_net_enforced: false,
            client_ip: ctx.client_ip.clone(),
            ssh_user: ctx.ssh_user.clone(),
            key_type: ctx.key_type.clone(),
            key_fingerprint: ctx.key_fingerprint.clone(),
            raw_command: raw_cmd.to_string(),
            verdict: Verdict::Deny,
            rule_id: None,
            deny_code: Some(code.to_string()),
            deny_reason: Some(reason.to_string()),
            exit_code: Some(EXIT_DENIED),
            timed_out: false,
            output_truncated: false,
            stdin_truncated: false,
            duration_ms: 0,
            stdin_bytes: 0,
            stdout_bytes: 0,
            stderr_bytes: 0,
            stdin_digest: None,
            stdout_digest: None,
            stderr_digest: None,
        },
    );
    if let Err(e) = res {
        eprintln!("[vps-gate] warning: failed to append deny receipt: {e}");
    }
}

fn cmd_capabilities(args: &[String]) -> i32 {
    let mut profile_path: Option<PathBuf> = None;
    let mut as_json = false;

    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--profile" | "-p" => match next_val(args, &mut i, "--profile") {
                Ok(v) => profile_path = Some(PathBuf::from(v)),
                Err(e) => {
                    eprintln!("[vps-gate] {e}");
                    return EXIT_USAGE;
                }
            },
            "--json" => as_json = true,
            other => {
                eprintln!("[vps-gate] unknown capabilities option: {other}");
                return EXIT_USAGE;
            }
        }
        i += 1;
    }

    let Some(profile_path) = profile_path else {
        eprintln!("[vps-gate] capabilities requires --profile <POLICY.toml>");
        return EXIT_USAGE;
    };

    let policy = match Policy::from_file(&profile_path) {
        Ok(p) => p,
        Err(e) => {
            eprintln!("[vps-gate] {e}");
            return 1;
        }
    };

    if as_json {
        println!(
            "{}",
            serde_json::to_string_pretty(&capabilities_json(&policy)).unwrap()
        );
    } else {
        println!(
            "Policy '{}' (mode={}, hash={}):",
            policy.policy.name, policy.policy.mode, policy.policy.hash_algorithm
        );
        for r in &policy.rules {
            println!(
                "  - {} -> {} flags={:?} cwd={} stdin_cap={}B landlock={}/{}",
                r.id,
                r.binary.display(),
                r.allowed_flags,
                r.cwd
                    .as_ref()
                    .map(|p| p.display().to_string())
                    .unwrap_or_else(|| "-".into()),
                r.max_stdin_bytes,
                r.landlock.unwrap_or(policy.policy.landlock),
                r.landlock_net.unwrap_or(policy.policy.landlock_net),
            );
        }
    }
    0
}

fn cmd_check(args: &[String]) -> i32 {
    let mut profile_path: Option<PathBuf> = None;
    let mut raw_cmd: Option<String> = None;
    let mut as_json = false;

    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--profile" | "-p" => match next_val(args, &mut i, "--profile") {
                Ok(v) => profile_path = Some(PathBuf::from(v)),
                Err(e) => {
                    eprintln!("[vps-gate] {e}");
                    return EXIT_USAGE;
                }
            },
            "--cmd" | "-c" => match next_val(args, &mut i, "--cmd") {
                Ok(v) => raw_cmd = Some(v.to_string()),
                Err(e) => {
                    eprintln!("[vps-gate] {e}");
                    return EXIT_USAGE;
                }
            },
            "--json" => as_json = true,
            other => {
                eprintln!("[vps-gate] unknown check option: {other}");
                return EXIT_USAGE;
            }
        }
        i += 1;
    }

    let (Some(profile_path), Some(raw_cmd)) = (profile_path, raw_cmd) else {
        eprintln!("[vps-gate] check requires --profile <POLICY.toml> and --cmd <COMMAND>");
        return EXIT_USAGE;
    };

    let policy = match Policy::from_file(&profile_path) {
        Ok(p) => p,
        Err(e) => {
            eprintln!("[vps-gate] {e}");
            return 1;
        }
    };

    let parsed = match parse_command(&raw_cmd) {
        Ok(c) => c,
        Err(err) => {
            if as_json {
                println!(
                    "{}",
                    json!({
                        "verdict": "deny",
                        "stage": "lexer",
                        "code": err.code(),
                        "reason": err.to_string(),
                    })
                );
            } else {
                println!("DENY stage=lexer code={} reason={}", err.code(), err);
            }
            return EXIT_DENIED;
        }
    };

    match policy.evaluate(&parsed) {
        Ok(plan) => {
            if as_json {
                println!(
                    "{}",
                    json!({
                        "verdict": "allow",
                        "rule_id": plan.rule_id,
                        "binary": plan.binary.to_string_lossy(),
                        "cwd": plan.cwd.as_ref().map(|p| p.to_string_lossy().into_owned()),
                        "args": plan.args,
                        "max_stdin_bytes": plan.max_stdin_bytes,
                        "hash_algorithm": plan.hash_algorithm,
                        "no_new_privs": plan.no_new_privs,
                        "landlock_mode": plan.landlock.mode.to_string(),
                        "landlock_net_mode": plan.landlock.net_mode.to_string(),
                        "landlock_read_paths": plan.landlock.read_paths.iter().map(|p| p.to_string_lossy().into_owned()).collect::<Vec<_>>(),
                        "limits": {
                            "timeout_secs": plan.limits.timeout_secs,
                            "cpu_secs": plan.limits.cpu_secs,
                            "memory_mb": plan.limits.memory_mb,
                            "max_output_bytes": plan.limits.max_output_bytes,
                            "fsize_mb": plan.limits.fsize_mb,
                        }
                    })
                );
            } else {
                println!(
                    "ALLOW rule={} binary={} args={:?} landlock={}/{}",
                    plan.rule_id,
                    plan.binary.display(),
                    plan.args,
                    plan.landlock.mode,
                    plan.landlock.net_mode
                );
            }
            0
        }
        Err(reason) => {
            if as_json {
                println!(
                    "{}",
                    json!({
                        "verdict": "deny",
                        "stage": "policy",
                        "code": reason.code(),
                        "reason": reason.to_string(),
                    })
                );
            } else {
                println!("DENY stage=policy code={} reason={}", reason.code(), reason);
            }
            EXIT_DENIED
        }
    }
}

fn cmd_lint(args: &[String]) -> i32 {
    let mut profile_path: Option<PathBuf> = None;
    let mut check_host = true;

    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--profile" | "-p" => match next_val(args, &mut i, "--profile") {
                Ok(v) => profile_path = Some(PathBuf::from(v)),
                Err(e) => {
                    eprintln!("[vps-gate] {e}");
                    return EXIT_USAGE;
                }
            },
            "--no-host-check" => check_host = false,
            other => {
                eprintln!("[vps-gate] unknown lint option: {other}");
                return EXIT_USAGE;
            }
        }
        i += 1;
    }

    let Some(profile_path) = profile_path else {
        eprintln!("[vps-gate] lint requires --profile <POLICY.toml>");
        return EXIT_USAGE;
    };

    let policy = match Policy::from_file(&profile_path) {
        Ok(p) => p,
        Err(e) => {
            eprintln!("[ERROR] POLICY_INVALID: {e}");
            return 1;
        }
    };

    let findings = policy.lint(check_host);
    let mut has_error = false;
    for f in &findings {
        if f.severity == LintSeverity::Error {
            has_error = true;
        }
        println!("[{}] {}: {}", f.severity, f.code, f.message);
    }

    if findings.is_empty() {
        println!(
            "OK policy='{}' rules={} findings=0",
            policy.policy.name,
            policy.rules.len()
        );
    }

    if has_error {
        1
    } else {
        0
    }
}

fn cmd_report(args: &[String]) -> i32 {
    let mut profile_path: Option<PathBuf> = None;
    let mut ledger_path: Option<PathBuf> = None;
    let mut as_json = false;

    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--profile" | "-p" => match next_val(args, &mut i, "--profile") {
                Ok(v) => profile_path = Some(PathBuf::from(v)),
                Err(e) => {
                    eprintln!("[vps-gate] {e}");
                    return EXIT_USAGE;
                }
            },
            "--ledger" | "-l" => match next_val(args, &mut i, "--ledger") {
                Ok(v) => ledger_path = Some(PathBuf::from(v)),
                Err(e) => {
                    eprintln!("[vps-gate] {e}");
                    return EXIT_USAGE;
                }
            },
            "--json" => as_json = true,
            other => {
                eprintln!("[vps-gate] unknown report option: {other}");
                return EXIT_USAGE;
            }
        }
        i += 1;
    }

    let Some(profile_path) = profile_path else {
        eprintln!("[vps-gate] report requires --profile <POLICY.toml> [--ledger <LEDGER.jsonl>]");
        return EXIT_USAGE;
    };

    let policy = match Policy::from_file(&profile_path) {
        Ok(p) => p,
        Err(e) => {
            eprintln!("[vps-gate] {e}");
            return 1;
        }
    };

    let records = if let Some(lp) = ledger_path.as_deref() {
        match read_verified_ledger(lp) {
            Ok((_, recs)) => Some(recs),
            Err(e) => {
                eprintln!("[vps-gate] ledger verification failed: {e}");
                return 1;
            }
        }
    } else {
        None
    };

    let report = build_report(&policy, records.as_deref());
    if as_json {
        match serde_json::to_string_pretty(&report) {
            Ok(s) => println!("{s}"),
            Err(e) => {
                eprintln!("[vps-gate] json error: {e}");
                return 1;
            }
        }
    } else {
        print!("{}", render_text(&report));
    }
    0
}

fn cmd_suggest(args: &[String]) -> i32 {
    let mut ledger_path: Option<PathBuf> = None;
    let mut policy_name = "suggested-least-privilege".to_string();

    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--name" | "-n" => match next_val(args, &mut i, "--name") {
                Ok(v) => policy_name = v.to_string(),
                Err(e) => {
                    eprintln!("[vps-gate] {e}");
                    return EXIT_USAGE;
                }
            },
            "--ledger" | "-l" => match next_val(args, &mut i, "--ledger") {
                Ok(v) => ledger_path = Some(PathBuf::from(v)),
                Err(e) => {
                    eprintln!("[vps-gate] {e}");
                    return EXIT_USAGE;
                }
            },
            val if !val.starts_with('-') && ledger_path.is_none() => {
                ledger_path = Some(PathBuf::from(val));
            }
            other => {
                eprintln!("[vps-gate] unknown suggest option: {other}");
                return EXIT_USAGE;
            }
        }
        i += 1;
    }

    let Some(lp) = ledger_path else {
        eprintln!("[vps-gate] suggest requires <LEDGER.jsonl>");
        return EXIT_USAGE;
    };

    let (_, records) = match read_verified_ledger(&lp) {
        Ok(v) => v,
        Err(e) => {
            eprintln!("[vps-gate] ledger verification failed: {e}");
            return 1;
        }
    };

    let out = synthesize_policy(&records, &policy_name);
    if out.rules_generated == 0 {
        eprintln!(
            "[vps-gate] no allowlistable commands found in {} (analyzed={}, skipped_shells={}, skipped_unparseable={})",
            lp.display(),
            out.commands_analyzed,
            out.skipped_shells.len(),
            out.skipped_unparseable
        );
        return 1;
    }

    print!("{}", out.toml);
    0
}

fn cmd_verify_ledger(args: &[String]) -> i32 {
    if args.len() != 1 {
        eprintln!("[vps-gate] verify-ledger requires exactly one <LEDGER.jsonl> path");
        return EXIT_USAGE;
    }
    match verify_ledger(Path::new(&args[0])) {
        Ok(v) => {
            println!(
                "OK entries={} hash={} head_hash={}",
                v.entries,
                v.hash_algorithm
                    .map(|a| a.to_string())
                    .unwrap_or_else(|| "none".into()),
                v.head_hash
            );
            0
        }
        Err(e) => {
            eprintln!("FAIL {e}");
            1
        }
    }
}

fn cmd_authorized_keys(args: &[String]) -> i32 {
    let mut profile_path: Option<PathBuf> = None;
    let mut pubkey_path: Option<PathBuf> = None;
    let mut binary_path = PathBuf::from("/usr/local/bin/vps-gate");
    let mut ledger_path: Option<PathBuf> = None;
    let mut cli_mode: Option<PolicyMode> = None;

    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--profile" | "-p" => match next_val(args, &mut i, "--profile") {
                Ok(v) => profile_path = Some(PathBuf::from(v)),
                Err(e) => {
                    eprintln!("[vps-gate] {e}");
                    return EXIT_USAGE;
                }
            },
            "--pubkey" | "-k" => match next_val(args, &mut i, "--pubkey") {
                Ok(v) => pubkey_path = Some(PathBuf::from(v)),
                Err(e) => {
                    eprintln!("[vps-gate] {e}");
                    return EXIT_USAGE;
                }
            },
            "--binary" | "-b" => match next_val(args, &mut i, "--binary") {
                Ok(v) => binary_path = PathBuf::from(v),
                Err(e) => {
                    eprintln!("[vps-gate] {e}");
                    return EXIT_USAGE;
                }
            },
            "--ledger" => match next_val(args, &mut i, "--ledger") {
                Ok(v) => ledger_path = Some(PathBuf::from(v)),
                Err(e) => {
                    eprintln!("[vps-gate] {e}");
                    return EXIT_USAGE;
                }
            },
            "--mode" => match next_val(args, &mut i, "--mode").and_then(parse_mode) {
                Ok(m) => cli_mode = Some(m),
                Err(e) => {
                    eprintln!("[vps-gate] {e}");
                    return EXIT_USAGE;
                }
            },
            other => {
                eprintln!("[vps-gate] unknown authorized-keys option: {other}");
                return EXIT_USAGE;
            }
        }
        i += 1;
    }

    let (Some(profile_path), Some(pubkey_path)) = (profile_path, pubkey_path) else {
        eprintln!(
            "[vps-gate] authorized-keys requires --profile <POLICY.toml> and --pubkey <KEY.pub>"
        );
        return EXIT_USAGE;
    };

    if let Err(e) = Policy::from_file(&profile_path) {
        eprintln!("[vps-gate] policy validation failed: {e}");
        return 1;
    }

    for (label, path) in [
        ("binary", Some(&binary_path)),
        ("profile", Some(&profile_path)),
        ("ledger", ledger_path.as_ref()),
    ] {
        if let Some(p) = path {
            if let Err(e) = validate_authkeys_path(p, label) {
                eprintln!("[vps-gate] {e}");
                return 1;
            }
        }
    }

    let raw_key = match fs::read_to_string(&pubkey_path) {
        Ok(s) => s,
        Err(e) => {
            eprintln!("[vps-gate] failed to read {}: {e}", pubkey_path.display());
            return 1;
        }
    };

    let key_lines: Vec<&str> = raw_key
        .lines()
        .map(str::trim)
        .filter(|l| !l.is_empty() && !l.starts_with('#'))
        .collect();
    if key_lines.len() != 1 {
        eprintln!(
            "[vps-gate] pubkey file must contain exactly 1 key line, found {}",
            key_lines.len()
        );
        return 1;
    }

    let parts: Vec<&str> = key_lines[0].split_whitespace().collect();
    if parts.len() < 2 {
        eprintln!("[vps-gate] malformed OpenSSH public key line");
        return 1;
    }
    let key_type = parts[0];
    let key_b64 = parts[1];
    if !(key_type.starts_with("ssh-")
        || key_type.starts_with("ecdsa-sha2-")
        || key_type.starts_with("sk-")
        || key_type.starts_with("ml-dsa")
        || key_type.starts_with("slh-dsa"))
    {
        eprintln!("[vps-gate] unsupported or prefixed key type '{key_type}' (strip any existing authorized_keys options first)");
        return 1;
    }
    if openssh_sha256_fingerprint_from_b64(key_b64).is_none() {
        eprintln!("[vps-gate] invalid base64 key material in pubkey file");
        return 1;
    }

    let mut command = format!(
        "{} --profile {}",
        binary_path.display(),
        profile_path.display()
    );
    if let Some(lp) = &ledger_path {
        command.push_str(&format!(" --ledger {}", lp.display()));
    }
    if let Some(m) = cli_mode {
        command.push_str(&format!(" --mode {m}"));
    }

    if parts.len() > 2 {
        let comment = parts[2..].join(" ");
        if comment.chars().any(|c| c.is_control()) {
            eprintln!("[vps-gate] control character in pubkey comment rejected");
            return 1;
        }
        println!("restrict,command=\"{command}\" {key_type} {key_b64} {comment}");
    } else {
        println!("restrict,command=\"{command}\" {key_type} {key_b64}");
    }
    0
}

fn validate_authkeys_path(path: &Path, label: &str) -> Result<(), String> {
    if !path.is_absolute() {
        return Err(format!(
            "{label} path '{}' must be absolute",
            path.display()
        ));
    }
    let s = path
        .to_str()
        .ok_or_else(|| format!("{label} path is not valid UTF-8"))?;
    if s.chars()
        .any(|c| c.is_whitespace() || c.is_control() || matches!(c, '"' | '\'' | '\\' | ','))
    {
        return Err(format!(
            "{label} path '{s}' contains characters unsafe for authorized_keys command option"
        ));
    }
    Ok(())
}

fn cmd_verify_custody(args: &[String]) -> i32 {
    let mut bundle: Option<PathBuf> = None;
    let mut ledger: Option<PathBuf> = None;
    let mut base_rev: Option<String> = None;
    let mut base_repo: Option<PathBuf> = None;
    let mut allow_prefixes: Vec<String> = Vec::new();
    let mut expected_policy: Option<String> = None;
    let mut expected_key_fingerprint: Option<String> = None;
    let mut test_rule: Option<String> = Some("python-unittest-offline".to_string());
    let mut patch_rule: Option<String> = Some("git-apply-patch".to_string());
    let mut max_blob_bytes: Option<usize> = None;
    let mut max_extracted_bytes: Option<usize> = None;
    let mut max_extracted_files: Option<usize> = None;
    let mut commit_rule: Option<String> = None;
    let mut head_rule: Option<String> = None;
    let mut status_rule: Option<String> = None;
    let mut max_commits: Option<usize> = None;
    let mut max_diff_bytes: Option<usize> = None;
    let mut allow_executable = false;
    let mut allow_binary = false;
    let mut extract_clean_dir: Option<PathBuf> = None;
    let mut as_json = false;

    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--bundle" => match next_val(args, &mut i, "--bundle") {
                Ok(v) => bundle = Some(PathBuf::from(v)),
                Err(e) => {
                    eprintln!("[vps-gate] {e}");
                    return EXIT_USAGE;
                }
            },
            "--ledger" => match next_val(args, &mut i, "--ledger") {
                Ok(v) => ledger = Some(PathBuf::from(v)),
                Err(e) => {
                    eprintln!("[vps-gate] {e}");
                    return EXIT_USAGE;
                }
            },
            "--base-rev" => match next_val(args, &mut i, "--base-rev") {
                Ok(v) => base_rev = Some(v.to_string()),
                Err(e) => {
                    eprintln!("[vps-gate] {e}");
                    return EXIT_USAGE;
                }
            },
            "--base-repo" => match next_val(args, &mut i, "--base-repo") {
                Ok(v) => base_repo = Some(PathBuf::from(v)),
                Err(e) => {
                    eprintln!("[vps-gate] {e}");
                    return EXIT_USAGE;
                }
            },
            "--allow-prefix" => match next_val(args, &mut i, "--allow-prefix") {
                Ok(v) => allow_prefixes.push(v.to_string()),
                Err(e) => {
                    eprintln!("[vps-gate] {e}");
                    return EXIT_USAGE;
                }
            },
            "--expected-policy" => match next_val(args, &mut i, "--expected-policy") {
                Ok(v) => expected_policy = Some(v.to_string()),
                Err(e) => {
                    eprintln!("[vps-gate] {e}");
                    return EXIT_USAGE;
                }
            },
            "--expected-key-fingerprint" => {
                match next_val(args, &mut i, "--expected-key-fingerprint") {
                    Ok(v) => expected_key_fingerprint = Some(v.to_string()),
                    Err(e) => {
                        eprintln!("[vps-gate] {e}");
                        return EXIT_USAGE;
                    }
                }
            }
            "--test-rule" => match next_val(args, &mut i, "--test-rule") {
                Ok(v) => test_rule = Some(v.to_string()),
                Err(e) => {
                    eprintln!("[vps-gate] {e}");
                    return EXIT_USAGE;
                }
            },
            "--no-test-rule" => test_rule = None,
            "--patch-rule" => match next_val(args, &mut i, "--patch-rule") {
                Ok(v) => patch_rule = Some(v.to_string()),
                Err(e) => {
                    eprintln!("[vps-gate] {e}");
                    return EXIT_USAGE;
                }
            },
            "--no-patch-rule" => patch_rule = None,
            "--commit-rule" => match next_val(args, &mut i, "--commit-rule") {
                Ok(v) => commit_rule = Some(v.to_string()),
                Err(e) => {
                    eprintln!("[vps-gate] {e}");
                    return EXIT_USAGE;
                }
            },
            "--head-rule" => match next_val(args, &mut i, "--head-rule") {
                Ok(v) => head_rule = Some(v.to_string()),
                Err(e) => {
                    eprintln!("[vps-gate] {e}");
                    return EXIT_USAGE;
                }
            },
            "--status-rule" => match next_val(args, &mut i, "--status-rule") {
                Ok(v) => status_rule = Some(v.to_string()),
                Err(e) => {
                    eprintln!("[vps-gate] {e}");
                    return EXIT_USAGE;
                }
            },
            "--max-commits" => match next_val(args, &mut i, "--max-commits").and_then(|v| {
                v.parse::<usize>()
                    .map_err(|_| format!("invalid --max-commits '{v}'"))
            }) {
                Ok(v) => max_commits = Some(v),
                Err(e) => {
                    eprintln!("[vps-gate] {e}");
                    return EXIT_USAGE;
                }
            },
            "--max-diff-bytes" => match next_val(args, &mut i, "--max-diff-bytes").and_then(|v| {
                v.parse::<usize>()
                    .map_err(|_| format!("invalid --max-diff-bytes '{v}'"))
            }) {
                Ok(v) => max_diff_bytes = Some(v),
                Err(e) => {
                    eprintln!("[vps-gate] {e}");
                    return EXIT_USAGE;
                }
            },
            "--max-blob-bytes" => match next_val(args, &mut i, "--max-blob-bytes").and_then(|v| {
                v.parse::<usize>()
                    .map_err(|_| format!("invalid --max-blob-bytes '{v}'"))
            }) {
                Ok(v) => max_blob_bytes = Some(v),
                Err(e) => {
                    eprintln!("[vps-gate] {e}");
                    return EXIT_USAGE;
                }
            },
            "--max-extracted-bytes" => {
                match next_val(args, &mut i, "--max-extracted-bytes").and_then(|v| {
                    v.parse::<usize>()
                        .map_err(|_| format!("invalid --max-extracted-bytes '{v}'"))
                }) {
                    Ok(v) => max_extracted_bytes = Some(v),
                    Err(e) => {
                        eprintln!("[vps-gate] {e}");
                        return EXIT_USAGE;
                    }
                }
            }
            "--max-extracted-files" => {
                match next_val(args, &mut i, "--max-extracted-files").and_then(|v| {
                    v.parse::<usize>()
                        .map_err(|_| format!("invalid --max-extracted-files '{v}'"))
                }) {
                    Ok(v) => max_extracted_files = Some(v),
                    Err(e) => {
                        eprintln!("[vps-gate] {e}");
                        return EXIT_USAGE;
                    }
                }
            }
            "--allow-executable" => allow_executable = true,
            "--allow-binary" => allow_binary = true,
            "--extract-clean-dir" => match next_val(args, &mut i, "--extract-clean-dir") {
                Ok(v) => extract_clean_dir = Some(PathBuf::from(v)),
                Err(e) => {
                    eprintln!("[vps-gate] {e}");
                    return EXIT_USAGE;
                }
            },
            "--json" => as_json = true,
            other => {
                eprintln!("[vps-gate] unknown verify-custody option: {other}");
                return EXIT_USAGE;
            }
        }
        i += 1;
    }

    let (Some(bundle_path), Some(ledger_path), Some(base_rev)) = (bundle, ledger, base_rev) else {
        eprintln!(
            "[vps-gate] verify-custody requires --bundle <PATH>, --ledger <PATH>, and --base-rev <SHA>"
        );
        return EXIT_USAGE;
    };

    let mut opts = CustodyOptions::new(bundle_path, ledger_path, base_rev);
    opts.base_repo = base_repo;
    opts.allow_prefixes = allow_prefixes;
    opts.expected_policy = expected_policy;
    opts.expected_key_fingerprint = expected_key_fingerprint;
    opts.test_rule = test_rule;
    opts.patch_rule = patch_rule;
    if let Some(v) = commit_rule {
        opts.commit_rule = v;
    }
    if let Some(v) = head_rule {
        opts.head_rule = v;
    }
    if let Some(v) = status_rule {
        opts.status_rule = v;
    }
    if let Some(v) = max_commits {
        opts.max_commits = v;
    }
    if let Some(v) = max_diff_bytes {
        opts.max_diff_bytes = v;
    }
    if let Some(v) = max_blob_bytes {
        opts.max_blob_bytes = v;
    }
    if let Some(v) = max_extracted_bytes {
        opts.max_extracted_bytes = v;
    }
    if let Some(v) = max_extracted_files {
        opts.max_extracted_files = v;
    }
    opts.allow_executable = allow_executable;
    opts.allow_binary = allow_binary;
    opts.extract_clean_dir = extract_clean_dir;

    match verify_custody(&opts) {
        Ok(att) => {
            if as_json {
                println!(
                    "{}",
                    serde_json::to_string_pretty(&att).unwrap_or_else(|_| "{}".into())
                );
            } else {
                println!(
                    "PASS head={} tree={} commits={} entries={} sealed_head_seq={} clean_status_seq={} bundle_digest={}",
                    att.head_rev,
                    att.tree_rev,
                    att.commit_count,
                    att.ledger_entries,
                    att.sealed_head_seq,
                    att.clean_status_seq,
                    att.bundle_digest
                );
            }
            0
        }
        Err(err) => {
            if as_json {
                println!(
                    "{}",
                    json!({
                        "verdict": "fail",
                        "code": err.code,
                        "reason": err.reason,
                    })
                );
            } else {
                eprintln!("[vps-gate] CUSTODY_FAIL ({}): {}", err.code, err.reason);
            }
            1
        }
    }
}
