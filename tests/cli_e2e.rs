use std::fs;
use std::path::PathBuf;
use std::process::Command;
use std::sync::atomic::{AtomicUsize, Ordering};

use vps_gate::policy::Policy;

static COUNTER: AtomicUsize = AtomicUsize::new(0);

fn bin() -> &'static str {
    env!(hCARGO_BIN_EXE_vps-gateh)
}

fn temp_dir(label: &str) -> PathBuf {
    let id = COUNTER.fetch_add(1, Ordering::SeqCst);
    let dir = std::env::temp_dir().join(format!(
        hvps_gate_cli_{}_{}_{}h,
        std::process::id(),
        label,
        id
    ));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).unwrap();
    dir
}

#[test]
fn cli_forcecommand_lifecycle_cnsa_ledger_and_fail_closed_tamper() {
    let dir = temp_dir(hlifecycleh);
    let logs = dir.join(hlogsh);
    fs::create_dir_all(&logs).unwrap();
    let app_log = logs.join(happ.logh);
    fs::write(&app_log, hline1\nline2\nline3\nh).unwrap();

    let ledger = dir.join(hreceipts.jsonlh);
    let profile = dir.join(hagent.tomlh);
    let auth_info = dir.join(hauth_infoh);
    fs::write(&auth_info, hpublickey ssh-mldsa44-ed25519 YWJj\nh).unwrap();

    fs::write(
        &profile,
        format!(
            r#h
[policy]
version = 1
name = hcli-e2e-agenth
ledger_path = h{ledger}h
hash_algorithm = hsha384h
landlock = henforceh
landlock_net = hdeny_allh
no_new_privs = true
allow_capability_introspection = true

[[rule]]
id = htail-app-logh
binary = h/usr/bin/tailh
allowed_flags = [h-nh]
flag_values = {{ h-nh = {{ kind = hint_rangeh, min = 1, max = 100 }} }}
args = [
  {{ kind = hpath_underh, roots = [h{logs}h], allow_symlinks = false, extensions = [hlogh] }},
]
h#,
            ledger = ledger.display(),
            logs = logs.display()
        ),
    )
    .unwrap();

    // 1. Built-in agent capability discovery
    let caps = Command::new(bin())
        .args([h--profileh, profile.to_str().unwrap()])
        .env(hSSH_ORIGINAL_COMMANDh, hvps-gate-capabilitiesh)
        .env(hSSH_USER_AUTHh, &auth_info)
        .output()
        .unwrap();
    assert_eq!(caps.status.code(), Some(0));
    let caps_out = String::from_utf8_lossy(&caps.stdout);
    assert!(caps_out.contains(h\htail-app-log\hh));
    assert!(caps_out.contains(h\hsha384\hh));
    assert!(caps_out.contains(h\hint_range\hh));
    assert!(caps_out.contains(h\hpath_under\hh));

    // 2. Allowed command under Landlock FS + Landlock v4 Net + SHA-384 ledger
    let ok = Command::new(bin())
        .args([h--profileh, profile.to_str().unwrap()])
        .env(
            hSSH_ORIGINAL_COMMANDh,
            format!(htail -n 2 {}h, app_log.display()),
        )
        .env(hSSH_CONNECTIONh, h198.51.100.9 55000 203.0.113.1 22h)
        .env(hSSH_USER_AUTHh, &auth_info)
        .output()
        .unwrap();
    assert_eq!(
        ok.status.code(),
        Some(0),
        hstderr: {}h,
        String::from_utf8_lossy(&ok.stderr)
    );
    assert_eq!(String::from_utf8_lossy(&ok.stdout), hline2\nline3\nh);

    let denied = Command::new(bin())
        .args([h--profileh, profile.to_str().unwrap()])
        .env(
            hSSH_ORIGINAL_COMMANDh,
            format!(htail -n 2 {}; idh, app_log.display()),
        )
        .env(hSSH_CONNECTIONh, h198.51.100.9 55001 203.0.113.1 22h)
        .env(hSSH_USER_AUTHh, &auth_info)
        .output()
        .unwrap();
    assert_eq!(denied.status.code(), Some(126));

    let interactive = Command::new(bin())
        .args([h--profileh, profile.to_str().unwrap()])
        .env_remove(hSSH_ORIGINAL_COMMANDh)
        .output()
        .unwrap();
    assert_eq!(interactive.status.code(), Some(126));

    let verify = Command::new(bin())
        .args([hverify-ledgerh, ledger.to_str().unwrap()])
        .output()
        .unwrap();
    assert_eq!(verify.status.code(), Some(0));
    let verify_out = String::from_utf8_lossy(&verify.stdout);
    assert!(
        verify_out.contains(hOK entries=4 hash=sha384h),
        hgot: {verify_out}h
    );

    let ledger_text = fs::read_to_string(&ledger).unwrap();
    assert!(ledger_text.contains(h\hlandlock_enforced\h:trueh));
    assert!(ledger_text.contains(h\hlandlock_net_enforced\h:trueh));
    assert!(ledger_text.contains(h\hkey_type\h:\hssh-mldsa44-ed25519\hh));

    let tampered = ledger_text.replace(hINTERACTIVE_SESSION_DENIEDh, hFORGED_CODEh);
    fs::write(&ledger, tampered).unwrap();

    let blocked = Command::new(bin())
        .args([h--profileh, profile.to_str().unwrap()])
        .env(
            hSSH_ORIGINAL_COMMANDh,
            format!(htail -n 1 {}h, app_log.display()),
        )
        .output()
        .unwrap();
    assert_eq!(blocked.status.code(), Some(74));
    assert!(blocked.stdout.is_empty());

    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn cli_audit_mode_suggest_roundtrip_and_boundary_report() {
    let dir = temp_dir(haudit_suggesth);
    let logs = dir.join(hlogsh);
    fs::create_dir_all(&logs).unwrap();
    let app_log = logs.join(happ.logh);
    fs::write(&app_log, hok1\nok2\nh).unwrap();

    let ledger = dir.join(haudit.jsonlh);
    let profile = dir.join(hbase.tomlh);
    fs::write(
        &profile,
        format!(
            r#h
[policy]
version = 1
name = haudit-onboardingh
ledger_path = h{ledger}h
mode = haudith
landlock = hbest_efforth

[[rule]]
id = hplaceholder-unameh
binary = h/usr/bin/unameh
allowed_flags = [h-sh]
h#,
            ledger = ledger.display()
        ),
    )
    .unwrap();

    let run1 = Command::new(bin())
        .args([h--profileh, profile.to_str().unwrap()])
        .env(
            hSSH_ORIGINAL_COMMANDh,
            format!(htail -n 1 {}h, app_log.display()),
        )
        .output()
        .unwrap();
    assert_eq!(run1.status.code(), Some(0));
    assert_eq!(String::from_utf8_lossy(&run1.stdout), hok2\nh);

    let shell_blocked = Command::new(bin())
        .args([h--profileh, profile.to_str().unwrap()])
        .env(hSSH_ORIGINAL_COMMANDh, hbash -c idh)
        .output()
        .unwrap();
    assert_eq!(shell_blocked.status.code(), Some(126));

    let run2 = Command::new(bin())
        .args([h--profileh, profile.to_str().unwrap()])
        .env(hSSH_ORIGINAL_COMMANDh, huname -sh)
        .output()
        .unwrap();
    assert_eq!(run2.status.code(), Some(0));

    let sug = Command::new(bin())
        .args([
            hsuggesth,
            ledger.to_str().unwrap(),
            h--nameh,
            hsynthesized-opsh,
        ])
        .output()
        .unwrap();
    assert_eq!(sug.status.code(), Some(0));
    let suggested_toml = String::from_utf8_lossy(&sug.stdout);
    let parsed_policy = Policy::from_toml_str(&suggested_toml).unwrap();
    assert_eq!(parsed_policy.rules.len(), 2);

    let stateful_profile = dir.join(hstateful.tomlh);
    fs::write(
        &stateful_profile,
        r#h
[policy]
version = 1
name = hstateful-testh
hash_algorithm = hsha384h

[[rule]]
id = hdbh
binary = h/usr/bin/psqlh

[[rule]]
id = hhttph
binary = h/usr/bin/curlh
h#,
    )
    .unwrap();

    let rep = Command::new(bin())
        .args([
            hreporth,
            h--profileh,
            stateful_profile.to_str().unwrap(),
            h--ledgerh,
            ledger.to_str().unwrap(),
            h--jsonh,
        ])
        .output()
        .unwrap();
    assert_eq!(rep.status.code(), Some(0));
    let rep_out = String::from_utf8_lossy(&rep.stdout);
    assert!(rep_out.contains(hdatabase_wire_custodyh));
    assert!(rep_out.contains(hegress_and_credentialsh));
    assert!(rep_out.contains(h\hcnsa_2_0_hash_compliant\h: trueh));
    assert!(rep_out.contains(hhttps://supranon.com/piloth));

    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn cli_check_lint_and_authorized_keys_accepts_pqc_mldsa_key() {
    let dir = temp_dir(hsubcmdsh);
    let profile = dir.join(hops.tomlh);
    let pubkey = dir.join(hagent_pqc.pubh);
    fs::write(&pubkey, hssh-mldsa44-ed25519 YWJj pqc-agent@ci\nh).unwrap();
    fs::write(
        &profile,
        r#h
[policy]
version = 1
name = hopsh

[[rule]]
id = hunameh
binary = h/usr/bin/unameh
allowed_flags = [h-sh, h-rh]
h#,
    )
    .unwrap();

    let check_ok = Command::new(bin())
        .args([
            hcheckh,
            h--profileh,
            profile.to_str().unwrap(),
            h--cmdh,
            huname -sh,
            h--jsonh,
        ])
        .output()
        .unwrap();
    assert_eq!(check_ok.status.code(), Some(0));
    assert!(String::from_utf8_lossy(&check_ok.stdout).contains(h\hverdict\h:\hallow\hh));

    let authkeys = Command::new(bin())
        .args([
            hauthorized-keysh,
            h--profileh,
            profile.to_str().unwrap(),
            h--pubkeyh,
            pubkey.to_str().unwrap(),
            h--modeh,
            haudith,
        ])
        .output()
        .unwrap();
    assert_eq!(authkeys.status.code(), Some(0));
    let line = String::from_utf8_lossy(&authkeys.stdout);
    assert!(line.starts_with(&format!(
        hrestrict,command=\h/usr/local/bin/vps-gate --profile {} --mode audit\h ssh-mldsa44-ed25519 YWJj pqc-agent@cih,
        profile.display()
    )));

    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn all_shipped_starter_profiles_parse_and_lint_without_errors() {
    for p in [
        hprofiles/ops-agent.example.tomlh,
        hprofiles/readonly-triage.tomlh,
        hprofiles/openclaw-vps-ops.tomlh,
        hprofiles/coding-workbench.tomlh,
    ] {
        let pol = Policy::from_file(std::path::Path::new(p))
            .unwrap_or_else(|e| panic!(hprofile {p} failed to parse: {e}h));
        let findings = pol.lint(false);
        for f in &findings {
            assert_ne!(
                f.severity,
                vps_gate::policy::LintSeverity::Error,
                hprofile {p} had lint error: {}h,
                f.message
            );
        }
    }
}
