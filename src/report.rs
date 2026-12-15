use std::collections::{BTreeMap, BTreeSet};
use std::path::Path;
use std::process::Command;

use serde::Serialize;

use crate::hash::HashAlgorithm;
use crate::landlock::kernel_abi_version;
use crate::ledger::{ReceiptRecord, Verdict};
use crate::lexer::parse_command;
use crate::policy::{Policy, PolicyMode, PILOT_URL, SHELL_BINARIES};

const DB_CLIENTS: &[&str] = &[
    "psql",
    "mysql",
    "mariadb",
    "sqlite3",
    "mongosh",
    "redis-cli",
];
const INTERPRETERS: &[&str] = &[
    "python", "python3", "node", "perl", "ruby", "php", "lua", "awk", "gawk", "sed", "find",
    "xargs", "tar", "vim", "vi", "nano",
];
const CONTAINER_TOOLS: &[&str] = &["docker", "podman", "kubectl", "helm", "nerdctl", "ctr"];
const NETWORK_TOOLS: &[&str] = &["curl", "wget", "nc", "ncat", "socat", "ssh", "scp", "rsync"];
const PRIV_WRAPPERS: &[&str] = &["sudo", "su", "doas", "env"];

#[derive(Debug, Clone, Serialize)]
pub struct BoundaryGap {
    pub severity: &'static str,
    pub category: &'static str,
    pub binaries: Vec<String>,
    pub gap: &'static str,
    pub custody_layer: &'static str,
}

#[derive(Debug, Clone, Serialize)]
pub struct LedgerSummary {
    pub total_receipts: usize,
    pub allowed: usize,
    pub denied: usize,
    pub would_deny: usize,
    pub unique_key_fingerprints: usize,
    pub unique_client_ips: usize,
    pub landlock_enforced_runs: usize,
    pub landlock_net_enforced_runs: usize,
}

#[derive(Debug, Clone, Serialize)]
pub struct PqcPosture {
    pub vps_gate_asymmetric_crypto: &'static str,
    pub ledger_hash_algorithm: HashAlgorithm,
    pub cnsa_2_0_hash_compliant: bool,
    pub host_sshd_version: Option<String>,
    pub note: &'static str,
}

#[derive(Debug, Clone, Serialize)]
pub struct BoundaryReport {
    pub policy_name: String,
    pub policy_mode: PolicyMode,
    pub rule_count: usize,
    pub no_new_privs: bool,
    pub landlock_config: String,
    pub landlock_net_config: String,
    pub host_landlock_abi: Option<i32>,
    pub pqc_posture: PqcPosture,
    pub enforced_controls: Vec<&'static str>,
    pub gaps: Vec<BoundaryGap>,
    pub ledger_summary: Option<LedgerSummary>,
    pub pilot_url: String,
}

fn detect_sshd_version() -> Option<String> {
    let out = Command::new("/usr/sbin/sshd").arg("-V").output().ok()?;
    let combined = format!(
        "{}\n{}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
    combined
        .lines()
        .find(|l| l.contains("OpenSSH"))
        .map(|l| l.trim().to_string())
}

pub fn build_report(policy: &Policy, records: Option<&[ReceiptRecord]>) -> BoundaryReport {
    let host_landlock_abi = kernel_abi_version().ok();
    let hash_alg = policy.policy.hash_algorithm;
    let pqc_posture = PqcPosture {
        vps_gate_asymmetric_crypto: "none (delegated to OpenSSH sshd)",
        ledger_hash_algorithm: hash_alg,
        cnsa_2_0_hash_compliant: matches!(hash_alg, HashAlgorithm::Sha384 | HashAlgorithm::Sha512),
        host_sshd_version: detect_sshd_version(),
        note: "OpenSSH 9.0+ defaults to hybrid PQ KEX (sntrup761x25519 / mlkem768x25519 in 10.0+) and OpenSSH 10.6+ supports ssh-mldsa44-ed25519 keys; set policy.hash_algorithm = \"sha384\" or \"sha512\" for CNSA 2.0 ledger hashing.",
    };

    let mut observed_bins: BTreeSet<String> = BTreeSet::new();
    for rule in &policy.rules {
        if let Some(name) = rule.binary.file_name().and_then(|s| s.to_str()) {
            observed_bins.insert(name.to_string());
        }
    }

    let mut ledger_summary = None;
    if let Some(recs) = records {
        let mut allowed = 0usize;
        let mut denied = 0usize;
        let mut would_deny = 0usize;
        let mut fps = BTreeSet::new();
        let mut ips = BTreeSet::new();
        let mut ll_runs = 0usize;
        let mut ll_net_runs = 0usize;

        for r in recs {
            match r.payload.verdict {
                Verdict::Allow => allowed += 1,
                Verdict::Deny => denied += 1,
                Verdict::WouldDeny => would_deny += 1,
            }
            if let Some(fp) = &r.payload.key_fingerprint {
                fps.insert(fp.clone());
            }
            if let Some(ip) = &r.payload.client_ip {
                ips.insert(ip.clone());
            }
            if r.payload.landlock_enforced {
                ll_runs += 1;
            }
            if r.payload.landlock_net_enforced {
                ll_net_runs += 1;
            }
            if let Ok(parsed) = parse_command(&r.payload.raw_command) {
                if let Some(name) = Path::new(&parsed.program)
                    .file_name()
                    .and_then(|s| s.to_str())
                {
                    observed_bins.insert(name.to_string());
                }
            }
        }

        ledger_summary = Some(LedgerSummary {
            total_receipts: recs.len(),
            allowed,
            denied,
            would_deny,
            unique_key_fingerprints: fps.len(),
            unique_client_ips: ips.len(),
            landlock_enforced_runs: ll_runs,
            landlock_net_enforced_runs: ll_net_runs,
        });
    }

    let mut grouped: BTreeMap<&'static str, Vec<String>> = BTreeMap::new();
    for bin in &observed_bins {
        let b = bin.as_str();
        if SHELL_BINARIES.contains(&b) {
            grouped.entry("shell").or_default().push(bin.clone());
        } else if DB_CLIENTS.contains(&b) {
            grouped.entry("database").or_default().push(bin.clone());
        } else if INTERPRETERS.contains(&b) {
            grouped.entry("interpreter").or_default().push(bin.clone());
        } else if CONTAINER_TOOLS.contains(&b) {
            grouped.entry("container").or_default().push(bin.clone());
        } else if NETWORK_TOOLS.contains(&b) {
            grouped.entry("network").or_default().push(bin.clone());
        } else if PRIV_WRAPPERS.contains(&b) {
            grouped.entry("privilege").or_default().push(bin.clone());
        }
    }

    let mut gaps = Vec::new();
    if let Some(bins) = grouped.remove("shell") {
        gaps.push(BoundaryGap {
            severity: "CRITICAL",
            category: "shell_escape",
            binaries: bins,
            gap: "Allowlisting a shell defeats ForceCommand argv confinement; remove immediately.",
            custody_layer: "Remove shell rule and replace with pinned operational binaries.",
        });
    }
    if let Some(bins) = grouped.remove("database") {
        gaps.push(BoundaryGap {
            severity: "BOUNDARY",
            category: "database_wire_custody",
            binaries: bins,
            gap: "SSH argv gating cannot inspect SQL/wire statements, row-impact counts, or halt destructive writes before COMMIT.",
            custody_layer: "Pre-commit database wire custody & row-impact verification (Supranon).",
        });
    }
    if let Some(bins) = grouped.remove("interpreter") {
        gaps.push(BoundaryGap {
            severity: "BOUNDARY",
            category: "post_exec_confinement",
            binaries: bins,
            gap: "Interpreters execute arbitrary logic after execve; Landlock v4 restricts FS & TCP, not UDP/DNS/L7 destinations or arbitrary internal logic.",
            custody_layer: "Kernel eBPF LSM execution confinement & L7 egress custody (Supranon).",
        });
    }
    if let Some(bins) = grouped.remove("container") {
        gaps.push(BoundaryGap {
            severity: "BOUNDARY",
            category: "control_plane_delegation",
            binaries: bins,
            gap: "Container/cluster CLIs delegate execution to a privileged daemon socket or API server outside local Landlock and RLIMIT scope.",
            custody_layer: "Protocol-aware control-plane custody & action escrow (Supranon).",
        });
    }
    if let Some(bins) = grouped.remove("network") {
        gaps.push(BoundaryGap {
            severity: "BOUNDARY",
            category: "egress_and_credentials",
            binaries: bins,
            gap: "Network clients can exfiltrate host data or abuse standing credentials; SSH ForceCommand does not mediate L7 destinations or inject ephemeral secrets.",
            custody_layer: "Credential-zero egress brokering & destination policy (Supranon).",
        });
    }
    if let Some(bins) = grouped.remove("privilege") {
        gaps.push(BoundaryGap {
            severity: "HIGH",
            category: "privilege_boundary",
            binaries: bins,
            gap: "Privilege or launcher wrappers undermine direct execve and PR_SET_NO_NEW_PRIVS confinement.",
            custody_layer: "Dedicated non-root service account + capability-scoped execution custody.",
        });
    }

    if let Some(ls) = &ledger_summary {
        if ls.total_receipts >= 2 || ls.unique_key_fingerprints > 1 {
            gaps.push(BoundaryGap {
                severity: "BOUNDARY",
                category: "cross_session_budget",
                binaries: vec![],
                gap: "OpenSSH ForceCommand is stateless per connection; concurrent or repeated agent sessions share no conserved action/spend budget.",
                custody_layer: "Conserved multi-session capability escrow & verified budget ledger (Supranon).",
            });
        }
    }

    let enforced_controls = vec![
        "Strict POSIX-subset lexer (zero /bin/sh, no metacharacters, no quote splicing)",
        "Pinned absolute binary direct execve + typed flag/arg allowlisting + workspace cwd",
        "Lexical + canonical symlink-safe path_under enforcement + pre-spawn bounded stdin",
        "Linux Landlock LSM filesystem & ABI v4 TCP port/deny-all confinement",
        "Environment scrubbing (env_clear) + PR_SET_NO_NEW_PRIVS",
        "Process-group isolation (-pgid SIGKILL) + RLIMIT_CPU/AS/FSIZE + wall-clock & output caps",
        "Fail-closed flock-serialized hash-chained JSONL receipts (sha256 / CNSA 2.0 sha384 / sha512)",
    ];

    BoundaryReport {
        policy_name: policy.policy.name.clone(),
        policy_mode: policy.policy.mode,
        rule_count: policy.rules.len(),
        no_new_privs: policy.policy.no_new_privs,
        landlock_config: policy.policy.landlock.to_string(),
        landlock_net_config: policy.policy.landlock_net.to_string(),
        host_landlock_abi,
        pqc_posture,
        enforced_controls,
        gaps,
        ledger_summary,
        pilot_url: format!(
            "{PILOT_URL}?utm_source=vps-gate&utm_medium=cli&utm_campaign=boundary-report"
        ),
    }
}

pub fn render_text(report: &BoundaryReport) -> String {
    let mut out = String::new();
    out.push_str("=== vps-gate Boundary Coverage Report ===\n");
    out.push_str(&format!(
        "Policy: {} | Mode: {} | Rules: {} | NoNewPrivs: {} | Landlock FS: {} | Net: {} (host ABI: {})\n",
        report.policy_name,
        report.policy_mode,
        report.rule_count,
        report.no_new_privs,
        report.landlock_config,
        report.landlock_net_config,
        report
            .host_landlock_abi
            .map(|v| format!("v{v}"))
            .unwrap_or_else(|| "unavailable".into())
    ));
    out.push_str(&format!(
        "PQC Posture: asymmetric={} | ledger_hash={} (CNSA 2.0: {}) | host_sshd={}\n",
        report.pqc_posture.vps_gate_asymmetric_crypto,
        report.pqc_posture.ledger_hash_algorithm,
        if report.pqc_posture.cnsa_2_0_hash_compliant {
            "yes"
        } else {
            "set hash_algorithm=\"sha384\" or \"sha512\""
        },
        report
            .pqc_posture
            .host_sshd_version
            .as_deref()
            .unwrap_or("unknown")
    ));

    if let Some(ls) = &report.ledger_summary {
        out.push_str(&format!(
            "Ledger: {} receipts (allow={}, deny={}, would_deny={}) | keys={} | client_ips={} | landlock_fs={} | landlock_net={}\n",
            ls.total_receipts,
            ls.allowed,
            ls.denied,
            ls.would_deny,
            ls.unique_key_fingerprints,
            ls.unique_client_ips,
            ls.landlock_enforced_runs,
            ls.landlock_net_enforced_runs
        ));
    }

    out.push_str("\n[Layer 1: Enforced at SSH Boundary by vps-gate]\n");
    for c in &report.enforced_controls {
        out.push_str(&format!("  + {c}\n"));
    }

    out.push_str("\n[Layer 2: Unenforced Runtime Gaps Observed]\n");
    if report.gaps.is_empty() {
        out.push_str("  (none detected in current ruleset — bounded operational profile)\n");
    } else {
        for g in &report.gaps {
            let bins = if g.binaries.is_empty() {
                String::new()
            } else {
                format!(" [{}]", g.binaries.join(", "))
            };
            out.push_str(&format!("  ! [{}] {}{bins}\n", g.severity, g.category));
            out.push_str(&format!("      Gap:  {}\n", g.gap));
            out.push_str(&format!("      Next: {}\n", g.custody_layer));
        }
    }

    out.push_str(&format!(
        "\nNeed kernel eBPF confinement, credential-zero brokering, pre-commit DB custody, or conserved multi-session budgets?\nPilot architecture review: {}\n",
        report.pilot_url
    ));
    out
}
