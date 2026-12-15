use std::collections::{BTreeMap, BTreeSet};
use std::path::{Path, PathBuf};

use crate::exec::resolve_in_safe_path;
use crate::ledger::{ReceiptRecord, Verdict};
use crate::lexer::parse_command;
use crate::policy::{is_strict_base10_int, is_valid_timespec, SHELL_BINARIES};

const KNOWN_VALUE_FLAGS: &[&str] = &[
    "-n", "-u", "-c", "-p", "-o", "-t", "-d", "-m", "-l", "-s", "--lines", "--unit", "--since",
    "--until", "--output", "--format", "--tail",
];

#[derive(Default)]
struct BinaryStats {
    sample_count: usize,
    flags: BTreeSet<String>,
    flag_values: BTreeMap<String, BTreeSet<String>>,
    repeated_flags: bool,
    min_pos: usize,
    max_pos: usize,
    pos_values: Vec<BTreeSet<String>>,
}

#[derive(Debug, Clone)]
pub struct SuggestOutput {
    pub toml: String,
    pub rules_generated: usize,
    pub commands_analyzed: usize,
    pub skipped_shells: BTreeSet<String>,
    pub skipped_unparseable: usize,
}

pub fn synthesize_policy(records: &[ReceiptRecord], policy_name: &str) -> SuggestOutput {
    let mut by_bin: BTreeMap<PathBuf, BinaryStats> = BTreeMap::new();
    let mut skipped_shells = BTreeSet::new();
    let mut skipped_unparseable = 0usize;
    let mut commands_analyzed = 0usize;

    for rec in records {
        let p = &rec.payload;
        if p.raw_command.trim().is_empty() {
            continue;
        }
        // Only learn from commands that passed lexer (Allow, WouldDeny, or Policy-stage Deny).
        if p.verdict == Verdict::Deny {
            if let Some(code) = p.deny_code.as_deref() {
                if !code.starts_with("POLICY_") {
                    skipped_unparseable += 1;
                    continue;
                }
            }
        }

        let parsed = match parse_command(&p.raw_command) {
            Ok(c) => c,
            Err(_) => {
                skipped_unparseable += 1;
                continue;
            }
        };

        let bin_name = Path::new(&parsed.program)
            .file_name()
            .and_then(|s| s.to_str())
            .unwrap_or(&parsed.program);
        if SHELL_BINARIES.contains(&bin_name) {
            skipped_shells.insert(bin_name.to_string());
            continue;
        }

        let resolved_bin = resolve_in_safe_path(&parsed.program).unwrap_or_else(|| {
            if parsed.program.starts_with('/') {
                PathBuf::from(&parsed.program)
            } else {
                PathBuf::from(format!("/usr/bin/{}", parsed.program))
            }
        });

        commands_analyzed += 1;
        let stats = by_bin.entry(resolved_bin).or_default();
        stats.sample_count += 1;

        let mut seen_flags = BTreeSet::new();
        let mut pos_idx = 0usize;
        let mut i = 0usize;

        while i < parsed.args.len() {
            let tok = &parsed.args[i];
            if tok.starts_with('-') {
                let (flag_name, inline_val) = match tok.split_once('=') {
                    Some((k, v)) => (k, Some(v)),
                    None => (tok.as_str(), None),
                };
                if is_valid_flag_name(flag_name) {
                    stats.flags.insert(flag_name.to_string());
                    if !seen_flags.insert(flag_name.to_string()) {
                        stats.repeated_flags = true;
                    }
                    if let Some(v) = inline_val {
                        stats
                            .flag_values
                            .entry(flag_name.to_string())
                            .or_default()
                            .insert(v.to_string());
                    } else if KNOWN_VALUE_FLAGS.contains(&flag_name)
                        && i + 1 < parsed.args.len()
                        && !parsed.args[i + 1].starts_with('-')
                    {
                        i += 1;
                        stats
                            .flag_values
                            .entry(flag_name.to_string())
                            .or_default()
                            .insert(parsed.args[i].clone());
                    }
                }
            } else {
                if stats.pos_values.len() <= pos_idx {
                    stats.pos_values.resize_with(pos_idx + 1, BTreeSet::new);
                }
                stats.pos_values[pos_idx].insert(tok.clone());
                pos_idx += 1;
            }
            i += 1;
        }

        if stats.sample_count == 1 {
            stats.min_pos = pos_idx;
            stats.max_pos = pos_idx;
        } else {
            stats.min_pos = stats.min_pos.min(pos_idx);
            stats.max_pos = stats.max_pos.max(pos_idx);
        }
    }

    let mut out = String::new();
    out.push_str("# Synthesized by `vps-gate suggest` from observed SSH receipts.\n");
    out.push_str("# Review carefully, run `vps-gate lint` and `vps-gate report`, then switch mode to \"enforce\".\n");
    if !skipped_shells.is_empty() {
        let shells: Vec<&str> = skipped_shells.iter().map(String::as_str).collect();
        out.push_str(&format!(
            "# SKIPPED shell binaries (never allowlist shells): {}\n",
            shells.join(", ")
        ));
    }
    out.push('\n');

    out.push_str("[policy]\n");
    out.push_str("version = 1\n");
    out.push_str(&format!("name = {}\n", toml_quote(policy_name)));
    out.push_str("mode = \"enforce\"\n");
    out.push_str("landlock = \"best_effort\"\n");
    out.push_str("no_new_privs = true\n\n");

    out.push_str("[defaults]\n");
    out.push_str("timeout_secs = 15\n");
    out.push_str("cpu_secs = 10\n");
    out.push_str("memory_mb = 256\n");
    out.push_str("max_output_bytes = 262144\n");
    out.push_str("fsize_mb = 16\n");

    let mut rule_idx = 0usize;
    for (bin, stats) in &by_bin {
        rule_idx += 1;
        let base = bin
            .file_name()
            .and_then(|s| s.to_str())
            .unwrap_or("cmd")
            .replace('.', "-");
        let rule_id = format!("suggested-{base}-{rule_idx}");

        out.push('\n');
        out.push_str(&format!(
            "# Observed {} invocation(s)\n",
            stats.sample_count
        ));
        out.push_str("[[rule]]\n");
        out.push_str(&format!("id = {}\n", toml_quote(&rule_id)));
        out.push_str(&format!(
            "binary = {}\n",
            toml_quote(&bin.to_string_lossy())
        ));

        if !stats.flags.is_empty() {
            let flags_list: Vec<String> = stats.flags.iter().map(|f| toml_quote(f)).collect();
            out.push_str(&format!("allowed_flags = [{}]\n", flags_list.join(", ")));
        }
        if stats.repeated_flags {
            out.push_str("allow_repeated_flags = true\n");
        }
        if !stats.flag_values.is_empty() {
            let entries: Vec<String> = stats
                .flag_values
                .iter()
                .map(|(flag, vals)| format!("{} = {}", toml_quote(flag), infer_matcher_toml(vals)))
                .collect();
            out.push_str(&format!("flag_values = {{ {} }}\n", entries.join(", ")));
        }

        if stats.min_pos > 0 {
            out.push_str("args = [\n");
            for slot in stats.pos_values.iter().take(stats.min_pos) {
                out.push_str(&format!("  {},\n", infer_matcher_toml(slot)));
            }
            out.push_str("]\n");
        } else {
            out.push_str("args = []\n");
        }

        if stats.max_pos > stats.min_pos {
            let mut extra_vals = BTreeSet::new();
            for slot in stats.pos_values.iter().skip(stats.min_pos) {
                extra_vals.extend(slot.iter().cloned());
            }
            if !extra_vals.is_empty() {
                out.push_str(&format!(
                    "extra_args = {}\n",
                    infer_matcher_toml(&extra_vals)
                ));
                out.push_str(&format!(
                    "max_extra_args = {}\n",
                    stats.max_pos - stats.min_pos
                ));
            }
        }
    }

    SuggestOutput {
        toml: out,
        rules_generated: rule_idx,
        commands_analyzed,
        skipped_shells,
        skipped_unparseable,
    }
}

fn infer_matcher_toml(values: &BTreeSet<String>) -> String {
    if values.is_empty() {
        return "{ kind = \"ident\", min_len = 1, max_len = 64 }".to_string();
    }

    // 1. All strict base-10 integers -> int_range
    if values.iter().all(|v| is_strict_base10_int(v)) {
        if let (Some(min), Some(max)) = (
            values.iter().filter_map(|v| v.parse::<i64>().ok()).min(),
            values.iter().filter_map(|v| v.parse::<i64>().ok()).max(),
        ) {
            let lo = if min > 0 { 1.min(min) } else { min };
            let hi = if max > 0 { max.max(100) } else { max };
            return format!("{{ kind = \"int_range\", min = {lo}, max = {hi} }}");
        }
    }

    // 2. All valid time_spec values -> time_spec
    if values.iter().all(|v| is_valid_timespec(v)) {
        return "{ kind = \"time_spec\" }".to_string();
    }

    // 3. All absolute file paths under concrete non-root directories -> path_under
    if values
        .iter()
        .all(|v| v.starts_with('/') && !v.contains(".."))
    {
        let mut roots = BTreeSet::new();
        let mut exts = BTreeSet::new();
        let mut all_have_ext = true;
        let mut safe_roots = true;

        for v in values {
            let p = Path::new(v);
            match p.parent() {
                Some(parent) if parent != Path::new("/") && !parent.as_os_str().is_empty() => {
                    roots.insert(parent.to_string_lossy().into_owned());
                }
                _ => {
                    safe_roots = false;
                    break;
                }
            }
            match p.extension().and_then(|e| e.to_str()) {
                Some(ext) if !ext.is_empty() && !ext.contains('/') && !ext.starts_with('.') => {
                    exts.insert(ext.to_string());
                }
                _ => all_have_ext = false,
            }
        }

        if safe_roots && !roots.is_empty() {
            let root_list: Vec<String> = roots.iter().map(|r| toml_quote(r)).collect();
            if all_have_ext && !exts.is_empty() {
                let ext_list: Vec<String> = exts.iter().map(|e| toml_quote(e)).collect();
                return format!(
                    "{{ kind = \"path_under\", roots = [{}], allow_symlinks = false, extensions = [{}] }}",
                    root_list.join(", "),
                    ext_list.join(", ")
                );
            }
            return format!(
                "{{ kind = \"path_under\", roots = [{}], allow_symlinks = false }}",
                root_list.join(", ")
            );
        }
    }

    // 4. Single exact value -> literal; multiple -> enum
    if values.len() == 1 {
        let only = values.iter().next().unwrap();
        return format!("{{ kind = \"literal\", value = {} }}", toml_quote(only));
    }
    let vals: Vec<String> = values.iter().map(|v| toml_quote(v)).collect();
    format!("{{ kind = \"enum\", values = [{}] }}", vals.join(", "))
}

fn is_valid_flag_name(flag: &str) -> bool {
    flag.starts_with('-')
        && flag.len() >= 2
        && flag != "--"
        && !flag.contains('=')
        && flag
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
}

fn toml_quote(s: &str) -> String {
    let escaped = s.replace('\\', "\\\\").replace('"', "\\\"");
    format!("\"{escaped}\"")
}
