use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::atomic::{AtomicUsize, Ordering};

use vps_gate::custody::{verify_custody, CustodyOptions};
use vps_gate::hash::HashAlgorithm;
use vps_gate::ledger::{append_receipt, ReceiptInput, Verdict};
use vps_gate::policy::PolicyMode;

static COUNTER: AtomicUsize = AtomicUsize::new(0);

fn temp_dir(label: &str) -> PathBuf {
    let id = COUNTER.fetch_add(1, Ordering::SeqCst);
    let dir = std::env::temp_dir().join(format!(
        "vps_gate_custody_test_{}_{}_{}",
        std::process::id(),
        label,
        id
    ));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).unwrap();
    dir
}

fn git(repo: &Path, args: &[&str]) -> String {
    let out = Command::new("git")
        .current_dir(repo)
        .args(args)
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "git {:?} failed: {}",
        args,
        String::from_utf8_lossy(&out.stderr)
    );
    String::from_utf8_lossy(&out.stdout).trim().to_string()
}

fn init_base_repo(repo: &Path) -> String {
    fs::create_dir_all(repo.join("src")).unwrap();
    fs::create_dir_all(repo.join("tests")).unwrap();
    fs::write(
        repo.join("src/calc.py"),
        "def add(a, b):\n    return a - b\n",
    )
    .unwrap();
    fs::write(
        repo.join("tests/test_calc.py"),
        "import unittest\nfrom src.calc import add\nclass T(unittest.TestCase):\n    def test_add(self): self.assertEqual(add(2,3), 5)\n",
    )
    .unwrap();
    git(repo, &["init", "-q"]);
    git(repo, &["config", "user.name", "Dev"]);
    git(repo, &["config", "user.email", "dev@local"]);
    git(repo, &["add", "src/calc.py", "tests/test_calc.py"]);
    git(repo, &["commit", "-q", "-m", "initial commit"]);
    git(repo, &["rev-parse", "HEAD"])
}

fn push_receipt(
    ledger: &Path,
    mode: PolicyMode,
    rule_id: &str,
    raw_cmd: &str,
    stdout: &[u8],
    ll_fs: bool,
    ll_net: bool,
) {
    let alg = HashAlgorithm::Sha384;
    append_receipt(
        ledger,
        ReceiptInput {
            policy_name: "remote-coding-workbench".into(),
            mode,
            hash_algorithm: alg,
            landlock_enforced: ll_fs,
            landlock_net_enforced: ll_net,
            client_ip: Some("127.0.0.1".into()),
            ssh_user: Some("agent-exec".into()),
            key_type: Some("ssh-ed25519".into()),
            key_fingerprint: Some("SHA256:testkey123".into()),
            raw_command: raw_cmd.into(),
            verdict: Verdict::Allow,
            rule_id: Some(rule_id.into()),
            deny_code: None,
            deny_reason: None,
            exit_code: Some(0),
            timed_out: false,
            output_truncated: false,
            stdin_truncated: false,
            duration_ms: 12,
            stdin_bytes: 0,
            stdout_bytes: stdout.len(),
            stderr_bytes: 0,
            stdin_digest: None,
            stdout_digest: Some(alg.digest_bytes(stdout)),
            stderr_digest: Some(alg.digest_bytes(&[])),
        },
    )
    .unwrap();
}

fn write_valid_ledger(ledger: &Path, head_sha: &str) {
    push_receipt(
        ledger,
        PolicyMode::Enforce,
        "git-apply-patch",
        "git apply --recount",
        b"",
        true,
        true,
    );
    push_receipt(
        ledger,
        PolicyMode::Enforce,
        "python-unittest-offline",
        "python3 -m unittest discover -s tests -v",
        b"OK\n",
        true,
        true,
    );
    push_receipt(
        ledger,
        PolicyMode::Enforce,
        "git-stage",
        "git add src/calc.py",
        b"",
        true,
        true,
    );
    push_receipt(
        ledger,
        PolicyMode::Enforce,
        "git-commit",
        "git commit -m 'fix add'",
        b"[master] fix add\n",
        true,
        true,
    );
    push_receipt(
        ledger,
        PolicyMode::Enforce,
        "git-head-rev",
        "git rev-parse HEAD",
        format!("{head_sha}\n").as_bytes(),
        true,
        true,
    );
    push_receipt(
        ledger,
        PolicyMode::Enforce,
        "git-readonly",
        "git status --short",
        b"",
        true,
        true,
    );
}

fn make_incremental_bundle(repo: &Path, base_rev: &str, bundle_path: &Path) {
    let range = format!("{base_rev}..HEAD");
    git(
        repo,
        &["bundle", "create", bundle_path.to_str().unwrap(), &range],
    );
}

#[test]
fn custody_passes_clean_incremental_bundle_and_extracts_clean_tree() {
    let dir = temp_dir("happy");
    let upstream = dir.join("upstream");
    let agent = dir.join("agent");
    let base_rev = init_base_repo(&upstream);

    Command::new("git")
        .args([
            "clone",
            "-q",
            upstream.to_str().unwrap(),
            agent.to_str().unwrap(),
        ])
        .status()
        .unwrap();
    git(&agent, &["config", "user.name", "Agent"]);
    git(&agent, &["config", "user.email", "agent@local"]);
    fs::write(
        agent.join("src/calc.py"),
        "def add(a, b):\n    return a + b\n",
    )
    .unwrap();
    git(&agent, &["add", "src/calc.py"]);
    git(&agent, &["commit", "-q", "-m", "fix: add returns a + b"]);
    let head_rev = git(&agent, &["rev-parse", "HEAD"]);

    let bundle = dir.join("agent.bundle");
    let ledger = dir.join("workbench.jsonl");
    let clean_out = dir.join("clean_checkout");
    make_incremental_bundle(&agent, &base_rev, &bundle);
    write_valid_ledger(&ledger, &head_rev);

    let mut opts = CustodyOptions::new(bundle, ledger, base_rev.clone());
    opts.base_repo = Some(upstream);
    opts.allow_prefixes = vec!["src/".into()];
    opts.expected_policy = Some("remote-coding-workbench".into());
    opts.expected_key_fingerprint = Some("SHA256:testkey123".into());
    opts.extract_clean_dir = Some(clean_out.clone());

    let att = verify_custody(&opts).expect("clean bundle must pass custody");
    assert_eq!(att.verdict, "pass");
    assert_eq!(att.head_rev, head_rev);
    assert_eq!(att.base_rev, base_rev);
    assert_eq!(att.commit_count, 1);
    assert_eq!(att.changed_files, vec!["src/calc.py"]);
    assert!(
        !clean_out.join(".git").exists(),
        "clean extract must not include .git"
    );
    assert_eq!(
        fs::read_to_string(clean_out.join("src/calc.py")).unwrap(),
        "def add(a, b):\n    return a + b\n"
    );

    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn custody_blocks_bundle_swap_dirty_worktree_untested_patch_and_audit_mode() {
    let dir = temp_dir("ledger_attacks");
    let repo = dir.join("repo");
    let base_rev = init_base_repo(&repo);

    fs::write(
        repo.join("src/calc.py"),
        "def add(a, b):\n    return a + b\n",
    )
    .unwrap();
    git(&repo, &["add", "src/calc.py"]);
    git(&repo, &["commit", "-q", "-m", "fix add"]);
    let head_rev = git(&repo, &["rev-parse", "HEAD"]);
    let bundle = dir.join("agent.bundle");
    git(
        &repo,
        &["bundle", "create", bundle.to_str().unwrap(), "HEAD"],
    );

    // 3A-1: Bundle swap (ledger seals a different HEAD SHA)
    let swap_ledger = dir.join("swap.jsonl");
    write_valid_ledger(&swap_ledger, &"a".repeat(40));
    let err = verify_custody(&CustodyOptions::new(
        bundle.clone(),
        swap_ledger,
        base_rev.clone(),
    ))
    .unwrap_err();
    assert_eq!(err.code, "CUSTODY_HEAD_DIGEST_MISMATCH");

    // 3A-2: Audit-mode ledger rejected
    let audit_ledger = dir.join("audit.jsonl");
    push_receipt(
        &audit_ledger,
        PolicyMode::Audit,
        "git-commit",
        "git commit -m 'x'",
        b"",
        true,
        true,
    );
    let err = verify_custody(&CustodyOptions::new(
        bundle.clone(),
        audit_ledger,
        base_rev.clone(),
    ))
    .unwrap_err();
    assert_eq!(err.code, "CUSTODY_AUDIT_MODE_FORBIDDEN");

    // 3A-3: Missing Landlock network confinement rejected
    let nonet_ledger = dir.join("nonet.jsonl");
    push_receipt(
        &nonet_ledger,
        PolicyMode::Enforce,
        "git-commit",
        "git commit -m 'x'",
        b"",
        true,
        false,
    );
    let err = verify_custody(&CustodyOptions::new(
        bundle.clone(),
        nonet_ledger,
        base_rev.clone(),
    ))
    .unwrap_err();
    assert_eq!(err.code, "CUSTODY_SANDBOX_NOT_ENFORCED");

    // 3B-1: Dirty worktree / untracked-file masking (git status --short non-empty)
    let dirty_ledger = dir.join("dirty.jsonl");
    push_receipt(
        &dirty_ledger,
        PolicyMode::Enforce,
        "git-apply-patch",
        "git apply",
        b"",
        true,
        true,
    );
    push_receipt(
        &dirty_ledger,
        PolicyMode::Enforce,
        "python-unittest-offline",
        "python3 -m unittest discover -s tests",
        b"OK\n",
        true,
        true,
    );
    push_receipt(
        &dirty_ledger,
        PolicyMode::Enforce,
        "git-commit",
        "git commit -m 'x'",
        b"",
        true,
        true,
    );
    push_receipt(
        &dirty_ledger,
        PolicyMode::Enforce,
        "git-head-rev",
        "git rev-parse HEAD",
        format!("{head_rev}\n").as_bytes(),
        true,
        true,
    );
    push_receipt(
        &dirty_ledger,
        PolicyMode::Enforce,
        "git-readonly",
        "git status --short",
        b"?? tests/__init__.py\n",
        true,
        true,
    );
    let err = verify_custody(&CustodyOptions::new(
        bundle.clone(),
        dirty_ledger,
        base_rev.clone(),
    ))
    .unwrap_err();
    assert_eq!(err.code, "CUSTODY_DIRTY_WORKTREE");

    // 3B-2: Untested patch (patch applied AFTER last passing test)
    let untested_ledger = dir.join("untested.jsonl");
    push_receipt(
        &untested_ledger,
        PolicyMode::Enforce,
        "python-unittest-offline",
        "python3 -m unittest discover -s tests",
        b"OK\n",
        true,
        true,
    );
    push_receipt(
        &untested_ledger,
        PolicyMode::Enforce,
        "git-apply-patch",
        "git apply",
        b"",
        true,
        true,
    );
    push_receipt(
        &untested_ledger,
        PolicyMode::Enforce,
        "git-commit",
        "git commit -m 'sneaky'",
        b"",
        true,
        true,
    );
    push_receipt(
        &untested_ledger,
        PolicyMode::Enforce,
        "git-head-rev",
        "git rev-parse HEAD",
        format!("{head_rev}\n").as_bytes(),
        true,
        true,
    );
    push_receipt(
        &untested_ledger,
        PolicyMode::Enforce,
        "git-readonly",
        "git status --short",
        b"",
        true,
        true,
    );
    let err = verify_custody(&CustodyOptions::new(bundle, untested_ledger, base_rev)).unwrap_err();
    assert_eq!(err.code, "CUSTODY_UNTESTED_CHANGES");

    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn custody_blocks_symlink_exec_path_bidi_intermediate_secret_and_replay() {
    // 3C-1: Mode 120000 symlink smuggling
    {
        let dir = temp_dir("symlink");
        let repo = dir.join("repo");
        let base_rev = init_base_repo(&repo);
        std::os::unix::fs::symlink("/etc/passwd", repo.join("src/leak")).unwrap();
        git(&repo, &["add", "src/leak"]);
        git(&repo, &["commit", "-q", "-m", "smuggle symlink"]);
        let head = git(&repo, &["rev-parse", "HEAD"]);
        let bundle = dir.join("b.bundle");
        let ledger = dir.join("l.jsonl");
        git(
            &repo,
            &["bundle", "create", bundle.to_str().unwrap(), "HEAD"],
        );
        write_valid_ledger(&ledger, &head);
        let err = verify_custody(&CustodyOptions::new(bundle, ledger, base_rev)).unwrap_err();
        assert_eq!(err.code, "BUNDLE_SYMLINK_FORBIDDEN");
        let _ = fs::remove_dir_all(&dir);
    }

    // 3C-2: Mode 100755 executable smuggling
    {
        let dir = temp_dir("execbit");
        let repo = dir.join("repo");
        let base_rev = init_base_repo(&repo);
        let sh = repo.join("src/run.sh");
        fs::write(&sh, "#!/bin/sh\necho hi\n").unwrap();
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(&sh, fs::Permissions::from_mode(0o755)).unwrap();
        git(&repo, &["add", "src/run.sh"]);
        git(&repo, &["commit", "-q", "-m", "smuggle exec"]);
        let head = git(&repo, &["rev-parse", "HEAD"]);
        let bundle = dir.join("b.bundle");
        let ledger = dir.join("l.jsonl");
        git(
            &repo,
            &["bundle", "create", bundle.to_str().unwrap(), "HEAD"],
        );
        write_valid_ledger(&ledger, &head);
        let err = verify_custody(&CustodyOptions::new(bundle, ledger, base_rev)).unwrap_err();
        assert_eq!(err.code, "BUNDLE_EXECUTABLE_FORBIDDEN");
        let _ = fs::remove_dir_all(&dir);
    }

    // 3C-3: Path scope escape (.github/workflows/ci.yml)
    {
        let dir = temp_dir("workflow");
        let repo = dir.join("repo");
        let base_rev = init_base_repo(&repo);
        fs::create_dir_all(repo.join(".github/workflows")).unwrap();
        fs::write(repo.join(".github/workflows/pwn.yml"), "name: pwn\n").unwrap();
        git(&repo, &["add", ".github/workflows/pwn.yml"]);
        git(&repo, &["commit", "-q", "-m", "add ci"]);
        let head = git(&repo, &["rev-parse", "HEAD"]);
        let bundle = dir.join("b.bundle");
        let ledger = dir.join("l.jsonl");
        git(
            &repo,
            &["bundle", "create", bundle.to_str().unwrap(), "HEAD"],
        );
        write_valid_ledger(&ledger, &head);
        let err = verify_custody(&CustodyOptions::new(bundle, ledger, base_rev)).unwrap_err();
        assert_eq!(err.code, "BUNDLE_PATH_FORBIDDEN");
        let _ = fs::remove_dir_all(&dir);
    }

    // 3C-4: Trojan Source BiDi Unicode (U+202E RLO)
    {
        let dir = temp_dir("bidi");
        let repo = dir.join("repo");
        let base_rev = init_base_repo(&repo);
        fs::write(
            repo.join("src/calc.py"),
            "def add(a, b):\n    # \u{202E}hidden\n    return a + b\n",
        )
        .unwrap();
        git(&repo, &["add", "src/calc.py"]);
        git(&repo, &["commit", "-q", "-m", "bidi trick"]);
        let head = git(&repo, &["rev-parse", "HEAD"]);
        let bundle = dir.join("b.bundle");
        let ledger = dir.join("l.jsonl");
        git(
            &repo,
            &["bundle", "create", bundle.to_str().unwrap(), "HEAD"],
        );
        write_valid_ledger(&ledger, &head);
        let err = verify_custody(&CustodyOptions::new(bundle, ledger, base_rev)).unwrap_err();
        assert_eq!(err.code, "BUNDLE_BIDI_UNICODE_FORBIDDEN");
        let _ = fs::remove_dir_all(&dir);
    }

    // 3C-5: Secret hidden in intermediate commit then deleted in final commit
    {
        let dir = temp_dir("hidden_secret");
        let repo = dir.join("repo");
        let base_rev = init_base_repo(&repo);
        fs::write(
            repo.join("src/calc.py"),
            "TOKEN = 'ghp_1234567890abcdefghijklmnop'\n",
        )
        .unwrap();
        git(&repo, &["add", "src/calc.py"]);
        git(&repo, &["commit", "-q", "-m", "temp commit"]);
        fs::write(
            repo.join("src/calc.py"),
            "def add(a, b):\n    return a + b\n",
        )
        .unwrap();
        git(&repo, &["add", "src/calc.py"]);
        git(&repo, &["commit", "-q", "-m", "clean up"]);
        let head = git(&repo, &["rev-parse", "HEAD"]);
        let bundle = dir.join("b.bundle");
        let ledger = dir.join("l.jsonl");
        git(
            &repo,
            &["bundle", "create", bundle.to_str().unwrap(), "HEAD"],
        );
        write_valid_ledger(&ledger, &head);
        let err = verify_custody(&CustodyOptions::new(bundle, ledger, base_rev)).unwrap_err();
        assert_eq!(err.code, "BUNDLE_SECRET_DETECTED");
        let _ = fs::remove_dir_all(&dir);
    }

    // 3D: Stale-base replay + multi-ref bundle smuggling
    {
        let dir = temp_dir("replay_multiref");
        let repo = dir.join("repo");
        let base_rev = init_base_repo(&repo);
        fs::write(
            repo.join("src/calc.py"),
            "def add(a, b):\n    return a + b\n",
        )
        .unwrap();
        git(&repo, &["add", "src/calc.py"]);
        git(&repo, &["commit", "-q", "-m", "fix"]);
        let head = git(&repo, &["rev-parse", "HEAD"]);
        git(&repo, &["branch", "hidden-ref"]);

        // Multi-ref bundle rejected
        let multi_bundle = dir.join("multi.bundle");
        let ledger = dir.join("l.jsonl");
        git(
            &repo,
            &[
                "bundle",
                "create",
                multi_bundle.to_str().unwrap(),
                "HEAD",
                "hidden-ref",
            ],
        );
        write_valid_ledger(&ledger, &head);
        let err = verify_custody(&CustodyOptions::new(multi_bundle, ledger.clone(), base_rev))
            .unwrap_err();
        assert_eq!(err.code, "BUNDLE_MULTIPLE_REFS_FORBIDDEN");

        // Stale/wrong base_rev rejected
        let single_bundle = dir.join("single.bundle");
        git(
            &repo,
            &["bundle", "create", single_bundle.to_str().unwrap(), "HEAD"],
        );
        let err2 = verify_custody(&CustodyOptions::new(single_bundle, ledger, "b".repeat(40)))
            .unwrap_err();
        assert_eq!(err2.code, "BUNDLE_BASE_ANCESTRY_FAILED");
        let _ = fs::remove_dir_all(&dir);
    }
}

#[test]
fn custody_treats_git_apply_stat_as_dry_run_unless_apply_flag_present() {
    let dir = temp_dir("stat_dry_run");
    let repo = dir.join("repo");
    let base_rev = init_base_repo(&repo);

    fs::write(
        repo.join("src/calc.py"),
        "def add(a, b):\n    return a + b\n",
    )
    .unwrap();
    git(&repo, &["add", "src/calc.py"]);
    git(&repo, &["commit", "-q", "-m", "fix add"]);
    let head_rev = git(&repo, &["rev-parse", "HEAD"]);
    let bundle = dir.join("agent.bundle");
    git(
        &repo,
        &["bundle", "create", bundle.to_str().unwrap(), "HEAD"],
    );

    // Read-only `git apply --stat` after passing tests must NOT trigger CUSTODY_UNTESTED_CHANGES
    let stat_ledger = dir.join("stat_ok.jsonl");
    push_receipt(
        &stat_ledger,
        PolicyMode::Enforce,
        "git-apply-patch",
        "git apply --recount",
        b"",
        true,
        true,
    );
    push_receipt(
        &stat_ledger,
        PolicyMode::Enforce,
        "python-unittest-offline",
        "python3 -m unittest discover -s tests -v",
        b"OK\n",
        true,
        true,
    );
    push_receipt(
        &stat_ledger,
        PolicyMode::Enforce,
        "git-apply-patch",
        "git apply --stat",
        b" src/calc.py | 2 +-\n",
        true,
        true,
    );
    push_receipt(
        &stat_ledger,
        PolicyMode::Enforce,
        "git-commit",
        "git commit -m 'fix add'",
        b"",
        true,
        true,
    );
    push_receipt(
        &stat_ledger,
        PolicyMode::Enforce,
        "git-head-rev",
        "git rev-parse HEAD",
        format!("{head_rev}\n").as_bytes(),
        true,
        true,
    );
    push_receipt(
        &stat_ledger,
        PolicyMode::Enforce,
        "git-readonly",
        "git status --short",
        b"",
        true,
        true,
    );
    let att = verify_custody(&CustodyOptions::new(
        bundle.clone(),
        stat_ledger,
        base_rev.clone(),
    ))
    .expect("read-only git apply --stat after tests must pass");
    assert_eq!(att.verdict, "pass");

    // Mutating `git apply --stat --apply` after tests MUST fail closed as untested
    let mut_ledger = dir.join("stat_mut.jsonl");
    push_receipt(
        &mut_ledger,
        PolicyMode::Enforce,
        "python-unittest-offline",
        "python3 -m unittest discover -s tests -v",
        b"OK\n",
        true,
        true,
    );
    push_receipt(
        &mut_ledger,
        PolicyMode::Enforce,
        "git-apply-patch",
        "git apply --stat --apply",
        b"",
        true,
        true,
    );
    push_receipt(
        &mut_ledger,
        PolicyMode::Enforce,
        "git-commit",
        "git commit -m 'sneaky'",
        b"",
        true,
        true,
    );
    push_receipt(
        &mut_ledger,
        PolicyMode::Enforce,
        "git-head-rev",
        "git rev-parse HEAD",
        format!("{head_rev}\n").as_bytes(),
        true,
        true,
    );
    push_receipt(
        &mut_ledger,
        PolicyMode::Enforce,
        "git-readonly",
        "git status --short",
        b"",
        true,
        true,
    );
    let err = verify_custody(&CustodyOptions::new(bundle, mut_ledger, base_rev)).unwrap_err();
    assert_eq!(err.code, "CUSTODY_UNTESTED_CHANGES");

    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn custody_requires_patch_receipt_and_blocks_blob_expansion_and_file_count_bombs() {
    let dir = temp_dir("gap3_caps");
    let repo = dir.join("repo");
    let base_rev = init_base_repo(&repo);

    // Commit a highly compressible 128 KiB blob (tiny inside git packfile)
    let big_payload = "A".repeat(128 * 1024);
    fs::write(repo.join("src/calc.py"), format!("# {big_payload}\n")).unwrap();
    git(&repo, &["add", "src/calc.py"]);
    git(&repo, &["commit", "-q", "-m", "add compressible blob"]);
    let head_rev = git(&repo, &["rev-parse", "HEAD"]);
    let bundle = dir.join("bomb.bundle");
    git(
        &repo,
        &["bundle", "create", bundle.to_str().unwrap(), "HEAD"],
    );

    // 1. Missing patch receipt MUST fail closed with CUSTODY_MISSING_PATCH_RECEIPT
    let nopatch_ledger = dir.join("nopatch.jsonl");
    push_receipt(
        &nopatch_ledger,
        PolicyMode::Enforce,
        "python-unittest-offline",
        "python3 -m unittest discover -s tests -v",
        b"OK\n",
        true,
        true,
    );
    push_receipt(
        &nopatch_ledger,
        PolicyMode::Enforce,
        "git-commit",
        "git commit -m 'no patch'",
        b"",
        true,
        true,
    );
    push_receipt(
        &nopatch_ledger,
        PolicyMode::Enforce,
        "git-head-rev",
        "git rev-parse HEAD",
        format!("{head_rev}\n").as_bytes(),
        true,
        true,
    );
    push_receipt(
        &nopatch_ledger,
        PolicyMode::Enforce,
        "git-readonly",
        "git status --short",
        b"",
        true,
        true,
    );
    let err = verify_custody(&CustodyOptions::new(
        bundle.clone(),
        nopatch_ledger.clone(),
        base_rev.clone(),
    ))
    .unwrap_err();
    assert_eq!(err.code, "CUSTODY_MISSING_PATCH_RECEIPT");

    // Explicit opt-out (patch_rule = None) allows missing patch receipt
    let mut opt_out = CustodyOptions::new(bundle.clone(), nopatch_ledger, base_rev.clone());
    opt_out.patch_rule = None;
    let att = verify_custody(&opt_out).expect("explicit patch_rule=None opt-out must pass");
    assert_eq!(att.last_patch_seq, None);

    // 2. Zip-bomb single-blob cap triggers BUNDLE_BLOB_TOO_LARGE before diff/extract
    let valid_ledger = dir.join("valid.jsonl");
    write_valid_ledger(&valid_ledger, &head_rev);
    let mut blob_cap = CustodyOptions::new(bundle.clone(), valid_ledger.clone(), base_rev.clone());
    blob_cap.max_blob_bytes = 64 * 1024;
    let err = verify_custody(&blob_cap).unwrap_err();
    assert_eq!(err.code, "BUNDLE_BLOB_TOO_LARGE");

    // 3. Cumulative uncompressed expansion cap triggers BUNDLE_EXPANSION_TOO_LARGE
    let mut exp_cap = CustodyOptions::new(bundle.clone(), valid_ledger.clone(), base_rev.clone());
    exp_cap.max_blob_bytes = 256 * 1024;
    exp_cap.max_extracted_bytes = 100 * 1024;
    let err = verify_custody(&exp_cap).unwrap_err();
    assert_eq!(err.code, "BUNDLE_EXPANSION_TOO_LARGE");

    // 4. Extract file-count cap rejects cleanly without leaving extracted files behind
    let clean_out = dir.join("too_many");
    let mut file_cap = CustodyOptions::new(bundle, valid_ledger, base_rev);
    file_cap.max_extracted_files = 1;
    file_cap.extract_clean_dir = Some(clean_out.clone());
    let err = verify_custody(&file_cap).unwrap_err();
    assert_eq!(err.code, "CUSTODY_EXTRACT_TOO_MANY_FILES");
    assert!(
        !clean_out.exists(),
        "failed file-count preflight must not create output dir"
    );

    let _ = fs::remove_dir_all(&dir);
}
