# vps-gate

**Host-side OpenSSH `ForceCommand` capability gatekeeper for remote AI agents.**

Single static Rust binary (`x86_64` & `aarch64` `musl`), zero runtime daemon, zero `/bin/sh -c`. Drop it on a Linux VPS, bind an agent's SSH key with `restrict,command="..."`, and enforce a strict POSIX-subset lexer, typed TOML allowlists, Linux **Landlock LSM** filesystem confinement, `RLIMIT` + process-group budgets, and a fail-closed SHA-256 hash-chained receipt ledger.

## Two-Layer Architecture

~~~text
AI Agent (Claude Code / OpenClaw / Codex)
   │  ssh agent@vps "tail -n 20 /var/log/app/app.log"
   ▼
OpenSSH sshd  (restrict,command="vps-gate --profile ...", ExposeAuthInfo yes)
   │
   ├─► [Layer 1: vps-gate — SSH & Process Boundary (Open Source, Apache-2.0)]
   │     1. Strict POSIX-subset lexer (zero /bin/sh, zero metacharacters/BiDi/splicing)
   │     2. Typed TOML policy + symlink-safe canonical path_under
   │     3. Fail-closed flock ledger preflight (refuses execution if tail tampered)
   │     4. Direct execve + env_clear + PR_SET_NO_NEW_PRIVS + Linux Landlock LSM
   │     5. Process-group (-pgid) SIGKILL + RLIMIT_CPU/AS/FSIZE + atomic output cap
   │     6. Hash-chained JSONL receipts (vps-gate.receipt.v1 + SSH key fingerprint)
   │
   └─► [Layer 2: Stateful Runtime Boundary — see `vps-gate report`]
         When rules allowlist psql / docker / python3 / curl across multi-session agents:
         kernel eBPF confinement, pre-commit DB wire custody, credential-zero brokering,
         and conserved cross-session budgets → https://supranon.com/pilot
~~~

## Reproducible Escape Benchmark (25 Attacks)

Hand-rolled bash `ForceCommand` wrappers routinely fail under command chaining, newline injection, quote splicing, glob/env expansion, option injection, and symlink escapes. Run the reproducible benchmark against the compiled binary:

~~~bash
./bench/escape_demo.sh
~~~

Every run executes 25 concrete escape payloads side-by-side against a standard bash `case`/`eval` `ForceCommand` wrapper and `vps-gate`, then cryptographically verifies the resulting 25-entry deny ledger.

## 5-Minute Adoption On-Ramp (Shadow Audit → Least-Privilege Enforce)

Don't guess TOML rules blind. Start in `audit` mode, capture real agent traffic, synthesize a strict policy, inspect boundary coverage, and flip to `enforce`:

~~~bash
# 1. Build (or download a SLSA-attested static release binary)
rustup target add x86_64-unknown-linux-musl
cargo build --locked --release --target x86_64-unknown-linux-musl
sudo install -m 0755 target/x86_64-unknown-linux-musl/release/vps-gate /usr/local/bin/vps-gate

# 2. Start from a ready-made starter profile:
#    - profiles/readonly-triage.toml     (zero-mutation SRE / Claude Code triage)
#    - profiles/openclaw-vps-ops.toml    (self-hosted OpenClaw / Ubuntu VPS ops)
#    - profiles/ops-agent.example.toml   (general systemd + journalctl + log tail)
sudo mkdir -p /etc/vps-gate /var/log/vps-gate
sudo cp profiles/readonly-triage.toml /etc/vps-gate/agent.toml

# 3. Optional: onboard an existing agent in shadow audit mode
#    (blocks shells & metacharacters immediately; logs policy misses as `would_deny`)
vps-gate authorized-keys \
  --profile /etc/vps-gate/agent.toml \
  --pubkey ./agent_ed25519.pub \
  --mode audit

# 4. Synthesize a least-privilege TOML policy from verified audit receipts
vps-gate suggest /var/log/vps-gate/triage.jsonl --name prod-agent > /etc/vps-gate/agent.toml

# 5. Lint host permissions and inspect Layer 1 vs. Layer 2 boundary coverage
vps-gate lint --profile /etc/vps-gate/agent.toml
vps-gate report --profile /etc/vps-gate/agent.toml --ledger /var/log/vps-gate/triage.jsonl

# 6. Lock down authorized_keys in enforce mode (remove --mode audit)
vps-gate authorized-keys --profile /etc/vps-gate/agent.toml --pubkey ./agent_ed25519.pub
~~~

Add `ExposeAuthInfo yes` to `/etc/ssh/sshd_config` and reload `sshd` so every receipt binds the exact OpenSSH `SHA256:` public key fingerprint.

## Dry-Run, Verification & CLI Reference

~~~bash
# Dry-run commands before deploying
vps-gate check --profile profiles/readonly-triage.toml --cmd "uname -s" --json
vps-gate check --profile profiles/readonly-triage.toml --cmd "uname -s; id"

# Verify full SHA-256 hash chain from genesis
vps-gate verify-ledger /var/log/vps-gate/triage.jsonl
~~~

| Command | Purpose |
| --- | --- |
| `vps-gate --profile <P> [--ledger <L>] [--mode enforce\|audit]` | OpenSSH `ForceCommand` execution mode |
| `vps-gate check --profile <P> --cmd <C> [--json]` | Dry-run lexer + policy + Landlock plan |
| `vps-gate lint --profile <P> [--no-host-check]` | Audit rules, host binary perms, and stateful boundaries |
| `vps-gate report --profile <P> [--ledger <L>] [--json]` | Two-layer Boundary Coverage Report |
| `vps-gate suggest <LEDGER.jsonl> [--name <N>]` | Synthesize least-privilege TOML from verified receipts |
| `vps-gate verify-ledger <LEDGER.jsonl>` | Verify full SHA-256 receipt chain (`vps-gate.receipt.v1`) |
| `vps-gate authorized-keys --profile <P> --pubkey <K>` | Emit a validated `restrict,command="..."` entry |

| Exit Code | Meaning |
| --- | --- |
| `0` | Allowed command exited `0` / check or verification passed |
| `2` | CLI usage error |
| `74` | Fail-closed ledger IO error or corrupted tail detected before execution |
| `124` | Child process group killed (`SIGKILL`) on wall-clock timeout |
| `125` | Child process group killed (`SIGKILL`) on output byte cap overflow |
| `126` | Command denied (interactive login, lexer, policy, audit shell block, or invalid policy) |
| `127` | Direct `execve` spawn failure |

## Kernel Confinement & Landlock LSM

Every rule inherits `policy.landlock` (`best_effort` | `enforce` | `off`, default `best_effort`) and can narrow filesystem access with `landlock_read_paths` and `landlock_write_paths`. Any file validated by `path_under` is automatically added as read-only to the child's Landlock ruleset, and `landlock_restrict_self` executes inside `pre_exec` right after `PR_SET_NO_NEW_PRIVS`—closing TOCTOU windows at the Linux kernel boundary without requiring root privileges.

## Verifying Official Releases (SLSA Provenance)

Release builds publish static `x86_64-unknown-linux-musl` and `aarch64-unknown-linux-musl` binaries alongside `SHA256SUMS.txt` and Sigstore-backed GitHub Artifact Attestations:

~~~bash
sha256sum -c SHA256SUMS.txt --ignore-missing
gh attestation verify vps-gate-v0.1.0-x86_64-unknown-linux-musl --repo SupranonTech/vps-gate
~~~

## Tests & Security Documentation

~~~bash
cargo test --locked
cargo test --locked --target x86_64-unknown-linux-musl
./scripts/sshd_e2e.sh
./bench/escape_demo.sh
~~~

- **[THREAT_MODEL.md](THREAT_MODEL.md)** — Trust boundaries, Layer 1 mitigations, and explicit non-goals.
- **[SECURITY.md](SECURITY.md)** — Responsible disclosure (`security@supranon.com`) and operator hardening checklist.

## Moving Beyond SSH `ForceCommand` (Pilot Program)

`vps-gate` gives you hard host-side containment for bounded VPS ops commands today, and emits forward-compatible `vps-gate.receipt.v1` hash-chained evidence streams. When your agents need to touch PostgreSQL, Docker/Kubernetes, Python runtimes, or external APIs with standing credentials, run `vps-gate report` to inspect your Layer 2 gaps and request a scoped architecture review or pilot at **[supranon.com/pilot](https://supranon.com/pilot?utm_source=vps-gate&utm_medium=readme&utm_campaign=pilot)**.

## License

Licensed under the [Apache License, Version 2.0](LICENSE).
