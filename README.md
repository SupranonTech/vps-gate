# vps-gate

**Host-side OpenSSH `ForceCommand` capability gatekeeper & zero-Docker Landlock sandbox for remote AI agents.**

Single static Rust binary (~1 MB, `x86_64` & `aarch64` `musl`), zero runtime daemon, zero `/bin/sh -c`. Drop it on a Linux VPS, bind an agent's SSH key with `restrict,command="..."`, and enforce:

- **Ops & Incident Triage:** Lock SRE/ops agents (`Claude Code`, `Codex`, `OpenClaw`) to pinned binaries (`systemctl`, `journalctl`, `tail`, `df`, `free`) with strict POSIX-subset lexing, symlink-safe `path_under`, and kernel Landlock confinement.
- **Air-Gapped Remote Coding Workbench:** Turn a cheap, disposable Linux VPS—physically removed from production and your laptop—into a kernel-jailed coding box. Agents discover their capabilities, stream patches over bounded `stdin` into `git apply` (blocking `git -c` RCE flags), and run offline tests under **Landlock FS** (with `.git` read-only during tests so `.git/hooks` cannot be tampered with) + **Landlock ABI v4 TCP `deny_all`** (blocking reverse shells and TCP exfiltration without Docker or root).
- **CNSA 2.0 Ready Receipts & PQC Posture:** Zero classical asymmetric crypto in `vps-gate` (delegated to OpenSSH 10.0+/10.6+ hybrid PQ KEX & `ssh-mldsa44-ed25519` keys) plus fail-closed `flock`-serialized hash-chained JSONL receipts (`sha256`, `sha384`, or `sha512`).

## Two-Layer Architecture

~~~text
AI Agent (Claude Code / OpenClaw / Codex)
   │  ssh agent@vps "git apply" < fix.patch
   │  ssh agent@vps "python3 -m unittest discover -s tests -v"
   ▼
OpenSSH sshd  (restrict,command="vps-gate --profile ...", ExposeAuthInfo yes)
   │
   ├─► [Layer 1: vps-gate — Single-Host SSH & Kernel Boundary (Free, Apache-2.0)]
   │     1. Strict POSIX-subset lexer (zero /bin/sh, zero metacharacters/BiDi/splicing)
   │     2. Typed TOML policy + workspace cwd + symlink-safe canonical path_under
   │     3. Pre-spawn bounded stdin (with digest) + fail-closed flock ledger preflight
   │     4. Direct execve + env_clear + PR_SET_NO_NEW_PRIVS + Landlock FS & ABI v4 TCP
   │     5. Process-group (-pgid) SIGKILL + RLIMIT_CPU/AS/FSIZE + atomic output cap
   │     6. Hash-chained JSONL receipts (vps-gate.receipt.v1, SHA-256 / SHA-384 / SHA-512)
   │
   └─► [Layer 2: Stateful, Multi-Host & Protocol Boundary — see `vps-gate report`]
         When workflows cross the air gap (L7/DNS egress, credential-zero token brokering,
         pre-commit DB wire custody, kernel eBPF LSM, conserved multi-session budgets):
         → https://supranon.com/pilot
~~~

## Reproducible Escape Benchmark & Non-Root Dogfooding

Run both verification harnesses directly against the static binary:

~~~bash
# 25 concrete shell/path/option escape attacks: Bash ForceCommand wrapper vs. vps-gate
./bench/escape_demo.sh

# Real non-root Linux user test: ops triage (uname/uptime/df/free/journalctl/systemctl)
# + air-gapped remote coding workbench (git apply over stdin + offline tests proving
# kernel EACCES on secret reads, .git/hooks tampering, and outbound TCP)
sudo ./scripts/dogfood_nonroot.sh

# Live non-root OpenSSH sshd vetting: full git apply/test/add/commit workflow over SSH,
# 15-way parallel SSH flock concurrency, and kill -9 client crash zero-orphan reaping
sudo ./scripts/vet_live_nonroot_sshd.sh
~~~

## Production Quickstart (Non-Root User Setup)

OpenSSH executes `ForceCommand` as the target login user, **not** `root`. Set up a dedicated non-root `agent` account with root-owned binary/policy and agent-owned ledger directory:

~~~bash
# 1. Build (or download a SLSA-attested static release binary)
rustup target add x86_64-unknown-linux-musl
cargo build --locked --release --target x86_64-unknown-linux-musl
sudo install -m 0755 -o root -g root target/x86_64-unknown-linux-musl/release/vps-gate /usr/local/bin/vps-gate

# 2. Create dedicated non-root agent user + directories
# Note: OpenSSH runs `authorized_keys command="..."` via the login shell, so use /bin/sh
# with password login locked (`*`) and root-owned `~/.ssh/authorized_keys` (StrictModes yes).
sudo useradd -m -s /bin/sh agent
sudo usermod -p '*' agent
# Optional (only if agent runs journalctl): grant read-only journal group
sudo usermod -aG systemd-journal agent

sudo install -d -m 0755 -o root -g root /etc/vps-gate
sudo install -d -m 0750 -o agent -g agent /var/log/vps-gate
sudo install -d -m 0750 -o root -g agent /home/agent/.ssh

# 3. Pick a starter profile:
#    - profiles/readonly-triage.toml     (zero-mutation SRE triage, Landlock FS + TCP deny_all)
#    - profiles/coding-workbench.toml    (air-gapped git + offline test runner workbench)
#    - profiles/openclaw-vps-ops.toml    (self-hosted OpenClaw / Ubuntu VPS service ops)
#    - profiles/ops-agent.example.toml   (general systemd + journalctl + log tail)
sudo install -m 0644 -o root -g root profiles/readonly-triage.toml /etc/vps-gate/agent.toml

# 4. Lint host permissions and inspect PQC + Layer 1/Layer 2 coverage
vps-gate lint --profile /etc/vps-gate/agent.toml
vps-gate report --profile /etc/vps-gate/agent.toml

# 5. Bind the agent's SSH public key (supports ssh-ed25519 and OpenSSH 10.6 ssh-mldsa44-ed25519)
vps-gate authorized-keys \
  --profile /etc/vps-gate/agent.toml \
  --pubkey ./agent_key.pub | sudo tee -a /home/agent/.ssh/authorized_keys
sudo chown root:agent /home/agent/.ssh/authorized_keys
sudo chmod 0640 /home/agent/.ssh/authorized_keys
~~~

Add `ExposeAuthInfo yes` to `/etc/ssh/sshd_config` and reload `sshd` so every receipt binds the exact OpenSSH `SHA256:` public key fingerprint. If your agent issues more than 10 concurrent SSH commands, either enable SSH `ControlMaster` multiplexing on the client or raise `MaxStartups` (e.g., `MaxStartups 64:30:128`) in `sshd_config`. When rotating ledgers, rename the closed file rather than using `logrotate copytruncate` (which can break tail hash verification).

**Non-root `systemctl restart` (Polkit):** For profiles that allow restarting specific systemd units as a non-root user, grant unit-scoped permission in `/etc/polkit-1/rules.d/90-vps-gate-agent.rules` (defense in depth alongside `vps-gate` policy + Landlock):

~~~javascript
polkit.addRule(function(action, subject) {
    if (action.id == "org.freedesktop.systemd1.manage-units" &&
        action.lookup("unit") == "app.service" &&
        subject.user == "agent") {
        return polkit.Result.YES;
    }
});
~~~

### Shadow Audit → Least-Privilege Policy Synthesis

To onboard an existing workflow without guessing rules:

~~~bash
# 1. Run temporarily with `--mode audit` (still blocks shells & shell metacharacters)
vps-gate authorized-keys --profile /etc/vps-gate/agent.toml --pubkey ./agent_key.pub --mode audit

# 2. Synthesize a strict least-privilege TOML policy from verified audit receipts
vps-gate suggest /var/log/vps-gate/triage.jsonl --name prod-agent > /tmp/suggested.toml
vps-gate lint --profile /tmp/suggested.toml
~~~

## CLI & Exit Code Reference

| Command | Purpose |
| --- | --- |
| `vps-gate --profile <P> [--ledger <L>] [--mode enforce\|audit]` | OpenSSH `ForceCommand` execution mode |
| `vps-gate check --profile <P> --cmd <C> [--json]` | Dry-run lexer + policy + Landlock plan |
| `vps-gate capabilities --profile <P> [--json]` | Machine-readable summary of allowed rules |
| `vps-gate lint --profile <P> [--no-host-check]` | Audit rules, host binary perms, and stateful boundaries |
| `vps-gate report --profile <P> [--ledger <L>] [--json]` | Two-layer Boundary Coverage + PQC Posture Report |
| `vps-gate suggest <LEDGER.jsonl> [--name <N>]` | Synthesize least-privilege TOML from verified receipts |
| `vps-gate verify-ledger <LEDGER.jsonl>` | Verify full receipt chain (`sha256` / `sha384` / `sha512`) |
| `vps-gate verify-custody --bundle <B> --ledger <L> --base-rev <SHA>` | Hook-free bundle + ledger cryptographic custody gate with optional clean tree extract |
| `vps-gate authorized-keys --profile <P> --pubkey <K>` | Emit a validated `restrict,command="..."` entry |

When `allow_capability_introspection = true` is set in `[policy]`, remote agents can run `ssh agent@vps vps-gate-capabilities` once at session start to inspect their exact allowed rules instead of guessing shell pipelines.

| Exit Code | Meaning |
| --- | --- |
| `0` | Allowed command exited `0` / check or verification passed |
| `1` | Verification, lint, or custody gate failed (`verify-ledger`, `verify-custody`, `lint`) |
| `2` | CLI usage error |
| `74` | Fail-closed ledger IO error or corrupted tail detected before execution |
| `124` | Child process group killed (`SIGKILL`) on wall-clock timeout |
| `125` | Child killed on output cap overflow, or `stdin` exceeded `max_stdin_bytes` pre-spawn |
| `126` | Command denied (interactive login, lexer, policy, audit shell block, or invalid policy) |
| `127` | Direct `execve` spawn failure |

## Air-Gapped Coding Workbench & Pull-Only Custody Gate

For autonomous coding agents (`Claude Code`, `Codex`, `OpenClaw`), pair `profiles/coding-workbench.toml` with split Unix users (`agent-brain` -> loopback `sshd` `ForceCommand` -> `agent-exec`), UID-scoped `nftables` egress lockdown, and the pull-only custodian verifier:

~~~bash
# 1. Audit host state & preview nftables/sysctl/sshd hardening (--apply to install; add --enable-hidepid for /proc hidepid=2)
sudo ./scripts/harden_workbench_host.sh --dry-run

# 2. Run the full end-to-end qualification harness (split users, nftables, sshd, ForceCommand, verify-custody, negative probes)
sudo ./scripts/qualify_workbench_e2e.sh

# 3. Pull an incremental git bundle + ledger from the disposable VPS (dropping from root to agent-exec for git bundle),
#    verify cryptographic binding & DLP/BiDi, extract a .git-free tree, replace tests/ from upstream, and re-run tests
./scripts/pull_and_verify_custody.sh \
  --remote-host <VPS_IP> --remote-user root --remote-exec-user agent-exec \
  --remote-identity ~/.ssh/custodian_ed25519 --remote-known-hosts ~/.ssh/vps_known_hosts \
  --remote-repo /srv/workspaces/app --remote-ledger /var/log/vps-gate/workbench.jsonl \
  --base-rev <UPSTREAM_BASE_SHA> --base-repo /path/to/trusted-repo \
  --allow-prefix src/ --expected-policy remote-coding-workbench \
  --expected-key-fingerprint SHA256:<AGENT_KEY_FP> \
  --replace-tests-from-base --verify-in-docker python:3.12-slim \
  --verify-cmd "python3 -m unittest discover -s tests -v"
~~~

> **Custodian execution note:** `vps-gate verify-custody` is static and hook-free, whereas `--verify-cmd` executes extracted `src/` code. Run `--verify-cmd` only inside an ephemeral container or isolated CI runner—never bare on a credentialed workstation.

## Verifying Official Releases (SLSA Provenance)

Release builds publish static `x86_64-unknown-linux-musl` and `aarch64-unknown-linux-musl` binaries alongside `SHA256SUMS.txt` and Sigstore-backed GitHub Artifact Attestations:

~~~bash
sha256sum -c SHA256SUMS.txt --ignore-missing
gh attestation verify vps-gate-v0.1.0-x86_64-unknown-linux-musl --repo SupranonTech/vps-gate
~~~

## Security & Architecture Docs

- **[THREAT_MODEL.md](THREAT_MODEL.md)** — Trust boundaries, Layer 1 mitigations, Landlock ABI v4 scope, and explicit non-goals.
- **[SECURITY.md](SECURITY.md)** — Post-quantum posture (OpenSSH 10.6+ / CNSA 2.0 SHA-384), responsible disclosure (`security@supranon.com`), and operator hardening checklist.

## Moving Beyond Single-Host Isolation (Pilot Program)

`vps-gate` is 100% free and open source under Apache-2.0. When your agents need to move past single-box air-gapped execution into production databases, live L7/DNS-filtered package registries, credential-zero token injection, or conserved multi-session execution budgets, run `vps-gate report` to map your Layer 2 gaps and request a scoped architecture review at **[supranon.com/pilot](https://supranon.com/pilot?utm_source=vps-gate&utm_medium=readme&utm_campaign=pilot)**.

## License

Licensed under the [Apache License, Version 2.0](LICENSE).
