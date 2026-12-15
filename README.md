# vps-gate

**Host-side OpenSSH `ForceCommand` capability gatekeeper for remote AI agents.**

Single static Rust binary (`x86_64-unknown-linux-musl`), zero runtime daemon, zero `/bin/sh -c`. Drop it on a Linux VPS, bind an agent's SSH public key with `restrict,command="..."` in `authorized_keys`, and enforce typed command allowlists, symlink-safe path jails, kernel resource budgets, and a tamper-evident SHA-256 hash-chained execution ledger on the server itself.

## Why Host-Side `ForceCommand`?

Client-side MCP approval wrappers run on the caller's machine—they are accident guards, not security boundaries. If an agent gets prompt-injected or invokes `ssh` directly, a client wrapper disappears. On the server side, hand-rolled bash `ForceCommand` scripts routinely break under quote splicing, newline injection, option injection, or symlink escapes and leave no audit trail.

`vps-gate` puts the boundary inside OpenSSH on the target VPS:

- **No shell, ever:** Parses `SSH_ORIGINAL_COMMAND` with a strict POSIX-subset lexer and invokes pinned absolute binaries via direct `execve`. Rejects shell metacharacters, control bytes (`\0`, `\n`, `\r`), Unicode BiDi/zero-width spoofing, quote splicing, `ENV=VAL` prefixes, and interactive sessions.
- **Typed capability policies (TOML):** Strict `deny_unknown_fields` schema with typed matchers (`literal`, `enum`, `int_range`, `ident`, `time_spec`, `path_under`). Rejects option injection (`-` in positional slots), duplicate flags, combined short flags, and `--` smuggling.
- **Symlink- and traversal-proof `path_under`:** Rejects `..` lexically, inspects every component via `symlink_metadata` when `allow_symlinks = false`, canonicalizes against allowed roots, and passes the canonical path to `execve`.
- **Hard process confinement:** Scrubs inherited environment variables (`env_clear()`), sets `PR_SET_NO_NEW_PRIVS`, isolates the child in its own process group (`setpgid(0, 0)`), enforces `RLIMIT_CPU` / `RLIMIT_AS` / `RLIMIT_FSIZE`, streams stdout/stderr through an atomic byte cap into SHA-256 hashers, and `SIGKILL`s the entire `-pgid` on timeout or output overflow.
- **Fail-closed hash-chained ledger:** Acquires an exclusive `flock`, verifies tail hash integrity *before* running any allowed command, and appends SHA-256 hash-chained JSONL receipts with timestamp, client IP, OpenSSH `SHA256:` key fingerprint (via `ExposeAuthInfo yes`), command, verdict, matched rule, exit code, duration, and stdout/stderr digests.

## Quickstart (Ubuntu / Debian VPS)

~~~bash
# 1. Build static binary
rustup target add x86_64-unknown-linux-musl
cargo build --release --target x86_64-unknown-linux-musl
sudo install -m 0755 target/x86_64-unknown-linux-musl/release/vps-gate /usr/local/bin/vps-gate

# 2. Install and lint a policy
sudo mkdir -p /etc/vps-gate /var/log/vps-gate
sudo cp profiles/ops-agent.example.toml /etc/vps-gate/ops-agent.toml
vps-gate lint --profile /etc/vps-gate/ops-agent.toml

# 3. Dry-run commands before locking down SSH
vps-gate check --profile /etc/vps-gate/ops-agent.toml --cmd "systemctl --no-pager status nginx"
vps-gate check --profile /etc/vps-gate/ops-agent.toml --cmd "systemctl status nginx; id"

# 4. Generate a hardened authorized_keys line (enforces OpenSSH `restrict`)
vps-gate authorized-keys --profile /etc/vps-gate/ops-agent.toml --pubkey ./agent_ed25519.pub
~~~

Append the emitted `restrict,command="..."` line to the target user's `~/.ssh/authorized_keys` (prefer a dedicated non-root user). Add `ExposeAuthInfo yes` to `/etc/ssh/sshd_config` and reload `sshd` to record exact SSH key fingerprints in receipts.

~~~bash
# 5. Verify the full receipt chain
vps-gate verify-ledger /var/log/vps-gate/receipts.jsonl
~~~

## Policy Example (`profiles/ops-agent.example.toml`)

~~~toml
[policy]
version = 1
name = "ops-agent-readonly-plus-restart"
ledger_path = "/var/log/vps-gate/receipts.jsonl"
no_new_privs = true

[defaults]
timeout_secs = 15
cpu_secs = 10
memory_mb = 256
max_output_bytes = 262144
fsize_mb = 16

[[rule]]
id = "systemctl-service-ops"
binary = "/usr/bin/systemctl"
allowed_flags = ["--no-pager"]
args = [
  { kind = "enum", values = ["status", "restart", "is-active"] },
  { kind = "enum", values = ["nginx", "caddy", "app.service"] },
]

[[rule]]
id = "app-log-tail"
binary = "/usr/bin/tail"
allowed_flags = ["-n"]
flag_values = { "-n" = { kind = "int_range", min = 1, max = 500 } }
args = [
  { kind = "path_under", roots = ["/var/log/app"], allow_symlinks = false, extensions = ["log"] },
]
~~~

## CLI & Exit Codes

| Command | Purpose |
| --- | --- |
| `vps-gate --profile <P> [--ledger <L>]` | OpenSSH `ForceCommand` execution mode |
| `vps-gate check --profile <P> --cmd <C> [--json]` | Dry-run lexer + policy evaluation |
| `vps-gate lint --profile <P> [--no-host-check]` | Audit policy rules, host binary perms, and stateful boundaries |
| `vps-gate verify-ledger <LEDGER.jsonl>` | Verify full SHA-256 receipt chain from genesis |
| `vps-gate authorized-keys --profile <P> --pubkey <K>` | Emit a validated `restrict,command="..."` entry |

| Exit Code | Meaning |
| --- | --- |
| `0` | Allowed command exited `0` / check or verification passed |
| `2` | CLI usage error |
| `74` | Fail-closed ledger IO error or corrupted tail detected before execution |
| `124` | Child process group killed (`SIGKILL`) on wall-clock timeout |
| `125` | Child process group killed (`SIGKILL`) on output byte cap overflow |
| `126` | Command denied (interactive login, lexer, policy, or invalid policy file) |
| `127` | Direct `execve` spawn failure |

## Tests & Live `sshd` Verification

~~~bash
cargo test --locked
cargo test --locked --target x86_64-unknown-linux-musl
cargo build --locked --release --target x86_64-unknown-linux-musl
./scripts/sshd_e2e.sh
~~~

## Architectural Boundary

`vps-gate` is an `argv` and process-envelope gatekeeper for bounded operational commands (`systemctl`, `journalctl`, `tail`, `df`, `uname`, etc.). It is **not** a substitute for kernel- or protocol-level execution custody when an agent invokes stateful tools.

If you allowlist `psql`, `python3`, `docker`, `kubectl`, or `curl` (which `vps-gate lint` flags as `[BOUNDARY]`), `ForceCommand` gating verifies **which binary launched**, not:

- What SQL rows a `psql` session deletes or mutates before `COMMIT`
- What child processes, files, or outbound destinations an interpreter touches after `execve`
- Whether concurrent SSH sessions violate an aggregate action/spend budget
- Standing credentials exposed inside the host environment

For kernel eBPF confinement, pre-commit database wire custody, credential-zero brokers, and conserved multi-session execution budgets, see **[Supranon](https://supranon.com/?utm_source=vps-gate&utm_medium=readme&utm_campaign=boundary)**.

## License

Licensed under the [Apache License, Version 2.0](LICENSE).
