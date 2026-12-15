# Threat Model

`vps-gate` is a host-side OpenSSH `ForceCommand` capability gatekeeper designed for remote Linux servers accessed by automated or AI-driven clients (Claude Code, Codex, OpenClaw, SRE agents).

## 1. Security Assumptions & Trust Boundaries

- **Untrusted:** The remote SSH client, any prompt-injected or hallucinating AI agent holding the restricted SSH private key, and all strings arriving in `SSH_ORIGINAL_COMMAND` or client-forwarded environment variables.
- **Trusted:** The target Linux host kernel (including OpenSSH `sshd`, Linux Landlock LSM, `RLIMIT_*`, and `PR_SET_NO_NEW_PRIVS`), the root-owned `vps-gate` binary, root-owned policy files (`/etc/vps-gate/*.toml`), and `~/.ssh/authorized_keys` permissions.
- **Identity Assumption:** The agent uses a dedicated SSH key bound with `restrict,command="..."` on a dedicated least-privilege Unix account (not `root`) that cannot modify `vps-gate`, its policy TOML, its `authorized_keys`, or its receipt ledger.

## 2. Threat Classes & Layer 1 Mitigations (`vps-gate`)

| Threat | Mitigation |
| --- | --- |
| **Interactive shell / PTY / port-forwarding hijack** | `authorized-keys` emits OpenSSH `restrict` (disabling port/agent/X11 forwarding and PTYs); `vps-gate` denies absent/empty `SSH_ORIGINAL_COMMAND` with exit `126`. |
| **Shell injection (`;`, `&&`, `\|`, `$(...)`, backticks, newlines, Unicode BiDi)** | Zero `/bin/sh -c` invocation. Strict POSIX-subset lexer rejects all shell metacharacters, ASCII control bytes, non-ASCII whitespace/BiDi/zero-width scalars, double-quote expansions, and mid-token quote splicing. |
| **Option injection & argument smuggling (`--`, `-n10`, duplicate flags, `-file`)** | Strict `deny_unknown_fields` TOML policy validates every flag and positional slot with typed matchers (`literal`, `enum`, `int_range`, `ident`, `time_spec`, `path_under`), rejects `--` and combined short flags, blocks duplicate flags by default, and forbids leading `-` in positional slots. |
| **Path traversal, symlink escapes, & TOCTOU file reads** | `path_under` rejects `..` lexically, walks every component via `symlink_metadata` when `allow_symlinks = false`, canonicalizes against allowed roots, passes canonical paths to `execve`, AND enforces a Linux **Landlock LSM** ruleset inside `pre_exec` so the kernel blocks unauthorized reads/writes with `EACCES`. |
| **Environment poisoning & privilege escalation** | `env_clear()` strips all inherited variables (including `LD_PRELOAD`, `PYTHONSTARTUP`, `NODE_OPTIONS`), applies a minimal `SAFE_PATH`, and sets `PR_SET_NO_NEW_PRIVS` before `execve`. |
| **CPU/RAM/disk/output DoS & orphan daemon spawns** | Child runs in its own process group (`setpgid(0, 0)`) under clamped `RLIMIT_CPU`, `RLIMIT_AS`, and `RLIMIT_FSIZE`; stdout/stderr share an atomic byte cap; timeout or overflow sends `SIGKILL` to `-pgid`. |
| **Audit tampering or silent unlogged execution** | Ledger uses exclusive `flock`, verifies tail SHA-256 chain integrity **before** spawning any allowed command (failing closed with exit `74`), and chains every receipt (`vps-gate.receipt.v1`) with OpenSSH `SHA256:` key fingerprint and stdout/stderr digests. |

## 3. Explicit Non-Goals (Layer 2 Boundary)

`vps-gate` is an `argv` + process-envelope gatekeeper for bounded operational binaries (`systemctl`, `journalctl`, `tail`, `df`, `free`, `uname`). It explicitly does **not** enforce:

1. **Database wire/SQL semantics:** If you allowlist `psql`, `mysql`, or `redis-cli`, `vps-gate` cannot inspect query intent, row-impact counts, or halt destructive writes before `COMMIT`.
2. **Interpreter internals:** If you allowlist `python3`, `node`, `perl`, `ruby`, or `awk`, `argv` gating cannot constrain arbitrary code logic executed inside the runtime.
3. **Privileged control-plane delegation:** Tools such as `docker` or `kubectl` talk to remote daemons/API servers whose actions execute outside local Landlock and `RLIMIT` bounds.
4. **Network egress & standing secrets:** `vps-gate` does not mediate L4/L7 outbound destinations (`curl`, `ssh`, `nc`) or broker ephemeral credentials.
5. **Cross-session conserved budgets:** OpenSSH `ForceCommand` is stateless per connection; it cannot cap aggregate actions or spend across concurrent agent sessions.
6. **Compromised host kernel or root attacker:** An attacker who already holds root on the VPS can bypass `sshd` and modify local ledgers (ship ledger hashes off-host for external anchoring).

Run `vps-gate report --profile <POLICY.toml> [--ledger <LEDGER.jsonl>]` to audit which of these Layer 2 gaps apply to your deployment. For kernel eBPF LSM confinement, pre-commit database wire custody, credential-zero brokering, and conserved multi-session execution budgets, see [Supranon Pilot](https://supranon.com/pilot).
