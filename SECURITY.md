# Security Policy

## Supported Versions

| Version | Supported |
| --- | --- |
| `0.1.x` | Yes |

## Reporting a Vulnerability

Do **not** open a public GitHub issue for security vulnerabilities (lexer bypasses, policy escapes, Landlock FS/TCP confinement bugs, or ledger integrity issues).

Report privately to **security@supranon.com** with:

1. Affected `vps-gate` version (`vps-gate --version`) and host kernel (`uname -a`).
2. Minimal TOML policy and exact `SSH_ORIGINAL_COMMAND` / reproduction steps.
3. Observed vs. expected exit code, output, and ledger record.

We acknowledge security reports within **48 hours** and coordinate disclosure once a verified patch and regression test are published.

## Post-Quantum Cryptography (PQC) Posture

- **Zero classical asymmetric cryptography in `vps-gate`:** All key exchange and authentication are delegated directly to host OpenSSH `sshd`.
- **Hybrid PQ SSH transport & keys:** OpenSSH 9.0+ defaults to hybrid PQ KEX (`sntrup761x25519-sha512`, and NIST `mlkem768x25519-sha256` in 10.0+). OpenSSH 10.6+ supports hybrid post-quantum user and host keys (`ssh-mldsa44-ed25519`). `vps-gate authorized-keys` and `SSH_USER_AUTH` fingerprint parsing support `ssh-mldsa44-ed25519` as well as `ml-dsa*` and `slh-dsa*` prefixes out of the box. *(Note: OpenSSH uses ML-KEM-768 / ML-DSA-44; CNSA 2.0 NSS mandates ML-KEM-1024 / ML-DSA-87 at the transport layer where applicable.)*
- **CNSA 2.0 compliant ledger hashing:** Set `hash_algorithm = "sha384"` or `"sha512"` in `[policy]` (default in shipped starter profiles is `"sha384"`) so all receipt chain digests and `stdin`/`stdout`/`stderr` hashes meet CNSA 2.0 SHA-384/SHA-512 requirements. Run `vps-gate report` to inspect host `sshd` version and ledger hash compliance.

## Verifying Release Binaries

Official GitHub Releases publish static `musl` binaries (`x86_64` and `aarch64`), `SHA256SUMS.txt`, and Sigstore-backed GitHub Artifact Attestations (SLSA Build Provenance):

~~~bash
# 1. Verify SHA-256 digest
sha256sum -c SHA256SUMS.txt --ignore-missing

# 2. Verify SLSA build provenance against the GitHub repository
gh attestation verify vps-gate-v0.1.0-x86_64-unknown-linux-musl --repo SupranonTech/vps-gate
~~~

## Hardening Checklist for Operators

- Run `vps-gate` under a dedicated non-root SSH user (e.g., `agent`) whenever possible.
- Keep `/usr/local/bin/vps-gate` and `/etc/vps-gate/*.toml` owned by `root:root` (`0755` / `0644`) so the agent user cannot modify the binary or policy.
- Own `/var/log/vps-gate` by the agent user (`0750`) so fail-closed ledger appends succeed; rotate ledgers by renaming the closed file (never `logrotate copytruncate`, which can corrupt the tail hash and trigger fail-closed exit `74`).
- For `journalctl` triage under a non-root user, add the user to `systemd-journal` (read-only journal access).
- Enable `ExposeAuthInfo yes` in `/etc/ssh/sshd_config` to bind exact `SHA256:` key fingerprints into every receipt.
- Never allowlist shells (`sh`, `bash`, `dash`, `zsh`, `busybox`) or `sudo`/`env` in a policy; run `vps-gate lint` and `vps-gate report` in CI before deploying policy changes.
- For coding workbenches, isolate agent orchestration (`agent-brain`) from execution (`agent-exec`) with UID-scoped `nftables` egress rules, `sysctl` hardening, and a `Match User` `sshd_config.d` drop-in (`scripts/harden_workbench_host.sh --dry-run` / `--apply`, plus optional `--enable-hidepid` for `/proc` `hidepid=2`).
- Keep ledgers on a dedicated partition with headroom: `vps-gate` opens ledgers with `O_NOFOLLOW`, requires a regular file (`S_ISREG`), and preflights free filesystem space (`fstatvfs`) before spawning any command, failing closed with exit `74` rather than running unlogged.
- Always pull agent outputs through `vps-gate verify-custody` (or `scripts/pull_and_verify_custody.sh`) with pinned `--base-rev`, `--allow-prefix`, `--expected-policy`, and `--expected-key-fingerprint` before merging into a trusted repository.
- Run `pull_and_verify_custody.sh --verify-cmd` (or any post-extract test suite) only inside an ephemeral container or isolated CI runner, since importing verified `src/` code still executes agent-authored code outside the VPS air-gap.
