# Security Policy

## Supported Versions

| Version | Supported |
| --- | --- |
| `0.1.x` | Yes |

## Reporting a Vulnerability

Do **not** open a public GitHub issue for security vulnerabilities (lexer bypasses, policy escapes, Landlock confinement bugs, or ledger integrity issues).

Report privately to **security@supranon.com** with:

1. Affected `vps-gate` version (`vps-gate --version`) and host kernel (`uname -a`).
2. Minimal TOML policy and exact `SSH_ORIGINAL_COMMAND` / reproduction steps.
3. Observed vs. expected exit code, output, and ledger record.

We acknowledge security reports within **48 hours** and coordinate disclosure once a verified patch and regression test are published.

## Verifying Release Binaries

Official GitHub Releases publish static `musl` binaries (`x86_64` and `aarch64`), `SHA256SUMS.txt`, and Sigstore-backed GitHub Artifact Attestations (SLSA Build Provenance):

~~~bash
# 1. Verify SHA-256 digest
sha256sum -c SHA256SUMS.txt --ignore-missing

# 2. Verify SLSA build provenance against the GitHub repository
gh attestation verify vps-gate-v0.1.0-x86_64-unknown-linux-musl --repo SupranonTech/vps-gate
~~~

## Hardening Checklist for Operators

- Run `vps-gate` under a dedicated non-root SSH user whenever possible.
- Keep `/usr/local/bin/vps-gate` and `/etc/vps-gate/*.toml` owned by `root:root` (`0755` / `0644`) so the agent user cannot tamper with the binary or policy.
- Enable `ExposeAuthInfo yes` in `/etc/ssh/sshd_config` to bind exact `SHA256:` key fingerprints into receipts.
- Never allowlist shells (`sh`, `bash`, `dash`, `zsh`, `busybox`) or `sudo`/`env` in a policy; run `vps-gate lint` and `vps-gate report` in CI before deploying policy changes.
