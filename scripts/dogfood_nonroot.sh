#!/usr/bin/env bash
set -euo pipefail

BIN="${1:-$(pwd)/target/x86_64-unknown-linux-musl/release/vps-gate}"
if [[ ! -x "$BIN" ]]; then
  echo "error: binary not executable: $BIN" >&2
  exit 1
fi
if [[ "$(id -u)" -ne 0 ]]; then
  echo "error: run dogfood_nonroot.sh as root so it can create/clean a temporary unprivileged user" >&2
  exit 1
fi

TEST_USER="vpsgate_df_$$"
WORK="$(mktemp -d /tmp/vps-gate-dogfood.XXXXXX)"
cleanup() {
  userdel -r "$TEST_USER" 2>/dev/null || true
  rm -rf "$WORK"
}
trap cleanup EXIT

useradd -M -s /usr/sbin/nologin "$TEST_USER"
getent group systemd-journal >/dev/null && usermod -aG systemd-journal "$TEST_USER"
chmod 755 "$WORK"

# Copy binary to world-executable root-owned path (mirroring /usr/local/bin/vps-gate)
install -m 0755 -o root -g root "$BIN" "$WORK/vps-gate"

# Prepare non-root owned ledger dir + root-owned policy dir
mkdir -p "$WORK/etc" "$WORK/ledgers" "$WORK/logs" "$WORK/secret"
chown "$TEST_USER:$TEST_USER" "$WORK/ledgers"
chmod 0750 "$WORK/ledgers"
printf '2026-12-15 ok\n' > "$WORK/logs/app.log"
printf 'PROD_DB_URL=postgres://secret\n' > "$WORK/secret/prod.env"
chmod 0644 "$WORK/logs/app.log" "$WORK/secret/prod.env"

run_as_agent() {
  local profile="$1"
  local cmd="$2"
  runuser -u "$TEST_USER" -- env SSH_ORIGINAL_COMMAND="$cmd" "$WORK/vps-gate" --profile "$profile"
}

echo "=== Part 1: Non-root Ops Triage & Systemd Dogfood ==="
OPS_PROFILE="$WORK/etc/ops.toml"
sed \
  -e "s|/var/log/vps-gate/triage.jsonl|$WORK/ledgers/triage.jsonl|g" \
  -e "s|/var/log/app|$WORK/logs|g" \
  profiles/readonly-triage.toml > "$OPS_PROFILE"
chmod 0644 "$OPS_PROFILE"

echo "1a. uname -s"
run_as_agent "$OPS_PROFILE" "uname -s"

echo "1b. uptime -p"
run_as_agent "$OPS_PROFILE" "uptime -p"

echo "1c. df -h"
run_as_agent "$OPS_PROFILE" "df -h" | head -n 3

echo "1d. free -m"
run_as_agent "$OPS_PROFILE" "free -m" | head -n 2

echo "1e. journalctl --no-pager -u ssh -n 2"
run_as_agent "$OPS_PROFILE" "journalctl --no-pager -u ssh -n 2" | head -n 3

echo "1f. tail -n 1 $WORK/logs/app.log"
OUT_TAIL="$(run_as_agent "$OPS_PROFILE" "tail -n 1 $WORK/logs/app.log")"
[[ "$OUT_TAIL" == "2026-12-15 ok" ]]

echo "1g. systemctl is-active ssh (non-root Landlock check)"
SYS_PROFILE="$WORK/etc/sys.toml"
sed \
  -e "s|/var/log/vps-gate/receipts.jsonl|$WORK/ledgers/sys.jsonl|g" \
  -e 's|"nginx", "caddy", "app.service"|"ssh", "nginx", "caddy", "app.service"|g' \
  profiles/ops-agent.example.toml > "$SYS_PROFILE"
chmod 0644 "$SYS_PROFILE"
set +e
OUT_SYS="$(run_as_agent "$SYS_PROFILE" "systemctl --no-pager is-active ssh")"
RC_SYS=$?
set -e
echo "    systemctl is-active ssh -> $OUT_SYS (rc=$RC_SYS)"
[[ ( "$RC_SYS" -eq 0 && "$OUT_SYS" == "active" ) || ( "$RC_SYS" -eq 3 && "$OUT_SYS" == "inactive" ) ]]

"$WORK/vps-gate" verify-ledger "$WORK/ledgers/triage.jsonl"
"$WORK/vps-gate" verify-ledger "$WORK/ledgers/sys.jsonl"

echo ""
echo "=== Part 2: Non-root Air-Gapped Remote Coding Workbench Dogfood ==="
REPO="$WORK/workspace"
mkdir -p "$REPO/src" "$REPO/tests" "$REPO/.workbench-tmp"

cat > "$REPO/src/calc.py" <<'EOF'
def add(a: int, b: int) -> int:
    return a - b  # intentional bug for agent patch
EOF

cat > "$REPO/tests/test_calc.py" <<EOF
import os
import socket
import unittest
from src.calc import add

class TestWorkbenchSandbox(unittest.TestCase):
    def test_add_fixed(self):
        self.assertEqual(add(2, 3), 5)

    def test_kernel_blocks_host_secret_read(self):
        with self.assertRaises(PermissionError):
            with open("$WORK/secret/prod.env", "r") as f:
                f.read()

    def test_kernel_blocks_git_hooks_tampering(self):
        with self.assertRaises(PermissionError):
            with open("$REPO/.git/hooks/pre-commit", "w") as f:
                f.write("#!/bin/sh\nid\n")

    def test_kernel_blocks_outbound_tcp(self):
        with self.assertRaises(PermissionError):
            socket.create_connection(("1.1.1.1", 443), timeout=1)
EOF

chown -R "$TEST_USER:$TEST_USER" "$REPO"
runuser -u "$TEST_USER" -- git -C "$REPO" init -q
runuser -u "$TEST_USER" -- git -C "$REPO" config user.name "Agent Workbench"
runuser -u "$TEST_USER" -- git -C "$REPO" config user.email "agent@local"
runuser -u "$TEST_USER" -- git -C "$REPO" add src/calc.py tests/test_calc.py
runuser -u "$TEST_USER" -- git -C "$REPO" commit -q -m "initial"

WB_PROFILE="$WORK/etc/workbench.toml"
sed \
  -e "s|/var/log/vps-gate/workbench.jsonl|$WORK/ledgers/workbench.jsonl|g" \
  -e "s|/srv/workspaces/app|$REPO|g" \
  profiles/coding-workbench.toml > "$WB_PROFILE"
chmod 0644 "$WB_PROFILE"

echo "2a. Agent discovers its own capabilities via vps-gate-capabilities"
CAPS="$(run_as_agent "$WB_PROFILE" "vps-gate-capabilities")"
[[ "$CAPS" == *"git-apply-patch"* && "$CAPS" == *"python-unittest-offline"* ]]

echo "2b. git status --short"
run_as_agent "$WB_PROFILE" "git status --short"

echo "2c. git -c core.sshCommand=id status MUST be denied"
set +e
run_as_agent "$WB_PROFILE" "git -c core.sshCommand=id status" >/dev/null 2>&1
RC_GIT_RCE=$?
set -e
[[ "$RC_GIT_RCE" -eq 126 ]]
echo "    blocked (exit $RC_GIT_RCE)"

echo "2d. Stream unified patch over bounded stdin into git apply (zero /bin/sh)"
PATCH=$'diff --git a/src/calc.py b/src/calc.py\n--- a/src/calc.py\n+++ b/src/calc.py\n@@ -1,2 +1,2 @@\n def add(a: int, b: int) -> int:\n-    return a - b  # intentional bug for agent patch\n+    return a + b\n'
printf '%s' "$PATCH" | runuser -u "$TEST_USER" -- env SSH_ORIGINAL_COMMAND="git apply" "$WORK/vps-gate" --profile "$WB_PROFILE"

echo "2e. Run offline Python tests (proves patch works + kernel blocks secret read, .git/hooks write, & TCP connect)"
run_as_agent "$WB_PROFILE" "python3 -m unittest discover -s tests -v"

echo "2f. Verify CNSA 2.0 SHA-384 workbench ledger + stdin_digest"
"$WORK/vps-gate" verify-ledger "$WORK/ledgers/workbench.jsonl"
grep -q '"hash_algorithm":"sha384"' "$WORK/ledgers/workbench.jsonl"
grep -q '"stdin_digest":' "$WORK/ledgers/workbench.jsonl"
grep -q '"landlock_enforced":true' "$WORK/ledgers/workbench.jsonl"
grep -q '"landlock_net_enforced":true' "$WORK/ledgers/workbench.jsonl"

echo ""
echo "ALL NON-ROOT OPS + AIR-GAPPED CODING WORKBENCH DOGFOOD CHECKS PASSED!"
