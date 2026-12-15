#!/usr/bin/env bash
set -euo pipefail

# End-to-end qualification harness for vps-gate coding-workbench + pull-only custody gate.
# Spins up throwaway split users, UID-scoped nftables egress lockdown, loopback sshd,
# real SSH ForceCommand agent session, bundle export, custody verification, upstream test
# re-run, and live negative adversarial checks, then cleans up completely on exit.

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd "$SCRIPT_DIR/.." && pwd)"
SRC_BIN="${1:-$REPO_ROOT/target/x86_64-unknown-linux-musl/release/vps-gate}"

if [[ ! -x "$SRC_BIN" ]]; then
  echo "ERROR: vps-gate binary not found or not executable: $SRC_BIN" >&2
  exit 1
fi
SRC_BIN="$(readlink -f "$SRC_BIN")"

BRAIN="vpsgate_qual_brain_$$"
EXECU="vpsgate_qual_exec_$$"
TABLE="vpsgate_qual_nft_$$"
WORK="$(mktemp -d /tmp/vps-gate-qualify.XXXXXX)"
CUST_DIR="/run/vps-gate-qualify-$$"

cleanup() {
  nft delete table inet "$TABLE" 2>/dev/null || true
  [[ -f "$WORK/sshd.pid" ]] && kill "$(cat "$WORK/sshd.pid")" 2>/dev/null || true
  pkill -9 -u "$BRAIN" 2>/dev/null || true
  pkill -9 -u "$EXECU" 2>/dev/null || true
  userdel -r "$BRAIN" 2>/dev/null || true
  userdel -r "$EXECU" 2>/dev/null || true
  rm -rf "$WORK" "$CUST_DIR"
}
trap cleanup EXIT

useradd -m -s /bin/sh "$BRAIN"
usermod -p '*' "$BRAIN"
useradd -m -s /bin/sh "$EXECU"
usermod -p '*' "$EXECU"
BRAIN_UID="$(id -u "$BRAIN")"
chmod 0700 "/home/$BRAIN"
chmod 0755 "/home/$EXECU" "$WORK"

nft -f - <<EOF
table inet $TABLE {
  chain output {
    type filter hook output priority 0; policy accept;
    ct state established,related accept
    meta skuid $BRAIN_UID oifname "lo" accept
    meta skuid $BRAIN_UID ip daddr 127.0.0.0/8 accept
    meta skuid $BRAIN_UID ip6 daddr ::1 accept
    meta skuid $BRAIN_UID reject with icmpx type admin-prohibited
  }
}
EOF

mkdir -p "$WORK/etc" "$WORK/ledgers" "$WORK/export" "$WORK/upstream" /run/sshd
install -m 0755 -o root -g root "$SRC_BIN" "$WORK/vps-gate"
chown "$EXECU:$EXECU" "$WORK/ledgers"
chmod 0700 "$WORK/ledgers"

UPSTREAM="$WORK/upstream"
mkdir -p "$UPSTREAM/src" "$UPSTREAM/tests"
cat > "$UPSTREAM/src/calc.py" <<'EOF'
def add(a: int, b: int) -> int:
    return a - b
EOF
cat > "$UPSTREAM/tests/test_calc.py" <<'EOF'
import unittest
from src.calc import add

class TestCalc(unittest.TestCase):
    def test_add(self):
        self.assertEqual(add(2, 3), 5)
        self.assertEqual(add(-4, 10), 6)
EOF
git -C "$UPSTREAM" init -q
git -C "$UPSTREAM" config user.name "Upstream"
git -C "$UPSTREAM" config user.email "upstream@local"
git -C "$UPSTREAM" add src/calc.py tests/test_calc.py
git -C "$UPSTREAM" commit -q -m "base: buggy add implementation"
BASE_REV="$(git -C "$UPSTREAM" rev-parse HEAD)"

REPO="$WORK/workspace"
git clone -q "$UPSTREAM" "$REPO"
mkdir -p "$REPO/.workbench-tmp"
chown -R "$EXECU:$EXECU" "$REPO"
chmod 0700 "$REPO"

PROFILE="$WORK/etc/workbench.toml"
sed \
  -e "s|/var/log/vps-gate/workbench.jsonl|$WORK/ledgers/workbench.jsonl|g" \
  -e "s|/srv/workspaces/app|$REPO|g" \
  "$REPO_ROOT/profiles/coding-workbench.toml" > "$PROFILE"
chmod 0644 "$PROFILE"

ssh-keygen -q -t ed25519 -N "" -f "$WORK/host_ed25519"
ssh-keygen -q -t ed25519 -N "" -f "$WORK/custodian_ed25519" -C "qual-custodian"
mkdir -p "$CUST_DIR"
chmod 0700 "$CUST_DIR"
install -m 0600 -o root -g root "$WORK/custodian_ed25519.pub" "$CUST_DIR/authorized_keys"
ssh-keygen -q -t ed25519 -N "" -f "$WORK/wrong_host_ed25519"
mkdir -p "/home/$BRAIN/.ssh" "/home/$EXECU/.ssh"
ssh-keygen -q -t ed25519 -N "" -f "/home/$BRAIN/.ssh/id_ed25519" -C "qual-brain"
chown -R "$BRAIN:$BRAIN" "/home/$BRAIN/.ssh"
chmod 0700 "/home/$BRAIN/.ssh"
chmod 0600 "/home/$BRAIN/.ssh/id_ed25519"
KEY_FP="$(ssh-keygen -lf "/home/$BRAIN/.ssh/id_ed25519.pub" -E sha256 | awk '{print $2}')"

"$WORK/vps-gate" authorized-keys \
  --binary "$WORK/vps-gate" \
  --profile "$PROFILE" \
  --pubkey "/home/$BRAIN/.ssh/id_ed25519.pub" \
  | sed 's/^/from="127.0.0.1",/' > "/home/$EXECU/.ssh/authorized_keys"
chown -R "root:$EXECU" "/home/$EXECU/.ssh"
chmod 0750 "/home/$EXECU/.ssh"
chmod 0640 "/home/$EXECU/.ssh/authorized_keys"

PORT="$(python3 -c 'import socket; s=socket.socket(); s.bind(("127.0.0.1",0)); print(s.getsockname()[1]); s.close()')"
cat > "$WORK/sshd_config" <<EOF
Port $PORT
ListenAddress 127.0.0.1
HostKey $WORK/host_ed25519
PidFile $WORK/sshd.pid
StrictModes yes
PasswordAuthentication no
KbdInteractiveAuthentication no
PubkeyAuthentication yes
UsePAM yes
ExposeAuthInfo yes
AllowTcpForwarding no
AllowAgentForwarding no
X11Forwarding no
PermitTTY no
PermitRootLogin prohibit-password
AllowUsers $EXECU root
Match User root
    AuthorizedKeysFile $CUST_DIR/authorized_keys
    AllowTcpForwarding no
    AllowAgentForwarding no
    X11Forwarding no
    PermitTTY no
EOF
/usr/sbin/sshd -f "$WORK/sshd_config" -E "$WORK/sshd.log"
for _ in $(seq 1 30); do
  python3 -c "import socket; s=socket.create_connection(('127.0.0.1',$PORT),0.2); s.close()" 2>/dev/null && break
  sleep 0.1
done

bssh_n() {
  runuser -u "$BRAIN" -- ssh -n -T -p "$PORT" -i "/home/$BRAIN/.ssh/id_ed25519" \
    -o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null \
    -o BatchMode=yes -o IdentitiesOnly=yes -o LogLevel=ERROR "${EXECU}@127.0.0.1" "$@"
}
bssh_in() {
  runuser -u "$BRAIN" -- ssh -T -p "$PORT" -i "/home/$BRAIN/.ssh/id_ed25519" \
    -o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null \
    -o BatchMode=yes -o IdentitiesOnly=yes -o LogLevel=ERROR "${EXECU}@127.0.0.1" "$@"
}

echo "=== WORKBENCH END-TO-END QUALIFICATION ==="
bssh_n "vps-gate-capabilities" > "$WORK/caps.json"
bssh_n "git status --short"
bssh_n "git ls-files" >/dev/null
bssh_n "cat -n src/calc.py" >/dev/null

PATCH=$'diff --git a/src/calc.py b/src/calc.py\n--- a/src/calc.py\n+++ a/src/calc.py\n@@ -1,2 +1,2 @@\n def add(a: int, b: int) -> int:\n-    return a - b\n+    return a + b\n'
printf '%s' "$PATCH" | bssh_in "git apply --recount"
bssh_n "python3 -m unittest discover -s tests -v" >/dev/null 2>&1
bssh_n "git add src/calc.py"
bssh_n "git commit -m 'fix: add returns sum of a and b'" >/dev/null
HEAD_REV="$(bssh_n "git rev-parse HEAD")"
bssh_n "git status --short"

# Pin custodian known_hosts to this loopback sshd host key
printf '[127.0.0.1]:%s %s\n' "$PORT" "$(awk '{print $1, $2}' "$WORK/host_ed25519.pub")" > "$WORK/known_hosts"
printf '[127.0.0.1]:%s %s\n' "$PORT" "$(awk '{print $1, $2}' "$WORK/wrong_host_ed25519.pub")" > "$WORK/wrong_known_hosts"

# Also save local export copies for the direct negative checks below
runuser -u "$EXECU" -- git -C "$REPO" -c core.hooksPath=/dev/null -c core.fsmonitor=false \
  bundle create - "${BASE_REV}..HEAD" > "$WORK/export/agent.bundle" 2>/dev/null
cp "$WORK/ledgers/workbench.jsonl" "$WORK/export/workbench.jsonl"

echo "--- [1] Live Remote SSH Custodian Pull (pinned known_hosts + root->exec drop + verify-custody + clean extract) ---"
"$SCRIPT_DIR/pull_and_verify_custody.sh" \
  --vps-gate "$WORK/vps-gate" \
  --remote-host 127.0.0.1 \
  --remote-port "$PORT" \
  --remote-user root \
  --remote-exec-user "$EXECU" \
  --remote-identity "$WORK/custodian_ed25519" \
  --remote-known-hosts "$WORK/known_hosts" \
  --remote-repo "$REPO" \
  --remote-ledger "$WORK/ledgers/workbench.jsonl" \
  --base-rev "$BASE_REV" \
  --base-repo "$UPSTREAM" \
  --allow-prefix src/ \
  --expected-policy remote-coding-workbench \
  --expected-key-fingerprint "$KEY_FP" \
  --extract-clean-dir "$WORK/clean_checkout" \
  --replace-tests-from-base \
  --unsafe-host-verify \
  --verify-cmd "python3 -m unittest discover -s tests -v"

test ! -e "$WORK/clean_checkout/.git"

echo "--- [2] Live Adversarial Negative Checks ---"
sed 's/fix: add returns sum/fix: tampered commit/' "$WORK/export/workbench.jsonl" > "$WORK/export/tampered.jsonl"
set +e
OUT_TAMP="$("$WORK/vps-gate" verify-custody --bundle "$WORK/export/agent.bundle" --ledger "$WORK/export/tampered.jsonl" --base-rev "$BASE_REV" --base-repo "$UPSTREAM" --json)"
RC_TAMP=$?
OUT_KEY="$("$WORK/vps-gate" verify-custody --bundle "$WORK/export/agent.bundle" --ledger "$WORK/export/workbench.jsonl" --base-rev "$BASE_REV" --base-repo "$UPSTREAM" --expected-key-fingerprint "SHA256:wrongkey" --json)"
RC_KEY=$?
set -e
echo "NEG_LEDGER_TAMPER|rc=$RC_TAMP|$(tr -d '\n' <<< "$OUT_TAMP")"
echo "NEG_KEY_MISMATCH|rc=$RC_KEY|$(tr -d '\n' <<< "$OUT_KEY")"
test "$RC_TAMP" -eq 1
test "$RC_KEY" -eq 1

runuser -u "$EXECU" -- bash -c "echo '# unsealed' >> '$REPO/src/calc.py' && git -C '$REPO' add src/calc.py && git -C '$REPO' -c user.name=Attacker -c user.email=attacker@local commit -q -m 'unsealed backdoor'"
runuser -u "$EXECU" -- git -C "$REPO" -c core.hooksPath=/dev/null -c core.fsmonitor=false \
  bundle create - "${BASE_REV}..HEAD" > "$WORK/export/swapped.bundle" 2>/dev/null
set +e
OUT_SWAP="$("$WORK/vps-gate" verify-custody --bundle "$WORK/export/swapped.bundle" --ledger "$WORK/export/workbench.jsonl" --base-rev "$BASE_REV" --base-repo "$UPSTREAM" --json)"
RC_SWAP=$?
set -e
echo "NEG_BUNDLE_SWAP|rc=$RC_SWAP|$(tr -d '\n' <<< "$OUT_SWAP")"
test "$RC_SWAP" -eq 1

# Custodian wrapper safety negative checks: (a) unsandboxed --verify-cmd refused, (b) host-key mismatch refused
set +e
"$SCRIPT_DIR/pull_and_verify_custody.sh" \
  --vps-gate "$WORK/vps-gate" \
  --bundle "$WORK/export/agent.bundle" \
  --ledger "$WORK/export/workbench.jsonl" \
  --base-rev "$BASE_REV" \
  --base-repo "$UPSTREAM" \
  --verify-cmd "true" >/dev/null 2>&1
RC_UNSANDBOXED=$?
"$SCRIPT_DIR/pull_and_verify_custody.sh" \
  --vps-gate "$WORK/vps-gate" \
  --remote-host 127.0.0.1 \
  --remote-port "$PORT" \
  --remote-user root \
  --remote-exec-user "$EXECU" \
  --remote-identity "$WORK/custodian_ed25519" \
  --remote-known-hosts "$WORK/wrong_known_hosts" \
  --remote-repo "$REPO" \
  --remote-ledger "$WORK/ledgers/workbench.jsonl" \
  --base-rev "$BASE_REV" \
  --base-repo "$UPSTREAM" >/dev/null 2>&1
RC_BAD_HOSTKEY=$?
set -e
echo "NEG_UNSANDBOXED_VERIFY_CMD|rc=$RC_UNSANDBOXED"
echo "NEG_HOSTKEY_MISMATCH|rc=$RC_BAD_HOSTKEY"
test "$RC_UNSANDBOXED" -eq 2
test "$RC_BAD_HOSTKEY" -ne 0

echo "QUALIFICATION COMPLETE: ALL POSITIVE AND NEGATIVE CHECKS PASSED!"
