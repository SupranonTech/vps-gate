#!/usr/bin/env bash
set -euo pipefail

BIN="${1:-$(pwd)/target/x86_64-unknown-linux-musl/release/vps-gate}"
if [[ ! -x "$BIN" ]]; then
  echo "error: binary not executable: $BIN" >&2
  exit 1
fi
if [[ "$(id -u)" -ne 0 ]]; then
  echo "error: run vet_live_nonroot_sshd.sh as root to spawn temporary non-root user + sshd" >&2
  exit 1
fi

TEST_USER="vpsgate_vet_$$"
WORK="$(mktemp -d /tmp/vps-gate-vet.XXXXXX)"
SSHD_PID=""

cleanup() {
  if [[ -n "$SSHD_PID" ]]; then
    kill "$SSHD_PID" 2>/dev/null || true
    wait "$SSHD_PID" 2>/dev/null || true
  fi
  pkill -9 -u "$TEST_USER" 2>/dev/null || true
  userdel -r "$TEST_USER" 2>/dev/null || true
  rm -rf "$WORK"
}
trap cleanup EXIT

# Create realistic non-root agent user (locked password with '*', /bin/sh required for sshd ForceCommand)
useradd -m -s /bin/sh "$TEST_USER"
usermod -p '*' "$TEST_USER"
HOME_DIR="/home/$TEST_USER"
chmod 0755 "$HOME_DIR" "$WORK"

install -m 0755 -o root -g root "$BIN" "$WORK/vps-gate"
mkdir -p "$WORK/etc" "$WORK/ledgers" "$WORK/secret" /run/sshd
chown "$TEST_USER:$TEST_USER" "$WORK/ledgers"
chmod 0750 "$WORK/ledgers"
printf 'PROD_DB_URL=postgres://secret\n' > "$WORK/secret/prod.env"
chmod 0644 "$WORK/secret/prod.env"

# Build workspace repo
REPO="$WORK/workspace"
mkdir -p "$REPO/src" "$REPO/tests" "$REPO/.workbench-tmp"

cat > "$REPO/src/calc.py" <<'EOF'
def add(a: int, b: int) -> int:
    return a - b  # intentional bug
EOF

cat > "$REPO/tests/test_calc.py" <<EOF
import socket
import unittest
from src.calc import add

class TestLiveSshdWorkbench(unittest.TestCase):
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
runuser -u "$TEST_USER" -- git -C "$REPO" config user.name "Initial Dev"
runuser -u "$TEST_USER" -- git -C "$REPO" config user.email "dev@local"
runuser -u "$TEST_USER" -- git -C "$REPO" add src/calc.py tests/test_calc.py
runuser -u "$TEST_USER" -- git -C "$REPO" commit -q -m "initial commit"

# Prepare coding-workbench policy
WB_PROFILE="$WORK/etc/workbench.toml"
sed \
  -e "s|/var/log/vps-gate/workbench.jsonl|$WORK/ledgers/workbench.jsonl|g" \
  -e "s|/srv/workspaces/app|$REPO|g" \
  profiles/coding-workbench.toml > "$WB_PROFILE"
chmod 0644 "$WB_PROFILE"

# Prepare disconnect / orphan-reaping policy & slow grandchild ticker script
cat > "$WORK/slow_ticker.py" <<'EOF'
import os, subprocess, sys, time
child = subprocess.Popen(["/usr/bin/sleep", "30"])
print(f"READY {os.getpid()} {child.pid}", flush=True)
for i in range(400):
    print(f"TICK {i}", flush=True)
    time.sleep(0.05)
EOF
chmod 0644 "$WORK/slow_ticker.py"

DISC_PROFILE="$WORK/etc/disconnect.toml"
cat > "$DISC_PROFILE" <<EOF
[policy]
version = 1
name = "disconnect-vet"
ledger_path = "$WORK/ledgers/disconnect.jsonl"
mode = "enforce"
hash_algorithm = "sha384"
landlock = "enforce"
landlock_net = "deny_all"
no_new_privs = true

[defaults]
timeout_secs = 30
cpu_secs = 20
memory_mb = 0
max_output_bytes = 1048576
fsize_mb = 16

[[rule]]
id = "slow-ticker"
binary = "/usr/bin/python3"
landlock_exec_paths = ["/usr/bin"]
landlock_read_paths = ["$WORK", "/usr/bin", "/usr/lib/python3", "/usr/lib/python3.12", "/usr/local/lib", "/etc/passwd", "/proc"]
args = [
  { kind = "literal", value = "$WORK/slow_ticker.py" },
]
EOF
chmod 0644 "$DISC_PROFILE"

# Generate host key + 2 agent keys (workbench key + disconnect test key)
ssh-keygen -q -t ed25519 -N "" -f "$WORK/host_ed25519"
ssh-keygen -q -t ed25519 -N "" -f "$WORK/agent_wb_ed25519"
ssh-keygen -q -t ed25519 -N "" -f "$WORK/agent_disc_ed25519"
WB_FP="$(ssh-keygen -lf "$WORK/agent_wb_ed25519.pub" | awk '{print $2}')"

# Harden ~/.ssh owned by root:TEST_USER (proves StrictModes yes works when agent cannot edit authorized_keys)
mkdir -p "$HOME_DIR/.ssh"
{
  "$WORK/vps-gate" authorized-keys --binary "$WORK/vps-gate" --profile "$WB_PROFILE" --pubkey "$WORK/agent_wb_ed25519.pub"
  "$WORK/vps-gate" authorized-keys --binary "$WORK/vps-gate" --profile "$DISC_PROFILE" --pubkey "$WORK/agent_disc_ed25519.pub"
} > "$HOME_DIR/.ssh/authorized_keys"
chown -R "root:$TEST_USER" "$HOME_DIR/.ssh"
chmod 0750 "$HOME_DIR/.ssh"
chmod 0640 "$HOME_DIR/.ssh/authorized_keys"

# Pick an available localhost port and start real sshd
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
UsePAM no
ExposeAuthInfo yes
AllowUsers $TEST_USER
MaxStartups 64:30:128
LogLevel VERBOSE
EOF

/usr/sbin/sshd -D -f "$WORK/sshd_config" -E "$WORK/sshd.log" &
SSHD_PID=$!
for _ in $(seq 1 30); do
  if python3 -c "import socket; s=socket.create_connection(('127.0.0.1',$PORT),0.2); s.close()" 2>/dev/null; then
    break
  fi
  sleep 0.1
done

SSH_BASE=(ssh -T -p "$PORT" -o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null -o BatchMode=yes -o IdentitiesOnly=yes -o LogLevel=ERROR)
ssh_wb() { "${SSH_BASE[@]}" -i "$WORK/agent_wb_ed25519" "${TEST_USER}@127.0.0.1" "$1"; }

echo "=== Live Non-Root OpenSSH sshd Vetting (user=$TEST_USER port=$PORT) ==="

echo "1. Capabilities introspection over live SSH"
CAPS="$(ssh_wb "vps-gate-capabilities")"
[[ "$CAPS" == *"git-apply-patch"* && "$CAPS" == *"git-stage"* && "$CAPS" == *"git-commit"* ]]

echo "2. git status --short over live SSH"
ssh_wb "git status --short"

echo "3. git -c RCE flag denied over live SSH"
set +e
ssh_wb "git -c core.sshCommand=id status" >/dev/null 2>&1
RC=$?
set -e
[[ "$RC" -eq 126 ]]

echo "4. Stream unified patch over live SSH stdin into git apply"
PATCH=$'diff --git a/src/calc.py b/src/calc.py\n--- a/src/calc.py\n+++ b/src/calc.py\n@@ -1,2 +1,2 @@\n def add(a: int, b: int) -> int:\n-    return a - b  # intentional bug\n+    return a + b\n'
printf '%s' "$PATCH" | ssh_wb "git apply"

echo "5. Oversized stdin (>512 KiB) fails closed pre-spawn over live SSH (exit 125)"
set +e
python3 -c 'import sys; sys.stdout.buffer.write(b"A" * 600000)' | ssh_wb "git apply" >/dev/null 2>&1
RC=$?
set -e
[[ "$RC" -eq 125 ]]

echo "6. git diff --stat over live SSH"
DIFF_OUT="$(ssh_wb "git diff --stat")"
echo "    $DIFF_OUT"
[[ "$DIFF_OUT" == *"src/calc.py"* ]]

echo "7. Offline python3 unittest over live SSH (fix + kernel EACCES on secret, .git/hooks, TCP)"
ssh_wb "python3 -m unittest discover -s tests -v"

echo "8. cwd-relative git add + traversal/dot denials over live SSH"
ssh_wb "git add src/calc.py"
set +e
ssh_wb "git add ." >/dev/null 2>&1
RC_DOT=$?
ssh_wb "git add ../secret/prod.env" >/dev/null 2>&1
RC_TRAV=$?
set -e
[[ "$RC_DOT" -eq 126 && "$RC_TRAV" -eq 126 ]]

echo "9. git commit -m with spaces & punctuation over live SSH + verify git log"
ssh_wb "git commit -m 'fix: repair add() arithmetic bug (#1)'"
LOG_OUT="$(ssh_wb "git log --oneline -n 2")"
echo "$LOG_OUT"
[[ "$LOG_OUT" == *"fix: repair add() arithmetic bug (#1)"* ]]

echo "10. Parallel SSH concurrency test (15 simultaneous connections)"
PIDS=()
for i in $(seq 1 12); do
  ssh_wb "git status --short" >/dev/null &
  PIDS+=($!)
done
for i in $(seq 1 3); do
  (
    set +e
    ssh_wb "git -c core.pager=id log" >/dev/null 2>&1
    [[ $? -eq 126 ]]
  ) &
  PIDS+=($!)
done
for pid in "${PIDS[@]}"; do
  wait "$pid"
done

echo "    Verifying workbench SHA-384 ledger integrity & ExposeAuthInfo fingerprint..."
VERIFY_OUT="$("$WORK/vps-gate" verify-ledger "$WORK/ledgers/workbench.jsonl")"
echo "    $VERIFY_OUT"
[[ "$VERIFY_OUT" == *"OK entries=27 hash=sha384"* ]]
grep -q "\"key_fingerprint\":\"$WB_FP\"" "$WORK/ledgers/workbench.jsonl"
grep -q '"stdin_digest":' "$WORK/ledgers/workbench.jsonl"

echo "11. Abrupt SSH client kill (-9) mid-stream: zero orphans & intact ledger"
DISC_OUT="$WORK/disc.out"
"${SSH_BASE[@]}" -i "$WORK/agent_disc_ed25519" "${TEST_USER}@127.0.0.1" "python3 $WORK/slow_ticker.py" > "$DISC_OUT" 2>/dev/null &
CLIENT_PID=$!

READY_LINE=""
for _ in $(seq 1 50); do
  if [[ -s "$DISC_OUT" ]]; then
    READY_LINE="$(head -n 1 "$DISC_OUT")"
    if [[ "$READY_LINE" == READY* ]]; then
      break
    fi
  fi
  sleep 0.1
done
[[ "$READY_LINE" == READY* ]] || { echo "FAIL: slow_ticker never became ready"; exit 1; }
PY_PID="$(awk '{print $2}' <<< "$READY_LINE")"
SLEEP_PID="$(awk '{print $3}' <<< "$READY_LINE")"
echo "    Active child=$PY_PID grandchild=$SLEEP_PID -> sending kill -9 to SSH client ($CLIENT_PID)"

kill -0 "$PY_PID" && kill -0 "$SLEEP_PID"
kill -9 "$CLIENT_PID" 2>/dev/null || true
wait "$CLIENT_PID" 2>/dev/null || true

# Allow sshd + vps-gate up to 2s to detect disconnect, reap -pgid, and flush receipt
for _ in $(seq 1 20); do
  if ! kill -0 "$PY_PID" 2>/dev/null && ! kill -0 "$SLEEP_PID" 2>/dev/null; then
    break
  fi
  sleep 0.1
done

if kill -0 "$PY_PID" 2>/dev/null || kill -0 "$SLEEP_PID" 2>/dev/null; then
  echo "FAIL: orphan process survived SSH client crash (py=$PY_PID sleep=$SLEEP_PID)" >&2
  exit 1
fi
echo "    Confirmed 0 orphans (both child and grandchild reaped)"

# Wait briefly for receipt fsync if needed
sleep 0.2
DISC_VERIFY="$("$WORK/vps-gate" verify-ledger "$WORK/ledgers/disconnect.jsonl")"
echo "    $DISC_VERIFY"
[[ "$DISC_VERIFY" == *"OK entries=1 hash=sha384"* ]]

echo ""
echo "ALL LIVE NON-ROOT OPENSSH VETTING CHECKS PASSED!"
