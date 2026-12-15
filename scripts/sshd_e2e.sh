#!/usr/bin/env bash
set -euo pipefail

BIN="${1:-$(pwd)/target/x86_64-unknown-linux-musl/release/vps-gate}"
PORT="${E2E_PORT:-22222}"
SSH_USER="${E2E_USER:-$(id -un)}"
WORK="$(mktemp -d /tmp/vps-gate-sshd-e2e.XXXXXX)"
chmod 755 "$WORK"

if [[ ! -x "$BIN" ]]; then
  echo "error: binary not executable: $BIN" >&2
  exit 1
fi
BIN="$(readlink -f "$BIN")"

SUDO=()
if [[ "$(id -u)" -ne 0 ]]; then
  SUDO=(sudo)
fi

"${SUDO[@]}" mkdir -p /run/sshd
"${SUDO[@]}" chmod 0755 /run/sshd

mkdir -p "$WORK/logs" "$WORK/secret"
printf '2026-12-15 INFO service started\n2026-12-15 INFO health ok\n' > "$WORK/logs/app.log"
printf 'TOP_SECRET_TOKEN=live_999\n' > "$WORK/secret/prod.log"
ln -s "$WORK/secret/prod.log" "$WORK/logs/evil.log"

ssh-keygen -q -t ed25519 -N "" -f "$WORK/host_key"
ssh-keygen -q -t ed25519 -N "" -f "$WORK/agent_key"
EXPECTED_FP="$(ssh-keygen -lf "$WORK/agent_key.pub" | awk '{print $2}')"

cat > "$WORK/profile.toml" <<EOF
[policy]
version = 1
name = "live-sshd-e2e"
ledger_path = "$WORK/receipts.jsonl"
no_new_privs = true

[[rule]]
id = "tail-logs"
binary = "/usr/bin/tail"
allowed_flags = ["-n"]
flag_values = { "-n" = { kind = "int_range", min = 1, max = 100 } }
args = [
  { kind = "path_under", roots = ["$WORK/logs"], allow_symlinks = false, extensions = ["log"] },
]

[[rule]]
id = "uname-kernel"
binary = "/usr/bin/uname"
allowed_flags = ["-s"]
args = []
EOF

"$BIN" authorized-keys --binary "$BIN" --profile "$WORK/profile.toml" --pubkey "$WORK/agent_key.pub" > "$WORK/authorized_keys"
chmod 644 "$WORK/authorized_keys"

cat > "$WORK/sshd_config" <<EOF
Port $PORT
ListenAddress 127.0.0.1
HostKey $WORK/host_key
PidFile $WORK/sshd.pid
AuthorizedKeysFile $WORK/authorized_keys
PasswordAuthentication no
KbdInteractiveAuthentication no
PubkeyAuthentication yes
PermitRootLogin prohibit-password
ExposeAuthInfo yes
UsePAM yes
StrictModes no
LogLevel VERBOSE
Subsystem sftp /bin/false
EOF

"${SUDO[@]}" /usr/sbin/sshd -t -f "$WORK/sshd_config"
"${SUDO[@]}" /usr/sbin/sshd -D -f "$WORK/sshd_config" -E "$WORK/sshd.log" &
SSHD_PID=$!

cleanup() {
  local rc=$?
  if [[ -f "$WORK/sshd.pid" ]]; then
    "${SUDO[@]}" kill "$("${SUDO[@]}" cat "$WORK/sshd.pid")" 2>/dev/null || true
  fi
  "${SUDO[@]}" kill "$SSHD_PID" 2>/dev/null || true
  if [[ "$rc" -ne 0 && -f "$WORK/sshd.log" ]]; then
    echo "=== sshd.log ===" >&2
    "${SUDO[@]}" cat "$WORK/sshd.log" >&2 || true
  fi
  "${SUDO[@]}" rm -rf "$WORK"
}
trap cleanup EXIT

READY=0
for _ in $(seq 1 30); do
  if python3 -c "import socket; s=socket.create_connection(('127.0.0.1', $PORT), 0.2); s.close()" 2>/dev/null; then
    READY=1
    break
  fi
  if ! kill -0 "$SSHD_PID" 2>/dev/null; then
    echo "error: sshd exited prematurely before listening on 127.0.0.1:$PORT" >&2
    exit 1
  fi
  sleep 0.1
done
if [[ "$READY" -ne 1 ]]; then
  echo "error: timed out waiting for sshd on 127.0.0.1:$PORT" >&2
  exit 1
fi

SSH_BASE=(
  ssh -p "$PORT"
  -i "$WORK/agent_key"
  -o IdentitiesOnly=yes
  -o StrictHostKeyChecking=no
  -o UserKnownHostsFile=/dev/null
  -o LogLevel=ERROR
  "${SSH_USER}@127.0.0.1"
)

echo "1. Allowed tail"
OUT="$("${SSH_BASE[@]}" "tail -n 1 $WORK/logs/app.log")"
[[ "$OUT" == "2026-12-15 INFO health ok" ]]

echo "2. Allowed uname"
OUT2="$("${SSH_BASE[@]}" "uname -s")"
[[ "$OUT2" == "Linux" ]]

echo "3. Denied interactive session"
set +e; "${SSH_BASE[@]}" -T </dev/null; RC=$?; set -e
[[ "$RC" -eq 126 ]]

echo "4. Denied shell injection"
set +e; "${SSH_BASE[@]}" "tail -n 1 $WORK/logs/app.log; id"; RC=$?; set -e
[[ "$RC" -eq 126 ]]

echo "5. Denied symlink escape"
set +e; "${SSH_BASE[@]}" "tail -n 1 $WORK/logs/evil.log"; RC=$?; set -e
[[ "$RC" -eq 126 ]]

echo "6. Denied unlisted binary"
set +e; "${SSH_BASE[@]}" "cat /etc/passwd"; RC=$?; set -e
[[ "$RC" -eq 126 ]]

echo "7. Verify ledger + SSH key fingerprint"
"$BIN" verify-ledger "$WORK/receipts.jsonl"
grep -q "$EXPECTED_FP" "$WORK/receipts.jsonl"
echo "ALL LIVE SSHD E2E CHECKS PASSED ($EXPECTED_FP)"
