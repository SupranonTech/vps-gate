#!/usr/bin/env bash
set -euo pipefail

BIN="${1:-$(pwd)/target/x86_64-unknown-linux-musl/release/vps-gate}"
if [[ ! -x "$BIN" ]]; then
  echo "error: binary not executable: $BIN" >&2
  exit 1
fi
if [[ "$(id -u)" -ne 0 ]]; then
  echo "error: run as root to manage temporary systemd unit & polkit rule" >&2
  exit 1
fi

TEST_USER="vpsgate_pk_$$"
UNIT="vpsgate-vet-$$.service"
UNIT_PATH="/run/systemd/system/$UNIT"
POLKIT_RULE="/etc/polkit-1/rules.d/99-vpsgate-vet-$$.rules"
WORK="$(mktemp -d /tmp/vps-gate-polkit.XXXXXX)"

cleanup() {
  systemctl stop "$UNIT" 2>/dev/null || true
  rm -f "$UNIT_PATH" "$POLKIT_RULE"
  systemctl daemon-reload 2>/dev/null || true
  userdel -r "$TEST_USER" 2>/dev/null || true
  rm -rf "$WORK"
}
trap cleanup EXIT

useradd -M -s /bin/sh "$TEST_USER"
usermod -p '*' "$TEST_USER"
chmod 755 "$WORK"
install -m 0755 -o root -g root "$BIN" "$WORK/vps-gate"
mkdir -p "$WORK/ledgers"
chown "$TEST_USER:$TEST_USER" "$WORK/ledgers"
chmod 0750 "$WORK/ledgers"

# 1. Create harmless transient-style dummy unit in /run/systemd/system
cat > "$UNIT_PATH" <<'EOF'
[Unit]
Description=Temporary vps-gate non-root systemctl restart vetting unit

[Service]
Type=oneshot
RemainAfterExit=yes
ExecStart=/usr/bin/true
EOF
systemctl daemon-reload
systemctl start "$UNIT"
BEFORE_ID="$(systemctl show -p InvocationID --value "$UNIT")"

# 2. Scope Polkit rule: allow ONLY TEST_USER to manage ONLY this exact unit
cat > "$POLKIT_RULE" <<EOF
polkit.addRule(function(action, subject) {
    if (action.id == "org.freedesktop.systemd1.manage-units" &&
        action.lookup("unit") == "$UNIT" &&
        subject.user == "$TEST_USER") {
        return polkit.Result.YES;
    }
});
EOF
chmod 0644 "$POLKIT_RULE"

# 3. Build policy from ops-agent.example.toml (enforcing Landlock FS + ABI v4 TCP deny_all)
PROFILE="$WORK/ops-polkit.toml"
sed \
  -e "s|/var/log/vps-gate/receipts.jsonl|$WORK/ledgers/ops.jsonl|g" \
  -e 's|landlock = "best_effort"|landlock = "enforce"|g' \
  -e "s|\"nginx\", \"caddy\", \"app.service\"|\"$UNIT\", \"ssh.service\"|g" \
  profiles/ops-agent.example.toml > "$PROFILE"
chmod 0644 "$PROFILE"

echo "=== Non-Root Polkit + Landlock systemctl restart Vetting ==="
echo "1. Non-root restart of scoped unit ($UNIT) under Landlock enforce"
runuser -u "$TEST_USER" -- env SSH_ORIGINAL_COMMAND="systemctl --no-pager restart $UNIT" "$WORK/vps-gate" --profile "$PROFILE"
AFTER_ID="$(systemctl show -p InvocationID --value "$UNIT")"
echo "    InvocationID rotated: $BEFORE_ID -> $AFTER_ID"
[[ -n "$AFTER_ID" && "$BEFORE_ID" != "$AFTER_ID" ]]

echo "2. Non-root restart of UNSCOPED unit (ssh.service) MUST be denied by Polkit even if allowlisted"
set +e
ERR_OUT="$(runuser -u "$TEST_USER" -- env SSH_ORIGINAL_COMMAND="systemctl --no-pager restart ssh.service" "$WORK/vps-gate" --profile "$PROFILE" 2>&1)"
RC_UNSCOPED=$?
set -e
[[ "$RC_UNSCOPED" -ne 0 ]]
echo "    Blocked by Polkit (exit $RC_UNSCOPED): $(head -n 1 <<< "$ERR_OUT")"

echo "3. Verify SHA-384 ledger + Landlock enforcement flags"
"$WORK/vps-gate" verify-ledger "$WORK/ledgers/ops.jsonl"
grep -q '"landlock_enforced":true' "$WORK/ledgers/ops.jsonl"
grep -q '"landlock_net_enforced":true' "$WORK/ledgers/ops.jsonl"

echo "NON-ROOT POLKIT + LANDLOCK SYSTEMCTL RESTART VETTING PASSED!"
