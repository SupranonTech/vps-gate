#!/usr/bin/env bash
set -euo pipefail

# Non-destructive validator for scripts/harden_workbench_host.sh:
# verifies generated nftables rulesets (0-egress & --allow-egress) with `nft -c -f`,
# sysctl keys against /proc/sys, and sshd drop-in syntax + ForceCommand arguments with `sshd -t -f`.

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
TMP="$(mktemp -d /tmp/vps-gate-validate-harden.XXXXXX)"
trap 'rm -rf "$TMP"' EXIT

for mode in "no_egress" "with_egress"; do
  if [[ "$mode" == "no_egress" ]]; then
    "$SCRIPT_DIR/harden_workbench_host.sh" --dry-run --brain-user daemon --exec-user bin > "$TMP/$mode.out"
  else
    "$SCRIPT_DIR/harden_workbench_host.sh" --dry-run --brain-user daemon --exec-user bin --allow-egress 10.0.0.5:8080 > "$TMP/$mode.out"
  fi

  awk '/--- \[1\]/{f=1;next} /--- \[2\]/{f=0} f' "$TMP/$mode.out" > "$TMP/$mode.nft.body"
  printf 'table inet vps_gate_workbench\ndelete table inet vps_gate_workbench\n' > "$TMP/$mode.nft"
  cat "$TMP/$mode.nft.body" >> "$TMP/$mode.nft"
  nft -c -f "$TMP/$mode.nft"
  echo "nft -c -f ($mode): OK"
done

awk '/--- \[2\]/{f=1;next} /--- \[3\]/{f=0} f' "$TMP/no_egress.out" > "$TMP/sysctl.conf"
while IFS='=' read -r key val; do
  key="$(echo "$key" | xargs)"
  [[ -z "$key" || "$key" == \#* ]] && continue
  test -e "/proc/sys/${key//./\/}"
done < "$TMP/sysctl.conf"
echo "sysctl keys verified against /proc/sys: OK"

awk '/--- \[3\]/{f=1;next} /--- \[4\]/{f=0} f' "$TMP/no_egress.out" > "$TMP/90-vps-gate-workbench.conf"
grep -q 'ForceCommand /usr/local/bin/vps-gate --profile /etc/vps-gate/coding-workbench.toml' "$TMP/90-vps-gate-workbench.conf"
ssh-keygen -q -t ed25519 -N "" -f "$TMP/test_host_key"
cat > "$TMP/sshd_test.conf" <<EOF
HostKey $TMP/test_host_key
Include $TMP/90-vps-gate-workbench.conf
EOF
/usr/sbin/sshd -t -f "$TMP/sshd_test.conf"
echo "sshd -t -f + ForceCommand syntax: OK"
