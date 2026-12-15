#!/usr/bin/env bash
set -euo pipefail

# Idempotent OS-level hardening for a disposable vps-gate coding-workbench VPS.
# Default mode is --dry-run (prints configs and checks current host state without modifying it).

BRAIN_USER="agent-brain"
EXEC_USER="agent-exec"
WORKSPACE="/srv/workspaces/app"
LEDGER_DIR="/var/log/vps-gate"
PROFILE_PATH="/etc/vps-gate/coding-workbench.toml"
VPS_GATE_BIN="/usr/local/bin/vps-gate"
MODE="dry-run"
ENABLE_HIDEPID=0
ALLOW_EGRESS=()

usage() {
  cat <<'EOF'
Usage: harden_workbench_host.sh [OPTIONS]

Options:
  --dry-run                    Print generated configs and audit host state (default)
  --apply                      Apply users, sysctl, nftables, and sshd drop-in (requires root)
  --brain-user <USER>          Agent orchestration user (default: agent-brain)
  --exec-user <USER>           Gated ForceCommand execution user (default: agent-exec)
  --workspace <DIR>            Workspace root owned by exec-user (default: /srv/workspaces/app)
  --ledger-dir <DIR>           Ledger directory owned by exec-user (default: /var/log/vps-gate)
  --profile <PATH>             Policy profile path (default: /etc/vps-gate/coding-workbench.toml)
  --binary <PATH>              vps-gate binary path (default: /usr/local/bin/vps-gate)
  --allow-egress <IP:PORT>     Allow brain-user TCP egress to a private inference endpoint (repeatable)
  --enable-hidepid             Also remount /proc with hidepid=2 (opt-in; verify container compatibility)
  -h, --help                   Show this help
EOF
}

while [[ $# -gt 0 ]]; do
  case "$1" in
    --dry-run) MODE="dry-run"; shift ;;
    --apply) MODE="apply"; shift ;;
    --brain-user) BRAIN_USER="$2"; shift 2 ;;
    --exec-user) EXEC_USER="$2"; shift 2 ;;
    --workspace) WORKSPACE="$2"; shift 2 ;;
    --ledger-dir) LEDGER_DIR="$2"; shift 2 ;;
    --profile) PROFILE_PATH="$2"; shift 2 ;;
    --binary) VPS_GATE_BIN="$2"; shift 2 ;;
    --allow-egress) ALLOW_EGRESS+=("$2"); shift 2 ;;
    --enable-hidepid) ENABLE_HIDEPID=1; shift ;;
    -h|--help) usage; exit 0 ;;
    *) echo "Unknown option: $1" >&2; usage; exit 2 ;;
  esac
done

if [[ "$MODE" == "apply" && "$(id -u)" -ne 0 ]]; then
  echo "ERROR: --apply requires root privileges" >&2
  exit 1
fi

if [[ ${#ALLOW_EGRESS[@]} -gt 0 ]]; then
  for ep in "${ALLOW_EGRESS[@]}"; do
    if ! [[ "$ep" =~ ^([0-9]{1,3}\.){3}[0-9]{1,3}:[0-9]{1,5}$ ]]; then
      echo "ERROR: --allow-egress '$ep' must be IPv4:PORT (e.g. 10.0.0.5:8080)" >&2
      exit 2
    fi
  done
fi

ensure_user() {
  local u="$1"
  if id -u "$u" >/dev/null 2>&1; then
    return 0
  fi
  if [[ "$MODE" == "apply" ]]; then
    useradd -m -s /bin/sh "$u"
    usermod -p '*' "$u"
  fi
}

ensure_user "$BRAIN_USER"
ensure_user "$EXEC_USER"

BRAIN_UID="$(id -u "$BRAIN_USER" 2>/dev/null || echo "<BRAIN_UID>")"
EXEC_UID="$(id -u "$EXEC_USER" 2>/dev/null || echo "<EXEC_UID>")"

EGRESS_RULES=""
if [[ ${#ALLOW_EGRESS[@]} -gt 0 ]]; then
  for ep in "${ALLOW_EGRESS[@]}"; do
    ip="${ep%:*}"
    port="${ep#*:}"
    EGRESS_RULES+="    meta skuid ${BRAIN_UID} ip daddr ${ip} tcp dport ${port} accept"$'\n'
  done
fi

NFT_CONF="$(cat <<EOF
table inet vps_gate_workbench {
  chain output {
    type filter hook output priority 0; policy accept;
    ct state established,related accept
    meta skuid { ${BRAIN_UID}, ${EXEC_UID} } oifname "lo" accept
    meta skuid { ${BRAIN_UID}, ${EXEC_UID} } ip daddr 127.0.0.0/8 accept
    meta skuid { ${BRAIN_UID}, ${EXEC_UID} } ip6 daddr ::1 accept
${EGRESS_RULES}    meta skuid { ${BRAIN_UID}, ${EXEC_UID} } reject with icmpx type admin-prohibited
  }
}
EOF
)"

SYSCTL_CONF="$(cat <<'EOF'
# vps-gate coding-workbench kernel hardening
fs.protected_hardlinks = 1
fs.protected_symlinks = 1
fs.protected_fifos = 2
fs.protected_regular = 2
fs.suid_dumpable = 0
kernel.dmesg_restrict = 1
kernel.kptr_restrict = 2
kernel.yama.ptrace_scope = 2
EOF
)"

SSHD_DROPIN="$(cat <<EOF
# vps-gate coding-workbench ForceCommand isolation for ${EXEC_USER}
PermitUserEnvironment no

Match User ${EXEC_USER}
    AuthenticationMethods publickey
    PasswordAuthentication no
    KbdInteractiveAuthentication no
    ExposeAuthInfo yes
    AllowTcpForwarding no
    AllowStreamLocalForwarding no
    AllowAgentForwarding no
    X11Forwarding no
    PermitTTY no
    PermitTunnel no
    PermitUserRC no
    AuthorizedKeysFile /etc/ssh/authorized_keys_vps_gate/%u
    ForceCommand ${VPS_GATE_BIN} --profile ${PROFILE_PATH}
EOF
)"

if [[ "$MODE" == "dry-run" ]]; then
  echo "=== DRY-RUN MODE (no host changes applied) ==="
  echo "--- [1] /etc/nftables.d/vps-gate-workbench.nft ---"
  printf '%s\n' "$NFT_CONF"
  echo "--- [2] /etc/sysctl.d/90-vps-gate-workbench.conf ---"
  printf '%s\n' "$SYSCTL_CONF"
  echo "--- [3] /etc/ssh/sshd_config.d/90-vps-gate-workbench.conf ---"
  printf '%s\n' "$SSHD_DROPIN"
  echo "--- [4] Current /proc mount options ---"
  grep -E ' /proc ' /proc/mounts || true
  exit 0
fi

TMP_STAGE="$(mktemp -d)"
trap 'rm -rf "$TMP_STAGE"' EXIT

chmod 0700 "/home/${BRAIN_USER}"
chmod 0750 "/home/${EXEC_USER}"
mkdir -p "$WORKSPACE" "$WORKSPACE/.workbench-tmp" "$LEDGER_DIR" /etc/vps-gate /etc/ssh/authorized_keys_vps_gate
chown "${EXEC_USER}:${EXEC_USER}" "$WORKSPACE" "$WORKSPACE/.workbench-tmp" "$LEDGER_DIR"
chmod 0700 "$WORKSPACE" "$WORKSPACE/.workbench-tmp" "$LEDGER_DIR"
chown root:root /etc/vps-gate /etc/ssh/authorized_keys_vps_gate
chmod 0755 /etc/vps-gate /etc/ssh/authorized_keys_vps_gate

printf '%s\n' "$SYSCTL_CONF" > "$TMP_STAGE/sysctl.conf"
install -m 0644 -o root -g root "$TMP_STAGE/sysctl.conf" /etc/sysctl.d/90-vps-gate-workbench.conf
sysctl -p /etc/sysctl.d/90-vps-gate-workbench.conf >/dev/null

mkdir -p /etc/nftables.d
printf 'table inet vps_gate_workbench\ndelete table inet vps_gate_workbench\n%s\n' "$NFT_CONF" > "$TMP_STAGE/workbench.nft"
nft -c -f "$TMP_STAGE/workbench.nft"
install -m 0640 -o root -g root "$TMP_STAGE/workbench.nft" /etc/nftables.d/vps-gate-workbench.nft
nft -f /etc/nftables.d/vps-gate-workbench.nft

if [[ ! -f /etc/nftables.conf ]]; then
  printf '#!/usr/sbin/nft -f\ninclude "/etc/nftables.d/vps-gate-workbench.nft"\n' > /etc/nftables.conf
  chmod 0750 /etc/nftables.conf
elif ! grep -q '/etc/nftables.d/vps-gate-workbench.nft' /etc/nftables.conf; then
  printf '\ninclude "/etc/nftables.d/vps-gate-workbench.nft"\n' >> /etc/nftables.conf
fi
systemctl enable nftables >/dev/null 2>&1 || true

mkdir -p /etc/ssh/sshd_config.d
SSHD_FILE="/etc/ssh/sshd_config.d/90-vps-gate-workbench.conf"
printf '%s\n' "$SSHD_DROPIN" > "$TMP_STAGE/sshd.conf"
install -m 0644 -o root -g root "$TMP_STAGE/sshd.conf" "$SSHD_FILE"
if ! sshd -t; then
  rm -f "$SSHD_FILE"
  echo "ERROR: sshd -t validation failed; rolled back $SSHD_FILE" >&2
  exit 1
fi
systemctl reload ssh 2>/dev/null || systemctl reload sshd 2>/dev/null || true

if [[ "$ENABLE_HIDEPID" -eq 1 ]]; then
  mount -o remount,hidepid=2 /proc
  echo "Applied /proc hidepid=2 remount (add 'proc /proc proc defaults,hidepid=2 0 0' to /etc/fstab for persistence)."
fi

echo "SUCCESS: Applied vps-gate workbench host hardening (brain=${BRAIN_USER}:${BRAIN_UID}, exec=${EXEC_USER}:${EXEC_UID})."
echo "Next: install the agent ForceCommand key into /etc/ssh/authorized_keys_vps_gate/${EXEC_USER} (root:${EXEC_USER} 0640):"
echo "  ${VPS_GATE_BIN} authorized-keys --binary ${VPS_GATE_BIN} --profile ${PROFILE_PATH} --pubkey <AGENT.pub> | sed 's/^/from=\"127.0.0.1\",/' > /etc/ssh/authorized_keys_vps_gate/${EXEC_USER}"
echo "  chown root:${EXEC_USER} /etc/ssh/authorized_keys_vps_gate/${EXEC_USER} && chmod 0640 /etc/ssh/authorized_keys_vps_gate/${EXEC_USER}"
