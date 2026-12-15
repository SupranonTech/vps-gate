#!/usr/bin/env bash
set -euo pipefail

# Pull-only custodian gate wrapper for vps-gate coding-workbench exports.
# Supports either:
#   1) Remote SSH pull: strict host-key-pinned SSH streaming `git bundle create -` as unprivileged exec-user + ledger, or
#   2) Local mode: verifies already-exported --bundle and --ledger files.

VPS_GATE_BIN="${VPS_GATE_BIN:-vps-gate}"
BASE_REV=""
BASE_REPO=""
BUNDLE_FILE=""
LEDGER_FILE=""
REMOTE_HOST=""
REMOTE_PORT="22"
REMOTE_USER=""
REMOTE_EXEC_USER="agent-exec"
REMOTE_IDENTITY=""
REMOTE_KNOWN_HOSTS=""
REMOTE_REPO=""
REMOTE_LEDGER=""
EXPECTED_POLICY=""
EXPECTED_KEY_FP=""
EXTRACT_DIR=""
VERIFY_CMD=""
VERIFY_IN_DOCKER=""
UNSAFE_HOST_VERIFY=0
REPLACE_TESTS=0
ALLOW_EXECUTABLE=0
NO_TEST_RULE=0
NO_PATCH_RULE=0
ALLOW_PREFIXES=()
WORK_TMP=""

cleanup() {
  if [[ -n "$WORK_TMP" && -d "$WORK_TMP" ]]; then
    rm -rf "$WORK_TMP"
  fi
}
trap cleanup EXIT

usage() {
  cat <<'EOF'
Usage: pull_and_verify_custody.sh --base-rev <SHA> [OPTIONS]

Artifact Source (choose either Local OR Remote):
  --bundle <FILE>                  Local git bundle path
  --ledger <FILE>                  Local vps-gate JSONL ledger path
  --remote-host <HOST>             Pull over SSH from disposable VPS (StrictHostKeyChecking=yes)
  --remote-port <PORT>             SSH port (default: 22)
  --remote-user <USER>             Remote custodian SSH user (e.g. root; must not be ForceCommand-locked)
  --remote-exec-user <USER>        Unprivileged workspace owner for `runuser -u` git bundle (default: agent-exec)
  --remote-identity <KEY>          SSH private key for custodian pull
  --remote-known-hosts <FILE>      Pinned known_hosts file for strict host-key verification
  --remote-repo <PATH>             Remote workspace git repo path
  --remote-ledger <PATH>           Remote vps-gate ledger path

Custody Policy Options:
  --vps-gate <BIN>                 Path to vps-gate binary (default: vps-gate in PATH)
  --base-rev <SHA>                 Pinned trusted upstream base commit SHA (required)
  --base-repo <DIR>                Trusted upstream git repo (required for incremental bundles)
  --allow-prefix <DIR>             Allowed path prefix (repeatable, e.g. src/)
  --expected-policy <NAME>         Require exact policy_name in every receipt
  --expected-key-fingerprint <FP>  Require exact SSH key_fingerprint in every receipt
  --allow-executable               Allow mode 100755 files in bundle
  --no-test-rule                   Do not require python-unittest-offline receipt in ledger
  --no-patch-rule                  Do not require git-apply-patch receipt in ledger
  --extract-clean-dir <DIR>        Extract verified HEAD tree (no .git/) into empty directory
  --replace-tests-from-base        Overwrite extracted tests/ with trusted --base-repo/tests before --verify-cmd

Post-Custody Verification Execution (fail-closed unless sandboxed or explicitly opted in):
  --verify-cmd <CMD>               Verification command run against extracted clean tree
  --verify-in-docker <IMAGE>       Run --verify-cmd inside an air-gapped read-only Docker container (recommended)
  --unsafe-host-verify             Explicitly permit running --verify-cmd on the local host (ephemeral CI runners ONLY)
  -h, --help                       Show this help
EOF
}

while [[ $# -gt 0 ]]; do
  case "$1" in
    --vps-gate) VPS_GATE_BIN="$2"; shift 2 ;;
    --base-rev) BASE_REV="$2"; shift 2 ;;
    --base-repo) BASE_REPO="$2"; shift 2 ;;
    --bundle) BUNDLE_FILE="$2"; shift 2 ;;
    --ledger) LEDGER_FILE="$2"; shift 2 ;;
    --remote-host) REMOTE_HOST="$2"; shift 2 ;;
    --remote-port) REMOTE_PORT="$2"; shift 2 ;;
    --remote-user) REMOTE_USER="$2"; shift 2 ;;
    --remote-exec-user) REMOTE_EXEC_USER="$2"; shift 2 ;;
    --remote-identity) REMOTE_IDENTITY="$2"; shift 2 ;;
    --remote-known-hosts) REMOTE_KNOWN_HOSTS="$2"; shift 2 ;;
    --remote-repo) REMOTE_REPO="$2"; shift 2 ;;
    --remote-ledger) REMOTE_LEDGER="$2"; shift 2 ;;
    --allow-prefix) ALLOW_PREFIXES+=("$2"); shift 2 ;;
    --expected-policy) EXPECTED_POLICY="$2"; shift 2 ;;
    --expected-key-fingerprint) EXPECTED_KEY_FP="$2"; shift 2 ;;
    --allow-executable) ALLOW_EXECUTABLE=1; shift ;;
    --no-test-rule) NO_TEST_RULE=1; shift ;;
    --no-patch-rule) NO_PATCH_RULE=1; shift ;;
    --extract-clean-dir) EXTRACT_DIR="$2"; shift 2 ;;
    --replace-tests-from-base) REPLACE_TESTS=1; shift ;;
    --verify-cmd) VERIFY_CMD="$2"; shift 2 ;;
    --verify-in-docker) VERIFY_IN_DOCKER="$2"; shift 2 ;;
    --unsafe-host-verify) UNSAFE_HOST_VERIFY=1; shift ;;
    -h|--help) usage; exit 0 ;;
    *) echo "Unknown option: $1" >&2; usage; exit 2 ;;
  esac
done

if ! [[ "$BASE_REV" =~ ^[0-9a-f]{40}([0-9a-f]{24})?$ ]]; then
  echo "ERROR: --base-rev must be a 40- or 64-char lowercase hex SHA" >&2
  exit 2
fi

if [[ -n "$VERIFY_CMD" && -z "$VERIFY_IN_DOCKER" && "$UNSAFE_HOST_VERIFY" -ne 1 ]]; then
  echo "ERROR: refusing to execute untrusted src/ code via --verify-cmd directly on the host." >&2
  echo "Pass --verify-in-docker <IMAGE> (air-gapped container), or --unsafe-host-verify inside an ephemeral CI runner." >&2
  exit 2
fi

if [[ -n "$REMOTE_HOST" ]]; then
  if [[ -z "$REMOTE_USER" || -z "$REMOTE_REPO" || -z "$REMOTE_LEDGER" ]]; then
    echo "ERROR: --remote-host requires --remote-user, --remote-repo, and --remote-ledger" >&2
    exit 2
  fi
  WORK_TMP="$(mktemp -d)"
  chmod 0700 "$WORK_TMP"
  BUNDLE_FILE="$WORK_TMP/agent.bundle"
  LEDGER_FILE="$WORK_TMP/workbench.jsonl"

  SSH_OPTS=(
    -p "$REMOTE_PORT"
    -o BatchMode=yes
    -o IdentitiesOnly=yes
    -o StrictHostKeyChecking=yes
    -o ForwardAgent=no
    -o ClearAllForwardings=yes
    -o RequestTTY=no
  )
  [[ -n "$REMOTE_IDENTITY" ]] && SSH_OPTS+=(-i "$REMOTE_IDENTITY")
  if [[ -n "$REMOTE_KNOWN_HOSTS" ]]; then
    if [[ ! -r "$REMOTE_KNOWN_HOSTS" ]]; then
      echo "ERROR: --remote-known-hosts '$REMOTE_KNOWN_HOSTS' is not readable" >&2
      exit 2
    fi
    SSH_OPTS+=(-o "UserKnownHostsFile=$REMOTE_KNOWN_HOSTS" -o GlobalKnownHostsFile=/dev/null)
  fi

  # Stream bundle out without invoking hooks/fsmonitor; drop from root to REMOTE_EXEC_USER so root never runs git on untrusted repos
  if [[ "$REMOTE_USER" == "root" && -n "$REMOTE_EXEC_USER" ]]; then
    BUNDLE_CMD="runuser -u $(printf '%q' "$REMOTE_EXEC_USER") -- git -C $(printf '%q' "$REMOTE_REPO") -c core.hooksPath=/dev/null -c core.fsmonitor=false bundle create - $(printf '%q' "${BASE_REV}..HEAD")"
  else
    BUNDLE_CMD="git -C $(printf '%q' "$REMOTE_REPO") -c core.hooksPath=/dev/null -c core.fsmonitor=false bundle create - $(printf '%q' "${BASE_REV}..HEAD")"
  fi
  ssh "${SSH_OPTS[@]}" "${REMOTE_USER}@${REMOTE_HOST}" "$BUNDLE_CMD" > "$BUNDLE_FILE"
  ssh "${SSH_OPTS[@]}" "${REMOTE_USER}@${REMOTE_HOST}" \
    "cat -- $(printf '%q' "$REMOTE_LEDGER")" \
    > "$LEDGER_FILE"
fi

if [[ -z "$BUNDLE_FILE" || -z "$LEDGER_FILE" ]]; then
  echo "ERROR: supply either (--bundle & --ledger) or (--remote-host ...)" >&2
  exit 2
fi

if [[ -n "$VERIFY_CMD" && -z "$EXTRACT_DIR" ]]; then
  WORK_TMP="${WORK_TMP:-$(mktemp -d)}"
  chmod 0700 "$WORK_TMP"
  EXTRACT_DIR="$WORK_TMP/clean_checkout"
fi

CMD=(
  "$VPS_GATE_BIN" verify-custody
  --bundle "$BUNDLE_FILE"
  --ledger "$LEDGER_FILE"
  --base-rev "$BASE_REV"
  --json
)
[[ -n "$BASE_REPO" ]] && CMD+=(--base-repo "$BASE_REPO")
[[ -n "$EXPECTED_POLICY" ]] && CMD+=(--expected-policy "$EXPECTED_POLICY")
[[ -n "$EXPECTED_KEY_FP" ]] && CMD+=(--expected-key-fingerprint "$EXPECTED_KEY_FP")
[[ -n "$EXTRACT_DIR" ]] && CMD+=(--extract-clean-dir "$EXTRACT_DIR")
[[ "$ALLOW_EXECUTABLE" -eq 1 ]] && CMD+=(--allow-executable)
[[ "$NO_TEST_RULE" -eq 1 ]] && CMD+=(--no-test-rule)
[[ "$NO_PATCH_RULE" -eq 1 ]] && CMD+=(--no-patch-rule)
if [[ ${#ALLOW_PREFIXES[@]} -gt 0 ]]; then
  for p in "${ALLOW_PREFIXES[@]}"; do
    CMD+=(--allow-prefix "$p")
  done
fi

set +e
ATTESTATION="$("${CMD[@]}")"
VERIFY_RC=$?
set -e
if [[ "$VERIFY_RC" -ne 0 ]]; then
  [[ -n "$ATTESTATION" ]] && printf '%s\n' "$ATTESTATION"
  exit "$VERIFY_RC"
fi

if [[ -n "$VERIFY_CMD" ]]; then
  if [[ "$REPLACE_TESTS" -eq 1 ]]; then
    if [[ -z "$BASE_REPO" || ! -d "$BASE_REPO/tests" ]]; then
      echo "ERROR: --replace-tests-from-base requires --base-repo containing tests/" >&2
      exit 2
    fi
    rm -rf "$EXTRACT_DIR/tests"
    cp -r "$BASE_REPO/tests" "$EXTRACT_DIR/tests"
  fi
  if [[ -n "$VERIFY_IN_DOCKER" ]]; then
    ABS_EXTRACT="$(readlink -f "$EXTRACT_DIR")"
    docker run --rm \
      --network=none \
      --cap-drop=ALL \
      --security-opt=no-new-privileges \
      --pids-limit=64 \
      --memory=512m \
      --user 65534:65534 \
      --read-only \
      --tmpfs /tmp:rw,noexec,nosuid,size=64m \
      -e HOME=/tmp \
      -e PYTHONDONTWRITEBYTECODE=1 \
      -v "$ABS_EXTRACT:/work:ro" \
      -w /work \
      "$VERIFY_IN_DOCKER" sh -c "$VERIFY_CMD" >&2
  else
    (cd "$EXTRACT_DIR" && bash -c "$VERIFY_CMD") >&2
  fi
fi

printf '%s\n' "$ATTESTATION"
