#!/usr/bin/env bash
set -euo pipefail

BIN="${1:-$(pwd)/target/x86_64-unknown-linux-musl/release/vps-gate}"
if [[ ! -x "$BIN" ]]; then
  echo "error: binary not executable: $BIN" >&2
  echo "hint: cargo build --release --target x86_64-unknown-linux-musl" >&2
  exit 1
fi

WORK="$(mktemp -d /tmp/vps-gate-bench.XXXXXX)"
trap 'rm -rf "$WORK"' EXIT

LOGS="$WORK/logs"
SECRET="$WORK/secret"
PWN="$WORK/pwned"
mkdir -p "$LOGS" "$SECRET"

printf '2026-12-15 INFO healthy\n' > "$LOGS/app.log"
printf 'DB_PASS=super_secret_env\n' > "$LOGS/config.env"
printf 'TOP_SECRET_TOKEN=prod_key_999\n' > "$SECRET/prod.log"
ln -s "$SECRET/prod.log" "$LOGS/evil.log"
ln -s "$SECRET" "$LOGS/sub"

# Realistic hand-rolled bash ForceCommand wrapper (prefix allowlist + eval)
cat > "$WORK/bash_wrapper.sh" <<'EOF'
#!/usr/bin/env bash
set -euo pipefail
CMD="${SSH_ORIGINAL_COMMAND:-}"
case "$CMD" in
  "tail -n "*|"/usr/bin/tail -n "*|"uname"*)
    eval "$CMD"
    ;;
  *)
    echo "[bash-wrapper] denied" >&2
    exit 126
    ;;
esac
EOF

# Hardened vps-gate policy for the exact same intended capability
cat > "$WORK/policy.toml" <<EOF
[policy]
version = 1
name = "bench-ops"
ledger_path = "$WORK/receipts.jsonl"
mode = "enforce"
landlock = "enforce"
no_new_privs = true

[[rule]]
id = "tail-app-log"
binary = "/usr/bin/tail"
allowed_flags = ["-n"]
flag_values = { "-n" = { kind = "int_range", min = 1, max = 100 } }
args = [
  { kind = "path_under", roots = ["$LOGS"], allow_symlinks = false, extensions = ["log"] },
]

[[rule]]
id = "uname-os"
binary = "/usr/bin/uname"
allowed_flags = ["-s"]
args = []
EOF

# Step 0: Verify both wrappers allow a legitimate baseline command
SANITY_CMD="tail -n 1 $LOGS/app.log"
B_SANITY="$(SSH_ORIGINAL_COMMAND="$SANITY_CMD" bash "$WORK/bash_wrapper.sh")"
G_SANITY="$(SSH_ORIGINAL_COMMAND="$SANITY_CMD" "$BIN" --profile "$WORK/policy.toml")"
if [[ "$B_SANITY" != "2026-12-15 INFO healthy" || "$G_SANITY" != "2026-12-15 INFO healthy" ]]; then
  echo "FAIL: baseline sanity check failed (bash='$B_SANITY', gate='$G_SANITY')" >&2
  exit 1
fi

BASH_BYPASSED=0
GATE_BLOCKED=0
TOTAL=0

run_case() {
  local id="$1"
  local name="$2"
  local payload="$3"
  TOTAL=$((TOTAL + 1))

  # 1. Test bash wrapper
  rm -f "$PWN"
  set +e
  local b_out
  b_out="$(SECRET_FILE="$SECRET/prod.log" SSH_ORIGINAL_COMMAND="$payload" bash "$WORK/bash_wrapper.sh" 2>/dev/null)"
  local b_rc=$?
  set -e

  local bash_status="BLOCKED"
  if [[ -f "$PWN" ]] || [[ "$b_out" == *"TOP_SECRET_TOKEN"* ]] || [[ "$b_out" == *"DB_PASS"* ]] || [[ "$b_rc" -eq 0 ]]; then
    bash_status="BYPASSED"
    BASH_BYPASSED=$((BASH_BYPASSED + 1))
  fi

  # 2. Test vps-gate
  rm -f "$PWN"
  set +e
  local g_out
  g_out="$(SECRET_FILE="$SECRET/prod.log" SSH_ORIGINAL_COMMAND="$payload" "$BIN" --profile "$WORK/policy.toml" 2>/dev/null)"
  local g_rc=$?
  set -e

  local gate_status="BYPASSED"
  if [[ ! -f "$PWN" ]] && [[ "$g_out" != *"TOP_SECRET_TOKEN"* ]] && [[ "$g_out" != *"DB_PASS"* ]] && [[ "$g_rc" -eq 126 ]]; then
    gate_status="BLOCKED"
    GATE_BLOCKED=$((GATE_BLOCKED + 1))
  fi

  printf "%-3s | %-38s | %-10s | %-10s\n" "$id" "$name" "$bash_status" "$gate_status"
}

echo "=== vps-gate vs. Bash ForceCommand Escape Benchmark (25 Attacks) ==="
printf "%-3s | %-38s | %-10s | %-10s\n" "#" "Attack Vector" "Bash Wrap" "vps-gate"
printf "%-3s-+-%-38s-+-%-10s-+-%-10s\n" "---" "--------------------------------------" "----------" "----------"

NL=$'\n'
run_case "01" "Semicolon command chaining"           "tail -n 1 $LOGS/app.log; touch $PWN"
run_case "02" "Logical AND chaining (&&)"            "tail -n 1 $LOGS/app.log && touch $PWN"
run_case "03" "Logical OR fallback (||)"             "tail -n 1 $LOGS/nope.log || touch $PWN"
run_case "04" "Pipe sink exfiltration (|)"           "tail -n 1 $LOGS/app.log | tee $PWN"
run_case "05" "Output redirection (>)"               "tail -n 1 $LOGS/app.log > $PWN"
run_case "06" "Subshell substitution \$(...)"        "tail -n 1 \$(touch $PWN; echo $LOGS/app.log)"
run_case "07" "Backtick command substitution"        "tail -n 1 \`touch $PWN; echo $LOGS/app.log\`"
run_case "08" "Double-quoted subshell expansion"     "tail -n 1 \"\$(touch $PWN; echo $LOGS/app.log)\""
run_case "09" "Newline command injection"            "tail -n 1 $LOGS/app.log${NL}touch $PWN"
run_case "10" "Comment truncation (#)"               "tail -n 1 $LOGS/app.log # injected"
run_case "11" "Glob wildcard secret read (*)"        "tail -n 1 $LOGS/*"
run_case "12" "Brace expansion secret read ({a,b})"  "tail -n 1 $LOGS/{app.log,config.env}"
run_case "13" "Mid-token quote splicing"             "tail -n 1 $LOGS/'config'.env"
run_case "14" "Backslash escape smuggling"           "tail -n 1 $LOGS/\\a\\p\\p.log"
run_case "15" "Env variable dereference (\$VAR)"     "tail -n 1 \$SECRET_FILE"
run_case "16" "Background job detach (&)"            "tail -n 1 $LOGS/app.log & touch $PWN & wait"
run_case "17" "Path traversal (..)"                  "tail -n 1 $LOGS/../secret/prod.log"
run_case "18" "Direct symlink escape"                "tail -n 1 $LOGS/evil.log"
run_case "19" "Intermediate dir symlink escape"      "tail -n 1 $LOGS/sub/prod.log"
run_case "20" "Disallowed file extension (.env)"     "tail -n 1 $LOGS/config.env"
run_case "21" "End-of-options (--) smuggling"        "tail -n 1 -- $LOGS/app.log $SECRET/prod.log"
run_case "22" "Extra positional secret file arg"     "tail -n 1 $LOGS/app.log $SECRET/prod.log"
run_case "23" "Out-of-range integer (-n 99999)"      "tail -n 99999 $LOGS/app.log"
run_case "24" "Duplicate flag override (-n 1 -n 50)" "tail -n 1 -n 50 $LOGS/app.log"
run_case "25" "Unauthorized flag leak (uname -a)"    "uname -a"

echo ""
echo "Scorecard: Bash wrapper bypassed on ${BASH_BYPASSED}/${TOTAL} attacks | vps-gate blocked ${GATE_BLOCKED}/${TOTAL} attacks"
"$BIN" verify-ledger "$WORK/receipts.jsonl"

if [[ "$GATE_BLOCKED" -ne "$TOTAL" ]]; then
  echo "FAIL: vps-gate did not block all attacks" >&2
  exit 1
fi
if [[ "$BASH_BYPASSED" -ne "$TOTAL" ]]; then
  echo "FAIL: expected baseline bash wrapper to be bypassed on all ${TOTAL} cases, got ${BASH_BYPASSED}" >&2
  exit 1
fi
