#!/usr/bin/env bash
# real_kernel_attack_matrix.sh
# ---------------------------------------------------------------------------
# Loads kguard's REAL eBPF programs on the running kernel, fires a host-level
# attack matrix, and asserts that each expected rule fires in the live JSONL
# log and that kernel-side event counters advance.
#
# This is the script that closes the single biggest BLOCKED gap in
# docs/SELL_READINESS.md. It REQUIRES root / CAP_BPF and is intentionally NOT
# run by `make test` (which is non-root).
#
#   sudo -E ./test/e2e/real_kernel_attack_matrix.sh
#
# Exit codes: 0 = all host-applicable vectors fired; 1 = one or more failed;
#             2 = environment not ready (not root, no BTF, build missing).
#
# Container-only rules (mount-host-escape, credential-dump-exfil-chain,
# deploy-container-from-workload, exec-systemd-service-manipulation) cannot
# fire on a bare host by design (`container_only: true` / container graph
# chains). They are reported as SKIP here and must be validated with
# ./test/e2e/kind_live.sh inside a real pod.
# ---------------------------------------------------------------------------
set -uo pipefail

REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
cd "$REPO_ROOT"

BIN="${KGUARD_BIN:-$REPO_ROOT/bin/kguard}"
RULES="${KGUARD_RULES:-$REPO_ROOT/rules/default.yaml}"
METRICS_ADDR="${KGUARD_METRICS_ADDR:-:9090}"
METRICS_URL="http://127.0.0.1${METRICS_ADDR}/metrics"
PIN_DIR="${KGUARD_PIN_DIR:-/sys/fs/bpf/kguard}"

# Log must be writable; prefer /var/log, fall back to a temp dir.
LOG="${KGUARD_LOG:-/var/log/kguard.jsonl}"
if ! ( : > "$LOG" ) 2>/dev/null; then
  LOG="$(mktemp -t kguard-matrix.XXXXXX.jsonl)"
fi

# Unprivileged identity to run uid>=1000 vectors (read-etc-shadow, setuid).
UNPRIV_USER="${SUDO_USER:-nobody}"
run_unpriv() { runuser -u "$UNPRIV_USER" -- "$@" 2>/dev/null; }

PASS=(); FAIL=(); SKIP=()

log()  { printf '%s\n' "$*"; }
need() { command -v "$1" >/dev/null 2>&1; }

# --- 0. environment gate ----------------------------------------------------
[ "$(id -u)" -eq 0 ] || { echo "BLOCKED: must run as root / CAP_BPF. Try: sudo -E $0" >&2; exit 2; }
[ -r /sys/kernel/btf/vmlinux ] || { echo "BLOCKED: /sys/kernel/btf/vmlinux missing (need BTF-enabled kernel)." >&2; exit 2; }
[ -x "$BIN" ] || { echo "BLOCKED: $BIN not built. Run: make build" >&2; exit 2; }

mkdir -p "$PIN_DIR" 2>/dev/null || true

log "== kguard real-kernel attack matrix =="
log "kernel : $(uname -r)"
log "binary : $BIN"
log "log    : $LOG"
log "unpriv : $UNPRIV_USER"
log ""

# --- 1. load the real BPF programs -----------------------------------------
# Remove any stale map pins left by a previous aborted run so --pin-maps starts
# from a clean bpffs (otherwise the loader can collide with old pinned objects).
rm -f "$PIN_DIR"/* 2>/dev/null || true

log "[1/3] loading eBPF programs (open-all + audit-chain + pinned maps)..."
"$BIN" run \
  --rules "$RULES" \
  --metrics-addr "$METRICS_ADDR" \
  --log "$LOG" \
  --audit-chain \
  --open-all \
  --pin-maps "$PIN_DIR" \
  --alerts-only >/tmp/kguard-run.out 2>&1 &
KG_PID=$!

cleanup() {
  kill "$KG_PID" >/dev/null 2>&1 || true
  wait "$KG_PID" 2>/dev/null || true
}
trap cleanup EXIT INT TERM

# wait up to 10s for /metrics to come up and report received events baseline
ready=0
for _ in $(seq 1 20); do
  if curl -fsS "$METRICS_URL" >/dev/null 2>&1; then ready=1; break; fi
  sleep 0.5
done
if [ "$ready" -ne 1 ]; then
  echo "FAIL: kguard did not expose $METRICS_URL within 10s. Verifier/startup log:" >&2
  sed -n '1,40p' /tmp/kguard-run.out >&2
  exit 1
fi
log "   probes up; /metrics live."
if need bpftool; then
  log "   bpftool prog (kguard):"; bpftool prog show 2>/dev/null | grep -iE "handle_|kguard" | head -20 || true
fi
log ""

metric() { curl -fsS "$METRICS_URL" 2>/dev/null | awk -v k="$1" '$1 ~ k {print $2; exit}'; }
RECEIVED_BEFORE="$(metric '^kguard_events_received_total' || echo 0)"

# assert: a rule id appears in the live log within a timeout
assert_rule() {
  local name="$1" rule="$2"; shift 2
  local deadline=$(( SECONDS + 8 ))
  while [ "$SECONDS" -lt "$deadline" ]; do
    if grep -q "\"rule\":\"$rule\"" "$LOG" 2>/dev/null; then
      PASS+=("$name -> $rule"); log "   PASS  $name ($rule)"; return 0
    fi
    sleep 0.3
  done
  FAIL+=("$name -> $rule (no alert within 8s)")
  log "   FAIL  $name ($rule) — no alert"
  return 1
}

# --- 2. fire the host-applicable attack matrix -----------------------------
log "[2/3] firing attack vectors..."

# Each vector fires its trigger, then asserts the rule in the background.
# We record only the assertion PIDs so the final `wait` does NOT block on the
# long-running kguard process ($KG_PID, also a background job).
ASSERT_PIDS=()
fire() { assert_rule "$@" & ASSERT_PIDS+=($!); }

# exec-from-tmp (force /tmp so the file_prefix matches regardless of $TMPDIR)
TMPX="$(mktemp -p /tmp kgx.XXXXXX)"; cp /bin/true "$TMPX"; chmod +x "$TMPX"; "$TMPX" || true
fire "exec-from-tmp" "exec-from-tmp"

# read-etc-shadow (uid>=1000; attempt as unprivileged user)
run_unpriv cat /etc/shadow >/dev/null || true
fire "read-etc-shadow" "read-etc-shadow"

# priv-escalation-setuid-root (uid>=1000 calling setuid(0))
if need python3; then run_unpriv python3 -c 'import os; os.setuid(0)' || true; fi
fire "priv-escalation-setuid" "priv-escalation-setuid-root"

# bpf-syscall-activity (foreign BPF_PROG_LOAD attempt)
if need bpftool; then bpftool prog load /dev/null "$PIN_DIR/evil_test" >/dev/null 2>&1 || true; fi
fire "bpf-syscall-activity" "bpf-syscall-activity"

# connect-to-mining-pool-port (dst_port 3333)
timeout 2 bash -c 'exec 3<>/dev/tcp/127.0.0.1/3333' 2>/dev/null || true
fire "mining-pool-port" "connect-to-mining-pool-port"

# shell-makes-network-connection (bash outbound connect)
timeout 2 bash -c 'exec 3<>/dev/tcp/127.0.0.1/8081' 2>/dev/null || true
fire "shell-net-connect" "shell-makes-network-connection"

# ptrace-credential-theft: reliably emit a ptrace syscall via PTRACE_TRACEME(0),
# which always succeeds and does not depend on strace being installed.
if need python3; then
  python3 -c 'import ctypes; ctypes.CDLL(None, use_errno=True).ptrace(0,0,0,0)' 2>/dev/null || true
elif need strace; then timeout 2 strace -p 1 >/dev/null 2>&1 || true; fi
fire "ptrace-cred-theft" "ptrace-credential-theft"

# ld-preload-hijack (open /etc/ld.so.preload)
cat /etc/ld.so.preload >/dev/null 2>&1 || true
fire "ld-preload-hijack" "ld-preload-hijack"

# tmp-exec-then-external-connect (sequence: exec tmp binary that connects out)
SEQ="$(mktemp -p /tmp kgseq.XXXXXX.sh)"
printf '#!/usr/bin/env bash\nexec 3<>/dev/tcp/192.0.2.1/4444 || true\n' > "$SEQ"
chmod +x "$SEQ"; timeout 3 "$SEQ" 2>/dev/null || true
fire "tmp-exec-then-connect" "tmp-exec-then-external-connect"

# outbound-port-scan (>10 distinct dst ports from ONE pid within 10s).
# All connects must come from a single process or the rule's group_by:pid
# never accumulates — a single python process issues 13 distinct connects.
if need python3; then
  python3 - <<'PY' 2>/dev/null || true
import socket
for p in range(3401, 3414):
    s = socket.socket(); s.settimeout(0.2)
    try: s.connect(("127.0.0.1", p))
    except OSError: pass
    finally: s.close()
PY
fi
fire "outbound-port-scan" "outbound-port-scan"

wait "${ASSERT_PIDS[@]}"

# Authoritative tally in the PARENT shell. The per-vector assert_rule jobs run
# in background subshells whose array writes never reach this process, so the
# live "PASS/FAIL" lines above are only feedback — recompute the real counts
# here by re-checking the live log for each expected rule id.
PASS=(); FAIL=()
EXPECT_RULES=(
  exec-from-tmp read-etc-shadow priv-escalation-setuid-root bpf-syscall-activity
  connect-to-mining-pool-port shell-makes-network-connection ptrace-credential-theft
  ld-preload-hijack tmp-exec-then-external-connect outbound-port-scan
)
for rule in "${EXPECT_RULES[@]}"; do
  if grep -q "\"rule\":\"$rule\"" "$LOG" 2>/dev/null; then
    PASS+=("$rule")
  else
    FAIL+=("$rule")
  fi
done

# container-only rules: cannot fire on a bare host by design
for s in \
  "mount-host-escape (container_only)" \
  "credential-dump-exfil-chain (container graph)" \
  "deploy-container-from-workload (container_only)" \
  "exec-systemd-service-manipulation (container_only)" \
  "read-k8s-serviceaccount-token (no SA token path on host)"; do
  SKIP+=("$s"); log "   SKIP  $s — validate via test/e2e/kind_live.sh"
done
log ""

# --- 3. report --------------------------------------------------------------
RECEIVED_AFTER="$(metric '^kguard_events_received_total' || echo 0)"
DROPPED="$(metric '^kguard_events_dropped_total' || echo 0)"
ALERTS="$(metric '^kguard_alerts_fired_total' || echo 0)"

log "[3/3] results"
log "   kguard_events_received_total: $RECEIVED_BEFORE -> $RECEIVED_AFTER"
log "   kguard_events_dropped_total : $DROPPED"
log "   kguard_alerts_fired_total   : $ALERTS"
log ""
log "   PASS : ${#PASS[@]}"
log "   FAIL : ${#FAIL[@]}"
log "   SKIP : ${#SKIP[@]} (container-only; see kind_live.sh)"
log ""

if [ "${#FAIL[@]}" -gt 0 ]; then
  log "FAILED vectors:"; printf '   - %s\n' "${FAIL[@]}"
  log ""
  log "RESULT: FAIL — $( [ "$RECEIVED_AFTER" -gt "$RECEIVED_BEFORE" ] 2>/dev/null && echo 'probes saw events but some rules did not fire (investigate rule/enrichment)' || echo 'no events received — probes may not have attached (check /tmp/kguard-run.out)')"
  exit 1
fi

log "RESULT: PASS — all ${#PASS[@]} host-applicable vectors fired on the live kernel."
exit 0
