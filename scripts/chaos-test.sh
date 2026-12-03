#!/usr/bin/env bash
# chaos-test.sh - Chaos & resilience runner for kguard (Category F).
# Executes the Go chaos suite (crash recovery, ENOSPC audit handling, 64 MiB
# memory pressure) plus synthetic process bursts and optional /metrics scrape.
set -euo pipefail

METRICS_URL="${KGUARD_METRICS_URL:-http://127.0.0.1:9090/metrics}"

echo "[1/4] Running Go chaos & resilience suite (-race)..."
go test -v -race ./test/chaos/...

echo "[2/4] Running 50k-event bounded-memory & pipeline benchmarks..."
go test -v ./test/... -run TestHighLoad50kEventsMemoryBounded
go test -bench=. -benchmem ./test/...

if command -v stress-ng >/dev/null 2>&1; then
  echo "[3/4] stress-ng detected — to stress a live root agent run:"
  echo "  stress-ng --fork 4 --open 4 --timeout 15s"
else
  echo "[3/4] Running pure-bash fork/exec burst (1000 short-lived processes)..."
  for i in $(seq 1 200); do
    /bin/true &
    /bin/true &
    /bin/true &
    /bin/true &
    /bin/true &
    wait
  done
fi

echo "[4/4] Checking Prometheus /metrics endpoint (if kguard is running at $METRICS_URL)..."
if curl -fsS "$METRICS_URL" 2>/dev/null | grep -E "kguard_(events_received_total|events_dropped_total|proctree_entries|agent_memory_bytes)"; then
  echo "Metrics verified."
else
  echo "(kguard agent not currently running on $METRICS_URL — skipped live scrape)"
fi
