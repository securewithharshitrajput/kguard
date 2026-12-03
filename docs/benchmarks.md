# kguard Benchmarks & Runtime Reliability

See [BENCHMARKS.md](BENCHMARKS.md) for the full performance table and comparison methodology.

## Observed Measurements (Linux 7.3.4, AMD Ryzen 5 5600H, 12 CPUs)

- **Time-to-first-alert (`scripts/demo-kind.sh` / `kind`):** **BLOCKED** on this laptop (`helm`, `kubectl`, `kind`, and `docker` not installed; `podman` unprivileged `/run/user/1000` read-only in sandbox). Script is implemented and syntax-verified (`bash -n`).
- **Single-core pipeline microbenchmark (`BenchmarkRuleEngineAndProvenance-12`):** `3083 ns/op`, `177 B/op`, `13 allocs/op` (~324,000 events/sec).
- **200k-event bounded LRU provenance test (`TestSustained200kEventsBoundedLRU`):** `nodes=20000`, `edges=50000`, `evictions=380502`, `40.4 allocs/event`, `heapAfter=83.38 MiB` (under `-race`).
- **CPU, Memory & Completeness Matrix (`TestPerformanceOverheadMatrix`, non-race):**
  - Baseline startup: `0.41 MiB` heap alloc (`3.50 MiB` heap sys)
  - Idle: `0.10%` of 1 core (`0.01%` node)
  - 10,000 events/sec: `27.04%` of 1 core (`2.25%` node), `received=5000`, `dropped=0`, `filtered=0`, `handled=5000`, `17.99 MiB` heap
  - 50,000 events/sec: `63.54%` of 1 core (`5.29%` node), `received=25000`, `dropped=0`, `filtered=0`, `handled=25000`, `61.59 MiB` heap (`56.13 MiB` non-race)
  - 100,000 events/sec: `66.69%` of 1 core (`5.56%` node), `received=50000`, `dropped=0`, `filtered=0`, `handled=50000`, `71.54 MiB` heap
- **Multi-CPU saturation drop-rate test (`TestRingbufSaturationAndMultiCPUAccounting`, 256-slot test ringbuf across 12 CPUs):**
  - 10,000 load: `dropped=8769` (87.69%), `handled=1231`, `received - dropped == handled` exact
  - 50,000 load: `dropped=43389` (86.78%), `handled=6611`, `received - dropped == handled` exact
  - 100,000 load: `dropped=87364` (87.36%), `handled=12636`, `received - dropped == handled` exact
  - Note: Live kernel host eBPF ringbuf saturation (`CAP_BPF`/root) is **BLOCKED** (`CapEff=0`, `sudo -n` unavailable).

## Quick Commands

```bash
make bench
go test -v ./test/... -run TestPerformanceOverheadMatrix
./scripts/chaos-test.sh
```
