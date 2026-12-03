# kguard Benchmarks & Overhead Transparency

Measured on Linux (`7.3.4-200.fc44.x86_64`), AMD Ryzen 5 5600H (12 logical CPUs), Go 1.26 (`go test -bench=. -benchmem ./test/...` and `TestPerformanceOverheadMatrix`).

## Microbenchmark (Single-Core Pipeline)

| Benchmark | Throughput | ns/op | B/op | allocs/op |
|---|---:|---:|---:|---:|
| `BenchmarkRuleEngineAndProvenance-12` | ~327,976 events/sec | `3049` | `177` | `13` |

## CPU, Memory & Event Completeness Matrix

| Load Profile | Wall (s) | CPU (% of 1 core) | CPU (% of 12-core node) | Received | Dropped | Filtered | Handled | Heap Alloc (MiB) |
|---|---:|---:|---:|---:|---:|---:|---:|---:|
| Startup baseline | — | — | — | 0 | 0 | 0 | 0 | 0.41 |
| Idle | 0.201 | 0.10% | 0.01% | 0 | 0 | 0 | 0 | — |
| 10,000 events/sec | 0.500 | 27.04% | 2.25% | 5,000 | 0 | 0 | 5,000 | 17.99 |
| 50,000 events/sec | 0.500 | 63.54% | 5.29% | 25,000 | 0 | 0 | 25,000 | 56.13 |
| 100,000 events/sec | 0.500 | 66.69% | 5.56% | 50,000 | 0 | 0 | 50,000 | 71.54 |

*Note on environment:* These pipeline measurements drive the Go userspace pipeline (`proctree` + `provenance` + `rules.Engine` + `BackpressureController`) directly in-process because unprivileged user mode (`uid=1000`) lacks `CAP_BPF` for live kernel ringbuf attachment. Ring-buffer saturation accounting across 12 concurrent CPU producers (`events_10000`, `events_50000`, `events_100000`) is verified separately in `TestRingbufSaturationAndMultiCPUAccounting` (`internal/events/ringbuf_loss_test.go`), confirming `received - dropped == handled` with zero silent loss.

## Bounded Memory Under 100k Sustained Events

- `TestMemoryPressureBoundedUnderLowLimit` (`debug.SetMemoryLimit(64 MiB)`): 100,000 events processed with `proctree` capped at 10,000 entries, `provenance` capped at 10,000 nodes / 20,000 edges, `heapAlloc=1.60 MiB` post-GC.
- `TestBoundedMemoryLRUEviction100kEvents` (`DefaultMaxNodes=20000`, `DefaultMaxEdges=50000`): 100,000 events under `-race` with 80,502 LRU evictions and strict cap adherence.

## Comparison Methodology vs. Falco / Tetragon

Falco and Tetragon are not installed on this test host, so no live side-by-side numbers are reported here. To reproduce a side-by-side comparison in a `kind` or bare-metal cluster:
1. Deploy `kguard` (Helm chart), Falco (modern eBPF driver), and Tetragon sequentially on identical single-node workloads (`stress-ng --fork 4 --open 4 --timeout 60s`).
2. Record node CPU (`rate(container_cpu_usage_seconds_total[1m])`), RSS (`container_memory_working_set_bytes`), event drop counters (`kguard_events_dropped_total` vs Falco `scap_evt_drop`), and time-to-alert across the 8-vector matrix in `scripts/e2e-kind.sh`.
3. Reference baseline from literature ("An In-Depth Analysis of eBPF-Based System Security Tools"): Tetragon ~6.88% overhead without policy / ~9.79% with policy.

## Reproducing Locally

```bash
make bench
go test -v ./test/... -run TestPerformanceOverheadMatrix
./scripts/chaos-test.sh
```
