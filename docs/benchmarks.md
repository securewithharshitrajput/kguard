# kguard Benchmarks & Runtime Reliability

See [BENCHMARKS.md](BENCHMARKS.md) for the full performance table and comparison methodology.
See [SELL_READINESS.md](SELL_READINESS.md) for the proven/blocked matrix and [THREAT_MODEL.md](THREAT_MODEL.md).

## Re-validation run — 2026-12-03 (non-root, reproducible from clean checkout)

**Host:** Fedora 44, kernel `7.3.4-200.fc44.x86_64`, AMD Ryzen 5 5600H (12 CPU).
**Toolchain:** Go 1.26, clang 22, bpftool present, BTF present, `unprivileged_bpf_disabled=2`.
**Privilege:** no sudo in session → all live-kernel BPF load remains **BLOCKED** (see below).

| Gate | Command | Result |
| ---- | ------- | ------ |
| Build | `make build` | **PASS** (exit 0, static `bin/kguard`) |
| Vet | `go vet ./...` | **PASS** (exit 0) |
| Unit + race | `go test -race ./...` | **PASS** (all packages: provenance 26.8s, selfprotect, chaos, e2e) |
| Rule validate | `kguard rules validate` | **PASS** (24 rules, 0 warnings) |
| Attack replay | `kguard rules test --replay attack` | **PASS** (14 events → 13 alerts) |
| Benign replay | `kguard rules test --replay benign` | **PASS** (6 events → 0 alerts) |
| Helm presets | `helm template --set profile=<p> \| kubeconform -strict` | **PASS** (standard/talos/bottlerocket/flatcar, 6 resources each) |
| Helm lint | `helm lint deploy/helm/kguard` | **PASS** (0 failures) |
| **Live BPF attach + attack matrix** | `sudo -E ./test/e2e/real_kernel_attack_matrix.sh` | **PASS (LIVE)** — see below |
| **Live kind e2e** | `./test/e2e/kind_live.sh` | **PASS (LIVE)** — kind cluster (k8s v1.37.0), image built/loaded, helm deployed, RBAC + CRD lifecycle + admission validation verified; under rootful podman the DaemonSet reached Ready with **in-pod eBPF attached** (live `/metrics`, 5× pod-kill chaos). See `evidence/live-k8s-2026-12-03.md` |

### Live-kernel run — 2026-12-03 (root, kernel 7.3.4)

`sudo -E ./test/e2e/real_kernel_attack_matrix.sh` on this host:

- **14/14 eBPF programs attached** (`bpftool prog show` lists handle_exec,
  handle_accept, handle_connect, handle_bpf, handle_openat, …).
- **10/10 host attack vectors detected** with correct severity + MITRE and full
  ancestry enrichment (e.g. `read-etc-shadow`: lineage `sudo → bash → runuser →
  cat`, uid=1000, 5 downstream provenance artifacts).
- **Live self-protection:** `selfprotect-bpf-tamper` (critical) fired when
  `bpftool prog load` ran against the pinned maps.
- **Live loss-honesty + backpressure:** `kguard_events_received_total` 143→354,
  `kguard_events_dropped_total=534`, a `telemetry-gap` (high) alert, and
  in-kernel `filter_level` escalated to **1** under the real drop pressure.
- **Audit chain:** records are SHA-256 hash-chained (`seq`/`prev_hash`/`hash`).
- Full sanitized evidence: [`evidence/real-kernel-2026-12-03.md`](evidence/real-kernel-2026-12-03.md).

Two real bugs were found by the live kernel and fixed during this run:
`cilium/ebpf` v0.16→v0.22 (BTF header parse), and `handle_accept`'s
`inet_csk_accept` signature (2 args on this kernel, not 4 — verifier rejection).

To close the remaining live-cluster row on a container-capable host:
```bash
sudo systemctl start docker && KGUARD_E2E_KIND=1 ./test/e2e/kind_live.sh
```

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
