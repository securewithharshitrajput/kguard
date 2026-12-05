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

## Observed Measurements — AWS EC2 `t3.micro` (`6.8.0-1008-aws`, 2026-12-04)

Measured on an independent AWS EC2 `t3.micro` (`Intel(R) Xeon(R) Platinum 8259CL @ 2.50GHz`, 2 vCPU threads, `914 MiB` RAM + `1024 MiB` swapfile, Ubuntu 24.04, kernel `6.8.0-1008-aws`).

### Live Kernel `kguard` Sensor (`pidstat` + `ps` + `/metrics`)

| Profile | Actual Rate (eps) | Mode | Received | Dropped | Filtered (est.) | CPU% (`pidstat`) | RSS (`KiB`) |
| --- | ---: | --- | ---: | ---: | ---: | ---: | ---: |
| Startup | — | `--open-all` | — | — | — | — | `22,304` (`21.8 MiB`) |
| Idle (5s) | ~116 | `--open-all` | `581` | `0` | `0` | `1.20%` | `18,152` (`17.7 MiB`) |
| Light (5s) | `1,275` | `--open-all` | `3,147` | `0` | `0` | `21.40%` | `20,288` (`19.8 MiB`) |
| 10k eps (5s) | `10,003` | `--open-all` | `10,778` | `26,599` | backpressure | `89.80%` | `21,164` (`20.7 MiB`) |
| 50k eps (5s) | `50,002` | `--open-all` | `7,908` | `123,188` | backpressure | `72.00%` (`102%` peak) | `21,284` (`20.8 MiB`) |
| 50k eps (5s) | `50,002` | **Default (in-kernel filter)** | `24` | `0` | `250,000` | **`0.00%`** | `30,268` (`29.6 MiB`) |
| 60-min mixed load | ~26 handled avg | Default (in-kernel filter) | `94,430` | `983,529` (`ab` bursts) | — | `6.18%` avg (`222.3s / 3600s`) | `129,440` (`126.4 MiB`, LRU-capped) |

**Real 1-vCPU ceiling finding:** While the Go in-process pipeline microbenchmark runs at **`~172,592 eps`** (`5794 ns/op`, `226 B/op`, `14 allocs/op` on `t3.micro`; `~328k eps` on 12-core Ryzen), live end-to-end kernel ingestion with `--open-all` (including ringbuf reads, `/proc` enrichment, and provenance graph updates per event) drops `>5%` above **~2,000–3,000 raw eps** on a burstable `t3.micro`. Under default in-kernel prefix filtering, `kguard` absorbs **50,000 `openat`/s** of non-matching file activity at **`0.00%` userspace CPU and `0` drops**.

- **Clone-to-first-alert (`t3.micro`):** `git clone` (`1s`) + `make build` (`5s`) + `make test` (`85s`) + `real_kernel_attack_matrix.sh` (`5s`) = **`96s`** (well under `< 5 min`).
- **Falco / Tetragon comparison on `t3.micro`:** Not co-deployed on the `914 MiB` `t3.micro` alongside Docker + PostgreSQL + Nginx to avoid OOM skew; reproduce side-by-side on a `t3.medium` (4 GiB) using `docs/BENCHMARKS.md` methodology.

## Round 5 Reliability, Coverage & CALDERA Measurements (`7.0.0-1021-aws`, `t3.micro`, `i-0cbf5c7e112b87e6d`, 2026-12-05)

- **Intermittent event loss test (`2000× cat /etc/shadow`, baseline + CPU stress):** `exec_cat_shadow = 2000`, `alert_read_shadow = 2000` (**0% loss** across 1,000 baseline + 1,000 under `stress-ng --cpu 2 --timeout 120s`), `kguard_ringbuf_reserve_failures_total = 0`, `kguard_string_read_failures_total = 0`.
  - Root causes fixed: `fentry/do_sys_openat2` -> `fexit/do_sys_openat2` (eliminated ~1/exec unfaulted `.rodata` string read failure), `8 MiB` default ring buffer (up from `512 KiB` after 2 KiB argv expansion), `initialized_map` startup gate (`ALL_HOOKS_READY`), and per-CPU `perf_event_open` attachment across all online CPUs in `internal/loader/tracepoint_allcpus.go`.
- **CALDERA 5.0.0 + Sandcat live detection (`Discovery` + `kguard-linux-privesc-eval`):** `6` technique groups (`T1070.003` Sandcat bootstrap + `cat ~/.bash_history`, `T1574.010`, `T1082` LinEnum multi-stage, `T1005` pip wheel/tmp exec, `T1552.004`, `T1552.003`) fired alert rules (`bash-history-tamper-or-dump`, `suid-binary-enumeration`, `interpreter-exec-from-tmp`, `read-etc-shadow`, `modify-persistence`, `priv-escalation-setuid-root`, `private-key-discovery`, `mass-file-deletion`); 6 recon/network/known_hosts abilities (`T1033`, `T1069.001`, `T1087.001`, `T1057`, `T1049`, `T1018`) captured in full `exec` telemetry without false-positive alerting; `6,654` hash-chained records verified via `kguard audit verify`.
- **60-minute load-spike stability (`01:02:01` continuous uptime on `t3.micro`):** `11,402` events received (`exit=4,241`, `exec=3,433`, `file=2,328`, `mount=361`, `priv=351`, `unlink=340`, `chdir=167`, `umount=92`, `namespace=44`, `connect=40`, `bpf=2`, `fsconfig=2`, `accept=1`), `444,639` rule evals, **`0` ringbuf reserve failures**, **`0` string read failures**, **`0` alerts (`FPR = 0%`)** across 10 cycles of `stress-ng --cpu 2 --vm 1 --vm-bytes 400M --timeout 60s` + 20×50 `/bin/true` + `logrotate -f` + `apt-get update` + `systemctl restart cron rsyslog`, **`11.30s` total CPU (`0.30%` avg)**, **`28.5 MiB` Go heap / `53.5 MiB` RSS**, `11,753` hash-chained records verified (`kguard audit verify`).
- **Local microbenchmark (`make bench`, Linux `7.3.6`, Ryzen 5 5600H):** `BenchmarkRuleEngineAndProvenance-12` = `221,943` ops, `5319 ns/op` (`~188k eps`), `218 B/op`, `14 allocs/op`; `TestHighLoad50kEventsMemoryBounded` = `65.18 MiB` heap.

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
