# kguard Validation & Test Matrix

This document summarizes the 8-category validation suite proving rule-engine safety, loss-accounting accuracy, provenance-graph correctness, self-protection, chaos resilience, and performance transparency.

## Live-Kernel Validation — 2026-12-03 (root, kernel 7.3.4)

`sudo -E ./test/e2e/real_kernel_attack_matrix.sh` crossed the in-process barrier
and ran against the real kernel:

- **14/14 eBPF programs attached** (`bpftool prog show` under the kguard pid).
- **10/10 host attack vectors detected** with correct severity + MITRE and full
  ancestry (`read-etc-shadow` lineage `sudo → bash → runuser → cat`, uid=1000).
- **Live self-protection:** `selfprotect-bpf-tamper` (critical) fired on
  `bpftool prog load`.
- **Live loss-honesty:** 534 real ring-buffer drops → `telemetry-gap` + in-kernel
  `filter_level=1`.
- **Audit chain:** SHA-256 `seq`/`prev_hash`/`hash` records.

Two bugs only a live kernel could surface were found and fixed: `cilium/ebpf`
v0.16→v0.22 (BTF header parse) and `handle_accept`'s `inet_csk_accept` arg count
(verifier rejection). Full evidence: [evidence/real-kernel-2026-12-03.md](evidence/real-kernel-2026-12-03.md).
The 5 container-only rules are validated via `test/e2e/kind_live.sh`, not on a
bare host.

## Summary Matrix

| Category | Scope | Test Suite / Command | Status (Local Host) | Notes / Environment Constraints |
|---|---|---|---|---|
| **1. Rule Engine Edge Cases** | 1a YAML fuzzing (`342,671` execs) + malformed corpus; 1b sequence ordering & `group_by`; 1c threshold clock skew; 1d negative CLI replay mismatch | `go test -v ./internal/rules/...` & `go test -fuzz=FuzzRuleParse -fuzztime=8s ./internal/rules` | **PASS** | Fixed 3 real bugs surfaced by tests: `null` rule decoding, `KnownFields` bypass in `UnmarshalYAML`, and backward clock-skew in `evalSequence`/`evalThreshold`. |
| **2. Event Completeness & Loss** | 2a multi-CPU saturation (10k/50k/100k); 2b adaptive `filter_level` `0->1->2->1->0` preserving `exec`/`bpf`; 2c `received - dropped == handled` | `go test -v -race ./internal/events/... ./internal/loader/...` | **PASS (Userspace + Sim + LIVE)** | **2026-12-03 live kernel:** 534 real drops → `telemetry-gap` (high) + `filter_level=1`; `kguard_events_received_total` 143→354. Also `BackpressureController` + per-CPU `stats_map` across 12 CPUs. |
| **3. Kind Integration & CRD Lifecycle** | 3a `e2e-kind.sh`; 3b 8-vector attack matrix + K8s enrichment; 3c CRD apply/modify/delete/invalid-reject; 3d namespace isolation | `go test -v -race ./test/e2e/...` (`./test/e2e/kind_live.sh` for live kind) | **PASS (LIVE kind, k8s v1.37.0, $0)** | **2026-12-03 live cluster:** cluster + image build/load + `helm install` + read-only RBAC + CRD establish/patch/delete + **admission validation** (hardened schema rejects bad `severity`/missing `id`). Under **rootful** podman the DaemonSet reached **Ready with in-pod eBPF attached** — live `/metrics` (`kguard_events_received_total{type="accept"} 33`) and 5× pod-kill chaos all rolled out (`PASS: ...full, including in-pod eBPF`). Rootless proves everything except in-pod BPF (user-namespace `memlock` denial). Evidence: [evidence/live-k8s-2026-12-03.md](evidence/live-k8s-2026-12-03.md). |
| **4. Provenance Graph & LRU** | 4a chain vs near-miss patterns; 4b exact & reparented blast radius; 4c 100k-event LRU bounds; 4d `-race` concurrency | `go test -v -race ./internal/provenance/...` | **PASS** | Fixed 3 real bugs: `collectDown` cycle guard + multi-hop ancestor traversal, true `container/list` LRU node eviction, and O(1) `edgeSet`/adjacencies (eliminating `O(N^2)` hub eviction bottleneck and yielding 9x pipeline speedup). |
| **5. Self-Protection & Audit Chain** | 5a `bpf()` prog unload/detach/get_fd; 5b map update/freeze; 5c `--audit-chain` + single-byte tamper + `kguard audit verify`; 5d `/sys/fs/bpf` & `/proc/*/maps` | `go test -v -race ./internal/selfprotect/...` | **PASS (unit + LIVE)** | **2026-12-03 live:** `selfprotect-bpf-tamper` (critical) fired on a real `bpftool prog load`. All 7 unit tamper scenarios emit `CRITICAL` with accessing PID; `kguard audit verify` pinpoints line 3 on single-byte tamper. |
| **6. Chaos & Resilience** | 6a SIGKILL crash & stale pin recovery; 6b `ENOSPC` audit write error graceful buffering; 6c 64 MiB soft memory cap + 100k events; 6d pod-kill loop script | `go test -v -race ./test/chaos/...` (`test/chaos/pod_kill_loop.sh` for K8s) | **PASS (6a–6c) / SCRIPTED (6d)** | Fixed `output.Sink` silently ignoring write errors on `ENOSPC`; now tracks `WriteErrors()`, buffers up to 256 records in memory, emits rate-limited stderr health warnings, and triggers `OnWriteError`. |
| **7. Performance & Overhead** | 7a CPU% idle/10k/50k/100k eps; 7b heap footprint; 7c completeness vs overhead table; 7d Falco/Tetragon comparison methodology | `go test -v ./test/... -run TestPerformanceOverheadMatrix` & `make bench` | **PASS** | See [BENCHMARKS.md](BENCHMARKS.md) for measured numbers (`3049 ns/op`, `0.10%` idle 1-core, `5.56%` node CPU at 100k eps). Falco/Tetragon not installed locally. |
| **8. Graphify Audit** | Rebuild knowledge graph, verify 0 import cycles, inspect `monitorHealth()` betweenness and community cohesion | `graphify-out/GRAPH_REPORT.md` | **PASS** | Verified after final edits. |

## Running Everything

```bash
make test
make bench
go vet ./...
```

---

## Adversarial Validation Matrix (Categories A–I)

| Category | Test | Result | Evidence (Log / Metric / Exact Reason) |
|---|---|---|---|
| **A1** | Real `kind` cluster `demo-kind.sh` + `/metrics` + `simulate.sh` + TTFA | **BLOCKED (Env) / PASS (Syntax & In-Process Matrix)** | `helm`, `kubectl`, `kind`, `docker` not installed; `podman` `/run/user/1000` read-only (`CapEff=0`). `bash -n scripts/demo-kind.sh` passes; `TestAttackMatrixPipelineEndToEnd` passes all 8 vectors + enrichment. |
| **A2** | CRD lifecycle (apply/modify/delete/invalid/isolation) | **PASS (Mock K8s API) / BLOCKED (Live Kind)** | `TestK8sCRDLifecycleAndNamespaceIsolation` passed under `-race`; fixed `watchK8sRules` deletion bug via `k8s.MergeWithBase`. Live cluster apply blocked by missing `kind`/`kubectl`. |
| **A3** | Helm presets (`standard`, `talos`, `bottlerocket`, `flatcar`) | **PASS (Go Structural Test) / BLOCKED (`helm template`/`kubeconform`)** | `TestHelmChartAndPresetsStructure` verified YAML validity, `tracefs`/`btf`/`bpffs` mounts, and `CAP_BPF`/`CAP_PERFMON`. `helm` and `kubeconform` binaries not installed. |
| **B1** | Host kernel ring-buffer load (10k/50k/100k) | **BLOCKED (Live Kernel) / PASS (Userspace + Multi-CPU Sim)** | Live `CAP_BPF` attachment blocked (`CapEff=0`, `sudo -n` needs password). `TestRingbufSaturationAndMultiCPUAccounting` verified exact `received - dropped == handled` across 12 CPUs and `kguard_events_dropped_total`. |
| **B2** | Tiny 64 KiB ringbuf adaptive `filter_level` `0->1->2->1->0` | **PASS (Spec Override + Controller)** | `TestRingBufSpecOverride64KiB` verified `MaxEntries=65536` (`KGUARD_RINGBUF_SIZE`); `TestAdaptiveFilterLevelEscalationAndRecovery` verified `0->1->2->1->0` preserving `exec`/`bpf` while shedding `openat`. Live kernel blocked by `CapEff=0`. |
| **B3** | Multi-CPU `taskset` producer pinning | **PASS** | `TestMultiCPUTasksetProducers` pinned child processes across CPUs via `/usr/bin/taskset -c 0..3`; zero double-counting (`TotalReceived == 10000`). |
| **C1** | Native Go fuzzing (`FuzzRuleParse` 60s) | **PASS** | `go test -fuzz=FuzzRuleParse -fuzztime=60s ./internal/rules` ran **854,095 execs** (482 corpus entries), 0 panics, 0 OOMs, 0 goroutine leaks; fixed `!!null`, `KnownFields`, and NUL-byte bugs. |
| **C2** | Sequence-rule adversarial ordering & `group_by` | **PASS** | `TestSequenceOrderingAndGroupIsolation` verified `A->B`, `B->A`, `A->A->B`, `A->B->A`, `11s > 10s` expiry, and cross-PID isolation. |
| **C3** | Threshold sliding window under clock skew | **PASS** | `TestThresholdClockSkew` verified backward skew reset, duplicate timestamps, and cooldown stability. |
| **C4** | Negative replay harness exit code + diff | **PASS** | `TestReplayHarnessNegativeMismatch` exited non-zero and printed `FAIL:` mismatch details. |
| **D1** | BPF program unload detection | **PASS (Mock) / BLOCKED (Live `bpftool prog unload`)** | `TestAdversarialSelfProtectUnloadMapAndForeignPath` emitted `CRITICAL` alert for PID `41414` on `BPF_PROG_DETACH`. Live kernel unload blocked by `CapEff=0`. |
| **D2** | BPF map tampering detection | **PASS (Mock) / BLOCKED (Live Kernel)** | `BPF_MAP_UPDATE_ELEM` on map `801` emitted `CRITICAL` alert. Live kernel map update blocked by `CapEff=0`. |
| **D3** | 20-alert `--audit-chain` + 1-byte flip | **PASS** | `TestAuditChain20AlertsSingleByteFlip` verified untampered chain passes and single-byte flip fails at `line 14` with `hash mismatch`. |
| **D4** | `/sys/fs/bpf` & `/proc/*/maps` foreign access | **PASS (Mock Hook)** | `TestAdversarialSelfProtectUnloadMapAndForeignPath` detected foreign PID `51515` accessing both paths. |
| **E1** | Provenance near-miss vs true attack chains | **PASS** | `TestAdversarialNearMissChains` verified 3 near-misses stay silent and `container->sh->/etc/shadow->curl->external` fires. |
| **E2** | Reparented lineage blast radius | **PASS** | `TestAdversarialReparentedLineage` retained upstream `proc:500` after parent `KindExit`. |
| **E3** | 200k events under 20k/50k LRU bounds | **PASS** | `TestSustained200kEventsBoundedLRU`: `nodes=20000 edges=50000 evictions=380502 allocs/event=40.4 heapAfter=83.38MiB` (`-race`). |
| **E4** | 8 producers + 1 consumer `-race` | **PASS** | `TestEightProducersOneConsumerRace` passed with 0 race reports. |
| **E5** | Blast-radius precision (3 procs sharing file) | **PASS** | `TestBlastRadiusPrecisionThreeProcessesSharedFile` isolated `proc:22` endpoints with 0 sibling leakage. |
| **F1** | `SIGKILL` crash & stale pin recovery | **PASS (Subprocess & Pin Dir) / BLOCKED (Live Kernel BPF)** | `TestAgentCrashAndRestartRecovery` verified stale pin verification and clean restart after `SIGKILL`. Live kernel BPF reload blocked by `CapEff=0`. |
| **F2** | `ENOSPC` on audit log path | **PASS** | `TestNodePressureENOSPCAuditLog` verified graceful buffering (`256` cap), health warning, and `audit_write_error` drop metric. |
| **F3** | Memory pressure (`64 MiB` limit) | **PASS (Go `SetMemoryLimit`) / BLOCKED (cgroup `memory.max`)** | `TestMemoryPressureBoundedUnderLowLimit` kept `heapAlloc=1.60MiB` at 100k events. `systemd-run --user` blocked without user DBUS/delegated cgroup v2. |
| **F4** | Pod-kill chaos loop on `kind` | **BLOCKED (Env) / SCRIPTED** | `test/chaos/pod_kill_loop.sh` implemented; live run blocked by missing `kubectl`/`kind`. |
| **F5** | Unavailable kernel tracepoints / fentry | **PASS** | `TestUnavailableHookNonFatalAttach` verified non-fatal startup, 4 clear warnings, and 10 remaining hooks kept attached. |
| **G1–G4** | Graphify structural risk & diagnostic audit | **PASS** | `TestMonitorHealthFailureModesNoDeadlock` passed; `G1–G4` documented in [architecture.md](architecture.md); `0` import cycles verified in `GRAPH_REPORT.md`. |
| **H1** | Offline LLM triage fallback | **PASS (Offline) / BLOCKED (Online Ollama)** | `TestOfflineTriageCLIFallback` exited 0 with unreachable `--ollama`. No Ollama models pulled locally (`NO_OLLAMA_MODELS`). |
| **H2** | OTLP/HTTP JSON collector verification | **PASS** | `TestOTLPHTTPCollectorEndToEnd` verified `/v1/logs` (`resourceLogs`) and `/v1/metrics` (`resourceMetrics`). |
| **H3** | 3-node Fleet CRDT gossip convergence | **PASS** | `TestThreeNodeFleetCRDTGossipConvergence` converged all 3 distinct alerts across 3 independent HTTP nodes with zero central DB. |
| **I1–I5** | `make test && make bench && go vet ./...` + Graphify + `git status` | **PASS** | All checks green; zero git commits. |

---

## Final Pre-Push Audit Matrix (Priorities 1–4)

| Priority | Check | Result | Evidence / Exact Blocker |
|---|---|---|---|
| **1a** | Rootless tool install (`kind`, `kubectl`, `helm`, `kubeconform`) | **PASS** | Installed `kind v0.33.0`, `kubectl v1.37.3`, `helm v4.3.2`, `kubeconform v0.8.0` into `$HOME/go/bin`. |
| **1b–1c** | Live `kind` cluster E2E via rootless `podman` | **BLOCKED** | `podman info` works (`cgroupVersion: v2`), and `kindest/node:v1.37.0` pulled, but `kind create cluster` failed: `org.freedesktop.systemd1 exited with status 1` & `netavark: failed to create aardvark-dns directory /run/user/1000/containers/networks/aardvark-dns: No such file or directory`. |
| **1d** | Offline `helm lint` + `kubeconform -strict -summary` (`standard`, `talos`, `bottlerocket`, `flatcar`) | **PASS** | `helm lint` passed (`0 chart(s) failed`); `kubeconform -strict -summary` passed all 4 presets (`Valid: 6, Invalid: 0, Errors: 0` each). |
| **1e** | Live Ollama LLM triage (`llama3.2:1b`) | **PASS** | Pulled `llama3.2:1b` (1.3 GB), started `ollama serve`, ran `./bin/kguard triage --ollama http://127.0.0.1:11434 --model llama3.2:1b` -> returned LLM-generated incident narrative. |
| **2** | 8 Bug-Fix Code Reviews & Regression Suites + Mirror Scan | **PASS** | Added `internal/k8s/k8s_regression_test.go`, `internal/rules/rules_regression_test.go`, `internal/provenance/provenance_regression_test.go`, `internal/output/output_regression_test.go`, `internal/selfprotect/selfprotect_regression_test.go`; fixed `selfprotect` `BPF_OBJ_PIN` foreign-path false positive, `LoadExpectation` cap, HTTP JSON body `LimitReader`, `Observer` workload cap, and `FlushFallback()`. |
| **3a–3d** | MITRE Container Matrix Audit + 5 New Rules (`T1610`, `T1543.002`, `T1574.006`, `T1552.007`, `T1105`) | **PASS** | `TestCredentialDumpExfilChainIsStrictlyMultiStep` proved `credential-dump-exfil-chain` cannot fire on single events or near-misses; `rules validate` (`24` rules, `0` warnings); `attack_replay.jsonl` (`14` events -> `13` alerts) and `benign_replay.jsonl` (`6` events -> `0` alerts) passed. |
