# kguard Architecture & Graphify Structural Audit Notes

## Pipeline Overview

```
Linux Kernel (eBPF CO-RE: bpf/kguard.bpf.c)
  ├── tracepoints: exec, exit, openat2 (fallback), mount/umount, ptrace/process_vm_readv,
  │                setuid/setgid/capset, bpf, io_uring_{setup,enter,register}, fsconfig,
  │                chdir, init_module/finit_module, unlinkat, setns/unshare (all online CPUs)
  ├── fentry/fexit/kretprobe: fexit/do_sys_openat2 (all CPUs, fault-safe), tcp_connect, inet_csk_accept
  └── maps: events (8 MiB ringbuf), config_map, file_prefix_map, stats_map, initialized_map,
            zero_event_map, fsconfig_scratch, scratch
        │
        ▼
Userspace Go Pipeline (cmd/kguard/main.go)
  ├── internal/loader        (ringbuf reader, per-CPU tracepoint binder, stats_map poller, BackpressureController, SetInitialized)
  ├── internal/events        (2512-byte rawEvent decoder + op resolver, 2048-byte argv)
  ├── internal/proctree      (LRU-bounded process hierarchy, default 50k entries)
  ├── internal/enrich        (UID/container/K8s/SHA-256 enrichment with bounded caches)
  ├── internal/provenance    (O(1) edgeSet + LRU causal graph, 20k nodes / 50k edges)
  ├── internal/rules         (v1 + v2 sequence/threshold/graph_pattern engine + validator + replay)
  ├── internal/selfprotect   (bpf() & pin-path tamper monitor)
  ├── internal/explain       (structured explanations + optional Ollama triage/NL->YAML)
  ├── internal/output        (console, SHA-256 hash-chained JSONL with ENOSPC buffering, webhook)
  └── internal/metrics, otel, fleet, profile, compliance, k8s
```

## Graphify Structural Audit Notes (Category G)

### G1 — `monitorHealth()` Bridge Centrality
Graphify identified `monitorHealth()` in `cmd/kguard/main.go` as a cross-community bridge (`betweenness = 0.027` in the initial report). After extracting `BackpressureController` into `internal/loader/backpressure.go`, `monitorHealth()` serves purely as a lightweight 2-second coordination goroutine connecting `loader.Stats()`/`SetFilterLevel()` to `metrics`, `fleet`, `selfprotect`, `output`, and `otel`.
- **Why this is acceptable:** It owns no shared mutable domain state of its own; each subsystem maintains its own thread-safe state (`Collector`, `fleet.State`, `output.Sink`, `BackpressureController`).
- **Verification:** `cmd/kguard/health_test.go` (`TestMonitorHealthFailureModesNoDeadlock`) exercises concurrent ring-buffer drops, `VerifyPinnedIntegrity` failures, `ENOSPC` audit sink failures, and `stopCh` cancellation under `-race` with zero deadlocks or panics.

### G2 — "Provenance Graph & Rule Engine" Cohesion (`0.067`)
Graphify clusters `internal/provenance` and `internal/rules` together because `provenance.MatchPatterns()` evaluates `rules.GraphPatternSpec` while `rules` defines the YAML schema.
- **Trade-off:** Keeping the dependency strictly one-way (`provenance` -> `rules`) guarantees **0 import cycles** while letting `rules.Load` validate `graph_pattern` schemas alongside `match`/`sequence`/`threshold` rules. Splitting `GraphPatternSpec` into another package would add boilerplate without reducing coupling.

### G3 — Graphify Diagnostic `arity=unknown`
The Graphify Step 4.5 diagnostic reported:
`L6008 seen_keys arity=unknown`, `L6194 seen_keys arity=unknown`, `L11245 seen_ids arity=unknown`.
Those line numbers come from **Graphify's own internal `producer_suppression_examples` regex scanner** scanning Graphify's extraction/bundled data (no Go or C file in `kguard` exceeds 600 lines). They are not AST extraction bugs in `kguard`.

### G4 — Verified `INFERRED` Edges on `runCmd()`
Graphify flagged two `INFERRED` edges from `runCmd()` (`cmd/kguard/main.go`) to `.ExportAlert()` and `.Record()`. Direct code inspection confirms both are real call sites in `runCmd()`:
- `prov.Record(e)` (`cmd/kguard/main.go:247`) and `observer.Record(e)` (`cmd/kguard/main.go:249`)
- `otlpExp.ExportAlert(ctx, rule, ev, expStr)` (`cmd/kguard/main.go:297`, inside the alert dispatch goroutine closure).

### G5 — 2026-12-04 Refresh: `Collector` / `Loader` Bridges & Low-Cohesion Communities
After the cross-kernel portability fixes and AWS validation docs (`914` nodes, `2,346` edges, `63` communities, `0` new import cycles):
- **New god-node / bridge entries:** `Collector` (`24` edges, `betweenness=0.023`) and `Loader` (`22` edges, `betweenness=0.018`) reflect `metrics.Collector` aggregating counters across the loader/rule/provenance pipeline and `internal/loader` adding `AttachKretprobe` + `fentry/do_sys_openat2` fallback + `readerMu` lifecycle synchronization.
- **Low-cohesion communities:** `Project Docs & Changelog` (`0.045`), `Default Detection Rules` (`0.060`), `eBPF Loader & Bytecode` (`0.062`), and `Local LLM & Fleet Peer Sync` (`0.080`) cluster multi-section YAML/Markdown/Go glue across files rather than tight single-package coupling; no package import cycles were introduced.

### G6 — Phase 1 Fixes Refresh: `reserve_event()` & `submit_reserved()` God Nodes (`0` Import Cycles)
After implementing per-CPU ringbuf/string failure counters, `initialized_map` attach-order gating, `2048`-byte argv capture, and the 10 new kernel hooks (`KindIoUring`, `KindFsconfig`, `KindChdir`, `KindModuleLoad`, `KindUnlink`, `KindNamespace`) and moving `ringbuf_loss_test.go` into `internal/loader` (`package loader`):
- **Import cycles:** **0** (resolved the prior `internal/events/ringbuf_loss_test.go <-> internal/loader/loader.go` cycle).
- **New god nodes:** `reserve_event()` (`29` edges) and `submit_reserved()` (`26` edges) in `bpf/kguard.bpf.c` now centralize initialization gating, self-PID exclusion, `bpf_ringbuf_reserve()` failure accounting, and per-kind received counters across all 24 eBPF probes.
