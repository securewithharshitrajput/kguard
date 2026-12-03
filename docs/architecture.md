# kguard Architecture & Graphify Structural Audit Notes

## Pipeline Overview

```
Linux Kernel (eBPF CO-RE: bpf/kguard.bpf.c)
  ├── tracepoints: exec, exit, openat/openat2, mount/umount2, ptrace/process_vm_readv, setuid/setgid/capset, bpf
  ├── fentry/fexit: tcp_connect, inet_csk_accept
  └── maps: events (ringbuf), config_map, file_prefix_map, stats_map
        │
        ▼
Userspace Go Pipeline (cmd/kguard/main.go)
  ├── internal/loader        (ringbuf reader, stats_map poller, BackpressureController)
  ├── internal/events        (720-byte rawEvent decoder + op resolver)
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
