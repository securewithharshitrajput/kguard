# kguard Changelog (Local Pre-Push Summary)

## Overview (Phase 1–3)
kguard evolved from a minimal 4-hook eBPF monitor into a full-featured, readable eBPF endpoint and Kubernetes runtime security agent: expanding kernel telemetry (`openat`/`openat2`, `mount`/`umount2`, `ptrace`/`process_vm_readv`, `setuid`/`setgid`/`capset`, `bpf()`), adding Rule DSL v2 (negations, sequences, sliding-window thresholds, scoping validator, JSONL replay harness), bounding runtime memory (`proctree` LRU, `provenance` O(1) LRU), adding deterministic attack-chain detection and blast-radius tracing, optional local Ollama triage, observe-mode Seccomp/NetworkPolicy/deviation profile generation, compliance reporting (`cis-k8s`, `nsa-cisa`, `pci-dss`, `soc2`) with SHA-256 hash-chained audit logs, `selfprotect` eBPF integrity checks, OTLP/HTTP JSON export, decentralized CRDT fleet gossip, and Helm/CRD Kubernetes packaging.

## Bugs Found and Fixed During Adversarial Validation

| Category | Bug | Fix |
|---|---|---|
| **Cat 1 / C1** | `rules: [null]` YAML entry decoded silently without error | Added explicit `!!null` node rejection naming file and line number in `internal/rules/rules.go` (`parseRuleYAML`). |
| **Cat 1 / C1** | Unknown rule YAML fields (e.g. `min_port`/`max_port`) and huge anchors were ignored/unbounded | Enabled `yaml.Decoder.KnownFields(true)` + 4 MiB YAML size cap in `internal/rules/rules.go` and `replay.go` (`LoadExpectation`). |
| **Cat 1 / C1–C3** | NUL bytes in match strings, >24h windows, and backward clock-skew attacks in `evalSequence`/`evalThreshold` | Rejected NUL bytes and >24h durations in `internal/rules/validate.go`; reset stale future sequence/cooldown state on backward clock skew in `internal/rules/engine.go`. |
| **Cat 3 / A2** | `watchK8sRules` skipped reloading when `newSet.Len() == 0` (leaving ghost rules after CRD/namespace deletion) | Added `k8s.MergeWithBase` in `internal/k8s/k8s.go` and wired `watchK8sRules` in `cmd/kguard/main.go` to rebuild from base rules when CRDs are deleted. |
| **Cat 4 / E1–E4** | `provenance.Graph` used FIFO eviction, lacked `collectDown` cycle guard, and scanned hub `outEdges` linearly (`O(N^2)`) | Switched to `container/list` true LRU eviction, added cycle guards in `collectDown`, and indexed edges via `edgeSet` + `map[edgeKey]Edge` (`9x` pipeline speedup). |
| **Cat 5 / D** | `selfprotect.Inspect` flagged legitimate foreign `BPF_OBJ_PIN` under `/sys/fs/bpf` when `pinDir` was set | Scoped `BPF_OBJ_PIN`/`BPF_OBJ_GET` checks to `g.pinDir` (or `/sys/fs/bpf/kguard` when unset) in `internal/selfprotect/selfprotect.go`. |
| **Cat 6 / F2** | `output.Sink.writeJSON` silently discarded `ENOSPC`/write errors | Surfaced `WriteErrors()`, `LastWriteError()`, `OnWriteError`, rate-limited stderr health warnings, and 256-record `FlushFallback()` buffer in `internal/output/output.go`. |
| **Mirror Scan** | Unbounded HTTP JSON bodies in `fleet`/`k8s`/`explain` and unbounded `Observer.workloads` map | Added `io.LimitReader` caps (`4 MiB`/`16 MiB`) and `maxObservedWorkloads = 4096` in `internal/profile/profile.go`. |

## Blocked Categories & Exact Unblock Conditions
- **Live kernel eBPF load/saturation/self-protect (`B1`, `B2`, `D1`, `D2`, `F1`):** Blocked because test user runs with `CapEff=0` (no `CAP_BPF`/`root`, `sudo -n` unavailable). Unblock by running on a host with `CAP_BPF` + `CAP_PERFMON` or `sudo`.
- **Live `kind` Kubernetes cluster (`A1`, `A2`, `F4`):** `kind v0.33.0`, `kubectl v1.37.3`, `helm v4.3.2`, and `kubeconform v0.8.0` are installed in `$HOME/go/bin`, and `helm lint` + `kubeconform -strict` pass for all 4 presets (`standard`, `talos`, `bottlerocket`, `flatcar`), but `kind create cluster` via rootless `podman` failed on `org.freedesktop.systemd1 exited with status 1` / `netavark: /run/user/1000/containers/networks/aardvark-dns: No such file or directory`. Unblock on a host with rootful Docker or an active `logind`/systemd user session.
- **Live Ollama triage (`1e`):** Verified live against local `ollama serve` with `llama3.2:1b` (`kguard triage --ollama http://127.0.0.1:11434 --model llama3.2:1b`).
- **OS cgroup v2 `memory.max` (`F3`):** Blocked by missing root/delegated user DBUS session; Go soft limit (`debug.SetMemoryLimit(64 MiB)`) is verified.

## What a Reviewer Should Verify Before Production Deployment
1. Run `sudo ./bin/kguard run --rules rules/default.yaml --metrics-addr :9090 --audit-chain --log kguard.jsonl` and `./test/simulate.sh` on a kernel >= 5.8 host to validate live kernel probes.
2. Run `./test/e2e/kind_live.sh` on a host with rootful Docker to confirm live DaemonSet scheduling, `KguardRule` CRD hot-reload, and pod-kill chaos recovery.
3. Run `stress-ng --fork 4 --open 4 --timeout 30s` against a live root agent with `KGUARD_RINGBUF_SIZE=65536` to verify real kernel ring-buffer drop accounting and `filter_level` escalation end-to-end.
