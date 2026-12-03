# Graph Report - kguard  (2026-12-03)

## Corpus Check
- 25 files · ~43,988 words
- Verdict: corpus is large enough that graph structure adds value.

## Summary
- 845 nodes · 2133 edges · 55 communities (41 shown, 14 thin omitted)
- Extraction: 92% EXTRACTED · 8% INFERRED · 0% AMBIGUOUS · INFERRED: 167 edges (avg confidence: 0.86)
- Token cost: 0 input · 0 output

## Community Hubs (Navigation)
- Event Decoding & Ringbuf Loss
- eBPF Loader & Backpressure
- Docs (README.md)
- Kernel eBPF Probes (C)
- Rules (default.yaml)
- Prometheus Metrics & Console
- Helm Chart (values)
- Adaptive Profile Generator
- Helm Chart (kguard-crds)
- Causal Provenance & LRU Graph
- GitHub CI (release)
- Event Decoding & Ringbuf Loss
- Enrichment & LRU Proctree
- Causal Provenance & LRU Graph
- Explainability & Ollama Triage
- Visuals (architecture)
- Enrichment & LRU Proctree
- CLI Pipeline & Subcommands
- GitHub CI (ci)
- Rule DSL v2 & Fuzzer
- Tests (crd_sample.yaml)
- Visuals (social-preview)
- Event Decoding & Ringbuf Loss
- Rules (compliance-cis.yaml)
- Kubernetes CRD Watcher
- Docs (architecture.md)
- Rule DSL v2 & Fuzzer
- Rule DSL v2 & Fuzzer
- Rule DSL v2 & Fuzzer
- Causal Provenance & LRU Graph
- Rule DSL v2 & Fuzzer
- Helm Chart (Chart)
- Docs (BENCHMARKS.md)
- Audit Sink & Hash Chain
- Rule DSL v2 & Fuzzer
- Visuals (banner)
- Compliance Report Engine
- Docs (benchmarks.md)
- Docs (hardened-distros.md)
- Tests (kind_live.sh)
- Visuals (divider)
- Rule DSL v2 & Fuzzer
- Tests (demo-kind.sh)
- Tests (e2e-kind.sh)
- Tests (simulate.sh)
- Tests (attack_expect.yaml)
- Tests (chaos_test.go)
- Audit Sink & Hash Chain
- CLI Pipeline & Subcommands
- CLI Pipeline & Subcommands
- Audit Sink & Hash Chain
- Tests (chaos-test.sh)
- Tests (pod_kill_loop.sh)
- Tests (benign_expect.yaml)
- github.com/harry/kguard

## God Nodes (most connected - your core abstractions)
1. `Load()` - 26 edges
2. `runCmd()` - 25 edges
3. `Collector` - 24 edges
4. `Rule` - 22 edges
5. `Loader` - 21 edges
6. `Graph` - 18 edges
7. `monitorHealth()` - 17 edges
8. `Event` - 16 edges
9. `new_event()` - 16 edges
10. `Sink` - 16 edges

## Surprising Connections (you probably didn't know these)
- `runCmd()` --calls--> `Closed()`  [EXTRACTED]
  cmd/kguard/main.go → internal/loader/loader.go
- `NUL Byte, >24h Window & Backward Clock-Skew Fix` --rationale_for--> `Rule DSL v2 & Replay Harness`  [INFERRED]
  docs/CHANGELOG.md → README.md
- `YAML Null Rejection, KnownFields & 4 MiB Size Cap Fix` --rationale_for--> `Rule DSL v2 & Replay Harness`  [INFERRED]
  docs/CHANGELOG.md → README.md
- `Rule Engine Fuzzing (854,095 execs) & Sequence/Clock-Skew Tests` --conceptually_related_to--> `Rule DSL v2 & Replay Harness`  [INFERRED]
  docs/TESTING.md → README.md
- `T1105 Staged Tool Drop to /tmp (wget-curl-drop-to-tmp)` --conceptually_related_to--> `Rule DSL v2 & Replay Harness`  [INFERRED]
  rules/new_coverage_map.md → README.md

## Import Cycles
- 2-file cycle: `internal/events/ringbuf_loss_test.go -> internal/loader/loader.go -> internal/events/ringbuf_loss_test.go`

## Hyperedges (group relationships)
- **Kernel eBPF Event Collection & Ring Buffer** — assets_architecture_sched_process_exec, assets_architecture_sched_process_exit, assets_architecture_tcp_connect, assets_architecture_inet_csk_accept, assets_architecture_in_kernel_filter, assets_architecture_ring_buffer [EXTRACTED 1.00]
- **Go User-Space Detection Pipeline** — assets_architecture_loader, assets_architecture_events, assets_architecture_proctree, assets_architecture_enrich, assets_architecture_rules, assets_architecture_output [EXTRACTED 1.00]
- **kguard Core Technology and Framework Stack** — assets_banner_kguard, assets_banner_ebpf_core, assets_banner_linux_kernel_5_8, assets_banner_go, assets_banner_mitre_attck [EXTRACTED 1.00]
- **Horizontal Divider Visual Composition** — assets_divider_divider_svg, assets_divider_line_gradient, assets_divider_divider_line, assets_divider_center_diamond [EXTRACTED 1.00]
- **kguard Core Architecture Stack** — assets_social_preview_kguard, assets_social_preview_ebpf_core, assets_social_preview_go, assets_social_preview_mitre_attack_rules [EXTRACTED 1.00]
- **kguard Technology Stack Chips** — assets_social_preview_ebpf_core, assets_social_preview_go, assets_social_preview_mitre_attack_rules [EXTRACTED 1.00]

## Communities (55 total, 14 thin omitted)

### Community 1 - "eBPF Loader & Backpressure"
Cohesion: 0.05
Nodes (26): _KguardClose(), loadKguard(), loadKguardObjects(), Closed(), New(), TestRingBufSpecOverride64KiB(), TestUnavailableHookNonFatalAttach(), AttachResult (+18 more)

### Community 2 - "Docs (README.md)"
Cohesion: 0.07
Nodes (31): Blocked Live Kernel, Kind Podman & Cgroup v2 Conditions, kguard Changelog (Pre-Push Summary), kguard Next Validation Steps (Blocked Environment Gaps), SIGKILL Crash Recovery, ENOSPC Buffering & 64 MiB Memory Limit, Rule Engine Fuzzing (854,095 execs) & Sequence/Clock-Skew Tests, Kind E2E, Mock CRD Lifecycle & Helm/Kubeconform Presets, MITRE Container Matrix Audit & Attack/Benign Replay Validation, Multi-CPU Ringbuf Saturation & Adaptive Filter Level Testing (+23 more)

### Community 3 - "Kernel eBPF Probes (C)"
Cohesion: 0.11
Nodes (23): BPF_PROG(), count_filtered(), emit_open(), get_config(), get_stats(), handle_bpf(), handle_capset(), handle_exec() (+15 more)

### Community 4 - "Rules (default.yaml)"
Cohesion: 0.06
Nodes (38): chain, external_ip, file_prefix, max_depth, args_contains, comm, container_only, dst_port (+30 more)

### Community 5 - "Prometheus Metrics & Console"
Cohesion: 0.09
Nodes (8): monitorHealth(), readAlertsJSONL(), NodeSummary, State, alertKey, AlertRecord, Collector, Guard

### Community 6 - "Helm Chart (values)"
Cohesion: 0.05
Nodes (36): alertsOnly, auditChain, fleet, enabled, peers, hardenedDistro, image, pullPolicy (+28 more)

### Community 7 - "Adaptive Profile Generator"
Cohesion: 0.11
Nodes (20): writeObservedProfiles(), profileCmd(), chainHash(), formatAlert(), formatEvent(), DeviationRulesYAML(), Diff(), NetworkPolicyYAML() (+12 more)

### Community 8 - "Helm Chart (kguard-crds)"
Cohesion: 0.07
Nodes (34): apiVersion, kind, metadata, spec, apiVersion, kind, metadata, spec (+26 more)

### Community 9 - "Causal Provenance & LRU Graph"
Cohesion: 0.12
Nodes (24): TestKindJSONRoundTrip(), TestRawEventSize(), NewExporter(), TestExportAlertOTLP(), TestAdversarialNearMissChains(), TestAdversarialReparentedLineage(), TestBlastRadiusPrecisionThreeProcessesSharedFile(), TestEightProducersOneConsumerRace() (+16 more)

### Community 10 - "GitHub CI (release)"
Cohesion: 0.08
Nodes (23): runs-on, steps, jobs, docker, name, on, push, permissions (+15 more)

### Community 11 - "Event Decoding & Ringbuf Loss"
Cohesion: 0.11
Nodes (12): cpuStats, Kind, simRingbuf, bpfCmdName(), cstr(), Decode(), ParseKind(), resolveOp() (+4 more)

### Community 12 - "Enrichment & LRU Proctree"
Cohesion: 0.13
Nodes (6): Enricher, containerID(), k8sMetaFromProc(), procComm(), procPPID(), Tree

### Community 13 - "Causal Provenance & LRU Graph"
Cohesion: 0.13
Nodes (10): ipv4(), isExternalIP(), node, BlastRadiusReport, Edge, edgeKey, EdgeKind, Graph (+2 more)

### Community 14 - "Explainability & Ollama Triage"
Cohesion: 0.16
Nodes (11): LocalLLM, offlineNLRule(), offlineTriage(), stripCodeFences(), NewInClusterClient(), intAttr(), severityNumber(), strAttr() (+3 more)

### Community 15 - "Visuals (architecture)"
Cohesion: 0.23
Nodes (16): enrich (user, container, SHA-256 of binary), events (decode raw records into Go structs), in-kernel filter, inet_csk_accept (inbound connections), kguard Architecture Diagram, User Space Go kguard Pipeline, Linux Kernel (eBPF programs in C, CO-RE), loader (load + attach eBPF, read ring buffer) (+8 more)

### Community 16 - "Enrichment & LRU Proctree"
Cohesion: 0.18
Nodes (15): New(), NewWithLimit(), TestBoundedLRUEviction(), NewEngine(), TestMalformedInputsRejectedWithoutLeak(), Load(), TestAdversarialFarFuturePastClockSkewCannotHideSequence(), TestShippedRulesHeadroomAndDurations() (+7 more)

### Community 17 - "CLI Pipeline & Subcommands"
Cohesion: 0.22
Nodes (14): fatal(), main(), runCmd(), splitCSV(), usage(), auditCmd(), complianceCmd(), readEventsJSONL() (+6 more)

### Community 18 - "GitHub CI (ci)"
Cohesion: 0.13
Nodes (14): runs-on, steps, jobs, build, name, on, pull_request, push (+6 more)

### Community 19 - "Rule DSL v2 & Fuzzer"
Cohesion: 0.33
Nodes (10): Event, distinctValue(), eventTime(), groupKey(), pruneSeqMap(), pruneThreshMap(), Engine, seqProgress (+2 more)

### Community 20 - "Tests (crd_sample.yaml)"
Cohesion: 0.14
Nodes (13): apiVersion, kind, comm, event, metadata, name, description, id (+5 more)

### Community 21 - "Visuals (social-preview)"
Cohesion: 0.29
Nodes (13): Sample Alert: [high] webserver-spawns-shell, kguard Social Preview Banner, eBPF · CO-RE, eBPF-powered Linux endpoint monitor, Go, kguard (eBPF-powered Linux endpoint monitor), kguard Wordmark, MITRE ATT&CK rules (+5 more)

### Community 22 - "Event Decoding & Ringbuf Loss"
Cohesion: 0.18
Nodes (13): TestMonitorHealthFailureModesNoDeadlock(), newSimRingbuf(), TestAdaptiveFilterLevelEscalationAndRecovery(), TestMultiCPUTasksetProducers(), TestRingbufSaturationAndMultiCPUAccounting(), NewState(), TestCRDTConvergence(), NewBackpressureController() (+5 more)

### Community 23 - "Rules (compliance-cis.yaml)"
Cohesion: 0.17
Nodes (11): comm, container_only, event, max_uid, rules, compliance, description, id (+3 more)

### Community 24 - "Kubernetes CRD Watcher"
Cohesion: 0.33
Nodes (7): watchK8sRules(), compileRulesSlice(), MergeWithBase(), TestMergeWithBaseRemovesDeletedNamespaceRules(), TestFetchRulesEnforcesNamespaceIsolation(), Set, TestK8sCRDLifecycleAndNamespaceIsolation()

### Community 25 - "Docs (architecture.md)"
Cohesion: 0.25
Nodes (5): kguard Architecture & Graphify Structural Audit Notes, eBPF Tracepoints & fentry/fexit Hooks (exec, exit, openat, mount, ptrace, setuid, bpf, tcp_connect, inet_csk_accept), Linux Kernel eBPF CO-RE Layer (bpf/kguard.bpf.c), eBPF Maps (events ringbuf, config_map, file_prefix_map, stats_map), Userspace Go Pipeline (cmd/kguard/main.go & internal/* packages)

### Community 26 - "Rule DSL v2 & Fuzzer"
Cohesion: 0.25
Nodes (6): compileMatch(), ipInNets(), MatchSpec, SequenceSpec, SequenceStep, ThresholdSpec

### Community 27 - "Rule DSL v2 & Fuzzer"
Cohesion: 0.28
Nodes (6): AllKindNames(), checkOverlap(), isMatchEmpty(), validateMatchSpec(), ValidationIssue, ValidationReport

### Community 28 - "Rule DSL v2 & Fuzzer"
Cohesion: 0.31
Nodes (5): hasStage(), KguardRuleCRD, KguardRuleList, GraphPatternSpec, Rule

### Community 29 - "Causal Provenance & LRU Graph"
Cohesion: 0.22
Nodes (8): TestCredentialDumpExfilChainIsStrictlyMultiStep(), TestProvenanceTrueLRUAndCycleGuards(), TestAdversarialSelfProtectUnloadMapAndForeignPath(), New(), TestForeignBPFIntrospectionNoFalsePositive(), TestSelfProtectDetectsTamper(), TestSelfProtectTamperMatrix(), TestAgentCrashAndRestartRecovery()

### Community 30 - "Rule DSL v2 & Fuzzer"
Cohesion: 0.31
Nodes (8): anyInFold(), argsContainAny(), containsAny(), containsFold(), hasAnyPrefix(), matches(), namespaceAllowed(), portIn()

### Community 31 - "Helm Chart (Chart)"
Cohesion: 0.25
Nodes (7): apiVersion, appVersion, description, keywords, name, type, version

### Community 32 - "Docs (BENCHMARKS.md)"
Cohesion: 0.29
Nodes (7): Bounded Memory & LRU Eviction Under 100k Sustained Events (64 MiB Limit), Comparison Methodology vs. Falco and Tetragon, CPU, Memory & Event Completeness Matrix (Startup, Idle, 10k/50k/100k events/sec), Single-Core Pipeline Microbenchmark (BenchmarkRuleEngineAndProvenance-12: ~327,976 events/sec, 3049 ns/op), kguard Benchmarks & Overhead Transparency, Local Benchmark Reproduction Commands, Multi-CPU Ring-Buffer Saturation Accounting (received - dropped == handled)

### Community 33 - "Audit Sink & Hash Chain"
Cohesion: 0.29
Nodes (8): New(), NewSink(), TestENOSPCPropagatesAndBuffersUntilRecovery(), TestAuditChainVerifyAndTamperDetection(), VerifyAuditLog(), TestAuditChain20AlertsSingleByteFlip(), TestAuditChainCLIVerifyAndSingleByteTamper(), TestAttackMatrixPipelineEndToEnd()

### Community 34 - "Rule DSL v2 & Fuzzer"
Cohesion: 0.29
Nodes (8): decodeReplayLine(), LoadExpectation(), ReplayFile(), VerifyExpectations(), TestReplayHarness(), ReplayExpectation, ReplayHit, ReplayResult

### Community 35 - "Visuals (banner)"
Cohesion: 0.38
Nodes (7): eBPF CO-RE, Go, kguard, kguard Project Banner (SVG), Linux kernel >= 5.8, MITRE ATT&CK, Shield and Heartbeat Pulse Icon

### Community 36 - "Compliance Report Engine"
Cohesion: 0.33
Nodes (7): Control, Report, dedupSorted(), Format(), GenerateReport(), inferControls(), TestGenerateComplianceReport()

### Community 37 - "Docs (benchmarks.md)"
Cohesion: 0.29
Nodes (6): kguard Benchmarks & Runtime Reliability, TestSustained200kEventsBoundedLRU (20k nodes, 50k edges, 380502 evictions, 83.38 MiB -race), TestPerformanceOverheadMatrix (Idle 0.10% 1-core to 100k eps 66.69% 1-core / 5.56% node, 71.54 MiB heap), BenchmarkRuleEngineAndProvenance-12 (3083 ns/op, 177 B/op, 13 allocs/op, ~324k eps), TestRingbufSaturationAndMultiCPUAccounting (256-slot 12-CPU Exact Drop Accounting), Observed Benchmark Hardware & OS (Linux 7.3.4, AMD Ryzen 5 5600H, 12 CPUs)

### Community 38 - "Docs (hardened-distros.md)"
Cohesion: 0.53
Nodes (5): AWS Bottlerocket Helm Preset, Running kguard on Hardened and Immutable Linux Distributions, Flatcar Container Linux Helm Preset, Shared Kernel Requirements (Linux 5.8+, BTF, tracefs, bpffs), Talos Linux Helm Preset and Privileged PSS Guidance

### Community 39 - "Tests (kind_live.sh)"
Cohesion: 0.33
Nodes (4): DBUS_SESSION_BUS_ADDRESS, PATH, kind_live.sh script, XDG_RUNTIME_DIR

### Community 40 - "Visuals (divider)"
Cohesion: 0.60
Nodes (5): Rotated Center Diamond Emblem, Dark Navy, Cyan, and Emerald Palette, Horizontal Divider Line, Decorative Section Divider SVG, Cyan-Emerald Fade Linear Gradient (#line)

### Community 41 - "Rule DSL v2 & Fuzzer"
Cohesion: 0.50
Nodes (3): FuzzRuleParse(), parseRuleYAML(), ruleFile

## Knowledge Gaps
- **24 isolated node(s):** `github.com/harry/kguard`, `MITRE ATT&CK`, `kguard Wordmark`, `TestRingbufSaturationAndMultiCPUAccounting (256-slot 12-CPU Exact Drop Accounting)`, `eBPF Tracepoints & fentry/fexit Hooks (exec, exit, openat, mount, ptrace, setuid, bpf, tcp_connect, inet_csk_accept)` (+19 more)
  These have ≤1 connection - possible missing edges or undocumented components. (Counts symbols only; 252 node(s) total have ≤1 connection when file, concept and rationale nodes are included.)
- **14 thin communities (<3 nodes) omitted from report** — run `graphify query` to explore isolated nodes.

## Suggested Questions
_Questions this graph is uniquely positioned to answer:_

- **Why does `Collector` connect `Prometheus Metrics & Console` to `Event Decoding & Ringbuf Loss`, `Event Decoding & Ringbuf Loss`, `Enrichment & LRU Proctree`, `Event Decoding & Ringbuf Loss`?**
  _High betweenness centrality (0.025) - this node is a cross-community bridge._
- **Are the 7 inferred relationships involving `Load()` (e.g. with `TestMalformedInputsRejectedWithoutLeak()` and `TestAdversarialFarFuturePastClockSkewCannotHideSequence()`) actually correct?**
  _`Load()` has 7 INFERRED edges - model-reasoned connections that need verification._
- **What connects `github.com/harry/kguard`, `MITRE ATT&CK`, `kguard Wordmark` to the rest of the system?**
  _24 weakly-connected nodes found - possible documentation gaps or missing edges._
- **Should `eBPF Loader & Backpressure` be split into smaller, more focused modules?**
  _Cohesion score 0.052403846153846155 - nodes in this community are weakly interconnected._
- **Why does `monitorHealth()` connect `Prometheus Metrics & Console` to `Event Decoding & Ringbuf Loss`, `eBPF Loader & Backpressure`, `Adaptive Profile Generator`, `Event Decoding & Ringbuf Loss`, `Explainability & Ollama Triage`, `CLI Pipeline & Subcommands`, `Event Decoding & Ringbuf Loss`?**
  _High betweenness centrality (0.023) - this node is a cross-community bridge._
- **Should `Docs (README.md)` be split into smaller, more focused modules?**
  _Cohesion score 0.06767676767676768 - nodes in this community are weakly interconnected._
- **Why does `Loader` connect `eBPF Loader & Backpressure` to `Kubernetes CRD Watcher`, `Event Decoding & Ringbuf Loss`, `Prometheus Metrics & Console`?**
  _High betweenness centrality (0.017) - this node is a cross-community bridge._