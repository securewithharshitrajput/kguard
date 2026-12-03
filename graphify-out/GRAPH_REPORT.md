# Graph Report - kguard  (2026-12-03)

## Corpus Check
- Corpus is ~43,989 words - fits in a single context window. You may not need a graph.

## Summary
- 839 nodes · 2241 edges · 52 communities (38 shown, 14 thin omitted)
- Extraction: 92% EXTRACTED · 8% INFERRED · 0% AMBIGUOUS · INFERRED: 171 edges (avg confidence: 0.86)
- Token cost: 0 input · 0 output

## Community Hubs (Navigation)
- CLI Agent & Health Tests
- eBPF Loader & Bytecode
- Local LLM & Fleet Peer Sync
- Project Docs & Changelog
- Kernel eBPF Probes
- Default Detection Rules
- Helm Chart Values
- Kubernetes CRDs
- Provenance & Event Adversarial Tests
- Event Enrichment Pipeline
- GitHub Release Workflow
- Kubernetes CRD Watcher
- Adaptive Profile Generator
- Event Decoding & Ringbuf Sim
- Network CIDR & Rule Matching
- Causal Provenance Graph
- Rule Engine Core
- CLI Subcommands & Audit
- Architecture Diagram SVG
- Ringbuf Saturation & Health Tests
- Process Tree LRU Cache
- GitHub CI Workflow
- Alert Formatting & OTel Sink
- Sample KguardRule CRD
- Social Preview Assets
- CIS Compliance Rules
- Rule Replay & CLI Tests
- Architecture Audit Docs
- Helm Chart Metadata
- Benchmarks & Overhead Docs
- Audit Chain & ENOSPC Tests
- Rule String Match Helpers
- Project Banner SVG
- Runtime Benchmark Results Docs
- Hardened Linux Distros Guide
- Live Kind E2E Script
- Section Divider SVG
- Compliance Report Generator
- Rule YAML Parser & Fuzzing
- Kind Demo Script
- Kind E2E CI Script
- Attack Simulation Script
- Attack Replay Expectations
- Chaos ENOSPC Mock Writer
- Audit Envelope JSON
- Health Failing Writer Mock
- Health Mock Error Type
- Audit ENOSPC Mock Writer
- Chaos Test Runner Script
- Chaos Pod Kill Script
- Benign Replay Expectations
- Go Module Definition

## God Nodes (most connected - your core abstractions)
1. `Event` - 29 edges
2. `Load()` - 26 edges
3. `runCmd()` - 25 edges
4. `Collector` - 24 edges
5. `Rule` - 22 edges
6. `Loader` - 21 edges
7. `Graph` - 19 edges
8. `monitorHealth()` - 17 edges
9. `New()` - 17 edges
10. `new_event()` - 16 edges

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

## Communities (52 total, 14 thin omitted)

### Community 1 - "eBPF Loader & Bytecode"
Cohesion: 0.05
Nodes (26): _KguardClose(), loadKguard(), loadKguardObjects(), Closed(), New(), TestRingBufSpecOverride64KiB(), TestUnavailableHookNonFatalAttach(), AttachResult (+18 more)

### Community 2 - "Local LLM & Fleet Peer Sync"
Cohesion: 0.06
Nodes (14): monitorHealth(), LocalLLM, NodeSummary, State, offlineNLRule(), offlineTriage(), stripCodeFences(), intAttr() (+6 more)

### Community 3 - "Project Docs & Changelog"
Cohesion: 0.07
Nodes (31): Blocked Live Kernel, Kind Podman & Cgroup v2 Conditions, kguard Changelog (Pre-Push Summary), kguard Next Validation Steps (Blocked Environment Gaps), SIGKILL Crash Recovery, ENOSPC Buffering & 64 MiB Memory Limit, Rule Engine Fuzzing (854,095 execs) & Sequence/Clock-Skew Tests, Kind E2E, Mock CRD Lifecycle & Helm/Kubeconform Presets, MITRE Container Matrix Audit & Attack/Benign Replay Validation, Multi-CPU Ringbuf Saturation & Adaptive Filter Level Testing (+23 more)

### Community 4 - "Kernel eBPF Probes"
Cohesion: 0.11
Nodes (23): BPF_PROG(), count_filtered(), emit_open(), get_config(), get_stats(), handle_bpf(), handle_capset(), handle_exec() (+15 more)

### Community 5 - "Default Detection Rules"
Cohesion: 0.06
Nodes (38): chain, external_ip, file_prefix, max_depth, args_contains, comm, container_only, dst_port (+30 more)

### Community 6 - "Helm Chart Values"
Cohesion: 0.05
Nodes (36): alertsOnly, auditChain, fleet, enabled, peers, hardenedDistro, image, pullPolicy (+28 more)

### Community 7 - "Kubernetes CRDs"
Cohesion: 0.07
Nodes (34): apiVersion, kind, metadata, spec, apiVersion, kind, metadata, spec (+26 more)

### Community 8 - "Provenance & Event Adversarial Tests"
Cohesion: 0.12
Nodes (26): TestKindJSONRoundTrip(), TestRawEventSize(), TestAdversarialNearMissChains(), TestAdversarialReparentedLineage(), TestBlastRadiusPrecisionThreeProcessesSharedFile(), TestEightProducersOneConsumerRace(), TestSustained200kEventsBoundedLRU(), TestBlastRadiusExactAndReparented() (+18 more)

### Community 9 - "Event Enrichment Pipeline"
Cohesion: 0.12
Nodes (7): Enricher, containerID(), k8sMetaFromProc(), procComm(), procPPID(), node, Tree

### Community 10 - "GitHub Release Workflow"
Cohesion: 0.08
Nodes (23): runs-on, steps, jobs, docker, name, on, push, permissions (+15 more)

### Community 11 - "Kubernetes CRD Watcher"
Cohesion: 0.16
Nodes (15): watchK8sRules(), dedupSorted(), GenerateReport(), inferControls(), compileRulesSlice(), MergeWithBase(), NewInClusterClient(), TestMergeWithBaseRemovesDeletedNamespaceRules() (+7 more)

### Community 12 - "Adaptive Profile Generator"
Cohesion: 0.23
Nodes (15): writeObservedProfiles(), profileCmd(), DeviationRulesYAML(), Diff(), NetworkPolicyYAML(), NewObserver(), sanitizeName(), SeccompProfileJSON() (+7 more)

### Community 13 - "Event Decoding & Ringbuf Sim"
Cohesion: 0.15
Nodes (11): cpuStats, Kind, simRingbuf, bpfCmdName(), cstr(), Decode(), ParseKind(), resolveOp() (+3 more)

### Community 14 - "Network CIDR & Rule Matching"
Cohesion: 0.12
Nodes (13): AllKindNames(), ipv4(), compileMatch(), ipInNets(), checkOverlap(), isMatchEmpty(), validateMatchSpec(), MatchSpec (+5 more)

### Community 15 - "Causal Provenance Graph"
Cohesion: 0.16
Nodes (10): hasStage(), isExternalIP(), BlastRadiusReport, Edge, edgeKey, EdgeKind, Graph, Node (+2 more)

### Community 16 - "Rule Engine Core"
Cohesion: 0.24
Nodes (12): Event, formatEvent(), distinctValue(), eventTime(), groupKey(), pruneSeqMap(), pruneThreshMap(), decodeReplayLine() (+4 more)

### Community 17 - "CLI Subcommands & Audit"
Cohesion: 0.16
Nodes (17): fatal(), main(), runCmd(), splitCSV(), usage(), auditCmd(), complianceCmd(), readAlertsJSONL() (+9 more)

### Community 18 - "Architecture Diagram SVG"
Cohesion: 0.23
Nodes (16): enrich (user, container, SHA-256 of binary), events (decode raw records into Go structs), in-kernel filter, inet_csk_accept (inbound connections), kguard Architecture Diagram, User Space Go kguard Pipeline, Linux Kernel (eBPF programs in C, CO-RE), loader (load + attach eBPF, read ring buffer) (+8 more)

### Community 19 - "Ringbuf Saturation & Health Tests"
Cohesion: 0.15
Nodes (14): TestMonitorHealthFailureModesNoDeadlock(), newSimRingbuf(), TestAdaptiveFilterLevelEscalationAndRecovery(), TestMultiCPUTasksetProducers(), TestRingbufSaturationAndMultiCPUAccounting(), NewState(), TestCRDTConvergence(), NewBackpressureController() (+6 more)

### Community 20 - "Process Tree LRU Cache"
Cohesion: 0.19
Nodes (15): New(), NewWithLimit(), TestBoundedLRUEviction(), NewEngine(), TestMalformedInputsRejectedWithoutLeak(), Load(), TestAdversarialFarFuturePastClockSkewCannotHideSequence(), TestShippedRulesHeadroomAndDurations() (+7 more)

### Community 21 - "GitHub CI Workflow"
Cohesion: 0.13
Nodes (14): runs-on, steps, jobs, build, name, on, pull_request, push (+6 more)

### Community 22 - "Alert Formatting & OTel Sink"
Cohesion: 0.17
Nodes (6): severityNumber(), chainHash(), formatAlert(), Alert, Sink, Severity

### Community 23 - "Sample KguardRule CRD"
Cohesion: 0.14
Nodes (13): apiVersion, kind, comm, event, metadata, name, description, id (+5 more)

### Community 24 - "Social Preview Assets"
Cohesion: 0.29
Nodes (13): Sample Alert: [high] webserver-spawns-shell, kguard Social Preview Banner, eBPF · CO-RE, eBPF-powered Linux endpoint monitor, Go, kguard (eBPF-powered Linux endpoint monitor), kguard Wordmark, MITRE ATT&CK rules (+5 more)

### Community 25 - "CIS Compliance Rules"
Cohesion: 0.17
Nodes (11): comm, container_only, event, max_uid, rules, compliance, description, id (+3 more)

### Community 26 - "Rule Replay & CLI Tests"
Cohesion: 0.24
Nodes (11): rulesCmd(), LoadExpectation(), ReplayFile(), VerifyExpectations(), LoadRaw(), TestNullRuleErrorNamesFileAndLine(), TestReplayHarness(), TestValidateCatchesScopingAndLogicBugs() (+3 more)

### Community 27 - "Architecture Audit Docs"
Cohesion: 0.25
Nodes (5): kguard Architecture & Graphify Structural Audit Notes, eBPF Tracepoints & fentry/fexit Hooks (exec, exit, openat, mount, ptrace, setuid, bpf, tcp_connect, inet_csk_accept), Linux Kernel eBPF CO-RE Layer (bpf/kguard.bpf.c), eBPF Maps (events ringbuf, config_map, file_prefix_map, stats_map), Userspace Go Pipeline (cmd/kguard/main.go & internal/* packages)

### Community 28 - "Helm Chart Metadata"
Cohesion: 0.25
Nodes (7): apiVersion, appVersion, description, keywords, name, type, version

### Community 29 - "Benchmarks & Overhead Docs"
Cohesion: 0.29
Nodes (7): Bounded Memory & LRU Eviction Under 100k Sustained Events (64 MiB Limit), Comparison Methodology vs. Falco and Tetragon, CPU, Memory & Event Completeness Matrix (Startup, Idle, 10k/50k/100k events/sec), Single-Core Pipeline Microbenchmark (BenchmarkRuleEngineAndProvenance-12: ~327,976 events/sec, 3049 ns/op), kguard Benchmarks & Overhead Transparency, Local Benchmark Reproduction Commands, Multi-CPU Ring-Buffer Saturation Accounting (received - dropped == handled)

### Community 30 - "Audit Chain & ENOSPC Tests"
Cohesion: 0.29
Nodes (8): New(), NewSink(), TestENOSPCPropagatesAndBuffersUntilRecovery(), TestAuditChainVerifyAndTamperDetection(), VerifyAuditLog(), TestAuditChain20AlertsSingleByteFlip(), TestAuditChainCLIVerifyAndSingleByteTamper(), TestAttackMatrixPipelineEndToEnd()

### Community 31 - "Rule String Match Helpers"
Cohesion: 0.32
Nodes (8): anyInFold(), argsContainAny(), containsAny(), containsFold(), hasAnyPrefix(), matches(), namespaceAllowed(), portIn()

### Community 32 - "Project Banner SVG"
Cohesion: 0.38
Nodes (7): eBPF CO-RE, Go, kguard, kguard Project Banner (SVG), Linux kernel >= 5.8, MITRE ATT&CK, Shield and Heartbeat Pulse Icon

### Community 33 - "Runtime Benchmark Results Docs"
Cohesion: 0.29
Nodes (6): kguard Benchmarks & Runtime Reliability, TestSustained200kEventsBoundedLRU (20k nodes, 50k edges, 380502 evictions, 83.38 MiB -race), TestPerformanceOverheadMatrix (Idle 0.10% 1-core to 100k eps 66.69% 1-core / 5.56% node, 71.54 MiB heap), BenchmarkRuleEngineAndProvenance-12 (3083 ns/op, 177 B/op, 13 allocs/op, ~324k eps), TestRingbufSaturationAndMultiCPUAccounting (256-slot 12-CPU Exact Drop Accounting), Observed Benchmark Hardware & OS (Linux 7.3.4, AMD Ryzen 5 5600H, 12 CPUs)

### Community 34 - "Hardened Linux Distros Guide"
Cohesion: 0.53
Nodes (5): AWS Bottlerocket Helm Preset, Running kguard on Hardened and Immutable Linux Distributions, Flatcar Container Linux Helm Preset, Shared Kernel Requirements (Linux 5.8+, BTF, tracefs, bpffs), Talos Linux Helm Preset and Privileged PSS Guidance

### Community 35 - "Live Kind E2E Script"
Cohesion: 0.33
Nodes (4): DBUS_SESSION_BUS_ADDRESS, PATH, kind_live.sh script, XDG_RUNTIME_DIR

### Community 36 - "Section Divider SVG"
Cohesion: 0.60
Nodes (5): Rotated Center Diamond Emblem, Dark Navy, Cyan, and Emerald Palette, Horizontal Divider Line, Decorative Section Divider SVG, Cyan-Emerald Fade Linear Gradient (#line)

### Community 37 - "Compliance Report Generator"
Cohesion: 0.50
Nodes (4): Control, Report, Format(), TestGenerateComplianceReport()

### Community 38 - "Rule YAML Parser & Fuzzing"
Cohesion: 0.50
Nodes (3): FuzzRuleParse(), parseRuleYAML(), ruleFile

## Knowledge Gaps
- **24 isolated node(s):** `github.com/harry/kguard`, `PATH`, `XDG_RUNTIME_DIR`, `DBUS_SESSION_BUS_ADDRESS`, `Single-Core Pipeline Microbenchmark (BenchmarkRuleEngineAndProvenance-12: ~327,976 events/sec, 3049 ns/op)` (+19 more)
  These have ≤1 connection - possible missing edges or undocumented components. (Counts symbols only; 249 node(s) total have ≤1 connection when file, concept and rationale nodes are included.)
- **14 thin communities (<3 nodes) omitted from report** — run `graphify query` to explore isolated nodes.

## Suggested Questions
_Questions this graph is uniquely positioned to answer:_

- **Why does `Collector` connect `Local LLM & Fleet Peer Sync` to `CLI Agent & Health Tests`, `Ringbuf Saturation & Health Tests`?**
  _High betweenness centrality (0.025) - this node is a cross-community bridge._
- **Are the 7 inferred relationships involving `Load()` (e.g. with `TestMalformedInputsRejectedWithoutLeak()` and `TestAdversarialFarFuturePastClockSkewCannotHideSequence()`) actually correct?**
  _`Load()` has 7 INFERRED edges - model-reasoned connections that need verification._
- **What connects `github.com/harry/kguard`, `PATH`, `XDG_RUNTIME_DIR` to the rest of the system?**
  _24 weakly-connected nodes found - possible documentation gaps or missing edges._
- **Should `eBPF Loader & Bytecode` be split into smaller, more focused modules?**
  _Cohesion score 0.052403846153846155 - nodes in this community are weakly interconnected._
- **Why does `monitorHealth()` connect `Local LLM & Fleet Peer Sync` to `CLI Agent & Health Tests`, `eBPF Loader & Bytecode`, `Event Decoding & Ringbuf Sim`, `CLI Subcommands & Audit`, `Ringbuf Saturation & Health Tests`, `Alert Formatting & OTel Sink`?**
  _High betweenness centrality (0.021) - this node is a cross-community bridge._
- **Should `Local LLM & Fleet Peer Sync` be split into smaller, more focused modules?**
  _Cohesion score 0.0632996632996633 - nodes in this community are weakly interconnected._
- **Why does `Loader` connect `eBPF Loader & Bytecode` to `Local LLM & Fleet Peer Sync`, `Kubernetes CRD Watcher`, `Event Decoding & Ringbuf Sim`, `Alert Formatting & OTel Sink`?**
  _High betweenness centrality (0.017) - this node is a cross-community bridge._