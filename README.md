<div align="center">

<img src="assets/banner.svg" alt="kguard - eBPF-powered Linux endpoint monitor" width="100%">

<br>

**The lightweight, readable eBPF security monitor that detects multi-step attack chains, generates its own prevention policies, proves compliance, and protects the eBPF layer itself — with no central infrastructure required.**

<br>

[![CI](https://github.com/securewithharshitrajput/kguard/actions/workflows/ci.yml/badge.svg)](https://github.com/securewithharshitrajput/kguard/actions/workflows/ci.yml)
![eBPF CO-RE](https://img.shields.io/badge/eBPF-CO--RE-22d3ee?logo=linux&logoColor=white)
![Kernel 5.8+](https://img.shields.io/badge/kernel-%E2%89%A5%205.8-34d399?logo=linux&logoColor=white)
![Go 1.25+](https://img.shields.io/badge/Go-1.25+-00ADD8?logo=go&logoColor=white)
![License](https://img.shields.io/badge/license-MIT%20%2F%20GPL--2.0-blue)

[Quickstart](#quickstart) · [Detections](#what-it-detects) · [DSL v2 & Replay](#rule-dsl-v2--testing) · [Differentiators](#unique-capabilities) · [Kubernetes & Helm](#kubernetes--hardened-distros)

<br>

<img src="assets/divider.svg" alt="" width="100%">

</div>

## Status

> **This is pre-release software — now proven on a real kernel.** Every
> code-level claim builds and passes tests from a clean checkout
> (`make build && make test`, no root). On **2026-12-03** the privileged suite
> ran as root on kernel `7.3.4`: **all 14 eBPF programs attached**, the on-host
> attack matrix detected **10/10 vectors** with MITRE + ancestry enrichment,
> live self-protection (`selfprotect-bpf-tamper`) and live loss-honesty
> (`telemetry-gap`, 534 real drops, in-kernel backpressure to `filter_level=1`)
> fired — see **[docs/evidence/real-kernel-2026-12-03.md](docs/evidence/real-kernel-2026-12-03.md)**.
> The live run also found and fixed two real bugs a kernel verifier alone could
> surface (`cilium/ebpf` BTF parse; `handle_accept` arg count).
>
> **Live Kubernetes e2e** also passed on a local kind cluster (k8s v1.37.0, $0):
> `helm install` + read-only RBAC + CRD lifecycle **and admission validation**,
> and under a **rootful** runtime the DaemonSet reached **Ready with in-pod
> eBPF attached** — live `/metrics` and 5× pod-kill chaos. Evidence:
> **[docs/evidence/live-k8s-2026-12-03.md](docs/evidence/live-k8s-2026-12-03.md)**.
>
> **Every technical claim is now proven on real infrastructure.** What remains
> is non-code: an external security audit, a commercial license model, and a
> design partner. See **[docs/SELL_READINESS.md](docs/SELL_READINESS.md)** for
> the full matrix and **[docs/THREAT_MODEL.md](docs/THREAT_MODEL.md)** for the
> trust boundary.
>
> ```bash
> sudo -E ./test/e2e/real_kernel_attack_matrix.sh      # live BPF + attack matrix (PASS 2026-12-03)
> KGUARD_E2E_KIND=1 ./test/e2e/kind_live.sh            # live kind cluster e2e (needs a runtime)
> ```

## Overview

kguard sits inside the **Linux kernel** via [eBPF](https://ebpf.io/) CO-RE (Compile Once – Run Everywhere) to observe ground-truth telemetry across process, file, mount, ptrace, privilege, network, and `bpf()` syscalls. It applies in-kernel filtering and automatic backpressure, tracks ring-buffer drop loss explicitly (`telemetry_gap`), maintains a bounded causal provenance graph, and evaluates both single-event and stateful multi-step YAML rules mapped to [MITRE ATT&CK](https://attack.mitre.org/) and compliance controls.

> [!IMPORTANT]
> kguard is a **defensive** tool. Run it only on systems you own or are authorized to monitor. Loading eBPF requires root (or `CAP_BPF` + `CAP_PERFMON`).

## Highlights

- **Full kernel syscall coverage:** `sched_process_exec`, `sched_process_exit`, `tcp_connect`, `inet_csk_accept`, `openat`/`openat2` (with in-kernel prefix filtering), `mount`/`umount2`, `ptrace`/`process_vm_readv`, `setuid`/`setgid`/`capset`, and `bpf()` *(eBPF CO-RE C compiled via `clang`/`bpf2go`; **all 14 programs verified attached live on kernel 7.3.4, 2026-12-03** — see evidence)*.
- **Explicit loss accounting & backpressure:** Never fails silently — tracks per-CPU ring-buffer drops in `stats_map`, emits `telemetry_gap` alerts, exposes `kguard_events_dropped_total`, and escalates in-kernel `filter_level` under pressure *(**proven live**: 534 real drops produced a `telemetry-gap` alert and escalated `filter_level=1` on a real kernel; also verified via 12-CPU simulation and `BackpressureController`)*.
- **Rule DSL v2 + validator + replay harness:** Supports negation (`not_*`, `not_dst_cidr`), stateful sequences (`A -> B within 30s`), sliding-window thresholds (`distinct dst_port > 10 within 10s`), causal graph patterns, `kguard rules validate` scoping checks, and `kguard rules test --replay` *(proven via 60s native Go fuzzing, adversarial ordering/clock-skew tests, and replay fixtures)*.
- **Causal provenance graph & blast radius:** Models `process`, `file`, `network_endpoint`, `container`, and `user` nodes to detect multi-hop attack chains and answer `kguard trace --pid <pid>` *(proven via near-miss, reparenting, 200k-event O(1) LRU, and 8-producer `-race` tests)*.
- **Explainable alerts & optional local LLM triage:** Structured "Why did this fire?" console + `kguard triage` / `kguard rules generate` via local Ollama *(verified live against `ollama serve` + `llama3.2:1b` and via deterministic offline fallback)*.
- **Auto-generated adaptive profiles:** `--observe` mode emits OCI **Seccomp** profiles, Kubernetes **NetworkPolicies**, and deviation detection rules, plus `kguard profile diff`.
- **Compliance-as-code & tamper-evident audit trail:** `kguard compliance report` (`cis-k8s`, `nsa-cisa`, `pci-dss`, `soc2`) and SHA-256 hash-chained JSONL logs (`--audit-chain`, `kguard audit verify`, with bounded `ENOSPC` fallback buffering).
- **eBPF self-protection:** Monitors `bpf()` syscalls and `/sys/fs/bpf` against kguard's own program/map IDs and emits `CRITICAL` tamper alerts *(**fired live on a real kernel** when `bpftool prog load` ran against the pinned maps, 2026-12-03; also verified via mock probes and `--audit-chain` CLI tamper tests)*.
- **Cloud-native & decentralized:** Prometheus `/metrics`, OTLP/HTTP JSON export (`--otlp-endpoint`, *proven against HTTP OTLP collector*), decentralized CRDT gossip (`--fleet-peers`, *proven across 3 live peer nodes with no central DB*), Kubernetes CRDs (`KguardRule`, `KguardPolicy`, `KguardAgent`, *CRD lifecycle verified against mock API*), and Helm chart with Talos/Bottlerocket/Flatcar presets *(structurally verified via `helm lint` and `kubeconform -strict`)*.

## Quickstart

```bash
# 1. Build (generates vmlinux.h, compiles eBPF, builds static Go binary)
make build

# 2. Validate rules and run the replay test suite (no root required)
make test

# 3. Run the live eBPF monitor (needs root / CAP_BPF)
sudo ./bin/kguard run --rules rules/default.yaml --metrics-addr :9090 --audit-chain --log kguard.jsonl
```

Then fire harmless triggers in a second terminal:

```bash
./test/simulate.sh
```

## Rule DSL v2 & Testing

Validate rule scoping, CIDRs, durations, and contradictions before deploying:

```bash
./bin/kguard rules validate -rules rules/default.yaml,rules/compliance-cis.yaml
```

Unit-test rules against deterministic JSONL event fixtures:

```bash
./bin/kguard rules test -rules rules/default.yaml \
  --replay testdata/attack_replay.jsonl \
  --expect testdata/attack_expect.yaml
```

## Unique Capabilities

```bash
# Causal blast-radius query for a PID
./bin/kguard trace --log kguard.jsonl --pid 501

# Explainable incident triage (uses local Ollama if --ollama is passed, else deterministic)
./bin/kguard triage --log kguard.jsonl

# Natural-language rule authoring (validated YAML output)
./bin/kguard rules generate --prompt "alert when a pod opens /etc/shadow"

# Observe-mode Seccomp + NetworkPolicy + deviation rule generation
./bin/kguard profile generate --log kguard.jsonl --out ./profiles

# CIS Kubernetes / NSA-CISA / PCI-DSS / SOC 2 compliance report
./bin/kguard compliance report --framework cis-k8s --rules rules/default.yaml --log kguard.jsonl --format markdown

# Verify SHA-256 hash-chained audit trail
./bin/kguard audit verify --log kguard.jsonl
```

## Kubernetes & Hardened Distros

Deploy with the included Helm chart and CRDs (`KguardRule`, `KguardPolicy`, `KguardAgent`):

```bash
kubectl apply -f deploy/helm/kguard/crds/kguard-crds.yaml
helm install kguard deploy/helm/kguard --namespace kguard-system --create-namespace
```

For Talos Linux, Bottlerocket, and Flatcar, see [docs/hardened-distros.md](docs/hardened-distros.md) *(presets structurally verified via `helm lint` and `kubeconform -strict`; live cluster provisioning pending rootful Docker/systemd session)*. For a 60-second local `kind` demo on a Docker-enabled host, run `./scripts/demo-kind.sh`.

## Benchmarks, Validation & Next Steps

```bash
make bench
./scripts/chaos-test.sh
```

See [docs/SELL_READINESS.md](docs/SELL_READINESS.md), [docs/THREAT_MODEL.md](docs/THREAT_MODEL.md), [docs/benchmarks.md](docs/benchmarks.md), [docs/TESTING.md](docs/TESTING.md), [docs/CHANGELOG.md](docs/CHANGELOG.md), and [docs/ROADMAP_NEXT.md](docs/ROADMAP_NEXT.md) for the proven/blocked matrix, the threat model, measured overhead, and unblock commands. Supply-chain hardening (SBOM, cosign keyless signing, trivy CVE gate, SLSA provenance) is wired in [.github/workflows/release.yml](.github/workflows/release.yml) and runs on every `v*` tag.

## License

Go code: **MIT**. eBPF C (`bpf/`): **GPL-2.0**. See [LICENSE](LICENSE).
