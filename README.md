<div align="center">

<img src="assets/banner.svg" alt="kguard - eBPF-powered Linux endpoint monitor" width="100%">

<br>

**The lightweight, readable eBPF security monitor that detects multi-step attack chains, generates its own prevention policies, maps detections to compliance controls, and watches for tampering with its own eBPF layer — with no central infrastructure required.**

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

> [!WARNING]
> **Pre-release. Linux only. Detects but does not block by itself. If an
> attacker controls the kernel, kguard cannot win. NOT hooked (invisible):
> AF_ALG `bind`/`splice` follow-up calls (AF_ALG socket creation is hooked via
> `fentry/__sock_create`, fallback `sys_enter_socket`); legacy `rename`/`renameat2`
> syscalls (legacy `unlink` and `rmdir` are hooked); `SCM_RIGHTS` fd passing;
> `symlinkat` (the CVE-2025-31133 runc race); IPv6 and UDP; `userfaultfd`,
> `kexec_load`, `keyctl`. `io_uring` use is detected at the syscall level, but
> files opened through the ring are not seen. Processes in `hostPID` containers
> are reported as host processes. No external security audit.**

> **Tested on live kernels (`7.3.4` Fedora; `6.8.0-1008-aws`, `7.0.0-1018-aws` & `7.0.0-1021-aws` Ubuntu 24.04) and live Kubernetes (`kind`).** Every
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
> **AWS validation (Ubuntu 24.04 on `t3.micro`; kernels `6.8.0-1008-aws`, `7.0.0-1018-aws`, `7.0.0-1021-aws`):**
> all **24** eBPF programs attach (`ALL_HOOKS_READY`). On `7.0.0-1018-aws` with default
> settings, **1000/1000** `cat /etc/shadow` runs produced 1000 exec events, 1000 file
> events and 1000 `read-etc-shadow` alerts, with `0` ring-buffer and `0` string-read
> failures (before this round's fix the same test lost 637 events). Syscall-pattern
> triggers fired for `io_uring` (partial: a file opened through the ring is not seen,
> its network connect is), `fsconfig`, `chdir` into `/proc/self/fd/N` inside Docker,
> `insmod`, and `unshare` inside Docker. The `fsconfig` and `chdir` tests reproduce the
> syscall patterns of CVE-2022-0185 and CVE-2024-21626, not the real exploits: the
> kernel and runc on that host are patched. The host attack matrix passed **10/10**.
> MITRE CALDERA `5.0.0` + Sandcat: **6 of 12** techniques raised an alert (all 12 were
> recorded as telemetry). Round 5's **60-minute** load-spike run (`11,402` events, no
> container starts) and Round 6's **60-minute** mixed load run including
> `docker run --rm busybox echo hello` ×10 (`16,970` events) both produced **0 alerts**
> (`0/60min` FPR, measured with a comm-name exclusion that Batch 1 replaces; to be re-run). Round 6 ran a self-written CVE-2026-31431 simulation (patched kernel; before the
> AF_ALG socket hook was added, the AF_ALG primitive produced no events and
> `io-uring-activity` fired only because the simulation used io_uring), a
> CVE-2025-31133 symlink race (0 alerts) and 10 Atomic Red Team Linux techniques
> (7 detected). Clone-to-first-alert **96s**. Multi-arch `amd64`+`arm64` image built; Trivy found
> **0 CRITICAL** CVEs in the scanned image.
>
> **Fedora 44 live verification (kernel `7.3.6`):** post-Round-6 hooks verified live
> with **0 false-positive alerts in a seconds-long smoke run (not an FPR measurement; the first run found 2 false-positive rules — read-etc-shadow on systemd-userwork, interpreter-exec-from-tmp on `python3 -` — both fixed before the re-run)** — **150/150** legacy `unlink` events from `python3`,
> **1** `rmdir`, `Exe=/usr/bin/python3.14` on **150/150**, **mass-file-deletion** ×1,
> socket hook `fentry/__sock_create` attached with **AF_ALG** socket event ×1 and
> **af-alg-socket-unprivileged** ×1 (`IORING_OP_SOCKET` covered by design via
> `fentry/__sock_create`, not exercised live). See
> **[docs/evidence/real-kernel-aws-2026-12-04.md](docs/evidence/real-kernel-aws-2026-12-04.md)**,
> **[docs/evidence/real-kernel-aws-2026-12-05.md](docs/evidence/real-kernel-aws-2026-12-05.md)**,
> **[docs/evidence/real-kernel-aws-2026-12-06.md](docs/evidence/real-kernel-aws-2026-12-06.md)**,
> and **[docs/KERNEL_COVERAGE.md](docs/KERNEL_COVERAGE.md)**.
>
> **Not yet proven:** the real CVE-2022-0185 and CVE-2024-21626 exploits (need an
> unpatched kernel / runc); files opened through `io_uring`; the Talos, Bottlerocket
> and Flatcar presets on live clusters (only `helm lint` / `kubeconform` so far); a
> signed GHCR release; an external security audit, a commercial license model and a
> design partner. **Known issues:** in testing, a few events from very short-lived
> processes were not recorded while every loss counter stayed at `0` (for example 6
> of 10 one-shot container processes); this is under investigation. Self-protection
> is noisy: one `bpftool prog show` raised about 150 CRITICAL alerts. See
> **[docs/SELL_READINESS.md](docs/SELL_READINESS.md)** for the full matrix and
> **[docs/THREAT_MODEL.md](docs/THREAT_MODEL.md)** for the trust boundary.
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

- **Broad kernel syscall coverage:** `sched_process_exec` (2048-byte argv), `sched_process_exit`, `tcp_connect`, `inet_csk_accept`, `openat`/`openat2` (`fexit/do_sys_openat2` across all CPUs), `mount`/`umount`, `ptrace`/`process_vm_readv`, `setuid`/`setgid`/`capset`, `bpf()`, `io_uring_{setup,enter,register}`, `fsconfig`, `chdir`, `init_module`/`finit_module`, `unlinkat`/`unlink`/`rmdir`, `socket` (`fentry/__sock_create` / `sys_enter_socket` for `AF_ALG`), and `setns`/`unshare` *(28 eBPF CO-RE programs — 26 active hooks + 2 fallbacks — with per-CPU tracepoint attachment across all online CPUs; see [docs/KERNEL_COVERAGE.md](docs/KERNEL_COVERAGE.md) for audited gaps)*.
- **Explicit loss accounting & backpressure:** Counts kernel-side loss instead of hiding it — tracks per-CPU ring-buffer drops, `bpf_ringbuf_reserve()` NULL failures (`kguard_ringbuf_reserve_failures_total`), and `bpf_probe_read_user_str()` negative failures (`kguard_string_read_failures_total`) in `stats_map`, gates pre-ready startup via `initialized_map` (`ALL_HOOKS_READY`), emits `telemetry_gap` alerts, and escalates in-kernel `filter_level` under pressure.
- **Rule DSL v2 + validator + replay harness:** Supports negation (`not_*`, `not_dst_cidr`), stateful sequences (`A -> B within 30s`), sliding-window thresholds (`distinct dst_port > 10 within 10s`), causal graph patterns, `kguard rules validate` scoping checks, and `kguard rules test --replay` *(proven via 60s native Go fuzzing, adversarial ordering/clock-skew tests, and replay fixtures)*.
- **Causal provenance graph & blast radius:** Models `process`, `file`, `network_endpoint`, `container`, and `user` nodes to detect multi-hop attack chains and answer `kguard trace --pid <pid>` *(proven via near-miss, reparenting, 200k-event O(1) LRU, and 8-producer `-race` tests)*.
- **Explainable alerts & optional local LLM triage:** Structured "Why did this fire?" console + `kguard triage` / `kguard rules generate` via local Ollama *(verified live against `ollama serve` + `llama3.2:1b` and via deterministic offline fallback)*.
- **Auto-generated adaptive profiles:** `--observe` mode emits OCI **Seccomp** profiles, Kubernetes **NetworkPolicies**, and deviation detection rules, plus `kguard profile diff`.
- **Compliance-as-code & tamper-evident audit trail:** `kguard compliance report` (`cis-k8s`, `nsa-cisa`, `pci-dss`, `soc2`) and SHA-256 hash-chained JSONL logs (`--audit-chain`, `kguard audit verify`, with bounded `ENOSPC` fallback buffering).
- **eBPF self-protection:** Monitors `bpf()` syscalls and `/sys/fs/bpf` against kguard's own program/map IDs and emits `CRITICAL` tamper alerts *(**fired live on a real kernel** when `bpftool prog load` ran against the pinned maps, 2026-12-03; also verified via mock probes and `--audit-chain` CLI tamper tests; currently noisy: it raises one alert per program/map ID lookup, so a single `bpftool prog show` produces ~150 alerts)*.
- **Cloud-native & decentralized:** Prometheus `/metrics`, OTLP/HTTP JSON export (`--otlp-endpoint`, *verified against a test OTLP/HTTP receiver*), decentralized CRDT gossip (`--fleet-peers`, *3-node convergence test over HTTP, no central DB*), Kubernetes CRDs (`KguardRule`, `KguardPolicy`, `KguardAgent`, *CRD lifecycle verified against mock API*), and Helm chart with Talos/Bottlerocket/Flatcar presets *(structurally verified via `helm lint` and `kubeconform -strict`)*.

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
