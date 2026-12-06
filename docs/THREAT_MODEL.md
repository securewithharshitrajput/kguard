# kguard Threat Model

> **Read this first.** kguard is a privileged, host-level eBPF security sensor.
> A tool that watches the kernel is itself a high-value target. This document
> is deliberately blunt about what kguard protects, what it does **not**
> protect, and what an attacker gains if kguard itself is compromised.
>
> _Last reviewed: 2026-12-03 · Commit: `3c0f43a` · Status: pre-release._

---

## 1. What kguard is, in trust terms

kguard runs as a **privileged DaemonSet** (one agent per node) or as a root
process on a bare host. To load CO-RE eBPF and read ground-truth telemetry it
requires, at minimum:

| Capability / setting | Why it is needed | Where |
| --- | --- | --- |
| `CAP_BPF` + `CAP_PERFMON` (or root) | Load eBPF programs, open the ring buffer | `deploy/helm/kguard/templates/daemonset.yaml:82` |
| `CAP_SYS_PTRACE`, `CAP_DAC_READ_SEARCH` | Resolve `/proc`, read cgroup/container metadata for enrichment | same |
| `CAP_SYS_RESOURCE` | Raise `RLIMIT_MEMLOCK` for map allocation | same |
| `hostPID: true` | See host-wide PIDs, not just the agent's PID namespace | `daemonset.yaml:19` |
| `hostNetwork: true` | Correlate socket telemetry with host interfaces | `daemonset.yaml:20` |
| `hostPath` mounts (`/sys`, `/proc`, bpffs) | BTF, kernel introspection, pinned maps | `daemonset.yaml:109+` |

The chart ships `privileged: false` with the **narrow capability set above**
by default, and a `privileged: true` fallback branch for kernels/distros that
reject fine-grained BPF capabilities (`daemonset.yaml:79-84`). Operators should
prefer the capability set and treat `privileged: true` as a last resort.

**Trust boundary:** everything inside the kguard DaemonSet pod is trusted. The
kernel is trusted. The node's bpffs (`/sys/fs/bpf/kguard`) is trusted. Rules
delivered via `KguardRule` CRDs are **semi-trusted configuration** (see §4).
Everything an attacker-controlled workload does on the node is **untrusted**
and is exactly what kguard is built to observe.

---

## 2. What kguard protects (in scope)

- **Detection of host/container attack behaviour** via ground-truth kernel
  telemetry: exec, file open, mount, ptrace, privilege change, network connect,
  and `bpf()` syscalls — including stateful multi-step chains
  (`rules/default.yaml`, verified via replay: 13/14 attack events alert, 0/6
  benign events alert).
- **Loss honesty.** kguard never drops telemetry silently: per-CPU ring-buffer
  drops are counted in `stats_map`, surfaced as `kguard_events_dropped_total`
  and `telemetry_gap` alerts, and in-kernel `filter_level` escalates under
  pressure (`bpf/kguard.bpf.c`, `internal/metrics`).
- **Self-protection of the eBPF layer.** kguard watches `bpf()` syscalls and
  `/sys/fs/bpf` for tampering with **its own** program IDs, map IDs, and pin
  directory, emitting a `CRITICAL` `selfprotect-bpf-tamper` alert
  (`internal/selfprotect/selfprotect.go:43`, MITRE T1562.001). Foreign BPF
  agents (Cilium, Tetragon) are explicitly excluded to avoid false positives
  (`selfprotect_regression_test.go`).
- **Tamper-evident audit trail.** `--audit-chain` writes SHA-256 hash-chained
  JSONL; `kguard audit verify` detects any post-hoc edit, deletion, or
  reordering inside the file. Cutting records off the end, or rewriting the
  file and recomputing every hash, needs the peer witnesses
  (`--witness-log`, `kguard audit verify --witness`) to detect - see §6 and
  `docs/WITNESSED_AUDIT.md`.

---

## 3. What an attacker gains if kguard is compromised

kguard is privileged, so a **code-execution compromise of the agent is a node
compromise.** We do not pretend otherwise. Concretely, an attacker who gains
code execution **inside the kguard pod/process** can:

- Load or unload arbitrary eBPF (they already hold `CAP_BPF`).
- Read any file reachable via `CAP_DAC_READ_SEARCH` and inspect any host PID
  via `hostPID` + `CAP_SYS_PTRACE`.
- Blind the sensor: detach kguard's own probes, stop emitting alerts, or feed
  the audit chain fabricated-but-validly-chained entries from that point
  forward (the chain proves *continuity*, not *truth of origin* — see §6).

**Mitigations that reduce, not eliminate, this blast radius:**

1. **Minimise the attack surface of the agent itself.** The runtime image is
   `gcr.io/distroless/static-debian12` — no shell, no package manager, no libc
   (`Dockerfile`). There is no interactive foothold inside the container.
2. **Authenticated inbound API.** The agent serves `/metrics`, `/healthz`, and
   `/readyz` unauthenticated. It serves `/api/v1/*` and the console only with
   `--api-token-file`, or on a loopback address. Fleet gossip requires
   `--fleet-key-file` (HMAC-SHA256, header `X-Kguard-Signature`), and gossip
   records are bounded (self-ID skip, 1024-node cap, 5-minute future-timestamp
   limit). Config arrives via the Kubernetes API (RBAC-gated CRDs) or local files.
3. **Narrow RBAC.** The ClusterRole is read-only on pods/nodes/namespaces/
   configmaps and the kguard CRDs, plus `status` patch on `kguardagents`
   (`deploy/helm/kguard/templates/rbac.yaml`). A stolen ServiceAccount token
   cannot create workloads, read Secrets, or escalate via RBAC.
4. **Self-protection raises the cost of blinding.** Detaching kguard's probes
   or writing its maps fires a `CRITICAL` alert *before* the sensor is fully
   blinded, provided the alert sink (stdout/OTLP/audit-chain) flushes first.
   This is a speed bump, not a guarantee: a sufficiently fast local root can
   win the race.

---

## 4. Can a malicious `KguardRule` CRD do harm?

**No arbitrary code execution.** Rules are a **declarative matching DSL**
(`internal/rules`), not a scripting language. A rule expresses *conditions*
(event kind, comm, path prefix, CIDR, UID bounds, sequence/window operators)
and *metadata* (severity, MITRE id). There is no `exec`, no templating into a
shell, no file read primitive, and no network primitive in the DSL. Rule input
is parsed and schema-validated by `kguard rules validate` before load, and —
as of 2026-12-03 — the `KguardRule` CRD carries an OpenAPI v3 schema so the
**Kubernetes API server itself rejects** malformed rules at admission
(`severity` must be one of `low|medium|high|critical`; `id` is required). This
was verified live against a real API server.

**Residual risks (semi-trusted config):**

- **Denial of detection.** An attacker who can write `KguardRule` CRDs (i.e.
  already holds RBAC write on `security.kguard.io`) can author permissive or
  contradictory rules to suppress alerts. This is governed by **Kubernetes RBAC
  on the CRD**, which the operator controls — treat CRD write access as
  equivalent to "can disable the IDS."
- **Resource pressure.** Pathologically broad rules (e.g. match-all openat)
  increase userspace evaluation cost. kguard's in-kernel prefix filtering and
  `filter_level` backpressure bound this, but a hostile rule can still raise
  CPU. `kguard rules validate` flags obviously contradictory/over-broad rules.

**Recommendation:** gate `KguardRule`/`KguardPolicy` write access behind a
restricted RBAC role and, ideally, a GitOps review flow. Document this in the
operator runbook.

---

## 5. Lateral movement potential

A compromised kguard is **a poor pivot by design**, because it holds no
cluster-write credentials and no secrets:

- Its ServiceAccount cannot read Secrets, create pods, or exec into containers
  (RBAC is read-only + status patch).
- It stores no long-lived credentials on disk; webhook/OTLP endpoints are the
  only outbound targets and their secrets should be mounted read-only and
  redacted from logs/metrics (see §7).
- Its only inbound write path is fleet gossip, which is HMAC-authenticated and bounded (see §3 item 2).

The realistic lateral path is the generic one for *any* privileged host
DaemonSet: `CAP_BPF`/root on the node → node compromise → whatever that node's
kubelet/credentials permit. That is a property of host monitoring in general,
not of kguard specifically, and is why the agent surface is kept minimal.

---

## 6. Blast radius if the audit chain is broken

The audit trail is **hash-chained, not signed.**

- **What the chain proves:** integrity and continuity. Any edit, deletion, or
  reordering of already-written records breaks the SHA-256 link and is caught
  by `kguard audit verify`. Truncation at the end does **not** break the link
  (the shorter file is still a valid chain); only an off-host anchor catches it.
- **What the chain does NOT prove:** origin authenticity. A hash chain has no
  secret key, so an attacker with write access to the log file (i.e. local
  root, which kguard requires anyway) can discard the file and start a **new,
  internally-valid chain** from the moment of compromise. Downstream consumers
  would see a continuous chain and not know a prefix was dropped unless they
  anchored the previous head out-of-band.
- **Mitigation (implemented): peer-witnessed heads.** Each node publishes its
  chain head (chain ID = hash of record 1, seq, hash) in fleet gossip every
  10 s (the head is refreshed every 2 s). Peers keep receipts
  (`--witness-log`) and raise a CRITICAL `audit-witness-conflict` alert if a node's chain goes backwards or forks.
  `kguard audit verify --log X --witness <files|peer URLs> --node N` fails if a
  witnessed record is missing (truncation/rollback), has a different hash
  (rewrite), or if witnesses hold N's receipts but none for this file
  (replacement). The pre-compromise prefix is therefore anchored on other
  machines. Remaining gaps: records written in the last gossip interval
  before the agent is stopped are unwitnessed; a node with **no** peers has no
  witness; receipts are not signed, so a malicious *peer* can relay a false
  head for another node (this surfaces as a conflict, never as a clean pass).
  Cryptographic *signing* of chain heads (origin authenticity) is still a
  roadmap item, not a current claim.

This limitation is stated plainly in the README and `SELL_READINESS.md`; do not
market the audit chain as "tamper-proof" — it is "tamper-**evident** against a
non-root adversary, and off-host-anchorable against root."

---

## 7. Secrets handling

- **Webhook/OTLP credentials** must be mounted from Kubernetes Secrets, not
  baked into CRDs or values. Audit log statements and `/metrics` output must
  **not** echo `api_key`, `token`, `authorization`, or `password` values —
  redaction is required and should be covered by a unit test
  (`grep`-style assertion in `internal/output`/`internal/otel`).
- `/metrics` exposes only numeric counters and gauges (see
  `internal/metrics`), never event payloads or secrets.

---

## 8. What is explicitly NOT protected (be honest)

1. **Host kernel exploits.** kguard rides on the kernel it monitors. A kernel
   LPE or a malicious kernel module can disable eBPF, hide syscalls, or unload
   kguard below the layer kguard can observe. kguard detects *attempts* via the
   `bpf()`/module syscall path but cannot win against a kernel already owned.
2. **Pre-existing root at load time.** kguard assumes it loads onto a clean
   node. If the node is already rooted before kguard starts, the attacker can
   shape what kguard ever sees.
3. **Side-channels and covert timing.** kguard observes syscalls, not CPU
   micro-architectural state. Spectre-class leaks, cache timing, and purely
   in-memory computation produce no telemetry.
4. **Userland-only logic abuse.** An attack that never issues a monitored
   syscall (e.g. logic abuse entirely within an interpreter that reuses an
   already-open fd) is outside the syscall-level model until it touches exec,
   file, net, mount, ptrace, or `bpf()`.
5. **Guaranteed prevention.** kguard is primarily a **detection and
   loss-honest telemetry** tool. The eBPF programs are observational; the
   `--observe` profile generator emits *seccomp*/*NetworkPolicy* artifacts for
   enforcement by other layers. It is not an inline LSM/BPF-LSM enforcement
   engine today.
6. **Telemetry completeness under extreme load.** Under ring-buffer saturation
   kguard drops events — but it **counts** every drop and escalates filtering.
   See `docs/benchmarks.md` for measured drop rates; detection of
   high-frequency attacks during saturation is best-effort, not guaranteed.

---

## 9. Hardening checklist for operators

- [ ] Deploy with the **capability set**, not `privileged: true`, wherever the
      kernel allows (`CAP_BPF`+`CAP_PERFMON`).
- [ ] Restrict `KguardRule`/`KguardPolicy` **write** RBAC to a reviewed GitOps
      path; treat CRD write as "can disable the IDS."
- [ ] Anchor audit-chain heads off-host: run with `--fleet-peers` and
      `--witness-log` on at least two nodes, and keep witness logs as long as
      the audit logs (CERT-In: 180 days).
- [ ] Mount webhook/OTLP secrets read-only from Kubernetes Secrets; confirm
      redaction in logs and `/metrics`.
- [ ] Run kguard's own supply-chain gates (SBOM, signature verify, CVE scan —
      see `.github/workflows/release.yml`) before promoting an image.
- [ ] Monitor for the `selfprotect-bpf-tamper` CRITICAL alert and alert on
      *absence of heartbeat* (sensor-silenced detection).

---

_This threat model is maintained alongside the code. If you add a capability,
an inbound surface, or a new credential path, update §1, §3, and §7 in the same
change._
