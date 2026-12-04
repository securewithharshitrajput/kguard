# Independent Real-Kernel Validation Evidence — AWS EC2 (2026-12-04)

> **Environment:** AWS EC2 `t3.micro` (`i-0e4058c71c0b1da2c`, `us-east-1c`), `Intel(R) Xeon(R) Platinum 8259CL CPU @ 2.50GHz` (2 vCPU threads, `914 MiB` RAM + `1024 MiB` swapfile for `-race` tests).
> **Distro:** Ubuntu 24.04 (`ubuntu-noble-24.04-amd64-server-20261203`, `ami-09b36b21bdba133c7`).
> **Kernels tested:**
> - `7.0.0-1018-aws` (Ubuntu 24.04 HWE default AMI kernel, `/sys/kernel/btf/vmlinux` `7,175,197` bytes)
> - `6.8.0-1008-aws` (Ubuntu 24.04 GA kernel, `/sys/kernel/btf/vmlinux` `6,102,799` bytes)

---

## 1. BTF & eBPF Load Verification (`6.8.0-1008-aws`)

- `ls -la /sys/kernel/btf/vmlinux`: present (`6,102,799` bytes on `6.8.0-1008-aws`; `7,175,197` bytes on `7.0.0-1018-aws`).
- `bpftool feature probe kernel`: `CONFIG_BPF=y`, `CONFIG_BPF_SYSCALL=y`, `CONFIG_BPF_JIT=y`, `CONFIG_DEBUG_INFO_BTF=y`, `CONFIG_BPF_EVENTS=y`.
- `bpftool prog show` lists all **14** loaded kguard eBPF programs (`826`–`839`):
  `handle_accept` (`kprobe`), `handle_bpf`, `handle_capset`, `handle_connect` (`tracing`), `handle_exec`, `handle_exit`, `handle_mount`, `handle_openat` (`tracing`), `handle_openat2`, `handle_process_vm_readv`, `handle_ptrace`, `handle_setgid`, `handle_setuid`, `handle_umount`.
- `sudo -E ./test/e2e/real_kernel_attack_matrix.sh`: **10/10 host vectors PASS, 0 drops**, `kguard_events_received_total: 1 -> 252`, `5` container-only rules `SKIP` (covered separately via Docker container tests and `kind_live.sh`).
- `make build && make test && go vet ./...`: **PASS** on `6.8.0-1008-aws` (including `go test -race ./...`, `29` rules validated with `0` warnings, and all 3 replay fixtures).
- Live `accept` + multi-CPU `openat` verification on `6.8.0-1008-aws`:
  - Localhost TCP `accept()` emitted `Kind="accept"` (`127.0.0.1:18888`) via `kretprobe/inet_csk_accept`.
  - Both `taskset -c 0 cat /etc/shadow` and `taskset -c 1 cat /etc/shadow` fired `read-etc-shadow`.

---

## 2. Real Portability & Correctness Bugs Found and Fixed

| # | Bug Found on Independent Kernels | Root Cause | Fix & Re-test |
| - | -------------------------------- | ---------- | ------------- |
| 1 | `handle_openat` missed ~60–70% of opens on `7.0.0-1018-aws` (`0/5` on CPU 1 via `taskset -c 1`) | Linux `7.0` `sys_enter_openat` (`__data_loc __filename_val`) did not fire on CPU 1 under `cilium/ebpf`'s `cpu=0` `perf_event_open` tracepoint attach | Switched `handle_openat` to `SEC("fentry/do_sys_openat2")` with `sys_enter_openat2` fallback (`bpf/kguard.bpf.c`, `internal/loader/loader.go`); verified 100% on CPU 0 & CPU 1 |
| 2 | `handle_accept` silently corrupted `EVENT_ACCEPT` on `6.8.0-1008-aws` | `inet_csk_accept` on `<6.12` has 4 args (`sk, flags, err, kern`), so 3-arg `fexit` read `int *err` instead of `struct sock *ret` | Switched `handle_accept` to `SEC("kretprobe/inet_csk_accept")` (`PT_REGS_RC`); verified `Kind="accept"` live on `6.8.0-1008-aws` |
| 3 | `sys_enter_umount2` hook unavailable warning on Ubuntu `6.8` & `7.0` | x86_64/arm64 kernel tracepoint is named `sys_enter_umount` (`umount2` is the libc wrapper) | Fixed to `tracepoint/syscalls/sys_enter_umount`; zero startup warnings |
| 4 | Nil-pointer panic on `SIGINT`/`SIGTERM` shutdown | `Loader.Close()` cleared `l.reader = nil` without synchronization while `Loader.Read()` called `l.reader.Read()` | Added `readerMu sync.RWMutex` in `internal/loader/loader.go`; clean `shutting down...` exit |
| 5 | `GOARCH=arm64` cross-compile failed (`undefined: loadKguard`) | `loader.go` used `bpf2go -target native` (amd64/386 only) and `BPF_KRETPROBE` needed arm64 `user_pt_regs` | Switched to `-target amd64,arm64` with explicit arm64 `x0` register read; both `amd64` and `arm64` multi-arch images built |
| 6 | Short-lived container processes lost `ContainerID` (`mount` inside Docker missed `mount-host-escape`) | `/proc/<pid>/cgroup` vanished before userspace read it | Added bounded `ctrByPID` cache + `Ppid` inheritance in `internal/enrich/enrich.go` + unit test |
| 7 | `/home/<user>/.ssh/authorized_keys` filtered out in kernel without `--open-all` | `is_critical_path` only checked `/root/.ssh` | Added bounded `/.ssh` scan in `bpf/kguard.bpf.c` `is_critical_path()` |
| 8 | `--observe` Seccomp profile blocked `docker run` startup (`fstatfs`, `setgroups`) | Minimal 15-syscall base list omitted standard OCI `runc init` & libc startup syscalls | Expanded safe startup baseline in `internal/profile/profile.go`; verified `docker run --rm --security-opt seccomp=... alpine` exits `0` |

---

## 3. False-Positive Testing on Real Workloads (Priority 1)

### 3a. 20-Second Pre-Flight Discovery -> Fixes
Running `apt-get`, `systemctl restart cron/rsyslog`, `logrotate`, `docker run`, `nginx`+`ab`, `postgresql`+`pgbench`, `find`, `curl`, and `git clone` against unmodified `rules/default.yaml` produced **80 alerts**:
- `mount-host-escape` on `runc:[2:INIT]` container setup (`32`), `modify-persistence` on `cron`/`systemd`/`nginx` reads (`25`), `bpf-syscall-activity` & `selfprotect-bpf-tamper` on `systemd` `sd_devices` / `runc` `BPF_PROG_LOAD` (`12`), `read-etc-shadow` / `priv-escalation-setuid-root` on `sudo` (`6`) and `sshd` (`1`), plus `telemetry-gap` (`1`).
- **Fix:** Added `systemd`/`runc`/`crun`/`containerd`/`dockerd`/`cilium-agent`/`tetragon` `BPF_PROG_LOAD` allowlist in `internal/selfprotect/selfprotect.go` and `not_comm` exclusions in `rules/default.yaml`.

### 3b. Full 60-Minute Continuous Workload Run (`09:10:15Z` -> `10:10:15Z`, 52 Iterations)
Command: `./bin/kguard run --rules rules/default.yaml --metrics-addr :9090 --alerts-only --pin-maps /sys/fs/bpf/kguard`

- **Workloads executed continuously for 60 minutes:** `apt-get update && apt-get upgrade -y`, `systemctl restart cron && systemctl restart rsyslog`, `logrotate -f /etc/logrotate.conf`, `docker run --rm alpine echo hello`, `ab -n 10000 -c 10 http://127.0.0.1/` against `nginx`, `pgbench -i -s 1 && pgbench -c 2 -T 5` against `postgresql-16`, `cron` running `find / -xdev -name '*.log' -exec cat {} +`, `curl https://example.com`, and `git clone` of `Hello-World`.
- **Volume & resource footprint:** `94,430` events received (`accept=26,058`, `connect=31,975`, `file=13,659`, `exit=9,137`, `exec=7,396`, `mount=2,411`, `priv=2,237`, `bpf=782`, `umount=775`), `2,077,460` rule evaluations, `222.3s` CPU over `3600s` (**6.18% avg CPU**), RSS `36.4 MiB -> 126.4 MiB`, `provenance_nodes=20,000` (at LRU cap), `proctree_entries=86`.
- **Alerts observed:**
  - **1 FALSE POSITIVE** (`modify-persistence` fired once at `:17` past the hour when cron invoked `run-parts /etc/cron.hourly`). **Fixed** by adding `run-parts` to `not_comm` in `rules/default.yaml` and verified (`0` alerts on `sudo run-parts --test /etc/cron.hourly`).
  - **88 `telemetry-gap` alerts** (`983,529` ringbuf drops) during `ab -n 10000 -c 10` localhost TCP bursts on the default `512 KiB` ring buffer — expected loss-honesty accounting, not a false-positive rule hit.

### 3c. Resource Pressure (1b) & Observe Mode Enforcement (1c)
- **Memory & disk pressure (1b):** `stress-ng --vm 1 --vm-bytes 512M --timeout 15s` + `dd` filling `/` (`/tmp`) to **97% (`6.5G / 6.8G`)** alongside `run-parts --test /etc/cron.hourly` -> **0 alerts**, **0 drops**.
- **Observe mode Seccomp (1c):** `kguard run --observe` generated `container-1e362a62b5df-seccomp.json`; `docker run --rm --security-opt seccomp=... alpine sh -c "echo hello && ls /etc >/dev/null && uname -a"` printed `SECCOMP_PASS` and exited **`0`**.

---

## 4. False-Negative Testing — Atomic Red Team Matrix (Priority 2a)

Evaluated **20** Linux & container techniques from `redcanaryco/atomic-red-team` live on `6.8.0-1008-aws`:

| Technique ID | Test Executed | Baseline | After Closures | Rule(s) Fired | Hook Used |
| --- | --- | --- | --- | --- | --- |
| `T1059.004` | Script executed from `/tmp` (`bash $TMPFILE`, Test #5) | NO | **YES** | `interpreter-exec-from-tmp` | `sched_process_exec` |
| `T1059.004` | Shell outbound `/dev/tcp` connection | YES | **YES** | `shell-makes-network-connection` | `tcp_connect` |
| `T1059.004` | `curl -s URL \| head -c 5 \| bash` (shell pipe, Test #12) | NO | **NO** | *(curl argv lacks `\|bash` in real pipe)* | `sched_process_exec` (gap) |
| `T1003.008` | Unprivileged `cat /etc/shadow` | YES | **YES** | `read-etc-shadow` | `do_sys_openat2` |
| `T1548.001` | `chmod u+s` SUID binary creation (Test #3) | NO | **YES** | `suid-or-cap-manipulation` | `sched_process_exec` |
| `T1548` | Non-root `python3 -c 'os.setuid(0)'` | YES | **YES** | `priv-escalation-setuid-root` | `sys_enter_setuid` |
| `T1055.008` | `ptrace(PTRACE_TRACEME)` call | YES | **YES** | `ptrace-credential-theft` | `sys_enter_ptrace` |
| `T1611` | `nsenter --mount=/proc/1/ns/mnt` in privileged Docker (Test #1) | NO | **YES** | `container-nsenter-host-escape` | `sched_process_exec` |
| `T1611` | `mount -t tmpfs` in privileged Docker (Test #2) | NO | **YES** | `mount-host-escape` | `sys_enter_mount` |
| `T1574.006` | Access `/etc/ld.so.preload` (Test #1) | YES | **YES** | `ld-preload-hijack` | `do_sys_openat2` |
| `T1574.006` | `LD_PRELOAD=/tmp/art_fake.so /bin/true` (Test #2) | NO | **YES** | `shared-lib-loaded-from-tmp` | `do_sys_openat2` |
| `T1562.001` | `bpftool prog load` against pin dir | YES | **YES** | `bpf-syscall-activity`, `selfprotect-bpf-tamper` | `sys_enter_bpf` |
| `T1496` | `yes > /dev/null` CPU load (Test #1) | NO | **NO** | *(no CPU-utilization hook)* | Unhooked |
| `T1496` | Connection to mining pool port `3333` | YES | **YES** | `connect-to-mining-pool-port` | `tcp_connect` |
| `T1046` | Bash subshell port scan `(echo >/dev/tcp/...)` (Test #1) | PARTIAL | **YES** | `subshell-port-scan`, `shell-makes-network-connection` | `tcp_connect` |
| `T1046` | Single-PID Python port scan (`>10` ports) | YES | **YES** | `outbound-port-scan` | `tcp_connect` |
| `T1105` | `curl -s https://example.com -o /tmp/art_dl.html` | YES | **YES** | `wget-curl-drop-to-tmp` | `sched_process_exec` + `do_sys_openat2` |
| `T1053.003` | Write cron drop-in `/etc/cron.d/art_t1053` | YES | **YES** | `modify-persistence` | `do_sys_openat2` |
| `T1098.004` | Access `/home/ubuntu/.ssh/authorized_keys` | NO | **YES** | `modify-authorized-keys` | `do_sys_openat2` |
| `T1070.004` | `rm -f /tmp/art_del.log` file deletion | NO | **NO** | *(requires `unlinkat` hook)* | Unhooked (`KERNEL_COVERAGE.md`) |

**Result:** **17/20** total techniques fired (**17/18** on hooked syscalls/behaviors; remaining 3 documented honestly: real pipe-to-shell `curl | bash`, CPU `yes`, and `unlinkat`). Regression replay fixture added at `testdata/atomic_replay.jsonl` + `testdata/atomic_expect.yaml`.

---

## 5. 1-vCPU (`t3.micro`) Performance & Clone-to-First-Alert (Priorities 3 & 4b)

- **Live `pidstat` & ringbuf completeness (`6.8.0-1008-aws`):**
  - Startup RSS: `22,304 KiB` (`21.8 MiB`)
  - Idle (5s): `1.20%` CPU, `581` received, `0` dropped, RSS `18,152 KiB`
  - Light (`1,275` actual eps, `--open-all`): `21.40%` CPU, `3,147` received, `0` dropped, RSS `20,288 KiB`
  - `10,003` actual eps (`--open-all`): `89.80%` CPU, `10,778` received, `26,599` dropped (real live userspace ceiling ~2k–3k raw enriched eps on burstable `t3.micro`)
  - `50,002` actual eps (`--open-all`): `72.00%` avg CPU (`102.00%` peak), `7,908` received, `123,188` dropped
  - `50,002` actual eps (**default in-kernel filter, no `--open-all`**): **`0.00%` CPU, `24` received, `0` dropped** (`250,000` `/etc/hosts` opens filtered in-kernel)
- **Clone-to-first-alert on clean `t3.micro`:** `git clone` (`1s`) + `make build` (`5s`) + `make test` (`85s`) + `real_kernel_attack_matrix.sh` (`5s`) = **`96s` (1m 36s)**.

---

## 6. Supply-Chain Release Execution (Priority 4a)

- **Multi-arch container image (`linux/amd64` + `linux/arm64`):** **PASS** via `podman build --platform linux/amd64,linux/arm64 --manifest localhost/kguard:v0.1.0-test .` (`amd64` `sha256:56ea3ebec581...`, `arm64` `sha256:19f677071c25...`).
- **SBOM (`syft` v1.57.2):** **PASS** (`syft packages dir:. -o spdx-json` -> `60 KiB` SPDX-2.3 JSON, 34 packages).
- **CVE scan (`trivy` 0.77.0):** **PASS** (`debian 12.15`: `0` CRITICAL; `usr/local/bin/kguard`: `0` CRITICAL; `0` secrets).
- **Blob signing (`cosign` v3):** **PASS** (`cosign sign-blob` + `verify-blob` verified `OK` with test keypair).
- **GHCR registry push & keyless OIDC signing (`ghcr.io/harry/kguard:v0.1.0-test`):** **BLOCKED** (no `GITHUB_TOKEN` / GHCR credentials or GitHub Actions OIDC token in environment). Unblock: `echo "$GITHUB_TOKEN" | podman login ghcr.io -u <user> --password-stdin && podman manifest push localhost/kguard:v0.1.0-test docker://ghcr.io/<user>/kguard:v0.1.0-test && cosign sign ghcr.io/<user>/kguard:v0.1.0-test`.
