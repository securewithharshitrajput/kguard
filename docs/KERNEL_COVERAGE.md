# kguard Kernel Syscall Coverage Audit

> **Honest scope statement.** eBPF telemetry is only as strong as the kernel
> hooks attached. This document inventories every syscall hook `kguard`
> attaches in [`bpf/kguard.bpf.c`](../bpf/kguard.bpf.c) (24 eBPF programs) and
> documents the exact attack scenarios that remain invisible for unhooked
> syscalls or SQE-level indirection.
>
> _Last audited: 2026-12-05 · Kernel baselines: Fedora 44 (`7.3.x`) & Ubuntu 24.04 (`6.8.0-1008-aws`, `7.0.0-1018-aws`)._

---

## 1. Complete Syscall & Probe Coverage Table

| Syscall | Hooked? | MITRE | Risk | Tested? |
| --- | --- | --- | --- | --- |
| `execve` / `execveat` (`sched_process_exec`) | **YES** (`tracepoint/sched/sched_process_exec`, all CPUs) | `T1059` / `T1036` | High | **YES** (unit, `-race`, `1000/1000` live AWS `7.0.0-1018-aws`, CALDERA) |
| `exit` / `exit_group` (`sched_process_exit`) | **YES** (`tracepoint/sched/sched_process_exit`, all CPUs) | — | Info | **YES** (unit, live AWS) |
| `connect` (`fentry/tcp_connect`) | **YES** (`fentry/tcp_connect`, IPv4 `AF_INET` only) | `T1046` / `T1071` | High | **YES** (live AWS, including `IORING_OP_CONNECT`, CALDERA `scanner.py`) |
| `accept` / `accept4` (`kretprobe/inet_csk_accept`) | **YES** (`kretprobe/inet_csk_accept`, IPv4 `AF_INET` only) | `T1190` | Medium | **YES** (live AWS `6.8.0-1008-aws` & `7.0.0-1018-aws`) |
| `open` / `openat` / `openat2` (`fexit/do_sys_openat2` + `sys_enter_openat2` fallback) | **YES** (`fexit/do_sys_openat2`, all CPUs) | `T1003.008` / `T1053` | Critical | **YES** (`1000/1000` `cat /etc/shadow` on AWS `7.0.0-1018-aws`, `0` string-read failures) |
| `mount` (`sys_enter_mount`) | **YES** (tracepoint, all CPUs) | `T1611` | Critical | **YES** (live Docker/Kind, unit) |
| `umount` (`sys_enter_umount`) | **YES** (tracepoint, all CPUs) | `T1562` | Medium | **YES** (live AWS) |
| `ptrace` (`sys_enter_ptrace`) | **YES** (tracepoint, all CPUs) | `T1055.008` | High | **YES** (live AWS host matrix) |
| `process_vm_readv` (`sys_enter_process_vm_readv`) | **YES** (tracepoint, all CPUs) | `T1055` / `T1003` | High | **YES** (unit, replay) |
| `setuid` (`sys_enter_setuid`) | **YES** (tracepoint, all CPUs) | `T1548` | High | **YES** (live AWS `os.setuid(0)`) |
| `setgid` (`sys_enter_setgid`) | **YES** (tracepoint, all CPUs) | `T1548` | High | **YES** (unit, live AWS) |
| `capset` (`sys_enter_capset`) | **YES** (tracepoint, all CPUs) | `T1548` | High | **YES** (unit, live AWS) |
| `bpf` (`sys_enter_bpf`) | **YES** (tracepoint, all CPUs) | `T1562.001` | Critical | **YES** (live `bpftool prog load` self-protection) |
| `io_uring_setup` (`sys_enter_io_uring_setup`) | **YES** (tracepoint, all CPUs) | `T1059` | High | **YES** (live `liburing` evasion binary on AWS) |
| `io_uring_enter` (`sys_enter_io_uring_enter`) | **YES** (tracepoint, all CPUs — **SQE path invisible; network connect caught by `tcp_connect`**) | `T1059` | High | **YES** (live `liburing` test on AWS: `io-uring-activity` fired; `IORING_OP_OPENAT` file target invisible at syscall layer) |
| `io_uring_register` (`sys_enter_io_uring_register`) | **YES** (tracepoint, all CPUs) | `T1059` | High | **YES** (live AWS attach + unit) |
| `fsconfig` (`sys_enter_fsconfig`) | **YES** (tracepoint, all CPUs) | `T1068` | Critical | **YES** (live AWS `FSCONFIG_SET_STRING` ×20 pattern + unit; unpatched CVE-2022-0185 exploit itself requires `<5.16.2` kernel) |
| `chdir` (`sys_enter_chdir`) | **YES** (tracepoint, all CPUs) | `T1611` | Critical | **YES** (live Docker `/proc/self/fd/3` test on AWS + unit) |
| `init_module` (`sys_enter_init_module`) | **YES** (tracepoint, all CPUs) | `T1547.006` | Critical | **YES** (unit + live attach) |
| `finit_module` (`sys_enter_finit_module`) | **YES** (tracepoint, all CPUs) | `T1547.006` | Critical | **YES** (live `sudo insmod nbd.ko.zst` on AWS) |
| `unlinkat` (`sys_enter_unlinkat`) | **YES** (tracepoint, all CPUs) | `T1070.004` | High | **YES** (live 150-unlink burst on AWS + unit) |
| `setns` (`sys_enter_setns`) | **YES** (tracepoint, all CPUs) | `T1611` | High | **YES** (unit + live attach) |
| `unshare` (`sys_enter_unshare`) | **YES** (tracepoint, all CPUs) | `T1611` | High | **YES** (live Docker `unshare -m -p -n` on AWS + unit) |
| `userfaultfd` | **NO** | `T1068` | Medium | **NO** — **Invisible attack:** kernel heap/race exploits (e.g., dirty pipe/race condition UAFs) using `userfaultfd(2)` to stall `copy_from_user` and win kernel write races without invoking `ptrace`, `setuid`, or watched file opens. |
| `kexec_load` / `kexec_file_load` | **NO** | `T1601` / `T1542` | High | **NO** — **Invisible attack:** loading a malicious kernel image directly into memory via `kexec_load(2)`/`kexec_file_load(2)` to replace the running kernel on reboot or fast-boot without `init_module` or watched `/boot` file writes. |
| `keyctl` / `add_key` / `request_key` | **NO** | `T1552.001` / `T1555` | Medium | **NO** — **Invisible attack:** reading or modifying secrets stored in the Linux kernel keyring (`KEYCTL_READ` / `KEYCTL_UPDATE`) without touching `/etc/shadow`, `/proc`, or `ptrace`. |
| `process_vm_writev` | **NO** | `T1055` | High | **NO** — **Invisible attack:** cross-process memory injection writing shellcode directly into another process's address space via `process_vm_writev(2)` without calling `ptrace` or `process_vm_readv`. |
| `renameat2` / `unlink` (legacy) | **NO** | `T1070.004` | Medium | **NO** — **Invisible attack:** deleting or overwriting audit logs via legacy `unlink(2)` (on x86_64/arm64 glibc typically invokes `unlinkat`) or `renameat2(RENAME_EXCHANGE)` without triggering `sys_enter_unlinkat`. |
| `setresuid` / `setreuid` / `setfsuid` | **NO** | `T1548` | High | **NO** — **Invisible attack:** binaries escalating privileges via `setresuid(0,0,0)` or `setreuid(0,0)` rather than `setuid(0)` bypass `handle_setuid` (`fentry/commit_creds` is not yet hooked). |

---

## 2. Structural & Protocol Gaps in Hooked Paths

1. **`io_uring` SQE indirection (Partially Mitigated):**
   - `sys_enter_io_uring_setup`, `sys_enter_io_uring_enter`, and `sys_enter_io_uring_register` detect that a non-standard process is submitting `io_uring` work (`io-uring-activity`), and `IORING_OP_CONNECT` still traverses `tcp_connect`. However, file paths inside `IORING_OP_OPENAT` / `IORING_OP_OPENAT2` SQEs call `do_filp_open` directly instead of `do_sys_openat2`, so the target path (e.g. `/etc/shadow`) is **not** emitted as `KindFile` (would require `fentry/do_filp_open` or `lsm/file_open`).
2. **IPv6 & UDP network telemetry (`AF_INET6`, `SOCK_DGRAM`):**
   - `handle_connect` and `handle_accept` filter `family == AF_INET`. Outbound C2, reverse shells, and port scans over IPv6 (`tcp_v6_connect`) or UDP (`udp_sendmsg`) are **not captured**.
3. **Environment-variable `LD_PRELOAD` without `/etc/ld.so.preload` (`T1574.006`):**
   - `handle_exec` captures `mm->arg_start..arg_end` (up to `2048` bytes), not `mm->env_start..env_end` (`envp`). Direct `LD_PRELOAD=/tmp/evil.so /bin/ls` relies on `/tmp/` prefix matching in `file_prefix_map` rather than `exec` env inspection.
4. **Linux `7.0+` multi-CPU `syscalls/sys_enter_*` attach behavior:**
   - `cilium/ebpf`'s `link.Tracepoint` opens `perf_event_open(..., pid=-1, cpu=0)`. Confirmed on `7.0.0-1018-aws` that `syscalls/sys_enter_*` tracepoints attached only to CPU 0 silently dropped ~50% of events executing on CPU 1. Fixed in [`internal/loader/tracepoint_allcpus.go`](../internal/loader/tracepoint_allcpus.go) by opening enabled `perf_event` FDs across all online CPUs (`0..N-1`).
5. **In-kernel `openat` prefix cap (`MAX_FILE_PREFIXES = 16`):**
   - `bpf/common.h` caps `file_prefix_map` at 16 entries; prefixes beyond index 15 are ignored unless `--open-all` is enabled.
