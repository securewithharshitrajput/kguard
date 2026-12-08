# kguard Kernel Syscall Coverage Audit

> **Honest scope statement.** eBPF telemetry is only as strong as the kernel
> hooks attached. This document inventories every syscall hook `kguard`
> attaches in [`bpf/kguard.bpf.c`](../bpf/kguard.bpf.c) (28 eBPF programs: 26 active hooks + 2 fallbacks) and
> documents the exact attack scenarios that remain invisible for unhooked
> syscalls or SQE-level indirection.
>
> _Last audited: 2026-12-06 · Kernel baselines: Fedora 44 (`7.3.6`) & Ubuntu 24.04 (`6.8.0-1008-aws`, `7.0.0-1021-aws`)._

---

## 1. Complete Syscall & Probe Coverage Table

| Syscall | Hooked? | MITRE | Risk | Tested? |
| --- | --- | --- | --- | --- |
| `execve` / `execveat` (`sched_process_exec`) | **YES** (`tracepoint/sched/sched_process_exec`, all CPUs) | `T1059` / `T1036` | High | **YES** (unit, `-race`, `2000/2000` live AWS `7.0.0-1021-aws`, CALDERA) |
| `exit` / `exit_group` (`sched_process_exit`) | **YES** (`tracepoint/sched/sched_process_exit`, all CPUs) | — | Info | **YES** (unit, live AWS) |
| `connect` (`fentry/tcp_connect`) | **YES** (`fentry/tcp_connect`, IPv4 `AF_INET` only) | `T1046` / `T1071` | High | **YES** (live AWS, CALDERA `scanner`/C2) |
| `accept` / `accept4` (`kretprobe/inet_csk_accept`) | **YES** (`kretprobe/inet_csk_accept`, IPv4 `AF_INET` only) | `T1190` | Medium | **YES** (live AWS `6.8.0-1008-aws` & `7.0.0-1021-aws`) |
| `open` / `openat` / `openat2` (`fexit/do_sys_openat2` + `sys_enter_openat2` fallback) | **YES** (`fexit/do_sys_openat2`, all CPUs) | `T1003.008` / `T1053` | Critical | **YES** (`2000/2000` `cat /etc/shadow` on AWS `7.0.0-1021-aws`, `0` string-read failures) |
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
| `unlinkat` / `unlink` / `rmdir` (`sys_enter_unlinkat`, `sys_enter_unlink`, `sys_enter_rmdir`) | **YES** (tracepoints, all CPUs) | `T1070.004` | High | **YES** (live 150-`unlinkat` burst on AWS + live Fedora `7.3.6`: `150/150` legacy `unlink` events from `python3`, `1` `rmdir`, `Exe=/usr/bin/python3.14` on `150/150`, `mass-file-deletion` ×1, `0` false-positive alerts in a seconds-long smoke run (first run's 2 FP rules fixed) + unit) |
| `setns` (`sys_enter_setns`) | **YES** (tracepoint, all CPUs) | `T1611` | High | **YES** (unit + live attach) |
| `unshare` (`sys_enter_unshare`) | **YES** (tracepoint, all CPUs) | `T1611` | High | **YES** (live Docker `unshare -m -p -n` on AWS + unit) |
| `userfaultfd` | **NO** | `T1068` | Medium | **NO** — **Invisible attack:** kernel heap/race exploits (e.g., dirty pipe/race condition UAFs) using `userfaultfd(2)` to stall `copy_from_user` and win kernel write races without invoking `ptrace`, `setuid`, or watched file opens. |
| `kexec_load` / `kexec_file_load` | **NO** | `T1601` / `T1542` | High | **NO** — **Invisible attack:** loading a malicious kernel image directly into memory via `kexec_load(2)`/`kexec_file_load(2)` to replace the running kernel on reboot or fast-boot without `init_module` or watched `/boot` file writes. |
| `keyctl` / `add_key` / `request_key` | **NO** | `T1552.001` / `T1555` | Medium | **NO** — **Invisible attack:** reading or modifying secrets stored in the Linux kernel keyring (`KEYCTL_READ` / `KEYCTL_UPDATE`) without touching `/etc/shadow`, `/proc`, or `ptrace`. |
| `process_vm_writev` | **NO** | `T1055` | High | **NO** — **Invisible attack:** cross-process memory injection writing shellcode directly into another process's address space via `process_vm_writev(2)` without calling `ptrace` or `process_vm_readv`. |
| `rename` / `renameat` / `renameat2` | **NO** | `T1070.004` | Medium | **NO** — legacy `unlink` and `rmdir` are now hooked (`sys_enter_unlink`, `sys_enter_rmdir`) and verified live on Fedora `7.3.6`; `rename` (`nr 82` on x86_64 glibc), `renameat`, and `renameat2` remain unhooked unless LSM `path_rename` is added. |
| `setresuid` / `setreuid` / `setfsuid` | **NO** | `T1548` | High | **NO** — **Invisible attack:** binaries escalating privileges via `setresuid(0,0,0)` or `setreuid(0,0)` rather than `setuid(0)` bypass `handle_setuid` (`fentry/commit_creds` is not yet hooked). |
| `sendmsg` / `recvmsg` (`SCM_RIGHTS` FD passing) | **NO** | `T1059` / `T1071` | High | **NO — COVERAGE GAP:** passing socket/file FDs across processes via `SCM_RIGHTS` ancillary data and reusing sockets without re-invoking `connect`/`accept` is invisible (`sys_enter_sendmsg` / `sys_enter_recvmsg` / `scm_fp_list` not hooked). |
| `socket(AF_ALG)` (`fentry/__sock_create` + `sys_enter_socket` fallback; `bind` / `splice` unhooked) | **YES** (`fentry/__sock_create` primary, `sys_enter_socket` fallback; filters `family == AF_ALG`) | `T1068` | Critical | **YES (entry point)** — live on Fedora `7.3.6`: socket hook `fentry/__sock_create` attached, `AF_ALG` socket event ×1, `af-alg-socket-unprivileged` ×1, `0` false-positive alerts in a seconds-long smoke run (first run's 2 FP rules fixed). The `io_uring` `IORING_OP_SOCKET` path is covered by design (`fentry/__sock_create`) but was not exercised in the live test. Follow-up `bind` / `splice` calls remain unhooked. |
| `symlinkat` / `renameat2` / `open_tree` / `move_mount` | **NO** | `T1611` / `T1070.004` | Critical | **NO — COVERAGE GAP (CVE-2025-31133 TOCTOU class):** symlink/rename races targeting masked paths (`/dev/null`, `/proc/*`) and new-mount-API `open_tree`/`move_mount` operations are invisible (`mount-host-escape` also excludes `runc`/`crun`/`containerd-shim` `mount(2)` calls). |

---

## 2. Structural & Protocol Gaps in Hooked Paths

1. **`io_uring` SQE indirection & `SCM_RIGHTS` fd passing (Partially Mitigated):**
   - `sys_enter_io_uring_setup`, `sys_enter_io_uring_enter`, and `sys_enter_io_uring_register` detect that a non-standard process is submitting `io_uring` work (`io-uring-activity`), and `IORING_OP_CONNECT` still traverses `tcp_connect`. However, file paths inside `IORING_OP_OPENAT` / `IORING_OP_OPENAT2` SQEs call `do_filp_open` directly instead of `do_sys_openat2`, so the target path (e.g. `/etc/shadow`) is **not** emitted as `KindFile` (requires kprobe/fentry on `io_submit_sqes` or `do_filp_open`). Additionally, `SCM_RIGHTS` FD passing (`sendmsg`/`recvmsg`) and socket reuse across processes are **not** hooked.
2. **TOCTOU masked-path container escape races (CVE-2025-31133 Gap):**
   - `sys_enter_chdir` (`container-cwd-escape`) and `sys_enter_mount` (`mount-host-escape`) fire if a container escape invokes `chdir("/proc/self/fd/...")` or mounts from a non-runtime process inside a container. However, `symlinkat`, `renameat2`, `open_tree`, and `move_mount` are **not** hooked, and `mount-host-escape` excludes `runc`, `runc:[1:CHILD]`, `runc:[2:INIT]`, `crun`, and `containerd-shim`. A TOCTOU symlink race against masked paths during container startup is therefore only partially visible (at best on post-escape reads/writes to watched paths).
3. **`--pid=host` (`hostPID: true`) container attribution gap:**
   - `reserve_event()` in `bpf/kguard.bpf.c` requires both `mnt_ns != host_mnt_ns_inum` AND `pid_ns_for_children->level > 0` to set `in_container = 1` (preventing false positives on host `systemd` services with `PrivateTmp`). Consequently, short-lived processes inside `--pid=host` containers (e.g. `docker run --pid=host busybox nsenter ...`) have `in_container = 0` if they exit before userspace reads `/proc/<pid>/cgroup`.
4. **IPv6 & UDP network telemetry (`AF_INET6`, `SOCK_DGRAM`):**
   - `handle_connect` and `handle_accept` filter `family == AF_INET`. Outbound C2, reverse shells, and port scans over IPv6 (`tcp_v6_connect`) or UDP (`udp_sendmsg`) are **not captured**.
5. **Environment-variable `LD_PRELOAD` without `/etc/ld.so.preload` (`T1574.006`):**
   - `handle_exec` captures `mm->arg_start..arg_end` (up to `2048` bytes), not `mm->env_start..env_end` (`envp`). Direct `LD_PRELOAD=/tmp/evil.so /bin/ls` relies on `/tmp/` prefix matching in `file_prefix_map` rather than `exec` env inspection.
6. **Linux `7.0+` multi-CPU `syscalls/sys_enter_*` attach behavior:**
   - `cilium/ebpf`'s `link.Tracepoint` opens `perf_event_open(..., pid=-1, cpu=0)`. Confirmed on `7.0.0-1018-aws` that `syscalls/sys_enter_*` tracepoints attached only to CPU 0 silently dropped ~50% of events executing on CPU 1. Fixed in [`internal/loader/tracepoint_allcpus.go`](../internal/loader/tracepoint_allcpus.go) by opening enabled `perf_event` FDs across all online CPUs (`0..N-1`).
7. **In-kernel `openat` prefix cap (`MAX_FILE_PREFIXES = 16`):**
   - `bpf/common.h` caps `file_prefix_map` at 16 entries; prefixes beyond index 15 are ignored unless `--open-all` is enabled.
8. **`Exe` resolution for `not_exe` exclusions (userspace `/proc/<pid>/exe`):**
   - `Exe` for `not_exe` is resolved in userspace via `/proc/<pid>/exe`; a process that exits before its event is processed has an empty `Exe`, so the exclusion does not apply and the alert still fires (fail-safe).
   - The path alone is not trusted: inside its own user+mount namespace a normal user can bind-mount any binary over an allowlisted path (`unshare -Urm` + `mount --bind wiper /usr/bin/dnf5`). The exclusion applies only when `ExeVerified` is true, meaning the running binary (`stat /proc/<pid>/exe`) is the same file (device + inode) as `Exe` under `/proc/1/root`. This keeps rootless podman (user namespace, verified) allowlisted and makes the spoof alert (verified live on Fedora 44).
   - Known gaps (planned in Part B: kernel-side exe identity): verification happens after the event, so a process that execs a real allowlisted binary right after a burst, before kguard processes the burst, can be verified late; root can bind-mount over the host path itself; `LD_PRELOAD` or plugins loaded into a real allowlisted binary are not detected by `not_exe`.
9. **`io_uring` `IORING_OP_SOCKET` live coverage note:**
   - The `io_uring` `IORING_OP_SOCKET` path is covered by design (`fentry/__sock_create`) but was not exercised in the live test.
10. **String-read failures at syscall entry (`string_read_failures`):**
    - `sys_enter` hooks read user strings with `bpf_probe_read_user_str`, which fails when the page is not faulted in yet (BPF cannot take page faults). The event is kept with an empty field and counted in `kguard_string_read_failures_total`. When only string reads failed (nothing dropped), `telemetry-gap` is raised at **medium** severity, at most once per 5 minutes, with skipped failures added to the next alert's count. Real event loss still raises `telemetry-gap` at **high** on every 2-second check. Reading kernel-side copies of these strings is planned (Part B/C).
