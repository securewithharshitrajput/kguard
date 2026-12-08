// SPDX-License-Identifier: GPL-2.0
// kguard.bpf.c - kernel-side eBPF programs for the kguard endpoint monitor.
//
// These programs run inside the kernel, attached to tracepoints and fentry/fexit
// trampolines. They capture process, file, mount, ptrace, privilege, network,
// and bpf() activity, apply in-kernel path filtering & backpressure, track
// ring-buffer loss counters, and stream fixed-size records to user space.
#include "vmlinux.h"
#include <bpf/bpf_helpers.h>
#include <bpf/bpf_core_read.h>
#include <bpf/bpf_tracing.h>
#include <bpf/bpf_endian.h>
#include "common.h"

char LICENSE[] SEC("license") = "GPL";

#ifndef AF_INET
#define AF_INET 2
#endif

#ifndef AF_ALG
#define AF_ALG 38
#endif

#ifndef AT_FDCWD
#define AT_FDCWD -100
#endif

#ifndef AT_REMOVEDIR
#define AT_REMOVEDIR 0x200
#endif

// Ring buffer: 512 KiB channel from kernel to user space.
struct {
    __uint(type, BPF_MAP_TYPE_RINGBUF);
    /* 8 MiB = ~3,300 records of 2,512 bytes. 512 KiB held only ~208 after argv
     * grew to 2 KiB and lost 637 events in a 1,000-exec burst on t3.micro.
     * Override with KGUARD_RINGBUF_SIZE. */
    __uint(max_entries, 8 * 1024 * 1024);
} events SEC(".maps");

// Scratch per-CPU buffer so we don't blow the 512-byte BPF stack with struct event.
struct {
    __uint(type, BPF_MAP_TYPE_PERCPU_ARRAY);
    __uint(max_entries, 1);
    __type(key, __u32);
    __type(value, struct event);
} scratch SEC(".maps");

// Read-only all-zero template used to zero-initialize reserved ringbuf records in one helper call.
struct {
    __uint(type, BPF_MAP_TYPE_ARRAY);
    __uint(max_entries, 1);
    __type(key, __u32);
    __type(value, struct event);
} zero_event_map SEC(".maps");

#define FSCONFIG_SCRATCH_LEN 4098
struct fsconfig_buf {
    char buf[FSCONFIG_SCRATCH_LEN];
};

// Scratch per-CPU buffer for measuring oversized fsconfig strings (up to 4096+ bytes).
struct {
    __uint(type, BPF_MAP_TYPE_PERCPU_ARRAY);
    __uint(max_entries, 1);
    __type(key, __u32);
    __type(value, struct fsconfig_buf);
} fsconfig_scratch SEC(".maps");

// Initialization gate: stays 0 until userspace attaches all hooks and starts the ringbuf consumer.
struct {
    __uint(type, BPF_MAP_TYPE_ARRAY);
    __uint(max_entries, 1);
    __type(key, __u32);
    __type(value, __u32);
} initialized_map SEC(".maps");

// Runtime configuration updated from Go userspace (self-PID exclusion, backpressure).
struct {
    __uint(type, BPF_MAP_TYPE_ARRAY);
    __uint(max_entries, 1);
    __type(key, __u32);
    __type(value, struct kguard_config);
} config_map SEC(".maps");

// Configurable in-kernel path prefixes for openat/openat2 filtering.
struct {
    __uint(type, BPF_MAP_TYPE_ARRAY);
    __uint(max_entries, MAX_FILE_PREFIXES);
    __type(key, __u32);
    __type(value, struct path_prefix);
} file_prefix_map SEC(".maps");

// Per-CPU counters for received, dropped, and filtered events.
struct {
    __uint(type, BPF_MAP_TYPE_PERCPU_ARRAY);
    __uint(max_entries, 1);
    __type(key, __u32);
    __type(value, struct kguard_stats);
} stats_map SEC(".maps");

static __always_inline struct kguard_config *get_config(void)
{
    __u32 zero = 0;
    return bpf_map_lookup_elem(&config_map, &zero);
}

static __always_inline struct kguard_stats *get_stats(void)
{
    __u32 zero = 0;
    return bpf_map_lookup_elem(&stats_map, &zero);
}

static __always_inline bool is_self_pid(void)
{
    struct kguard_config *cfg = get_config();
    if (!cfg || cfg->self_pid == 0)
        return false;
    __u32 pid = bpf_get_current_pid_tgid() >> 32;
    return pid == cfg->self_pid;
}

static __always_inline bool is_initialized(void)
{
    __u32 zero = 0;
    __u32 *val = bpf_map_lookup_elem(&initialized_map, &zero);
    return val && *val != 0;
}

static __always_inline void count_string_read_failure(void)
{
    struct kguard_stats *st = get_stats();
    if (st)
        __sync_fetch_and_add(&st->string_read_failures, 1);
}

static __always_inline struct event *reserve_event(__u8 kind)
{
    if (!is_initialized())
        return 0;
    if (is_self_pid())
        return 0;

    struct event *e = bpf_ringbuf_reserve(&events, sizeof(*e), 0);
    if (!e) {
        struct kguard_stats *st = get_stats();
        if (st) {
            if (kind < MAX_EVENT_KINDS)
                st->received[kind]++;
            __sync_fetch_and_add(&st->ringbuf_reserve_failures, 1);
            st->dropped++;
        }
        return 0;
    }

    __u32 zero = 0;
    struct event *z = bpf_map_lookup_elem(&zero_event_map, &zero);
    if (z)
        bpf_probe_read_kernel(e, sizeof(*e), z);

    e->kind = kind;
    e->ts_ns = bpf_ktime_get_ns();

    __u64 pid_tgid = bpf_get_current_pid_tgid();
    e->pid = pid_tgid >> 32;

    __u64 uid_gid = bpf_get_current_uid_gid();
    e->uid = (__u32)uid_gid;
    e->gid = uid_gid >> 32;

    struct task_struct *task = (struct task_struct *)bpf_get_current_task();
    e->ppid = BPF_CORE_READ(task, real_parent, tgid);

    bpf_get_current_comm(&e->comm, sizeof(e->comm));

    // In-kernel container attribution: a task whose mount namespace differs
    // from PID 1's AND is in a nested PID namespace (level > 0) is inside a
    // container. Requiring pid_ns level > 0 prevents systemd host services that
    // use PrivateTmp/ProtectSystem (e.g. fwupdmgr) from being misclassified as
    // containers while still catching short-lived container tasks.
    struct kguard_config *cfg2 = get_config();
    if (cfg2 && cfg2->host_mnt_ns_inum != 0) {
        unsigned int mnt_inum = BPF_CORE_READ(task, nsproxy, mnt_ns, ns.inum);
        unsigned int pid_lvl  = BPF_CORE_READ(task, nsproxy, pid_ns_for_children, level);
        if (mnt_inum != 0 && mnt_inum != cfg2->host_mnt_ns_inum && pid_lvl > 0)
            e->in_container |= KG_IN_CONTAINER;
    }
    int uns_lvl = BPF_CORE_READ(task, cred, user_ns, level);
    if (uns_lvl > 0)
        e->in_container |= KG_IN_USERNS;
    return e;
}

static __always_inline void submit_reserved(struct event *e)
{
    struct kguard_stats *st = get_stats();
    if (st && e->kind < MAX_EVENT_KINDS)
        st->received[e->kind]++;
    bpf_ringbuf_submit(e, 0);
}

static __always_inline void count_filtered(void)
{
    struct kguard_stats *st = get_stats();
    if (st)
        st->filtered++;
}

// Verifier-friendly prefix check against a path_prefix entry.
static __always_inline bool match_one_prefix(const char *path, const struct path_prefix *p)
{
    if (!p || p->len == 0 || p->len > MAX_PREFIX_LEN)
        return false;

    #pragma unroll
    for (int j = 0; j < 32; j++) {
        if ((__u32)j >= p->len)
            return true;
        if (path[j] != p->prefix[j])
            return false;
    }
    return true;
}

static __always_inline bool is_critical_path(const char *p)
{
    // Fast built-in critical prefixes: /etc/shadow, /etc/passwd, /etc/sudoers,
    // /etc/cron, /etc/systemd, /sys/fs/bpf, /root/.ssh
    if (p[0] == '/' && p[1] == 'e' && p[2] == 't' && p[3] == 'c' && p[4] == '/') {
        if (p[5] == 's' && p[6] == 'h' && p[7] == 'a' && p[8] == 'd') // /etc/shad...
            return true;
        if (p[5] == 'p' && p[6] == 'a' && p[7] == 's' && p[8] == 's') // /etc/pass...
            return true;
        if (p[5] == 's' && p[6] == 'u' && p[7] == 'd' && p[8] == 'o') // /etc/sudo...
            return true;
        if (p[5] == 'c' && p[6] == 'r' && p[7] == 'o' && p[8] == 'n') // /etc/cron...
            return true;
        if (p[5] == 's' && p[6] == 'y' && p[7] == 's' && p[8] == 't') // /etc/syst...
            return true;
    }
    if (p[0] == '/' && p[1] == 's' && p[2] == 'y' && p[3] == 's' && p[4] == '/' &&
        p[5] == 'f' && p[6] == 's' && p[7] == '/' && p[8] == 'b' && p[9] == 'p' && p[10] == 'f')
        return true;
    if (p[0] == '/' && p[1] == 'r' && p[2] == 'o' && p[3] == 'o' && p[4] == 't' &&
        p[5] == '/' && p[6] == '.' && p[7] == 's' && p[8] == 's' && p[9] == 'h')
        return true;
    #pragma unroll
    for (int i = 0; i < 40; i++) {
        if (p[i] == 0)
            break;
        if (p[i] == '/' && p[i + 1] == '.' && p[i + 2] == 's' && p[i + 3] == 's' && p[i + 4] == 'h')
            return true;
    }
    return false;
}

static __always_inline bool should_emit_file(const char *path)
{
    struct kguard_config *cfg = get_config();
    __u32 level = cfg ? cfg->filter_level : 0;

    if (level >= 2)
        return is_critical_path(path);

    if (cfg && cfg->filter_open_all && level == 0)
        return true;

    if (is_critical_path(path))
        return true;

    __u32 count = cfg ? cfg->num_prefixes : 0;
    if (count > MAX_FILE_PREFIXES)
        count = MAX_FILE_PREFIXES;

    for (__u32 i = 0; i < MAX_FILE_PREFIXES; i++) {
        if (i >= count)
            break;
        __u32 idx = i;
        struct path_prefix *p = bpf_map_lookup_elem(&file_prefix_map, &idx);
        if (match_one_prefix(path, p))
            return true;
    }
    return false;
}

// --- Process launch -------------------------------------------------------
SEC("tracepoint/sched/sched_process_exec")
int handle_exec(struct trace_event_raw_sched_process_exec *ctx)
{
    struct event *e = reserve_event(EVENT_EXEC);
    if (!e)
        return 0;

    unsigned fname_off = ctx->__data_loc_filename & 0xFFFF;
    bpf_probe_read_kernel_str(&e->filename, sizeof(e->filename),
                              (void *)ctx + fname_off);

    struct task_struct *task = (struct task_struct *)bpf_get_current_task();
    unsigned long arg_start = BPF_CORE_READ(task, mm, arg_start);
    unsigned long arg_end = BPF_CORE_READ(task, mm, arg_end);
    if (arg_start && arg_end > arg_start) {
        unsigned long len = arg_end - arg_start;
        if (len > sizeof(e->args) - 1)
            len = sizeof(e->args) - 1;
        len &= (MAX_ARGS_LEN - 1);
        if (len > 0) {
            if (bpf_probe_read_user(&e->args, len, (void *)arg_start) < 0)
                count_string_read_failure();
        }
    }

    submit_reserved(e);
    return 0;
}

// --- Process exit ---------------------------------------------------------
SEC("tracepoint/sched/sched_process_exit")
int handle_exit(struct trace_event_raw_sched_process_template *ctx)
{
    if (!is_initialized())
        return 0;

    __u64 pid_tgid = bpf_get_current_pid_tgid();
    if ((pid_tgid >> 32) != (__u32)pid_tgid)
        return 0;

    struct event *e = reserve_event(EVENT_EXIT);
    if (!e)
        return 0;

    struct task_struct *task = (struct task_struct *)bpf_get_current_task();
    int code = BPF_CORE_READ(task, exit_code);
    e->exit_code = (code >> 8) & 0xff;

    submit_reserved(e);
    return 0;
}

// --- Outbound TCP connect -------------------------------------------------
SEC("fentry/tcp_connect")
int BPF_PROG(handle_connect, struct sock *sk)
{
    if (!is_initialized())
        return 0;

    __u16 family = BPF_CORE_READ(sk, __sk_common.skc_family);
    if (family != AF_INET)
        return 0;

    struct event *e = reserve_event(EVENT_CONNECT);
    if (!e)
        return 0;

    e->saddr = BPF_CORE_READ(sk, __sk_common.skc_rcv_saddr);
    e->daddr = BPF_CORE_READ(sk, __sk_common.skc_daddr);
    e->sport = BPF_CORE_READ(sk, __sk_common.skc_num);
    e->dport = bpf_ntohs(BPF_CORE_READ(sk, __sk_common.skc_dport));

    submit_reserved(e);
    return 0;
}

// --- Inbound accepted connection ------------------------------------------
/* inet_csk_accept's signature changed in Linux 6.12 from
 * (sk, int flags, int *err, bool kern) to (struct sock *sk, struct proto_accept_arg *arg).
 * Using fexit with a mismatched arg count either fails the verifier or silently
 * reads the 3rd arg (`int *err`) instead of the return value on kernels < 6.12
 * (confirmed on Ubuntu 6.8.0-1008-aws). kretprobe reads PT_REGS_RC regardless of
 * argument count, making it portable across Linux 5.8 through 7.3+. */
static __always_inline int emit_accept(struct sock *ret)
{
    if (!is_initialized())
        return 0;
    if (!ret)
        return 0;

    __u16 family = BPF_CORE_READ(ret, __sk_common.skc_family);
    if (family != AF_INET)
        return 0;

    struct event *e = reserve_event(EVENT_ACCEPT);
    if (!e)
        return 0;

    e->saddr = BPF_CORE_READ(ret, __sk_common.skc_rcv_saddr);
    e->daddr = BPF_CORE_READ(ret, __sk_common.skc_daddr);
    e->sport = BPF_CORE_READ(ret, __sk_common.skc_num);
    e->dport = bpf_ntohs(BPF_CORE_READ(ret, __sk_common.skc_dport));

    submit_reserved(e);
    return 0;
}

SEC("kretprobe/inet_csk_accept")
#ifdef __TARGET_ARCH_arm64
int handle_accept(void *ctx)
{
    // Avoid depending on arm64 struct user_pt_regs in an x86-generated vmlinux.h;
    // x0 (return value) is always the first 64-bit word of pt_regs / user_pt_regs.
    struct kguard_arm64_regs { __u64 regs[31]; };
    struct sock *ret = (struct sock *)((const struct kguard_arm64_regs *)ctx)->regs[0];
    return emit_accept(ret);
}
#else
int BPF_KRETPROBE(handle_accept, struct sock *ret)
{
    return emit_accept(ret);
}
#endif

// --- File open (openat / openat2) -----------------------------------------
static __always_inline int emit_open(const char *user_filename, __u64 flags, __u32 mode)
{
    if (!is_initialized())
        return 0;
    if (is_self_pid())
        return 0;

    __u32 zero = 0;
    struct event *tmp = bpf_map_lookup_elem(&scratch, &zero);
    if (!tmp)
        return 0;

    long n = bpf_probe_read_user_str(&tmp->filename, sizeof(tmp->filename), user_filename);
    if (n < 0) {
        count_string_read_failure();
        return 0;
    }
    if (n <= 1)
        return 0;

    if (!should_emit_file(tmp->filename)) {
        count_filtered();
        return 0;
    }

    struct event *e = reserve_event(EVENT_FILE);
    if (!e)
        return 0;

    bpf_probe_read_kernel_str(&e->filename, sizeof(e->filename), tmp->filename);
    e->flags = flags;
    e->aux_id = mode;
    submit_reserved(e);
    return 0;
}

/* On Linux 7.0+, sys_enter_openat with __data_loc __filename_val only fires on
 * CPU 0 under single-CPU tracepoint perf_event_open, missing ~60-70% of opens on
 * multi-CPU hosts (confirmed on 7.0.0-1018-aws). Hooking do_sys_openat2 runs
 * across all CPUs and covers open, openat, and openat2 uniformly.
 *
 * fexit, not fentry: at entry the user page holding the path may not be
 * faulted in yet (e.g. ld.so's first open of a .rodata string in every new
 * process), and BPF cannot take page faults, so bpf_probe_read_user_str fails.
 * That was ~1 string_read_failure per exec on t3.micro. By exit the kernel's
 * getname() has copied the string, so the page is present. */
SEC("fexit/do_sys_openat2")
int BPF_PROG(handle_openat, int dfd, const char *filename, struct open_how *how, long ret)
{
    __u64 flags = how ? BPF_CORE_READ(how, flags) : 0;
    __u32 mode  = how ? (__u32)BPF_CORE_READ(how, mode) : 0;
    return emit_open(filename, flags, mode);
}

// Fallback for kernels where do_sys_openat2 fentry is unavailable/inlined.
SEC("tracepoint/syscalls/sys_enter_openat2")
int handle_openat2(struct trace_event_raw_sys_enter *ctx)
{
    const char *filename = (const char *)ctx->args[1];
    struct open_how how = {};
    if (ctx->args[2])
        bpf_probe_read_user(&how, sizeof(how), (void *)ctx->args[2]);
    return emit_open(filename, how.flags, (__u32)how.mode);
}

// --- Mount / Umount (container escape & host fs abuse) --------------------
SEC("tracepoint/syscalls/sys_enter_mount")
int handle_mount(struct trace_event_raw_sys_enter *ctx)
{
    struct event *e = reserve_event(EVENT_MOUNT);
    if (!e)
        return 0;

    const char *dev_name = (const char *)ctx->args[0];
    const char *dir_name = (const char *)ctx->args[1];
    const char *fstype   = (const char *)ctx->args[2];
    e->flags = (__u64)ctx->args[3];

    if (dir_name && bpf_probe_read_user_str(&e->filename, sizeof(e->filename), dir_name) < 0) {
        count_string_read_failure(); // keep the event without the string
    }
    if (dev_name && bpf_probe_read_user_str(&e->target, sizeof(e->target), dev_name) < 0) {
        count_string_read_failure(); // keep the event without the string
    }
    if (fstype && bpf_probe_read_user_str(&e->args, sizeof(e->args), fstype) < 0) {
        count_string_read_failure(); // keep the event without the string
    }

    submit_reserved(e);
    return 0;
}

// On x86_64/arm64 the syscall tracepoint is sys_enter_umount (umount2 is the libc wrapper).
SEC("tracepoint/syscalls/sys_enter_umount")
int handle_umount(struct trace_event_raw_sys_enter *ctx)
{
    struct event *e = reserve_event(EVENT_UMOUNT);
    if (!e)
        return 0;

    const char *target = (const char *)ctx->args[0];
    e->flags = (__u64)ctx->args[1];
    if (target && bpf_probe_read_user_str(&e->filename, sizeof(e->filename), target) < 0) {
        count_string_read_failure(); // keep the event without the string
    }

    submit_reserved(e);
    return 0;
}

// --- Ptrace / process_vm_readv (credential theft & injection) -------------
SEC("tracepoint/syscalls/sys_enter_ptrace")
int handle_ptrace(struct trace_event_raw_sys_enter *ctx)
{
    struct event *e = reserve_event(EVENT_PTRACE);
    if (!e)
        return 0;

    e->sub_kind   = PTRACE_OP_PTRACE;
    e->flags      = (__u64)ctx->args[0]; // ptrace request
    e->target_pid = (__u32)ctx->args[1]; // target PID

    submit_reserved(e);
    return 0;
}

SEC("tracepoint/syscalls/sys_enter_process_vm_readv")
int handle_process_vm_readv(struct trace_event_raw_sys_enter *ctx)
{
    struct event *e = reserve_event(EVENT_PTRACE);
    if (!e)
        return 0;

    e->sub_kind   = PTRACE_OP_VM_READV;
    e->target_pid = (__u32)ctx->args[0]; // target PID
    e->flags      = (__u64)ctx->args[2]; // liovcnt

    submit_reserved(e);
    return 0;
}

// --- Privilege escalation (setuid / setgid / capset) ----------------------
SEC("tracepoint/syscalls/sys_enter_setuid")
int handle_setuid(struct trace_event_raw_sys_enter *ctx)
{
    struct event *e = reserve_event(EVENT_PRIV);
    if (!e)
        return 0;

    e->sub_kind   = PRIV_OP_SETUID;
    e->target_uid = (__u32)ctx->args[0];
    submit_reserved(e);
    return 0;
}

SEC("tracepoint/syscalls/sys_enter_setgid")
int handle_setgid(struct trace_event_raw_sys_enter *ctx)
{
    struct event *e = reserve_event(EVENT_PRIV);
    if (!e)
        return 0;

    e->sub_kind   = PRIV_OP_SETGID;
    e->target_uid = (__u32)ctx->args[0];
    submit_reserved(e);
    return 0;
}

SEC("tracepoint/syscalls/sys_enter_capset")
int handle_capset(struct trace_event_raw_sys_enter *ctx)
{
    struct event *e = reserve_event(EVENT_PRIV);
    if (!e)
        return 0;

    e->sub_kind = PRIV_OP_CAPSET;
    submit_reserved(e);
    return 0;
}

// --- bpf() syscall monitoring (eBPF self-protection) ----------------------
SEC("tracepoint/syscalls/sys_enter_bpf")
int handle_bpf(struct trace_event_raw_sys_enter *ctx)
{
    struct event *e = reserve_event(EVENT_BPF);
    if (!e)
        return 0;

    __u32 cmd = (__u32)ctx->args[0];
    e->flags = cmd;

    union bpf_attr *uattr = (union bpf_attr *)ctx->args[1];
    if (uattr) {
        if (cmd == BPF_PROG_LOAD) {
            e->aux_id = BPF_CORE_READ_USER(uattr, prog_type);
            bpf_probe_read_user_str(&e->filename, 16, uattr->prog_name);
        } else if (cmd == BPF_OBJ_PIN || cmd == BPF_OBJ_GET) {
            __u64 path_ptr = BPF_CORE_READ_USER(uattr, pathname);
            e->aux_id = BPF_CORE_READ_USER(uattr, bpf_fd);
            if (path_ptr && bpf_probe_read_user_str(&e->filename, sizeof(e->filename), (const char *)path_ptr) < 0) {
                count_string_read_failure(); // keep the event without the string
            }
        } else if (cmd == BPF_PROG_ATTACH || cmd == BPF_PROG_DETACH) {
            e->aux_id     = BPF_CORE_READ_USER(uattr, target_fd);
            e->target_uid = BPF_CORE_READ_USER(uattr, attach_bpf_fd);
        } else if (cmd == BPF_MAP_UPDATE_ELEM || cmd == BPF_MAP_DELETE_ELEM ||
                   cmd == BPF_MAP_LOOKUP_ELEM) {
            e->aux_id = BPF_CORE_READ_USER(uattr, map_fd);
        } else {
            // Covers BPF_PROG_GET_FD_BY_ID, BPF_MAP_GET_FD_BY_ID, BPF_LINK_DETACH, etc.
            e->aux_id = BPF_CORE_READ_USER(uattr, prog_id);
        }
    }

    submit_reserved(e);
    return 0;
}

// --- io_uring monitoring (async I/O EDR blind-spot closure) ---------------
SEC("tracepoint/syscalls/sys_enter_io_uring_setup")
int handle_io_uring_setup(struct trace_event_raw_sys_enter *ctx)
{
    struct event *e = reserve_event(EVENT_IO_URING);
    if (!e)
        return 0;

    e->sub_kind = IO_URING_OP_SETUP;
    e->aux_id = (__u32)ctx->args[0]; // entries
    struct io_uring_params *params = (struct io_uring_params *)ctx->args[1];
    if (params)
        e->flags = (__u64)BPF_CORE_READ_USER(params, flags);

    submit_reserved(e);
    return 0;
}

SEC("tracepoint/syscalls/sys_enter_io_uring_enter")
int handle_io_uring_enter(struct trace_event_raw_sys_enter *ctx)
{
    struct event *e = reserve_event(EVENT_IO_URING);
    if (!e)
        return 0;

    e->sub_kind   = IO_URING_OP_ENTER;
    e->aux_id     = (__u32)ctx->args[0]; // fd
    e->target_pid = (__u32)ctx->args[1]; // to_submit
    e->target_uid = (__u32)ctx->args[2]; // min_complete
    e->flags      = (__u64)ctx->args[3]; // flags

    submit_reserved(e);
    return 0;
}

SEC("tracepoint/syscalls/sys_enter_io_uring_register")
int handle_io_uring_register(struct trace_event_raw_sys_enter *ctx)
{
    struct event *e = reserve_event(EVENT_IO_URING);
    if (!e)
        return 0;

    e->sub_kind   = IO_URING_OP_REGISTER;
    e->aux_id     = (__u32)ctx->args[0]; // fd
    e->flags      = (__u64)ctx->args[1]; // opcode
    e->target_pid = (__u32)ctx->args[3]; // nr_args

    submit_reserved(e);
    return 0;
}

// --- fsconfig monitoring (CVE-2022-0185 container escape) -----------------
SEC("tracepoint/syscalls/sys_enter_fsconfig")
int handle_fsconfig(struct trace_event_raw_sys_enter *ctx)
{
    struct event *e = reserve_event(EVENT_FSCONFIG);
    if (!e)
        return 0;

    __u32 cmd = (__u32)ctx->args[1];
    const char *key = (const char *)ctx->args[2];
    const char *val = (const char *)ctx->args[3];
    int aux = (int)ctx->args[4];

    e->aux_id = (__u32)ctx->args[0]; // fd
    e->flags  = cmd;

    __u32 zero = 0;
    struct fsconfig_buf *fb = bpf_map_lookup_elem(&fsconfig_scratch, &zero);
    if (fb) {
        if (key) {
            long kn = bpf_probe_read_user_str(fb->buf, 512, key);
            if (kn < 0) {
                count_string_read_failure(); // keep the event without the string
            }
            if (kn > 0) {
                e->target_pid = (__u32)(kn - 1); // key_len
                bpf_probe_read_kernel_str(&e->filename, sizeof(e->filename), fb->buf);
            }
        }
        if (val && (cmd == FSCONFIG_SET_STRING || cmd == FSCONFIG_SET_PATH || cmd == FSCONFIG_SET_PATH_EMPTY)) {
            long vn = bpf_probe_read_user_str(fb->buf, FSCONFIG_SCRATCH_LEN, val);
            if (vn < 0) {
                count_string_read_failure(); // keep the event without the string
            }
            if (vn > 0)
                e->target_uid = (__u32)(vn - 1); // value_len
        } else if (cmd == FSCONFIG_SET_BINARY && aux > 0) {
            e->target_uid = (__u32)aux;
        }
    }

    submit_reserved(e);
    return 0;
}

// --- chdir monitoring (CVE-2024-21626 Leaky Vessels) ----------------------
SEC("tracepoint/syscalls/sys_enter_chdir")
int handle_chdir(struct trace_event_raw_sys_enter *ctx)
{
    struct event *e = reserve_event(EVENT_CHDIR);
    if (!e)
        return 0;

    const char *path = (const char *)ctx->args[0];
    if (path && bpf_probe_read_user_str(&e->filename, sizeof(e->filename), path) < 0) {
        count_string_read_failure(); // keep the event without the string
    }

    submit_reserved(e);
    return 0;
}

// --- Kernel module loading (T1547.006) ------------------------------------
SEC("tracepoint/syscalls/sys_enter_init_module")
int handle_init_module(struct trace_event_raw_sys_enter *ctx)
{
    struct event *e = reserve_event(EVENT_MODULE_LOAD);
    if (!e)
        return 0;

    e->sub_kind = MODULE_OP_INIT;
    e->flags    = (__u64)ctx->args[1]; // len
    const char *uargs = (const char *)ctx->args[2];
    if (uargs && bpf_probe_read_user_str(&e->args, sizeof(e->args), uargs) < 0) {
        count_string_read_failure(); // keep the event without the string
    }

    submit_reserved(e);
    return 0;
}

SEC("tracepoint/syscalls/sys_enter_finit_module")
int handle_finit_module(struct trace_event_raw_sys_enter *ctx)
{
    struct event *e = reserve_event(EVENT_MODULE_LOAD);
    if (!e)
        return 0;

    __u32 fd    = (__u32)ctx->args[0];
    e->sub_kind = MODULE_OP_FINIT;
    e->aux_id   = fd;
    e->flags    = (__u64)ctx->args[2]; // flags

    const char *uargs = (const char *)ctx->args[1];
    if (uargs && bpf_probe_read_user_str(&e->args, sizeof(e->args), uargs) < 0) {
        count_string_read_failure(); // keep the event without the string
    }

    struct task_struct *task = (struct task_struct *)bpf_get_current_task();
    struct files_struct *files = BPF_CORE_READ(task, files);
    struct fdtable *fdt = BPF_CORE_READ(files, fdt);
    unsigned int max_fds = BPF_CORE_READ(fdt, max_fds);
    struct file **fd_array = BPF_CORE_READ(fdt, fd);
    if (fd_array && fd < max_fds && fd < 1024) {
        struct file *f = NULL;
        bpf_probe_read_kernel(&f, sizeof(f), fd_array + (fd & 1023));
        if (f) {
            const unsigned char *name = BPF_CORE_READ(f, f_path.dentry, d_name.name);
            if (name)
                bpf_probe_read_kernel_str(&e->filename, sizeof(e->filename), name);
        }
    }

    submit_reserved(e);
    return 0;
}

// --- unlink / unlinkat / rmdir monitoring (T1070.004 mass file deletion) ---
static __always_inline int emit_unlink(__u8 op, int dfd, const char *path, __u64 flags)
{
    struct event *e = reserve_event(EVENT_UNLINK);
    if (!e)
        return 0;

    e->sub_kind = op;
    e->aux_id   = (__u32)dfd; // dfd
    e->flags    = flags;      // flag
    if (path && bpf_probe_read_user_str(&e->filename, sizeof(e->filename), path) < 0) {
        count_string_read_failure(); // keep the event without the string
    }

    submit_reserved(e);
    return 0;
}

SEC("tracepoint/syscalls/sys_enter_unlinkat")
int handle_unlinkat(struct trace_event_raw_sys_enter *ctx)
{
    return emit_unlink(UNLINK_OP_UNLINKAT, (int)ctx->args[0], (const char *)ctx->args[1], (__u64)ctx->args[2]);
}

SEC("tracepoint/syscalls/sys_enter_unlink")
int handle_unlink(struct trace_event_raw_sys_enter *ctx)
{
    return emit_unlink(UNLINK_OP_UNLINK, AT_FDCWD, (const char *)ctx->args[0], 0);
}

SEC("tracepoint/syscalls/sys_enter_rmdir")
int handle_rmdir(struct trace_event_raw_sys_enter *ctx)
{
    return emit_unlink(UNLINK_OP_RMDIR, AT_FDCWD, (const char *)ctx->args[0], AT_REMOVEDIR);
}

// --- setns / unshare monitoring (T1611 namespace escape) ------------------
SEC("tracepoint/syscalls/sys_enter_setns")
int handle_setns(struct trace_event_raw_sys_enter *ctx)
{
    struct event *e = reserve_event(EVENT_NAMESPACE);
    if (!e)
        return 0;

    e->sub_kind = NS_OP_SETNS;
    e->aux_id   = (__u32)ctx->args[0]; // fd
    e->flags    = (__u64)ctx->args[1]; // nstype

    submit_reserved(e);
    return 0;
}

SEC("tracepoint/syscalls/sys_enter_unshare")
int handle_unshare(struct trace_event_raw_sys_enter *ctx)
{
    struct event *e = reserve_event(EVENT_NAMESPACE);
    if (!e)
        return 0;

    e->sub_kind = NS_OP_UNSHARE;
    e->flags    = (__u64)ctx->args[0]; // unshare_flags

    submit_reserved(e);
    return 0;
}

// --- AF_ALG socket creation monitoring (CVE-2026-31431 entry point) -------
static __always_inline int emit_socket(int family, int type)
{
    if (family != AF_ALG)
        return 0;
    struct event *e = reserve_event(EVENT_SOCKET);
    if (!e)
        return 0;
    e->sub_kind = (__u8)family;
    e->aux_id   = (__u32)family;
    e->flags    = (__u64)(__u32)type;
    submit_reserved(e);
    return 0;
}

// Primary: every user socket creation passes __sock_create, including io_uring IORING_OP_SOCKET.
SEC("fentry/__sock_create")
int BPF_PROG(handle_sock_create, struct net *net, int family, int type, int protocol,
             struct socket **res, int kern)
{
    if (!is_initialized())
        return 0;
    if (kern)
        return 0; // kernel-internal sockets
    return emit_socket(family, type);
}

// Fallback when fentry is unavailable: plain socket(2) only (io_uring path NOT covered).
SEC("tracepoint/syscalls/sys_enter_socket")
int handle_socket_tp(struct trace_event_raw_sys_enter *ctx)
{
    if (!is_initialized())
        return 0;
    return emit_socket((int)ctx->args[0], (int)ctx->args[1]);
}
