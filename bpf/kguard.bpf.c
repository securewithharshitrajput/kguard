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

// Ring buffer: 512 KiB channel from kernel to user space.
struct {
    __uint(type, BPF_MAP_TYPE_RINGBUF);
    __uint(max_entries, 512 * 1024);
} events SEC(".maps");

// Scratch per-CPU buffer so we don't blow the 512-byte BPF stack with struct event.
struct {
    __uint(type, BPF_MAP_TYPE_PERCPU_ARRAY);
    __uint(max_entries, 1);
    __type(key, __u32);
    __type(value, struct event);
} scratch SEC(".maps");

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

static __always_inline struct event *new_event(__u8 kind)
{
    if (is_self_pid())
        return 0;

    __u32 zero = 0;
    struct event *e = bpf_map_lookup_elem(&scratch, &zero);
    if (!e)
        return 0;
    __builtin_memset(e, 0, sizeof(*e));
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
    return e;
}

static __always_inline void submit(struct event *e)
{
    long ret = bpf_ringbuf_output(&events, e, sizeof(*e), 0);
    struct kguard_stats *st = get_stats();
    if (st) {
        if (e->kind < MAX_EVENT_KINDS)
            st->received[e->kind]++;
        if (ret < 0)
            st->dropped++;
    }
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
    struct event *e = new_event(EVENT_EXEC);
    if (!e)
        return 0;

    unsigned fname_off = ctx->__data_loc_filename & 0xFFFF;
    bpf_probe_read_kernel_str(&e->filename, sizeof(e->filename),
                              (void *)ctx + fname_off);

    struct task_struct *task = (struct task_struct *)bpf_get_current_task();
    unsigned long arg_start = BPF_CORE_READ(task, mm, arg_start);
    unsigned long arg_end = BPF_CORE_READ(task, mm, arg_end);
    unsigned long len = arg_end - arg_start;
    if (len > sizeof(e->args) - 1)
        len = sizeof(e->args) - 1;
    if (len > 0)
        bpf_probe_read_user(&e->args, len, (void *)arg_start);

    submit(e);
    return 0;
}

// --- Process exit ---------------------------------------------------------
SEC("tracepoint/sched/sched_process_exit")
int handle_exit(struct trace_event_raw_sched_process_template *ctx)
{
    __u64 pid_tgid = bpf_get_current_pid_tgid();
    if ((pid_tgid >> 32) != (__u32)pid_tgid)
        return 0;

    struct event *e = new_event(EVENT_EXIT);
    if (!e)
        return 0;

    struct task_struct *task = (struct task_struct *)bpf_get_current_task();
    int code = BPF_CORE_READ(task, exit_code);
    e->exit_code = (code >> 8) & 0xff;

    submit(e);
    return 0;
}

// --- Outbound TCP connect -------------------------------------------------
SEC("fentry/tcp_connect")
int BPF_PROG(handle_connect, struct sock *sk)
{
    __u16 family = BPF_CORE_READ(sk, __sk_common.skc_family);
    if (family != AF_INET)
        return 0;

    struct event *e = new_event(EVENT_CONNECT);
    if (!e)
        return 0;

    e->saddr = BPF_CORE_READ(sk, __sk_common.skc_rcv_saddr);
    e->daddr = BPF_CORE_READ(sk, __sk_common.skc_daddr);
    e->sport = BPF_CORE_READ(sk, __sk_common.skc_num);
    e->dport = bpf_ntohs(BPF_CORE_READ(sk, __sk_common.skc_dport));

    submit(e);
    return 0;
}

// --- Inbound accepted connection ------------------------------------------
/* inet_csk_accept's signature changed in Linux 6.12 to
 * (struct sock *sk, struct proto_accept_arg *arg); kernels 4.11-6.11 used
 * (sk, int flags, int *err, bool kern). The fexit return value is the only
 * field we use, so we declare the modern 2-arg form and keep `arg` untyped
 * (void *) to avoid depending on struct proto_accept_arg in vmlinux.h. `ret`
 * must sit at the kernel's real arg count or the verifier rejects the program
 * ("doesn't have 4-th argument"); see docs/TESTING.md real-kernel log. */
SEC("fexit/inet_csk_accept")
int BPF_PROG(handle_accept, struct sock *sk, void *arg, struct sock *ret)
{
    if (!ret)
        return 0;

    __u16 family = BPF_CORE_READ(ret, __sk_common.skc_family);
    if (family != AF_INET)
        return 0;

    struct event *e = new_event(EVENT_ACCEPT);
    if (!e)
        return 0;

    e->saddr = BPF_CORE_READ(ret, __sk_common.skc_rcv_saddr);
    e->daddr = BPF_CORE_READ(ret, __sk_common.skc_daddr);
    e->sport = BPF_CORE_READ(ret, __sk_common.skc_num);
    e->dport = bpf_ntohs(BPF_CORE_READ(ret, __sk_common.skc_dport));

    submit(e);
    return 0;
}

// --- File open (openat / openat2) -----------------------------------------
static __always_inline int emit_open(const char *user_filename, __u64 flags, __u32 mode)
{
    struct event *e = new_event(EVENT_FILE);
    if (!e)
        return 0;

    long n = bpf_probe_read_user_str(&e->filename, sizeof(e->filename), user_filename);
    if (n <= 1)
        return 0;

    if (!should_emit_file(e->filename)) {
        count_filtered();
        return 0;
    }

    e->flags = flags;
    e->aux_id = mode;
    submit(e);
    return 0;
}

SEC("tracepoint/syscalls/sys_enter_openat")
int handle_openat(struct trace_event_raw_sys_enter *ctx)
{
    const char *filename = (const char *)ctx->args[1];
    __u64 flags = (__u64)ctx->args[2];
    __u32 mode = (__u32)ctx->args[3];
    return emit_open(filename, flags, mode);
}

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
    struct event *e = new_event(EVENT_MOUNT);
    if (!e)
        return 0;

    const char *dev_name = (const char *)ctx->args[0];
    const char *dir_name = (const char *)ctx->args[1];
    const char *fstype   = (const char *)ctx->args[2];
    e->flags = (__u64)ctx->args[3];

    if (dir_name)
        bpf_probe_read_user_str(&e->filename, sizeof(e->filename), dir_name);
    if (dev_name)
        bpf_probe_read_user_str(&e->target, sizeof(e->target), dev_name);
    if (fstype)
        bpf_probe_read_user_str(&e->args, sizeof(e->args), fstype);

    submit(e);
    return 0;
}

SEC("tracepoint/syscalls/sys_enter_umount2")
int handle_umount(struct trace_event_raw_sys_enter *ctx)
{
    struct event *e = new_event(EVENT_UMOUNT);
    if (!e)
        return 0;

    const char *target = (const char *)ctx->args[0];
    e->flags = (__u64)ctx->args[1];
    if (target)
        bpf_probe_read_user_str(&e->filename, sizeof(e->filename), target);

    submit(e);
    return 0;
}

// --- Ptrace / process_vm_readv (credential theft & injection) -------------
SEC("tracepoint/syscalls/sys_enter_ptrace")
int handle_ptrace(struct trace_event_raw_sys_enter *ctx)
{
    struct event *e = new_event(EVENT_PTRACE);
    if (!e)
        return 0;

    e->sub_kind   = PTRACE_OP_PTRACE;
    e->flags      = (__u64)ctx->args[0]; // ptrace request
    e->target_pid = (__u32)ctx->args[1]; // target PID

    submit(e);
    return 0;
}

SEC("tracepoint/syscalls/sys_enter_process_vm_readv")
int handle_process_vm_readv(struct trace_event_raw_sys_enter *ctx)
{
    struct event *e = new_event(EVENT_PTRACE);
    if (!e)
        return 0;

    e->sub_kind   = PTRACE_OP_VM_READV;
    e->target_pid = (__u32)ctx->args[0]; // target PID
    e->flags      = (__u64)ctx->args[2]; // liovcnt

    submit(e);
    return 0;
}

// --- Privilege escalation (setuid / setgid / capset) ----------------------
SEC("tracepoint/syscalls/sys_enter_setuid")
int handle_setuid(struct trace_event_raw_sys_enter *ctx)
{
    struct event *e = new_event(EVENT_PRIV);
    if (!e)
        return 0;

    e->sub_kind   = PRIV_OP_SETUID;
    e->target_uid = (__u32)ctx->args[0];
    submit(e);
    return 0;
}

SEC("tracepoint/syscalls/sys_enter_setgid")
int handle_setgid(struct trace_event_raw_sys_enter *ctx)
{
    struct event *e = new_event(EVENT_PRIV);
    if (!e)
        return 0;

    e->sub_kind   = PRIV_OP_SETGID;
    e->target_uid = (__u32)ctx->args[0];
    submit(e);
    return 0;
}

SEC("tracepoint/syscalls/sys_enter_capset")
int handle_capset(struct trace_event_raw_sys_enter *ctx)
{
    struct event *e = new_event(EVENT_PRIV);
    if (!e)
        return 0;

    e->sub_kind = PRIV_OP_CAPSET;
    submit(e);
    return 0;
}

// --- bpf() syscall monitoring (eBPF self-protection) ----------------------
SEC("tracepoint/syscalls/sys_enter_bpf")
int handle_bpf(struct trace_event_raw_sys_enter *ctx)
{
    struct event *e = new_event(EVENT_BPF);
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
            if (path_ptr)
                bpf_probe_read_user_str(&e->filename, sizeof(e->filename), (const char *)path_ptr);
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

    submit(e);
    return 0;
}
