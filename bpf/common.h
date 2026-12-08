// SPDX-License-Identifier: GPL-2.0
// common.h - event structs and maps shared between the eBPF (kernel) side and Go (user) side.
// The memory layout here MUST match the Go structs in internal/events/types.go.
#ifndef __KGUARD_COMMON_H
#define __KGUARD_COMMON_H

#define TASK_COMM_LEN 16
#define MAX_FILENAME_LEN 256
#define MAX_ARGS_LEN 2048
#define MAX_TARGET_LEN 128

#define MAX_FILE_PREFIXES 16
#define MAX_PREFIX_LEN 60
#define MAX_EVENT_KINDS 20

// Event kinds. Keep in sync with internal/events/types.go.
enum event_kind {
    EVENT_EXEC        = 1,
    EVENT_EXIT        = 2,
    EVENT_CONNECT     = 3,
    EVENT_ACCEPT      = 4,
    EVENT_FILE        = 5,
    EVENT_MOUNT       = 6,
    EVENT_UMOUNT      = 7,
    EVENT_PTRACE      = 8,
    EVENT_PRIV        = 9,
    EVENT_BPF         = 10,
    EVENT_IO_URING    = 11,
    EVENT_FSCONFIG    = 12,
    EVENT_CHDIR       = 13,
    EVENT_MODULE_LOAD = 14,
    EVENT_UNLINK      = 15,
    EVENT_NAMESPACE   = 16,
    EVENT_SOCKET      = 17,
};

// Sub-kinds for EVENT_PTRACE, EVENT_PRIV, EVENT_IO_URING, EVENT_MODULE_LOAD, EVENT_NAMESPACE.
enum ptrace_sub_kind {
    PTRACE_OP_PTRACE   = 1,
    PTRACE_OP_VM_READV = 2,
};

enum priv_sub_kind {
    PRIV_OP_SETUID = 1,
    PRIV_OP_SETGID = 2,
    PRIV_OP_CAPSET = 3,
};

enum io_uring_sub_kind {
    IO_URING_OP_SETUP    = 1,
    IO_URING_OP_ENTER    = 2,
    IO_URING_OP_REGISTER = 3,
};

enum module_sub_kind {
    MODULE_OP_INIT  = 1,
    MODULE_OP_FINIT = 2,
};

enum namespace_sub_kind {
    NS_OP_SETNS   = 1,
    NS_OP_UNSHARE = 2,
};

enum unlink_sub_kind {
    UNLINK_OP_UNLINKAT = 1,
    UNLINK_OP_UNLINK   = 2,
    UNLINK_OP_RMDIR    = 3,
};

// EVENT_SOCKET: sub_kind holds the address family (AF_ALG = 38).

// Runtime filter & self-exclusion config updated from userspace.
struct kguard_config {
    __u32 self_pid;        // kguard PID to ignore (prevents self-monitoring feedback loops)
    __u32 filter_level;    // 0=normal, 1=backpressure (prefixes only), 2=critical-only
    __u32 filter_open_all; // 0=only matching prefixes, 1=stream all openat when filter_level==0
    __u32 num_prefixes;    // active entries in file_prefix_map (<= MAX_FILE_PREFIXES)
    __u32 host_mnt_ns_inum; // mount-namespace inode of PID 1; 0 disables in-kernel container detection
};

// Prefix rule pushed to file_prefix_map for in-kernel openat filtering.
struct path_prefix {
    __u32 len;
    char prefix[MAX_PREFIX_LEN];
};

// Per-CPU kernel telemetry counters for loss accounting & observability.
struct kguard_stats {
    __u64 received[MAX_EVENT_KINDS];
    __u64 dropped;
    __u64 filtered;
    __u64 ringbuf_reserve_failures;  // bpf_ringbuf_reserve returned NULL
    __u64 string_read_failures;      // bpf_probe_read_user_str returned < 0
};

#define KG_IN_CONTAINER 0x1
#define KG_IN_USERNS    0x2

// One fixed-size record per event, sent through the ring buffer.
// A single struct (rather than one per kind) keeps the Go decoder simple.
struct event {
    __u8  kind;        // enum event_kind
    __u8  sub_kind;    // enum ptrace_sub_kind / priv_sub_kind
    __u8  in_container; // bit0 KG_IN_CONTAINER: own mnt ns + nested pid ns (heuristic); bit1 KG_IN_USERNS: task cred is in a non-initial user namespace
    __u8  _pad[1];
    __u32 pid;         // process (thread group) id
    __u32 ppid;        // parent pid
    __u32 uid;         // real user id
    __u32 gid;         // real group id
    __u32 exit_code;   // EXIT only

    __u64 ts_ns;       // monotonic timestamp (ns)
    __u64 flags;       // open flags / mount flags / ptrace request / bpf cmd

    // networking (CONNECT / ACCEPT)
    __u32 saddr;       // source IPv4, network byte order
    __u32 daddr;       // dest IPv4, network byte order
    __u16 sport;       // host byte order
    __u16 dport;       // host byte order

    // extended telemetry fields (MOUNT / PTRACE / PRIV / BPF / FILE)
    __u32 target_pid;  // PTRACE / process_vm_readv target PID
    __u32 target_uid;  // SETUID / SETGID requested ID, or BPF secondary FD/ID
    __u32 aux_id;      // bpf prog_id / map_id / prog_type / open mode

    char comm[TASK_COMM_LEN];       // short process name
    char filename[MAX_FILENAME_LEN]; // exec path / opened file / mountpoint / bpf obj
    char args[MAX_ARGS_LEN];         // first chunk of argv, NUL-separated (or fstype)
    char target[MAX_TARGET_LEN];     // secondary path (e.g. mount source dev_name)
};

#endif // __KGUARD_COMMON_H
