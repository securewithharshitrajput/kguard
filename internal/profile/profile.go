// Package profile implements observe-mode behavioural baselining and
// auto-generates Seccomp profiles, Kubernetes NetworkPolicies, deviation
// detection rules, and behavioural diffs.
package profile

import (
	"encoding/json"
	"fmt"
	"path/filepath"
	"sort"
	"strings"
	"sync"

	"github.com/harry/kguard/internal/events"
	"gopkg.in/yaml.v3"
)

const (
	maxObservedWorkloads = 4096
	maxObservedItems     = 4096
)

// Endpoint captures an observed egress network destination.
type Endpoint struct {
	IP   string `json:"ip" yaml:"ip"`
	Port uint16 `json:"port" yaml:"port"`
}

// Baseline captures the learned normal behaviour for a workload.
type Baseline struct {
	Workload     string              `json:"workload" yaml:"workload"`
	Namespace    string              `json:"namespace,omitempty" yaml:"namespace,omitempty"`
	EventsCount  int                 `json:"events_count" yaml:"events_count"`
	Binaries     map[string]bool     `json:"binaries" yaml:"binaries"`
	FilePrefixes map[string]bool     `json:"file_prefixes" yaml:"file_prefixes"`
	Syscalls     map[string]bool     `json:"syscalls" yaml:"syscalls"`
	Egress       map[string]Endpoint `json:"egress" yaml:"egress"`
}

// Observer records telemetry events into per-workload Baselines.
type Observer struct {
	mu        sync.RWMutex
	workloads map[string]*Baseline
}

// NewObserver creates an empty Observer.
func NewObserver() *Observer {
	return &Observer{workloads: make(map[string]*Baseline)}
}

// Record ingests an event into the appropriate workload baseline.
func (o *Observer) Record(e *events.Event) {
	if o == nil || e == nil {
		return
	}
	wl := workloadKey(e)
	o.mu.Lock()
	defer o.mu.Unlock()

	b, ok := o.workloads[wl]
	if !ok {
		if len(o.workloads) >= maxObservedWorkloads {
			return
		}
		b = &Baseline{
			Workload:     wl,
			Namespace:    e.Namespace,
			Binaries:     make(map[string]bool),
			FilePrefixes: make(map[string]bool),
			Syscalls:     make(map[string]bool),
			Egress:       make(map[string]Endpoint),
		}
		// Base minimal POSIX + OCI container-runtime startup syscalls required by
		// runc init, musl/glibc dynamic linking, and Go runtimes. Dangerous
		// syscalls (ptrace, bpf, mount, setns, init_module, kexec_load, etc.)
		// remain denied by SCMP_ACT_ERRNO unless explicitly observed.
		for _, base := range []string{
			"access", "arch_prctl", "brk", "capget", "chdir", "chmod", "chown",
			"clock_gettime", "clock_nanosleep", "clone3", "close", "close_range",
			"dup", "dup2", "dup3", "epoll_create1", "epoll_ctl", "epoll_pwait",
			"epoll_pwait2", "epoll_wait", "exit", "exit_group", "faccessat", "faccessat2", "fchdir",
			"fchmod", "fchmodat", "fchown", "fchownat", "fcntl", "fdatasync",
			"flock", "fork", "fstat", "fstatfs", "fsync", "futex", "getcwd",
			"getdents64", "getegid", "geteuid", "getgid", "getgroups", "getpeername",
			"getpid", "getppid", "getrandom", "getresgid", "getresuid", "getrlimit", "getsockname",
			"getsockopt", "gettid", "gettimeofday", "getuid", "ioctl", "kill",
			"lseek", "lstat", "madvise", "membarrier", "mmap", "mprotect", "mremap", "munmap",
			"nanosleep", "newfstatat", "open", "pipe", "pipe2", "poll", "ppoll",
			"prctl", "pread64", "prlimit64", "pselect6", "pwrite64", "read",
			"readlink", "readlinkat", "readv", "recvfrom", "recvmsg", "rseq",
			"rt_sigaction", "rt_sigprocmask", "rt_sigreturn", "sched_getaffinity",
			"sched_yield", "seccomp", "select", "sendmsg", "sendto", "set_robust_list",
			"set_tid_address", "setgroups", "setregid", "setresgid", "setresuid", "setreuid",
			"setsockopt", "shutdown", "sigaltstack", "socketpair",
			"stat", "statfs", "statx", "sysinfo", "tgkill", "umask", "uname",
			"vfork", "wait4", "waitid", "write", "writev",
		} {
			b.Syscalls[base] = true
		}
		o.workloads[wl] = b
	}

	b.EventsCount++
	switch e.Kind {
	case events.KindExec:
		b.Syscalls["execve"] = true
		b.Syscalls["clone"] = true
		if e.Filename != "" {
			b.Binaries[e.Filename] = true
		}
	case events.KindFile:
		b.Syscalls["openat"] = true
		b.Syscalls["openat2"] = true
		if e.Filename != "" {
			b.FilePrefixes[filepath.Dir(e.Filename)] = true
		}
	case events.KindConnect:
		b.Syscalls["socket"] = true
		b.Syscalls["connect"] = true
		if e.DstIP != nil {
			key := fmt.Sprintf("%s:%d", e.DstIP.String(), e.Dport)
			b.Egress[key] = Endpoint{IP: e.DstIP.String(), Port: e.Dport}
		}
	case events.KindAccept:
		b.Syscalls["accept"] = true
		b.Syscalls["accept4"] = true
	case events.KindMount:
		b.Syscalls["mount"] = true
	case events.KindUmount:
		b.Syscalls["umount2"] = true
	case events.KindPtrace:
		b.Syscalls["ptrace"] = true
	case events.KindPriv:
		if e.Op != "" {
			b.Syscalls[e.Op] = true
		}
	case events.KindBPF:
		b.Syscalls["bpf"] = true
	case events.KindIoUring:
		b.Syscalls["io_uring_"+e.Op] = true
	case events.KindFsconfig:
		b.Syscalls["fsconfig"] = true
	case events.KindChdir:
		b.Syscalls["chdir"] = true
	case events.KindModuleLoad:
		if e.Op != "" {
			b.Syscalls[e.Op] = true
		}
	case events.KindUnlink:
		switch e.Op {
		case "unlink":
			b.Syscalls["unlink"] = true
		case "rmdir":
			b.Syscalls["rmdir"] = true
		default:
			b.Syscalls["unlinkat"] = true
		}
	case events.KindNamespace:
		if e.Op != "" {
			b.Syscalls[e.Op] = true
		}
	case events.KindSocket:
		b.Syscalls["socket"] = true
	}
}

// Baselines returns a snapshot of all learned baselines.
func (o *Observer) Baselines() map[string]*Baseline {
	o.mu.RLock()
	defer o.mu.RUnlock()
	out := make(map[string]*Baseline, len(o.workloads))
	for k, v := range o.workloads {
		out[k] = v
	}
	return out
}

// SeccompProfileJSON emits an OCI/Kubernetes Seccomp profile for b.
func SeccompProfileJSON(b *Baseline) ([]byte, error) {
	names := sortedKeys(b.Syscalls)
	doc := map[string]any{
		"defaultAction": "SCMP_ACT_ERRNO",
		"architectures": []string{"SCMP_ARCH_X86_64", "SCMP_ARCH_AARCH64"},
		"syscalls": []map[string]any{
			{
				"names":  names,
				"action": "SCMP_ACT_ALLOW",
			},
		},
	}
	return json.MarshalIndent(doc, "", "  ")
}

// NetworkPolicyYAML emits a Kubernetes NetworkPolicy allowing only observed egress.
func NetworkPolicyYAML(b *Baseline) ([]byte, error) {
	ns := b.Namespace
	if ns == "" {
		ns = "default"
	}
	egress := make([]map[string]any, 0, len(b.Egress))
	keys := make([]string, 0, len(b.Egress))
	for k := range b.Egress {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	for _, k := range keys {
		ep := b.Egress[k]
		egress = append(egress, map[string]any{
			"to": []map[string]any{
				{"ipBlock": map[string]any{"cidr": ep.IP + "/32"}},
			},
			"ports": []map[string]any{
				{"protocol": "TCP", "port": ep.Port},
			},
		})
	}
	np := map[string]any{
		"apiVersion": "networking.k8s.io/v1",
		"kind":       "NetworkPolicy",
		"metadata": map[string]any{
			"name":      sanitizeName(b.Workload) + "-kguard-egress",
			"namespace": ns,
		},
		"spec": map[string]any{
			"podSelector": map[string]any{
				"matchLabels": map[string]any{"app": sanitizeName(b.Workload)},
			},
			"policyTypes": []string{"Egress"},
			"egress":      egress,
		},
	}
	return yaml.Marshal(np)
}

// DeviationRulesYAML emits a kguard YAML ruleset alerting on unseen binaries or ports.
func DeviationRulesYAML(b *Baseline) ([]byte, error) {
	wl := sanitizeName(b.Workload)
	var rulesList []map[string]any

	if len(b.Binaries) > 0 {
		bins := sortedKeys(b.Binaries)
		rulesList = append(rulesList, map[string]any{
			"id":          wl + "-unseen-exec",
			"description": fmt.Sprintf("Workload %q executed a binary outside its learned baseline.", b.Workload),
			"severity":    "high",
			"mitre":       "T1059",
			"match": map[string]any{
				"event":           "exec",
				"not_file_prefix": bins,
			},
		})
	}
	if len(b.Egress) > 0 {
		portsMap := make(map[uint16]bool)
		for _, ep := range b.Egress {
			portsMap[ep.Port] = true
		}
		var ports []uint16
		for p := range portsMap {
			ports = append(ports, p)
		}
		sort.Slice(ports, func(i, j int) bool { return ports[i] < ports[j] })
		rulesList = append(rulesList, map[string]any{
			"id":          wl + "-unseen-egress-port",
			"description": fmt.Sprintf("Workload %q connected to a destination port outside its learned baseline.", b.Workload),
			"severity":    "medium",
			"mitre":       "T1071",
			"match": map[string]any{
				"event":        "connect",
				"not_dst_port": ports,
			},
		})
	}
	return yaml.Marshal(map[string]any{"rules": rulesList})
}

// DiffResult summarizes behavioural drift against a learned baseline.
type DiffResult struct {
	BaselineEvents int      `json:"baseline_events"`
	NewBehaviours  []string `json:"new_behaviours"`
}

func (d DiffResult) String() string {
	if len(d.NewBehaviours) == 0 {
		return fmt.Sprintf("Baseline learned from %d events; 0 new behaviours observed.", d.BaselineEvents)
	}
	return fmt.Sprintf("Baseline learned from %d events; %d new behaviours observed: %s",
		d.BaselineEvents, len(d.NewBehaviours), strings.Join(d.NewBehaviours, "; "))
}

// Diff compares newEvents against a learned baseline b.
func Diff(b *Baseline, newEvents []*events.Event) DiffResult {
	res := DiffResult{BaselineEvents: b.EventsCount}
	seen := make(map[string]bool)
	for _, e := range newEvents {
		switch e.Kind {
		case events.KindExec:
			if e.Filename != "" && !b.Binaries[e.Filename] {
				msg := "unseen exec " + e.Filename
				if !seen[msg] {
					seen[msg] = true
					res.NewBehaviours = append(res.NewBehaviours, msg)
				}
			}
		case events.KindConnect:
			if e.DstIP != nil {
				k := fmt.Sprintf("%s:%d", e.DstIP.String(), e.Dport)
				if _, ok := b.Egress[k]; !ok {
					msg := "unseen egress " + k
					if !seen[msg] {
						seen[msg] = true
						res.NewBehaviours = append(res.NewBehaviours, msg)
					}
				}
			}
		}
	}
	return res
}

func workloadKey(e *events.Event) string {
	if e.PodName != "" && e.Namespace != "" {
		return e.Namespace + "/" + e.PodName
	}
	if e.ContainerID != "" {
		return "container-" + e.ContainerID
	}
	if e.Comm != "" {
		return e.Comm
	}
	return "host"
}

func sanitizeName(s string) string {
	s = strings.ToLower(s)
	s = strings.Map(func(r rune) rune {
		if (r >= 'a' && r <= 'z') || (r >= '0' && r <= '9') || r == '-' {
			return r
		}
		return '-'
	}, s)
	return strings.Trim(s, "-")
}

func sortedKeys(m map[string]bool) []string {
	out := make([]string, 0, len(m))
	for k := range m {
		out = append(out, k)
	}
	sort.Strings(out)
	return out
}
