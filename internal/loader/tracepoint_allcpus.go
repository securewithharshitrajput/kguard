package loader

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"unsafe"

	"github.com/cilium/ebpf"
	"golang.org/x/sys/unix"
)

// attachTracepointExtraCPUs attaches a tracepoint program to every online CPU > 0.
// cilium/ebpf's link.Tracepoint opens a perf_event only on cpu=0 when pid=-1; on
// Linux 7.0+ (confirmed on 7.0.0-1018-aws), syscalls/sys_enter_* tracepoints
// attached with cpu=0 miss events executing on CPU 1..N-1. Because the kernel's
// perf_trace_run_bpf_submit iterates this_cpu_ptr(tp_event->perf_events), opening
// one perf_event per online CPU gives full multi-CPU coverage with zero double-firing.
func attachTracepointExtraCPUs(group, name string, prog *ebpf.Program) ([]int, error) {
	cpus := onlineCPUs()
	if len(cpus) <= 1 {
		return nil, nil
	}
	tid, err := readTracepointID(group, name)
	if err != nil {
		return nil, err
	}

	var fds []int
	for _, cpu := range cpus {
		if cpu == 0 {
			continue
		}
		attr := unix.PerfEventAttr{
			Type:        unix.PERF_TYPE_TRACEPOINT,
			Size:        uint32(unsafe.Sizeof(unix.PerfEventAttr{})),
			Config:      tid,
			Sample_type: unix.PERF_SAMPLE_RAW,
			Sample:      1,
			Wakeup:      1,
		}
		fd, err := unix.PerfEventOpen(&attr, -1, cpu, -1, unix.PERF_FLAG_FD_CLOEXEC)
		if err != nil {
			closeFDs(fds)
			return nil, fmt.Errorf("perf_event_open %s/%s cpu=%d: %w", group, name, cpu, err)
		}
		if err := unix.IoctlSetInt(fd, unix.PERF_EVENT_IOC_SET_BPF, prog.FD()); err != nil && !errors.Is(err, unix.EEXIST) {
			_ = unix.Close(fd)
			closeFDs(fds)
			return nil, fmt.Errorf("PERF_EVENT_IOC_SET_BPF %s/%s cpu=%d: %w", group, name, cpu, err)
		}
		if err := unix.IoctlSetInt(fd, unix.PERF_EVENT_IOC_ENABLE, 0); err != nil {
			_ = unix.Close(fd)
			closeFDs(fds)
			return nil, fmt.Errorf("PERF_EVENT_IOC_ENABLE %s/%s cpu=%d: %w", group, name, cpu, err)
		}
		fds = append(fds, fd)
	}
	return fds, nil
}

func closeFDs(fds []int) {
	for _, fd := range fds {
		if fd >= 0 {
			_ = unix.Close(fd)
		}
	}
}

func readTracepointID(group, name string) (uint64, error) {
	candidates := []string{
		filepath.Join("/sys/kernel/tracing/events", group, name, "id"),
		filepath.Join("/sys/kernel/debug/tracing/events", group, name, "id"),
	}
	for _, p := range candidates {
		b, err := os.ReadFile(p)
		if err == nil {
			id, perr := strconv.ParseUint(strings.TrimSpace(string(b)), 10, 64)
			if perr == nil {
				return id, nil
			}
		}
	}
	return 0, fmt.Errorf("tracepoint %s/%s id not found in tracefs", group, name)
}

func onlineCPUs() []int {
	b, err := os.ReadFile("/sys/devices/system/cpu/online")
	if err == nil {
		if cpus := parseCPURangeList(string(b)); len(cpus) > 0 {
			return cpus
		}
	}
	n := runtime.NumCPU()
	out := make([]int, n)
	for i := 0; i < n; i++ {
		out[i] = i
	}
	return out
}

func parseCPURangeList(s string) []int {
	var out []int
	for _, part := range strings.Split(strings.TrimSpace(s), ",") {
		part = strings.TrimSpace(part)
		if part == "" {
			continue
		}
		if a, b, ok := strings.Cut(part, "-"); ok {
			lo, err1 := strconv.Atoi(strings.TrimSpace(a))
			hi, err2 := strconv.Atoi(strings.TrimSpace(b))
			if err1 != nil || err2 != nil || hi < lo {
				continue
			}
			for c := lo; c <= hi; c++ {
				out = append(out, c)
			}
		} else if c, err := strconv.Atoi(part); err == nil {
			out = append(out, c)
		}
	}
	return out
}
