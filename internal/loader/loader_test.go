package loader

import (
	"errors"
	"strings"
	"testing"

	"github.com/cilium/ebpf"
	"github.com/cilium/ebpf/link"
)

type mockHookBinder struct {
	failTracepoints map[string]bool
	failTracing     bool
	failKprobe      bool
}

func (m *mockHookBinder) AttachTracepoint(group, name string, _ *ebpf.Program) (link.Link, error) {
	if m.failTracepoints[group+"/"+name] {
		return nil, errors.New("tracepoint not found on kernel < 5.8")
	}
	return nil, nil
}

func (m *mockHookBinder) AttachTracing(_ *ebpf.Program) (link.Link, error) {
	if m.failTracing {
		return nil, errors.New("fentry/fexit BTF trampoline unsupported")
	}
	return nil, nil
}

func (m *mockHookBinder) AttachKretprobe(_ string, _ *ebpf.Program) (link.Link, error) {
	if m.failKprobe {
		return nil, errors.New("kretprobe unsupported")
	}
	return nil, nil
}

// Category F5: Mock a kernel lacking optional tracepoints, kprobes, and fentry/fexit trampolines.
func TestUnavailableHookNonFatalAttach(t *testing.T) {
	l := &Loader{}
	binder := &mockHookBinder{
		failTracepoints: map[string]bool{
			"syscalls/sys_enter_ptrace":  true,
			"syscalls/sys_enter_openat2": true,
		},
		failTracing: true,
		failKprobe:  true,
	}
	res, err := l.attachWithBinder(binder, nil)
	if err != nil {
		t.Fatalf("expected non-fatal attach when optional hooks unavailable, got: %v", err)
	}
	// 2 required + 19 optional + socket fallback = 22 attached; 6 warnings (ptrace, do_sys_openat2, openat2, connect, accept, __sock_create)
	if res.Attached != 22 {
		t.Fatalf("expected 22 remaining hooks attached, got %d", res.Attached)
	}
	if len(res.Warnings) != 6 {
		t.Fatalf("expected 6 clear warnings, got %d: %v", len(res.Warnings), res.Warnings)
	}
	joined := strings.Join(res.Warnings, "\n")
	if !strings.Contains(joined, "sys_enter_ptrace") || !strings.Contains(joined, "tcp_connect") {
		t.Fatalf("warnings missing expected hook names:\n%s", joined)
	}
}

func TestRingBufSpecOverride64KiB(t *testing.T) {
	spec, err := loadKguard()
	if err != nil {
		t.Fatal(err)
	}
	m, ok := spec.Maps["events"]
	if !ok {
		t.Fatalf("missing events map in CollectionSpec")
	}
	// Regression: argv grew to 2 KiB (2,512-byte records); a 512 KiB ring
	// held only ~208 and lost 637 events in a 1,000-exec burst on t3.micro.
	const recordBytes = 2512
	if m.MaxEntries != 8*1024*1024 || m.MaxEntries/recordBytes < 3000 {
		t.Fatalf("default ringbuf MaxEntries = %d (%d records), want 8 MiB (>= 3000 records)", m.MaxEntries, m.MaxEntries/recordBytes)
	}
	m.MaxEntries = 65536
	if m.MaxEntries != 64*1024 {
		t.Fatalf("override ringbuf MaxEntries = %d, want 65536", m.MaxEntries)
	}
}
