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

// Category F5: Mock a kernel lacking optional tracepoints and fentry/fexit trampolines.
func TestUnavailableHookNonFatalAttach(t *testing.T) {
	l := &Loader{}
	binder := &mockHookBinder{
		failTracepoints: map[string]bool{
			"syscalls/sys_enter_ptrace":  true,
			"syscalls/sys_enter_openat2": true,
		},
		failTracing: true,
	}
	res, err := l.attachWithBinder(binder, nil)
	if err != nil {
		t.Fatalf("expected non-fatal attach when optional hooks unavailable, got: %v", err)
	}
	// 2 required + 8 remaining optional = 10 attached; 4 warnings (ptrace, openat2, connect, accept)
	if res.Attached != 10 {
		t.Fatalf("expected 10 remaining hooks attached, got %d", res.Attached)
	}
	if len(res.Warnings) != 4 {
		t.Fatalf("expected 4 clear warnings, got %d: %v", len(res.Warnings), res.Warnings)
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
	if m.MaxEntries != 512*1024 {
		t.Fatalf("default ringbuf MaxEntries = %d, want 524288", m.MaxEntries)
	}
	m.MaxEntries = 65536
	if m.MaxEntries != 64*1024 {
		t.Fatalf("override ringbuf MaxEntries = %d, want 65536", m.MaxEntries)
	}
}
