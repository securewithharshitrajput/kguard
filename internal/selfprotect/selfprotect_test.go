package selfprotect

import (
	"testing"

	"github.com/harry/kguard/internal/events"
)

func TestSelfProtectDetectsTamper(t *testing.T) {
	g := New([]uint32{101, 102}, []uint32{201}, "/sys/fs/bpf/kguard")

	// Detaching kguard's own program ID
	reason, hit := g.Inspect(&events.Event{
		Kind:  events.KindBPF,
		Op:    "BPF_PROG_DETACH",
		Pid:   9999,
		Comm:  "attacker",
		AuxID: 101,
	})
	if !hit || reason == "" {
		t.Fatalf("expected tamper detection for kguard prog detach")
	}

	// Accessing pinned maps
	reason, hit = g.Inspect(&events.Event{
		Kind:     events.KindFile,
		Pid:      8888,
		Comm:     "rm",
		Filename: "/sys/fs/bpf/kguard/config_map",
	})
	if !hit || reason == "" {
		t.Fatalf("expected tamper detection for pin path access")
	}

	// Loading another eBPF program
	_, hit = g.Inspect(&events.Event{
		Kind:     events.KindBPF,
		Op:       "BPF_PROG_LOAD",
		Pid:      7777,
		Comm:     "bpftool",
		Filename: "rootkit_kprobe",
	})
	if !hit {
		t.Fatalf("expected detection on external BPF_PROG_LOAD")
	}
}
