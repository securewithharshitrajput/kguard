package profile

import (
	"testing"

	"github.com/harry/kguard/internal/events"
)

func TestPartAUnlinkAndSocketSyscalls(t *testing.T) {
	obs := NewObserver()
	obs.Record(&events.Event{Kind: events.KindUnlink, Comm: "app", Op: "unlink"})
	obs.Record(&events.Event{Kind: events.KindUnlink, Comm: "app", Op: "rmdir"})
	obs.Record(&events.Event{Kind: events.KindUnlink, Comm: "app", Op: ""})
	obs.Record(&events.Event{Kind: events.KindSocket, Comm: "app", Op: "af_alg"})

	b := obs.Baselines()["app"]
	if b == nil {
		t.Fatalf("missing baseline for app")
	}
	for _, sc := range []string{"unlink", "rmdir", "unlinkat", "socket"} {
		if !b.Syscalls[sc] {
			t.Fatalf("expected syscall %q in baseline, got syscalls=%v", sc, b.Syscalls)
		}
	}
}
