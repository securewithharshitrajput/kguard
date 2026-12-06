package enrich

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/harry/kguard/internal/events"
	"github.com/harry/kguard/internal/proctree"
)

func TestEnricherUnlinkExePathAndExitEviction(t *testing.T) {
	en := New(proctree.New())

	exe, err := os.Executable()
	if err != nil {
		t.Fatalf("os.Executable: %v", err)
	}
	want, err := filepath.EvalSymlinks(exe)
	if err != nil {
		t.Fatalf("EvalSymlinks(%q): %v", exe, err)
	}

	pid := uint32(os.Getpid())
	ev := &events.Event{
		Kind:     events.KindUnlink,
		Pid:      pid,
		Comm:     "enrich.test",
		Filename: "tmpfile",
	}
	en.Apply(ev)
	if ev.Exe != want {
		t.Fatalf("expected Exe=%q, got %q", want, ev.Exe)
	}

	en.mu.Lock()
	_, cached := en.exeByPID[pid]
	en.mu.Unlock()
	if !cached {
		t.Fatalf("expected exeByPID[%d] to be cached", pid)
	}

	en.Apply(&events.Event{Kind: events.KindExit, Pid: pid})
	en.mu.Lock()
	_, stillCached := en.exeByPID[pid]
	en.mu.Unlock()
	if stillCached {
		t.Fatalf("expected exeByPID[%d] to be deleted on exit", pid)
	}
}
