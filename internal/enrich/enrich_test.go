package enrich

import (
	"testing"

	"github.com/harry/kguard/internal/events"
	"github.com/harry/kguard/internal/proctree"
)

func TestResolveContainerInheritsParentForShortLivedProcess(t *testing.T) {
	en := New(proctree.New())
	en.HashExecutables = false

	// Seed parent shell as belonging to a container.
	en.mu.Lock()
	en.ctrByPID[4200] = ctrMeta{id: "5ee632ab36d7", namespace: "prod", podName: "web-0"}
	en.mu.Unlock()

	// Child PID 4299 already exited before /proc/4299/cgroup can be read;
	// enrichment must inherit container attribution from PPID 4200.
	ev := &events.Event{
		Kind:     events.KindMount,
		Pid:      99999991,
		Ppid:     4200,
		Comm:     "mount",
		Filename: "/mnt/t",
	}
	en.Apply(ev)
	if ev.ContainerID != "5ee632ab36d7" || ev.Namespace != "prod" || ev.PodName != "web-0" {
		t.Fatalf("expected inherited container metadata, got id=%q ns=%q pod=%q",
			ev.ContainerID, ev.Namespace, ev.PodName)
	}

	// Exit cleans up child cache entry while retaining parent entry.
	exitEv := &events.Event{Kind: events.KindExit, Pid: 99999991, Ppid: 4200}
	en.Apply(exitEv)
	en.mu.Lock()
	_, childExists := en.ctrByPID[99999991]
	_, parentExists := en.ctrByPID[4200]
	en.mu.Unlock()
	if childExists || !parentExists {
		t.Fatalf("expected child evicted on exit and parent kept: child=%v parent=%v", childExists, parentExists)
	}
}
