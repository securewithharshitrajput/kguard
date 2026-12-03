package profile

import (
	"net"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/harry/kguard/internal/events"
	"github.com/harry/kguard/internal/rules"
)

func TestObserveGenerateAndDiff(t *testing.T) {
	obs := NewObserver()
	obs.Record(&events.Event{
		Kind:        events.KindExec,
		Comm:        "api",
		Namespace:   "prod",
		PodName:     "api-0",
		Filename:    "/usr/local/bin/api",
		ContainerID: "ctr1",
	})
	obs.Record(&events.Event{
		Kind:        events.KindConnect,
		Comm:        "api",
		Namespace:   "prod",
		PodName:     "api-0",
		DstIP:       net.ParseIP("10.0.0.12"),
		Dport:       5432,
		ContainerID: "ctr1",
	})

	b := obs.Baselines()["prod/api-0"]
	if b == nil {
		t.Fatalf("missing baseline for prod/api-0")
	}

	sec, err := SeccompProfileJSON(b)
	if err != nil || !strings.Contains(string(sec), "SCMP_ACT_ERRNO") || !strings.Contains(string(sec), "execve") {
		t.Fatalf("unexpected seccomp output: %v / %s", err, sec)
	}
	np, err := NetworkPolicyYAML(b)
	if err != nil || !strings.Contains(string(np), "10.0.0.12/32") || !strings.Contains(string(np), "5432") {
		t.Fatalf("unexpected netpol output: %v / %s", err, np)
	}
	devYAML, err := DeviationRulesYAML(b)
	if err != nil {
		t.Fatal(err)
	}
	tmp := filepath.Join(t.TempDir(), "dev.yaml")
	if err := os.WriteFile(tmp, devYAML, 0600); err != nil {
		t.Fatal(err)
	}
	if _, err := rules.Load(tmp); err != nil {
		t.Fatalf("generated deviation rules failed validation: %v\n%s", err, devYAML)
	}

	diff := Diff(b, []*events.Event{
		{Kind: events.KindExec, Filename: "/tmp/evil"},
		{Kind: events.KindConnect, DstIP: net.ParseIP("185.1.2.3"), Dport: 4444},
	})
	if len(diff.NewBehaviours) != 2 {
		t.Fatalf("expected 2 new behaviours, got %v", diff.NewBehaviours)
	}
}
