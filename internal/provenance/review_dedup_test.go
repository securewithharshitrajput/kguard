package provenance

import (
	"net"
	"path/filepath"
	"testing"
	"time"

	"github.com/harry/kguard/internal/events"
	"github.com/harry/kguard/internal/rules"
)

func TestMatchPatternsDedup60sPerRuleAndPid(t *testing.T) {
	rs, err := rules.Load(filepath.Join("..", "..", "rules", "default.yaml"))
	if err != nil {
		t.Fatalf("load default.yaml: %v", err)
	}
	g := New()
	base := uint64(time.Date(2026, 12, 6, 12, 0, 0, 0, time.UTC).UnixNano())

	seed := []*events.Event{
		{Kind: events.KindExec, Pid: 800, Ppid: 1, Comm: "sh", Filename: "/bin/sh", ContainerID: "ctr800", TsNs: base},
		{Kind: events.KindFile, Pid: 800, Ppid: 1, Comm: "sh", Filename: "/etc/shadow", ContainerID: "ctr800", TsNs: base + 1e9},
	}
	for _, ev := range seed {
		g.Record(ev)
	}

	first := &events.Event{
		Kind:        events.KindConnect,
		Pid:         800,
		Ppid:        1,
		Comm:        "sh",
		DstIP:       net.ParseIP("185.199.108.153"),
		Dport:       443,
		ContainerID: "ctr800",
		TsNs:        base + 2e9,
	}
	g.Record(first)
	hits := g.MatchPatterns(first, rs)
	if len(hits) != 1 || hits[0].ID != "credential-dump-exfil-chain" {
		t.Fatalf("expected 1 credential-dump-exfil-chain hit, got %+v", hits)
	}

	// 50 further events from the same pid within 60s -> 0 additional hits.
	for i := 1; i <= 50; i++ {
		ev := &events.Event{
			Kind:        events.KindConnect,
			Pid:         800,
			Ppid:        1,
			Comm:        "sh",
			DstIP:       net.ParseIP("185.199.108.153"),
			Dport:       uint16(443 + i),
			ContainerID: "ctr800",
			TsNs:        base + uint64(2+i)*1e9,
		}
		g.Record(ev)
		if h := g.MatchPatterns(ev, rs); len(h) != 0 {
			t.Fatalf("expected 0 hits on repeat event #%d within 60s, got %+v", i, h)
		}
	}

	// After 60s window elapses, same pid can fire again.
	after := &events.Event{
		Kind:        events.KindConnect,
		Pid:         800,
		Ppid:        1,
		Comm:        "sh",
		DstIP:       net.ParseIP("185.199.108.153"),
		Dport:       8443,
		ContainerID: "ctr800",
		TsNs:        base + uint64(65*time.Second),
	}
	g.Record(after)
	if h := g.MatchPatterns(after, rs); len(h) != 1 || h[0].ID != "credential-dump-exfil-chain" {
		t.Fatalf("expected hit after 60s dedup window, got %+v", h)
	}
}
