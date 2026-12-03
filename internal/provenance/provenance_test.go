package provenance

import (
	"net"
	"testing"
	"time"

	"github.com/harry/kguard/internal/events"
	"github.com/harry/kguard/internal/rules"
)

func TestProvenanceAttackChainAndBlastRadius(t *testing.T) {
	g := New()
	base := uint64(time.Now().UnixNano())

	// Container nginx spawns bash -> bash reads /etc/shadow -> bash connects to external IP
	g.Record(&events.Event{
		Kind:        events.KindExec,
		Pid:         100,
		Ppid:        1,
		Comm:        "nginx",
		ContainerID: "abc123def456",
		Username:    "www-data",
		TsNs:        base,
	})
	g.Record(&events.Event{
		Kind:        events.KindExec,
		Pid:         101,
		Ppid:        100,
		Comm:        "bash",
		ParentComm:  "nginx",
		ContainerID: "abc123def456",
		Username:    "www-data",
		TsNs:        base + 1e9,
	})
	g.Record(&events.Event{
		Kind:        events.KindFile,
		Pid:         101,
		Ppid:        100,
		Comm:        "bash",
		Filename:    "/etc/shadow",
		ContainerID: "abc123def456",
		TsNs:        base + 2e9,
	})
	connEv := &events.Event{
		Kind:        events.KindConnect,
		Pid:         101,
		Ppid:        100,
		Comm:        "bash",
		DstIP:       net.ParseIP("185.199.108.153"),
		Dport:       4444,
		ContainerID: "abc123def456",
		TsNs:        base + 3e9,
	}
	g.Record(connEv)

	// Verify graph_pattern match
	gp := &rules.GraphPatternSpec{
		Chain:      []string{"container", "shell", "file", "network_endpoint"},
		FilePrefix: []string{"/etc/shadow"},
		ExternalIP: true,
		MaxDepth:   6,
	}
	if !g.matchesPattern(connEv, gp) {
		t.Fatalf("expected provenance graph pattern to match credential dump + exfil chain")
	}

	// Verify blast radius from pid 100 (nginx) reaches bash, /etc/shadow, and 185.199.108.153:4444
	br := g.BlastRadius(100, 6)
	if len(br.Downstream) < 3 {
		t.Fatalf("expected >= 3 downstream nodes in blast radius, got %d: %+v", len(br.Downstream), br.Downstream)
	}
	if len(br.Upstream) < 1 {
		t.Fatalf("expected upstream container/user/parent nodes in blast radius, got %+v", br.Upstream)
	}
}
