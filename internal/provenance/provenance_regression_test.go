package provenance

import (
	"net"
	"os"
	"path/filepath"
	"testing"

	"github.com/harry/kguard/internal/events"
	"github.com/harry/kguard/internal/rules"
)

// Bug 6 regression: prove strict TRUE LRU (not approximate/FIFO) and cycle safety
// for A->A, A->B->A, and A->B->C->A without infinite recursion.
func TestProvenanceTrueLRUAndCycleGuards(t *testing.T) {
	// 1. Strict LRU order verification: insert 10, 20, 30; touch 10; insert 40 -> 20 evicted, 10 kept.
	g := NewWithLimits(3, 20)
	g.Record(&events.Event{Kind: events.KindExec, Pid: 10, Comm: "p10"})
	g.Record(&events.Event{Kind: events.KindExec, Pid: 20, Comm: "p20"})
	g.Record(&events.Event{Kind: events.KindExec, Pid: 30, Comm: "p30"})
	g.Record(&events.Event{Kind: events.KindExec, Pid: 10, Comm: "p10"}) // promote proc:10 to MRU
	g.Record(&events.Event{Kind: events.KindExec, Pid: 40, Comm: "p40"}) // must evict proc:20
	if g.HasNode("proc:20") || !g.HasNode("proc:10") || !g.HasNode("proc:30") || !g.HasNode("proc:40") {
		t.Fatalf("LRU invariant violated: 10=%v 20=%v 30=%v 40=%v",
			g.HasNode("proc:10"), g.HasNode("proc:20"), g.HasNode("proc:30"), g.HasNode("proc:40"))
	}

	// 2. Cycle guards: A->A, A->B->A, and A->B->C->A in BlastRadius & MatchPatterns.
	gc := New()
	// A->A (self-loop via ptrace)
	gc.Record(&events.Event{Kind: events.KindPtrace, Pid: 100, Ppid: 100, TargetPid: 100, Comm: "sh", ContainerID: "c1"})
	// A->B->A (2-cycle)
	gc.Record(&events.Event{Kind: events.KindExec, Pid: 101, Ppid: 100, Comm: "curl", ContainerID: "c1"})
	gc.Record(&events.Event{Kind: events.KindPtrace, Pid: 101, TargetPid: 100, Comm: "curl", ContainerID: "c1"})
	// A->B->C->A (3-cycle)
	gc.Record(&events.Event{Kind: events.KindExec, Pid: 102, Ppid: 101, Comm: "nc", ContainerID: "c1"})
	gc.Record(&events.Event{Kind: events.KindPtrace, Pid: 102, TargetPid: 100, Comm: "nc", ContainerID: "c1"})
	evNet := &events.Event{Kind: events.KindConnect, Pid: 102, Ppid: 101, Comm: "nc", DstIP: net.ParseIP("185.1.1.1"), Dport: 4444, ContainerID: "c1"}
	gc.Record(evNet)

	br := gc.BlastRadius(100, 10)
	if len(br.Downstream) == 0 {
		t.Fatalf("expected non-empty BlastRadius on cyclic graph")
	}

	rsYAML := `
rules:
  - id: cycle-safe-chain
    severity: high
    mitre: T1059
    graph_pattern:
      chain: [container, shell, network_endpoint]
      external_ip: true
      max_depth: 6
`
	p := filepath.Join(t.TempDir(), "cycle.yaml")
	if err := os.WriteFile(p, []byte(rsYAML), 0600); err != nil {
		t.Fatal(err)
	}
	rs, err := rules.Load(p)
	if err != nil {
		t.Fatal(err)
	}
	if hits := gc.MatchPatterns(evNet, rs); len(hits) != 1 {
		t.Fatalf("expected MatchPatterns to terminate cleanly and match on cyclic graph, got %+v", hits)
	}
}

// Priority 3a: Prove credential-dump-exfil-chain is genuinely multi-step and CANNOT
// fire on a single event (even one carrying filename + DstIP fields) or incomplete chains.
func TestCredentialDumpExfilChainIsStrictlyMultiStep(t *testing.T) {
	rs, err := rules.Load(filepath.Join("..", "..", "rules", "default.yaml"))
	if err != nil {
		t.Fatal(err)
	}

	hasCredChain := func(hits []rules.Rule) bool {
		for _, r := range hits {
			if r.ID == "credential-dump-exfil-chain" {
				return true
			}
		}
		return false
	}

	// 1. Single exec event carrying shell + /etc/shadow + external IP fields -> must NOT fire.
	gSingle := New()
	evSingle := &events.Event{
		Kind:        events.KindExec,
		Pid:         10,
		Ppid:        1,
		Comm:        "sh",
		Filename:    "/etc/shadow",
		DstIP:       net.ParseIP("185.199.108.153"),
		Dport:       4444,
		ContainerID: "ctr1",
	}
	gSingle.Record(evSingle)
	if hasCredChain(gSingle.MatchPatterns(evSingle, rs)) {
		t.Fatalf("credential-dump-exfil-chain fired on a single event!")
	}

	// 2. container -> shell -> /etc/shadow (no outbound) -> must NOT fire.
	gNoOut := New()
	gNoOut.Record(&events.Event{Kind: events.KindExec, Pid: 20, Ppid: 1, Comm: "sh", ContainerID: "ctr2"})
	evShadow := &events.Event{Kind: events.KindFile, Pid: 20, Ppid: 1, Comm: "sh", Filename: "/etc/shadow", ContainerID: "ctr2"}
	gNoOut.Record(evShadow)
	if hasCredChain(gNoOut.MatchPatterns(evShadow, rs)) {
		t.Fatalf("credential-dump-exfil-chain fired without outbound connection!")
	}

	// 3. container -> shell -> external IP (no /etc/shadow) -> must NOT fire.
	gNoShadow := New()
	gNoShadow.Record(&events.Event{Kind: events.KindExec, Pid: 30, Ppid: 1, Comm: "sh", ContainerID: "ctr3"})
	evNet := &events.Event{Kind: events.KindConnect, Pid: 30, Ppid: 1, Comm: "sh", DstIP: net.ParseIP("185.199.108.153"), Dport: 4444, ContainerID: "ctr3"}
	gNoShadow.Record(evNet)
	if hasCredChain(gNoShadow.MatchPatterns(evNet, rs)) {
		t.Fatalf("credential-dump-exfil-chain fired without /etc/shadow access!")
	}

	// 4. Full multi-step chain: container -> shell -> /etc/shadow -> external IP -> MUST FIRE.
	gFull := New()
	gFull.Record(&events.Event{Kind: events.KindExec, Pid: 40, Ppid: 1, Comm: "sh", ContainerID: "ctr4"})
	gFull.Record(&events.Event{Kind: events.KindFile, Pid: 40, Ppid: 1, Comm: "sh", Filename: "/etc/shadow", ContainerID: "ctr4"})
	evExfil := &events.Event{Kind: events.KindConnect, Pid: 40, Ppid: 1, Comm: "sh", DstIP: net.ParseIP("185.199.108.153"), Dport: 4444, ContainerID: "ctr4"}
	gFull.Record(evExfil)
	if !hasCredChain(gFull.MatchPatterns(evExfil, rs)) {
		t.Fatalf("credential-dump-exfil-chain failed to fire on full multi-step sequence!")
	}
}
