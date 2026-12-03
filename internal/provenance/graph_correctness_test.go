package provenance

import (
	"fmt"
	"net"
	"os"
	"path/filepath"
	"runtime"
	"sync"
	"testing"
	"time"

	"github.com/harry/kguard/internal/events"
	"github.com/harry/kguard/internal/rules"
)

func TestGraphPatternTrueChainVsNearMisses(t *testing.T) {
	rsYAML := `
rules:
  - id: cred-exfil-chain
    severity: critical
    mitre: T1003.008
    graph_pattern:
      chain: [container, shell, file, network_endpoint]
      file_prefix: [/etc/shadow]
      external_ip: true
      max_depth: 6
`
	p := filepath.Join(t.TempDir(), "gp.yaml")
	if err := os.WriteFile(p, []byte(rsYAML), 0600); err != nil {
		t.Fatal(err)
	}
	rs, err := rules.Load(p)
	if err != nil {
		t.Fatal(err)
	}

	// Near-miss 1: bash opens /etc/shadow but NEVER connects out.
	g1 := New()
	g1.Record(&events.Event{Kind: events.KindExec, Pid: 10, Ppid: 1, Comm: "sh", ContainerID: "c1"})
	evShadow := &events.Event{Kind: events.KindFile, Pid: 10, Ppid: 1, Comm: "sh", Filename: "/etc/shadow", ContainerID: "c1"}
	g1.Record(evShadow)
	if hits := g1.MatchPatterns(evShadow, rs); len(hits) != 0 {
		t.Fatalf("near-miss without network connection fired: %+v", hits)
	}

	// Near-miss 2: bash opens /etc/shadow and connects ONLY to loopback 127.0.0.1.
	evLoop := &events.Event{Kind: events.KindConnect, Pid: 10, Ppid: 1, Comm: "sh", DstIP: net.ParseIP("127.0.0.1"), Dport: 8080, ContainerID: "c1"}
	g1.Record(evLoop)
	if hits := g1.MatchPatterns(evLoop, rs); len(hits) != 0 {
		t.Fatalf("near-miss with loopback IP fired: %+v", hits)
	}

	// True multi-hop chain: container -> sh -> opens /etc/shadow -> spawns curl -> connects to external IP.
	g2 := New()
	g2.Record(&events.Event{Kind: events.KindExec, Pid: 20, Ppid: 1, Comm: "sh", ContainerID: "c2"})
	g2.Record(&events.Event{Kind: events.KindFile, Pid: 20, Ppid: 1, Comm: "sh", Filename: "/etc/shadow", ContainerID: "c2"})
	g2.Record(&events.Event{Kind: events.KindExec, Pid: 21, Ppid: 20, Comm: "curl", ParentComm: "sh", ContainerID: "c2"})
	evExt := &events.Event{Kind: events.KindConnect, Pid: 21, Ppid: 20, Comm: "curl", ParentComm: "sh", DstIP: net.ParseIP("185.199.108.153"), Dport: 443, ContainerID: "c2"}
	g2.Record(evExt)

	if hits := g2.MatchPatterns(evExt, rs); len(hits) != 1 || hits[0].ID != "cred-exfil-chain" {
		t.Fatalf("expected multi-hop chain to match, got %+v", hits)
	}
}

func TestBlastRadiusExactAndReparented(t *testing.T) {
	g := New()
	g.Record(&events.Event{Kind: events.KindExec, Pid: 10, Ppid: 1, Comm: "nginx", ContainerID: "c1", Username: "www-data"})
	g.Record(&events.Event{Kind: events.KindExec, Pid: 11, Ppid: 10, Comm: "bash", ParentComm: "nginx", ContainerID: "c1", Username: "www-data"})
	// Parent pid 10 exits (reparenting scenario):
	g.Record(&events.Event{Kind: events.KindExit, Pid: 10, Ppid: 1, Comm: "nginx", ContainerID: "c1"})
	// Child pid 11 still acts and touches /etc/passwd and external IP:
	g.Record(&events.Event{Kind: events.KindFile, Pid: 11, Ppid: 10, Comm: "bash", Filename: "/etc/passwd", ContainerID: "c1"})
	g.Record(&events.Event{Kind: events.KindConnect, Pid: 11, Ppid: 10, Comm: "bash", DstIP: net.ParseIP("185.1.2.3"), Dport: 4444, ContainerID: "c1"})
	// Unrelated process in another tree:
	g.Record(&events.Event{Kind: events.KindFile, Pid: 99, Ppid: 1, Comm: "cron", Filename: "/var/log/syslog"})

	br := g.BlastRadius(11, 6)
	upIDs := make(map[string]bool)
	for _, n := range br.Upstream {
		upIDs[n.ID] = true
	}
	downIDs := make(map[string]bool)
	for _, n := range br.Downstream {
		downIDs[n.ID] = true
	}
	if !upIDs["proc:10"] || !upIDs["ctr:c1"] || !upIDs["user:www-data"] {
		t.Fatalf("missing expected upstream ancestors: %+v", upIDs)
	}
	if !downIDs["file:/etc/passwd"] || !downIDs["net:185.1.2.3:4444"] {
		t.Fatalf("missing expected downstream artifacts: %+v", downIDs)
	}
	if downIDs["file:/var/log/syslog"] || upIDs["proc:99"] {
		t.Fatalf("unrelated process leaked into blast radius: up=%v down=%v", upIDs, downIDs)
	}
}

func TestBoundedMemoryLRUEviction100kEvents(t *testing.T) {
	// Verify true LRU eviction on small graph first.
	gLRU := NewWithLimits(4, 100)
	gLRU.Record(&events.Event{Kind: events.KindExec, Pid: 10, Comm: "hot"})
	gLRU.Record(&events.Event{Kind: events.KindExec, Pid: 20, Comm: "cold"})
	gLRU.Record(&events.Event{Kind: events.KindExec, Pid: 30, Comm: "mid"})
	// Touch pid 10 so pid 20 becomes LRU victim.
	gLRU.Record(&events.Event{Kind: events.KindFile, Pid: 10, Comm: "hot", Filename: "/etc/hosts"})
	gLRU.Record(&events.Event{Kind: events.KindExec, Pid: 40, Comm: "new"})
	if gLRU.HasNode("proc:20") {
		t.Fatalf("expected oldest unused node proc:20 to be evicted by LRU")
	}
	if !gLRU.HasNode("proc:10") {
		t.Fatalf("expected recently touched node proc:10 to survive LRU eviction")
	}

	// Sustained 100k events with DefaultMaxNodes=20000, DefaultMaxEdges=50000.
	g := New()
	var before runtime.MemStats
	runtime.GC()
	runtime.ReadMemStats(&before)

	for i := 0; i < 100000; i++ {
		pid := uint32(1000 + i)
		g.Record(&events.Event{
			Kind:     events.KindConnect,
			Pid:      pid,
			Ppid:     1,
			Comm:     "worker",
			DstIP:    net.ParseIP("10.0.0.1"),
			Dport:    uint16(1000 + (i % 500)),
			Username: "app",
			TsNs:     uint64(time.Now().UnixNano()),
		})
	}

	nNodes, nEdges := g.Stats()
	if nNodes > DefaultMaxNodes || nEdges > DefaultMaxEdges {
		t.Fatalf("graph exceeded bounds: nodes=%d (max %d), edges=%d (max %d)",
			nNodes, DefaultMaxNodes, nEdges, DefaultMaxEdges)
	}
	if g.Evictions() == 0 {
		t.Fatalf("expected LRU evictions > 0 after 100k distinct PIDs")
	}

	var after runtime.MemStats
	runtime.GC()
	runtime.ReadMemStats(&after)
	t.Logf("100k events: nodes=%d edges=%d evictions=%d heapBefore=%.2fMiB heapAfter=%.2fMiB",
		nNodes, nEdges, g.Evictions(), float64(before.HeapAlloc)/(1024*1024), float64(after.HeapAlloc)/(1024*1024))
}

func TestGraphConcurrencyRaceSafety(t *testing.T) {
	g := NewWithLimits(1000, 3000)
	var wg sync.WaitGroup
	// 4 concurrent producers simulating per-CPU ringbuf streams
	for p := 0; p < 4; p++ {
		wg.Add(1)
		go func(worker int) {
			defer wg.Done()
			for i := 0; i < 1000; i++ {
				pid := uint32(worker*10000 + i)
				g.Record(&events.Event{
					Kind:        events.KindExec,
					Pid:         pid,
					Ppid:        1,
					Comm:        fmt.Sprintf("proc-%d", worker),
					ContainerID: "c1",
				})
				g.Record(&events.Event{
					Kind:     events.KindFile,
					Pid:      pid,
					Comm:     fmt.Sprintf("proc-%d", worker),
					Filename: "/etc/shadow",
				})
			}
		}(p)
	}
	// Concurrent reader querying Stats and BlastRadius
	wg.Add(1)
	go func() {
		defer wg.Done()
		for i := 0; i < 500; i++ {
			_, _ = g.Stats()
			_ = g.BlastRadius(uint32(10000+(i%50)), 4)
		}
	}()
	wg.Wait()
}
