package test

import (
	"net"
	"path/filepath"
	"runtime"
	"testing"

	"github.com/harry/kguard/internal/events"
	"github.com/harry/kguard/internal/proctree"
	"github.com/harry/kguard/internal/provenance"
	"github.com/harry/kguard/internal/rules"
)

func BenchmarkRuleEngineAndProvenance(b *testing.B) {
	rs, err := rules.Load(filepath.Join("..", "rules", "default.yaml"))
	if err != nil {
		b.Fatal(err)
	}
	eng := rules.NewEngine(rs)
	tree := proctree.New()
	prov := provenance.New()

	ev := &events.Event{
		Kind:        events.KindExec,
		Pid:         1000,
		Ppid:        1,
		Uid:         1000,
		Comm:        "curl",
		ParentComm:  "bash",
		Filename:    "/usr/bin/curl",
		Args:        []string{"curl", "https://example.com"},
		ContainerID: "ctr123456789",
		TsNs:        1_000_000_000,
	}

	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		ev.Pid = uint32(1000 + (i % 5000))
		tree.Add(ev.Pid, ev.Ppid, ev.Comm)
		prov.Record(ev)
		_ = eng.Evaluate(ev)
	}
}

func TestHighLoad50kEventsMemoryBounded(t *testing.T) {
	rs, err := rules.Load(filepath.Join("..", "rules", "default.yaml"))
	if err != nil {
		t.Fatal(err)
	}
	eng := rules.NewEngine(rs)
	tree := proctree.NewWithLimit(10000)
	prov := provenance.NewWithLimits(10000, 25000)

	for i := 0; i < 50000; i++ {
		pid := uint32(1000 + i)
		ev := &events.Event{
			Kind:     events.KindConnect,
			Pid:      pid,
			Ppid:     1,
			Comm:     "worker",
			DstIP:    net.ParseIP("10.0.0.10"),
			Dport:    uint16(1024 + (i % 200)),
			TsNs:     uint64(1_000_000_000 + i*1000),
			Username: "app",
		}
		tree.Add(pid, 1, "worker")
		prov.Record(ev)
		_ = eng.Evaluate(ev)
	}

	if tree.Len() > 10000 {
		t.Fatalf("proctree exceeded bound: %d > 10000", tree.Len())
	}
	nNodes, nEdges := prov.Stats()
	if nNodes > 10000 || nEdges > 25000 {
		t.Fatalf("provenance exceeded bounds: nodes=%d edges=%d", nNodes, nEdges)
	}

	var ms runtime.MemStats
	runtime.ReadMemStats(&ms)
	t.Logf("50k events processed cleanly: proctree=%d (evictions=%d), provenance=(%d nodes, %d edges), heapAlloc=%.2f MiB",
		tree.Len(), tree.Evictions(), nNodes, nEdges, float64(ms.HeapAlloc)/(1024*1024))
}
