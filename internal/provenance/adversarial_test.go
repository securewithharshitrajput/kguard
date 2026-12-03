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

// Category E1: True chain vs 3 distinct near-miss chains.
func TestAdversarialNearMissChains(t *testing.T) {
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

	// Case 1: container -> sh -> curl -> external IP (missing /etc/shadow) -> must NOT fire for cred-exfil-chain.
	gNoFile := New()
	gNoFile.Record(&events.Event{Kind: events.KindExec, Pid: 10, Ppid: 1, Comm: "sh", ContainerID: "c1"})
	gNoFile.Record(&events.Event{Kind: events.KindExec, Pid: 11, Ppid: 10, Comm: "curl", ParentComm: "sh", ContainerID: "c1"})
	ev1 := &events.Event{Kind: events.KindConnect, Pid: 11, Ppid: 10, Comm: "curl", DstIP: net.ParseIP("185.199.108.153"), Dport: 443, ContainerID: "c1"}
	gNoFile.Record(ev1)
	if hits := gNoFile.MatchPatterns(ev1, rs); len(hits) != 0 {
		t.Fatalf("near-miss without /etc/shadow fired: %+v", hits)
	}

	// Case 2: container -> sh -> /etc/shadow (no outbound) -> must NOT fire.
	gNoNet := New()
	gNoNet.Record(&events.Event{Kind: events.KindExec, Pid: 20, Ppid: 1, Comm: "sh", ContainerID: "c2"})
	ev2 := &events.Event{Kind: events.KindFile, Pid: 20, Ppid: 1, Comm: "sh", Filename: "/etc/shadow", ContainerID: "c2"}
	gNoNet.Record(ev2)
	if hits := gNoNet.MatchPatterns(ev2, rs); len(hits) != 0 {
		t.Fatalf("near-miss without outbound connection fired: %+v", hits)
	}

	// Case 3: container -> sh -> /etc/shadow -> curl -> internal RFC1918 IP (10.0.0.5) -> must NOT fire.
	gInternal := New()
	gInternal.Record(&events.Event{Kind: events.KindExec, Pid: 30, Ppid: 1, Comm: "sh", ContainerID: "c3"})
	gInternal.Record(&events.Event{Kind: events.KindFile, Pid: 30, Ppid: 1, Comm: "sh", Filename: "/etc/shadow", ContainerID: "c3"})
	gInternal.Record(&events.Event{Kind: events.KindExec, Pid: 31, Ppid: 30, Comm: "curl", ParentComm: "sh", ContainerID: "c3"})
	ev3 := &events.Event{Kind: events.KindConnect, Pid: 31, Ppid: 30, Comm: "curl", DstIP: net.ParseIP("10.0.0.5"), Dport: 443, ContainerID: "c3"}
	gInternal.Record(ev3)
	if hits := gInternal.MatchPatterns(ev3, rs); len(hits) != 0 {
		t.Fatalf("near-miss with internal IP fired: %+v", hits)
	}

	// Case 4: container -> sh -> /etc/shadow -> curl -> external IP -> TRUE POSITIVE.
	gTrue := New()
	gTrue.Record(&events.Event{Kind: events.KindExec, Pid: 40, Ppid: 1, Comm: "sh", ContainerID: "c4"})
	gTrue.Record(&events.Event{Kind: events.KindFile, Pid: 40, Ppid: 1, Comm: "sh", Filename: "/etc/shadow", ContainerID: "c4"})
	gTrue.Record(&events.Event{Kind: events.KindExec, Pid: 41, Ppid: 40, Comm: "curl", ParentComm: "sh", ContainerID: "c4"})
	ev4 := &events.Event{Kind: events.KindConnect, Pid: 41, Ppid: 40, Comm: "curl", DstIP: net.ParseIP("185.199.108.153"), Dport: 443, ContainerID: "c4"}
	gTrue.Record(ev4)
	if hits := gTrue.MatchPatterns(ev4, rs); len(hits) != 1 || hits[0].ID != "cred-exfil-chain" {
		t.Fatalf("true chain failed to match: %+v", hits)
	}
}

// Category E2: Reparented process whose parent exited before child opened /etc/shadow.
func TestAdversarialReparentedLineage(t *testing.T) {
	g := New()
	g.Record(&events.Event{Kind: events.KindExec, Pid: 500, Ppid: 1, Comm: "nginx", ContainerID: "ctr-rep"})
	g.Record(&events.Event{Kind: events.KindExec, Pid: 501, Ppid: 500, Comm: "bash", ParentComm: "nginx", ContainerID: "ctr-rep"})
	g.Record(&events.Event{Kind: events.KindExit, Pid: 500, Ppid: 1, Comm: "nginx", ContainerID: "ctr-rep"})
	g.Record(&events.Event{Kind: events.KindFile, Pid: 501, Ppid: 500, Comm: "bash", Filename: "/etc/shadow", ContainerID: "ctr-rep"})

	br := g.BlastRadius(501, 6)
	foundParent := false
	for _, u := range br.Upstream {
		if u.ID == "proc:500" {
			foundParent = true
		}
	}
	if !foundParent {
		t.Fatalf("expected reparented upstream proc:500 in blast radius, got %+v", br.Upstream)
	}
}

// Category E3: 200k events under 20k/50k bounds + allocs/event measurement.
func TestSustained200kEventsBoundedLRU(t *testing.T) {
	g := New()
	var mBefore, mAfter runtime.MemStats
	runtime.GC()
	runtime.ReadMemStats(&mBefore)

	const total = 200000
	allocs := testing.AllocsPerRun(1, func() {
		for i := 0; i < total; i++ {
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
			if nNodes, nEdges := g.Stats(); nNodes > DefaultMaxNodes || nEdges > DefaultMaxEdges {
				t.Fatalf("bounds exceeded at i=%d: nodes=%d edges=%d", i, nNodes, nEdges)
			}
		}
	})

	runtime.GC()
	runtime.ReadMemStats(&mAfter)
	nNodes, nEdges := g.Stats()
	t.Logf("200k events: nodes=%d edges=%d evictions=%d allocs/event=%.1f heapAfter=%.2fMiB",
		nNodes, nEdges, g.Evictions(), allocs/float64(total), float64(mAfter.HeapAlloc)/(1024*1024))
}

// Category E4: 8 concurrent producers + 1 consumer under -race.
func TestEightProducersOneConsumerRace(t *testing.T) {
	g := NewWithLimits(2000, 5000)
	var wg sync.WaitGroup

	for p := 0; p < 8; p++ {
		wg.Add(1)
		go func(id int) {
			defer wg.Done()
			for i := 0; i < 500; i++ {
				pid := uint32(id*10000 + i)
				g.Record(&events.Event{Kind: events.KindExec, Pid: pid, Ppid: 1, Comm: fmt.Sprintf("w%d", id), ContainerID: "c1"})
				g.Record(&events.Event{Kind: events.KindFile, Pid: pid, Comm: fmt.Sprintf("w%d", id), Filename: "/etc/shared.conf"})
			}
		}(p)
	}
	wg.Add(1)
	go func() {
		defer wg.Done()
		for i := 0; i < 500; i++ {
			_, _ = g.Stats()
			_ = g.BlastRadius(uint32(10000+(i%100)), 4)
		}
	}()
	wg.Wait()
}

// Category E5: 3 processes sharing one file; blast radius for each returns ONLY its own subset.
func TestBlastRadiusPrecisionThreeProcessesSharedFile(t *testing.T) {
	g := New()
	g.Record(&events.Event{Kind: events.KindExec, Pid: 11, Ppid: 1, Comm: "app1"})
	g.Record(&events.Event{Kind: events.KindFile, Pid: 11, Comm: "app1", Filename: "/etc/shared.conf"})
	g.Record(&events.Event{Kind: events.KindConnect, Pid: 11, Comm: "app1", DstIP: net.ParseIP("1.1.1.1"), Dport: 80})

	g.Record(&events.Event{Kind: events.KindExec, Pid: 22, Ppid: 1, Comm: "app2"})
	g.Record(&events.Event{Kind: events.KindFile, Pid: 22, Comm: "app2", Filename: "/etc/shared.conf"})
	g.Record(&events.Event{Kind: events.KindConnect, Pid: 22, Comm: "app2", DstIP: net.ParseIP("2.2.2.2"), Dport: 8080})

	g.Record(&events.Event{Kind: events.KindExec, Pid: 33, Ppid: 1, Comm: "app3"})
	g.Record(&events.Event{Kind: events.KindFile, Pid: 33, Comm: "app3", Filename: "/etc/shared.conf"})
	g.Record(&events.Event{Kind: events.KindConnect, Pid: 33, Comm: "app3", DstIP: net.ParseIP("3.3.3.3"), Dport: 9090})

	br := g.BlastRadius(22, 4)
	down := make(map[string]bool)
	for _, n := range br.Downstream {
		down[n.ID] = true
	}
	if !down["file:/etc/shared.conf"] || !down["net:2.2.2.2:8080"] {
		t.Fatalf("missing expected downstream artifacts for pid 22: %v", down)
	}
	if down["net:1.1.1.1:80"] || down["net:3.3.3.3:9090"] || down["proc:11"] || down["proc:33"] {
		t.Fatalf("blast radius leaked sibling processes sharing /etc/shared.conf: %v", down)
	}
}
