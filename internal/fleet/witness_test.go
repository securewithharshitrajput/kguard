package fleet

import (
	"bytes"
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"
)

func head(node, chain string, seq uint64, hash string, ts int64) NodeSummary {
	return NodeSummary{NodeID: node, AuditChainID: chain, AuditSeq: seq, AuditHash: hash, UpdatedAtNs: ts, AlertsByRule: map[string]uint64{}}
}

func newWitness(t *testing.T) (*State, *bytes.Buffer, *[]WitnessConflict) {
	t.Helper()
	w := NewState("witness", "test")
	var buf bytes.Buffer
	w.EnableWitnessLog(&buf, time.Hour)
	var mu sync.Mutex
	var got []WitnessConflict
	w.OnWitnessConflict(func(c WitnessConflict) {
		mu.Lock()
		got = append(got, c)
		mu.Unlock()
	})
	return w, &buf, &got
}

func TestWitnessRecordsPeerHeadsViaGossip(t *testing.T) {
	a := NewState("node-a", "test")
	a.RecordAuditHead("chainA", 7, "h7")
	w, buf, conflicts := newWitness(t)

	w.Merge(a.Snapshot())
	w.Merge(a.Snapshot()) // idempotent: no second receipt, no conflict

	rep := w.Witness()
	if len(rep.Receipts) != 1 || rep.Receipts[0].Seq != 7 || rep.Receipts[0].Hash != "h7" || rep.Receipts[0].Witness != "witness" {
		t.Fatalf("receipts = %+v", rep.Receipts)
	}
	if len(*conflicts) != 0 {
		t.Fatalf("unexpected conflicts: %+v", *conflicts)
	}
	logged, err := ReadWitnessLog(bytes.NewReader(buf.Bytes()))
	if err != nil || len(logged.Receipts) != 1 {
		t.Fatalf("witness log = %+v, %v", logged, err)
	}
	// The node does not witness itself.
	if self := a.Witness(); len(self.Receipts) != 0 {
		t.Fatalf("node witnessed itself: %+v", self.Receipts)
	}
	// Audit head travels in the CRDT snapshot.
	for _, n := range w.Snapshot() {
		if n.NodeID == "node-a" && (n.AuditSeq != 7 || n.AuditChainID != "chainA") {
			t.Fatalf("merged audit head = %+v", n)
		}
	}
}

func TestWitnessDetectsRollbackForkAndNewChain(t *testing.T) {
	w, buf, conflicts := newWitness(t)
	w.Merge([]NodeSummary{head("a", "c1", 10, "h10", 100)})

	// A late relay of an older summary is normal gossip, not a rollback.
	w.Merge([]NodeSummary{head("a", "c1", 8, "h8", 90)})
	if len(*conflicts) != 0 {
		t.Fatalf("stale relay flagged: %+v", *conflicts)
	}

	// Node restarted with a truncated log: newer summary, lower seq.
	w.Merge([]NodeSummary{head("a", "c1", 6, "h6", 200)})
	// Same record number, different hash: history was rewritten.
	w.Merge([]NodeSummary{head("a", "c1", 6, "evil6", 300)})
	w.Merge([]NodeSummary{head("a", "c1", 6, "evil6", 300)}) // duplicate gossip: reported once
	// Log deleted and a new chain started.
	w.Merge([]NodeSummary{head("a", "c2", 1, "n1", 400)})

	kinds := []string{}
	for _, c := range *conflicts {
		kinds = append(kinds, c.Kind)
	}
	want := []string{ConflictRollback, ConflictFork, ConflictNewChain}
	if strings.Join(kinds, ",") != strings.Join(want, ",") {
		t.Fatalf("conflict kinds = %v, want %v", kinds, want)
	}
	if !(*conflicts)[0].Serious() || !(*conflicts)[1].Serious() || (*conflicts)[2].Serious() {
		t.Fatalf("seriousness wrong: %+v", *conflicts)
	}
	rb := (*conflicts)[0]
	if rb.Witnessed.Seq != 10 || rb.Claimed.Seq != 6 || rb.NodeID != "a" {
		t.Fatalf("rollback detail = %+v", rb)
	}
	logged, err := ReadWitnessLog(bytes.NewReader(buf.Bytes()))
	if err != nil || len(logged.Conflicts) != 3 {
		t.Fatalf("witness log conflicts = %d, %v", len(logged.Conflicts), err)
	}
	if len(w.Witness().Conflicts) != 3 {
		t.Fatalf("API conflicts = %+v", w.Witness().Conflicts)
	}
}

func TestWitnessLogRateLimitAndFlush(t *testing.T) {
	w, buf, _ := newWitness(t) // interval: 1h
	for i := uint64(1); i <= 5; i++ {
		w.Merge([]NodeSummary{head("a", "c1", i, "h", int64(i))})
	}
	logged, _ := ReadWitnessLog(bytes.NewReader(buf.Bytes()))
	if len(logged.Receipts) != 1 || logged.Receipts[0].Seq != 1 {
		t.Fatalf("rate limit: logged %+v", logged.Receipts)
	}
	w.FlushWitness()
	w.FlushWitness() // nothing new the second time
	logged, _ = ReadWitnessLog(bytes.NewReader(buf.Bytes()))
	if len(logged.Receipts) != 2 || logged.Receipts[1].Seq != 5 {
		t.Fatalf("after flush: logged %+v", logged.Receipts)
	}
	if len(w.Witness().Receipts) != 5 {
		t.Fatalf("in-memory history = %d, want 5", len(w.Witness().Receipts))
	}
}

func TestWitnessOverHTTPGossip(t *testing.T) {
	a := NewState("node-a", "test")
	a.RecordAuditHead("chainA", 3, "h3")
	w := NewState("witness", "test")
	mux := http.NewServeMux()
	mux.HandleFunc("/api/v1/fleet/gossip", w.HandleGossip)
	mux.HandleFunc("/api/v1/fleet/witness", w.HandleWitness)
	srv := httptest.NewServer(mux)
	defer srv.Close()

	stop := make(chan struct{})
	a.StartGossipLoop([]string{srv.URL}, 20*time.Millisecond, stop)
	deadline := time.Now().Add(3 * time.Second)
	var rep WitnessReport
	for time.Now().Before(deadline) {
		var err error
		rep, err = FetchWitnessReport(context.Background(), srv.URL)
		if err == nil && len(rep.Receipts) > 0 {
			break
		}
		time.Sleep(20 * time.Millisecond)
	}
	close(stop)
	if len(rep.Receipts) == 0 || rep.Receipts[0].NodeID != "node-a" || rep.Receipts[0].Seq != 3 || rep.Witness != "witness" {
		t.Fatalf("witness report over HTTP = %+v", rep)
	}
}

func TestReadWitnessLogRejectsUnknownRecords(t *testing.T) {
	if _, err := ReadWitnessLog(strings.NewReader(`{"type":"bogus"}` + "\n")); err == nil {
		t.Fatal("expected error for unknown record type")
	}
}
