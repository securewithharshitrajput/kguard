package fleet

import (
	"bytes"
	"crypto/rand"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"
)

func randomKey(t *testing.T) []byte {
	t.Helper()
	b := make([]byte, 32)
	if _, err := rand.Read(b); err != nil {
		t.Fatalf("rand.Read: %v", err)
	}
	return b
}

func TestMergeHardening(t *testing.T) {
	fixedNow := time.Date(2026, 12, 6, 12, 0, 0, 0, time.UTC)
	s := NewState("self-node", "1.0.0")
	s.wb.now = func() time.Time { return fixedNow }

	// 1. Self-skip: remote record with NodeID == selfID, Healthy=false, huge UpdatedAtNs leaves self intact.
	s.Merge([]NodeSummary{{
		NodeID:      "self-node",
		Healthy:     false,
		EventsTotal: 999999,
		UpdatedAtNs: 9223372036854775807,
		AuditHash:   "forged",
		AuditSeq:    999,
	}})
	for _, n := range s.Snapshot() {
		if n.NodeID == "self-node" && (!n.Healthy || n.EventsTotal != 0) {
			t.Fatalf("self node overwritten by Merge: %+v", n)
		}
	}

	// 2. Future timestamp (+1h): not stored, and witness has no receipt.
	s.Merge([]NodeSummary{{
		NodeID:       "peer-future",
		Healthy:      true,
		UpdatedAtNs:  fixedNow.Add(time.Hour).UnixNano(),
		AuditChainID: "c1",
		AuditSeq:     1,
		AuditHash:    "h1",
	}})
	for _, n := range s.Snapshot() {
		if n.NodeID == "peer-future" {
			t.Fatalf("future node should not be stored")
		}
	}
	if len(s.Witness().Receipts) != 0 {
		t.Fatalf("future node should not be witnessed, got %+v", s.Witness().Receipts)
	}

	// Valid past timestamp (now - 1s): stored and witnessed.
	s.Merge([]NodeSummary{{
		NodeID:       "peer-honest",
		Healthy:      true,
		UpdatedAtNs:  fixedNow.Add(-time.Second).UnixNano(),
		AuditChainID: "c1",
		AuditSeq:     1,
		AuditHash:    "h1",
	}})
	if len(s.Witness().Receipts) != 1 {
		t.Fatalf("expected 1 receipt for honest peer, got %d", len(s.Witness().Receipts))
	}

	// 3. Invalid IDs ("a/b", "<script>") are not stored.
	s.Merge([]NodeSummary{
		{NodeID: "a/b", Healthy: true, UpdatedAtNs: fixedNow.UnixNano()},
		{NodeID: "<script>", Healthy: true, UpdatedAtNs: fixedNow.UnixNano()},
	})
	for _, n := range s.Snapshot() {
		if n.NodeID == "a/b" || n.NodeID == "<script>" {
			t.Fatalf("invalid NodeID stored: %q", n.NodeID)
		}
	}

	// 4. Cap at 1024 nodes when merging 1100 distinct valid nodes.
	var many []NodeSummary
	for i := 0; i < 1100; i++ {
		many = append(many, NodeSummary{
			NodeID:      fmt.Sprintf("node-%04d", i),
			Healthy:     true,
			UpdatedAtNs: fixedNow.UnixNano(),
		})
	}
	s.Merge(many)
	if got := len(s.Snapshot()); got > maxFleetNodes {
		t.Fatalf("snapshot len = %d, want <= %d", got, maxFleetNodes)
	}
}

func TestWitnessFreezeRegression(t *testing.T) {
	fixedNow := time.Date(2026, 12, 6, 12, 0, 0, 0, time.UTC)
	s := NewState("witness", "1.0.0")
	s.wb.now = func() time.Time { return fixedNow }

	// Send forged future record (+1h).
	s.Merge([]NodeSummary{{
		NodeID:       "node-x",
		Healthy:      true,
		UpdatedAtNs:  fixedNow.Add(time.Hour).UnixNano(),
		AuditChainID: "chainX",
		AuditSeq:     9999,
		AuditHash:    "forged",
	}})
	// Direct observe defense-in-depth check too.
	var pend witnessPending
	s.mu.Lock()
	s.wb.observe("witness", NodeSummary{
		NodeID:       "node-x",
		UpdatedAtNs:  fixedNow.Add(time.Hour).UnixNano(),
		AuditChainID: "chainX",
		AuditSeq:     9999,
		AuditHash:    "forged",
	}, &pend)
	s.mu.Unlock()

	// Later honest record at `now` MUST still be witnessed.
	s.Merge([]NodeSummary{{
		NodeID:       "node-x",
		Healthy:      true,
		UpdatedAtNs:  fixedNow.UnixNano(),
		AuditChainID: "chainX",
		AuditSeq:     5,
		AuditHash:    "honest5",
	}})
	rep := s.Witness()
	if len(rep.Receipts) != 1 || rep.Receipts[0].Seq != 5 || rep.Receipts[0].Hash != "honest5" {
		t.Fatalf("expected honest record to be witnessed after forged future record, got %+v", rep)
	}
}

func TestGossipHMACServerAndEndToEnd(t *testing.T) {
	keyA := randomKey(t)
	keyB := randomKey(t)

	srvState := NewState("srv-node", "1.0.0")
	srvState.SetGossipKey(keyA)
	srv := httptest.NewServer(http.HandlerFunc(srvState.HandleGossip))
	defer srv.Close()

	payload, _ := json.Marshal([]NodeSummary{{
		NodeID:      "spoofed-peer",
		Healthy:     true,
		UpdatedAtNs: time.Now().UTC().UnixNano(),
	}})

	// POST without signature -> 401 and no merge.
	resp, err := http.Post(srv.URL, "application/json", bytes.NewReader(payload))
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusUnauthorized {
		t.Fatalf("unsigned POST = %d, want 401", resp.StatusCode)
	}

	// GET when key set -> 401.
	respGet, err := http.Get(srv.URL)
	if err != nil {
		t.Fatal(err)
	}
	respGet.Body.Close()
	if respGet.StatusCode != http.StatusUnauthorized {
		t.Fatalf("GET with key set = %d, want 401", respGet.StatusCode)
	}

	// POST signed with wrong key -> 401.
	reqBad, _ := http.NewRequest(http.MethodPost, srv.URL, bytes.NewReader(payload))
	reqBad.Header.Set("Content-Type", "application/json")
	reqBad.Header.Set(gossipSigHeader, signBody(keyB, payload))
	respBad, err := http.DefaultClient.Do(reqBad)
	if err != nil {
		t.Fatal(err)
	}
	respBad.Body.Close()
	if respBad.StatusCode != http.StatusUnauthorized {
		t.Fatalf("wrong-key POST = %d, want 401", respBad.StatusCode)
	}
	if len(srvState.Snapshot()) != 1 {
		t.Fatalf("unauthorized requests must not merge")
	}

	// POST signed with valid key -> 200, merged, response has valid X-Kguard-Signature.
	reqOK, _ := http.NewRequest(http.MethodPost, srv.URL, bytes.NewReader(payload))
	reqOK.Header.Set("Content-Type", "application/json")
	reqOK.Header.Set(gossipSigHeader, signBody(keyA, payload))
	respOK, err := http.DefaultClient.Do(reqOK)
	if err != nil {
		t.Fatal(err)
	}
	var respBuf bytes.Buffer
	_, _ = respBuf.ReadFrom(respOK.Body)
	respOK.Body.Close()
	if respOK.StatusCode != http.StatusOK {
		t.Fatalf("valid-key POST = %d, want 200", respOK.StatusCode)
	}
	if !verifyBody(keyA, respBuf.Bytes(), respOK.Header.Get(gossipSigHeader)) {
		t.Fatalf("response signature invalid: %q", respOK.Header.Get(gossipSigHeader))
	}
	if len(srvState.Snapshot()) != 2 {
		t.Fatalf("expected merged node in snapshot, got %d", len(srvState.Snapshot()))
	}

	// End-to-end: two States with SAME key converge; third State with DIFFERENT key does not merge.
	a := NewState("peer-a", "1.0.0")
	b := NewState("peer-b", "1.0.0")
	c := NewState("peer-c", "1.0.0")
	a.SetGossipKey(keyA)
	b.SetGossipKey(keyA)
	c.SetGossipKey(keyB)
	a.RecordAlert("rule-a")
	b.RecordAlert("rule-b")
	c.RecordAlert("rule-c")

	srvA := httptest.NewServer(http.HandlerFunc(a.HandleGossip))
	defer srvA.Close()
	srvB := httptest.NewServer(http.HandlerFunc(b.HandleGossip))
	defer srvB.Close()
	srvC := httptest.NewServer(http.HandlerFunc(c.HandleGossip))
	defer srvC.Close()

	stop := make(chan struct{})
	defer close(stop)
	a.StartGossipLoop([]string{srvB.URL, srvC.URL}, 20*time.Millisecond, stop)
	b.StartGossipLoop([]string{srvA.URL}, 20*time.Millisecond, stop)
	c.StartGossipLoop([]string{srvA.URL}, 20*time.Millisecond, stop)

	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		if len(a.Snapshot()) == 2 && len(b.Snapshot()) == 2 {
			break
		}
		time.Sleep(20 * time.Millisecond)
	}
	if len(a.Snapshot()) != 2 || len(b.Snapshot()) != 2 {
		t.Fatalf("same-key peers did not converge: a=%d b=%d", len(a.Snapshot()), len(b.Snapshot()))
	}
	if len(c.Snapshot()) != 1 {
		t.Fatalf("different-key peer should not have merged: c=%d", len(c.Snapshot()))
	}
}
