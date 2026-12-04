// Package fleet provides decentralized fleet visibility using a CRDT
// (Conflict-Free Replicated Data Type) node-summary state and HTTP gossip
// sync so multi-node deployments need no central database.
package fleet

import (
	"bytes"
	"encoding/json"
	"io"
	"net/http"
	"strings"
	"sync"
	"time"
)

const maxGossipBodyBytes = 4 << 20

// NodeSummary is one agent's local telemetry summary (LWW + monotonic counters).
type NodeSummary struct {
	NodeID       string            `json:"node_id"`
	Version      string            `json:"version"`
	Healthy      bool              `json:"healthy"`
	EventsTotal  uint64            `json:"events_total"`
	DropsTotal   uint64            `json:"drops_total"`
	AlertsByRule map[string]uint64 `json:"alerts_by_rule"`
	UpdatedAtNs  int64             `json:"updated_at_ns"`

	// Head of the node's hash-chained audit log, published so peers can
	// witness it (see witness.go). Empty when audit chaining is off.
	AuditChainID string `json:"audit_chain_id,omitempty"`
	AuditSeq     uint64 `json:"audit_seq,omitempty"`
	AuditHash    string `json:"audit_hash,omitempty"`
}

// State is a thread-safe CRDT state map keyed by NodeID.
type State struct {
	mu     sync.RWMutex
	selfID string
	nodes  map[string]*NodeSummary
	wb     witnessBook
}

// NewState initializes a CRDT fleet State for selfID.
func NewState(selfID, version string) *State {
	s := &State{
		selfID: selfID,
		nodes:  make(map[string]*NodeSummary),
		wb:     newWitnessBook(),
	}
	s.nodes[selfID] = &NodeSummary{
		NodeID:       selfID,
		Version:      version,
		Healthy:      true,
		AlertsByRule: make(map[string]uint64),
		UpdatedAtNs:  time.Now().UTC().UnixNano(),
	}
	return s
}

// RecordEvent updates the local node's monotonic event counter.
func (s *State) RecordEvent() {
	s.mu.Lock()
	defer s.mu.Unlock()
	n := s.nodes[s.selfID]
	n.EventsTotal++
	n.UpdatedAtNs = time.Now().UTC().UnixNano()
}

// RecordDrops updates the local node's drop counter.
func (s *State) RecordDrops(d uint64) {
	if d == 0 {
		return
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	n := s.nodes[s.selfID]
	n.DropsTotal += d
	n.UpdatedAtNs = time.Now().UTC().UnixNano()
}

// RecordAlert updates the local node's per-rule G-Counter.
func (s *State) RecordAlert(ruleID string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	n := s.nodes[s.selfID]
	n.AlertsByRule[ruleID]++
	n.UpdatedAtNs = time.Now().UTC().UnixNano()
}

// Merge joins remote node summaries into local state using CRDT semantics:
// monotonic counters take max(), metadata takes latest UpdatedAtNs (LWW).
func (s *State) Merge(remote []NodeSummary) {
	var pend witnessPending
	defer func() { s.wb.deliver(pend) }()
	s.mu.Lock()
	defer s.mu.Unlock()

	for _, r := range remote {
		if r.NodeID == "" {
			continue
		}
		if r.NodeID != s.selfID && r.AuditHash != "" {
			s.wb.observe(s.selfID, r, &pend)
		}
		cur, ok := s.nodes[r.NodeID]
		if !ok {
			cp := r
			cp.AlertsByRule = make(map[string]uint64, len(r.AlertsByRule))
			for k, v := range r.AlertsByRule {
				cp.AlertsByRule[k] = v
			}
			s.nodes[r.NodeID] = &cp
			continue
		}
		if r.EventsTotal > cur.EventsTotal {
			cur.EventsTotal = r.EventsTotal
		}
		if r.DropsTotal > cur.DropsTotal {
			cur.DropsTotal = r.DropsTotal
		}
		for k, v := range r.AlertsByRule {
			if v > cur.AlertsByRule[k] {
				cur.AlertsByRule[k] = v
			}
		}
		if r.UpdatedAtNs >= cur.UpdatedAtNs {
			cur.UpdatedAtNs = r.UpdatedAtNs
			cur.Healthy = r.Healthy
			if r.Version != "" {
				cur.Version = r.Version
			}
			if r.AuditHash != "" {
				cur.AuditChainID = r.AuditChainID
				cur.AuditSeq = r.AuditSeq
				cur.AuditHash = r.AuditHash
			}
		}
	}
}

// Snapshot returns a copy of all known node summaries.
func (s *State) Snapshot() []NodeSummary {
	s.mu.RLock()
	defer s.mu.RUnlock()
	out := make([]NodeSummary, 0, len(s.nodes))
	for _, n := range s.nodes {
		cp := *n
		cp.AlertsByRule = make(map[string]uint64, len(n.AlertsByRule))
		for k, v := range n.AlertsByRule {
			cp.AlertsByRule[k] = v
		}
		out = append(out, cp)
	}
	return out
}

// HandleSummary serves GET /api/v1/fleet with the merged fleet CRDT state.
func (s *State) HandleSummary(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(s.Snapshot())
}

// HandleGossip receives POST /api/v1/fleet/gossip from peers, merges, and returns our snapshot.
func (s *State) HandleGossip(w http.ResponseWriter, r *http.Request) {
	if r.Method == http.MethodPost {
		var incoming []NodeSummary
		if err := json.NewDecoder(io.LimitReader(r.Body, maxGossipBodyBytes)).Decode(&incoming); err == nil {
			s.Merge(incoming)
		}
	}
	s.HandleSummary(w, r)
}

// StartGossipLoop periodically exchanges CRDT snapshots with peers until stopCh closes.
func (s *State) StartGossipLoop(peers []string, interval time.Duration, stopCh <-chan struct{}) {
	if len(peers) == 0 {
		return
	}
	if interval <= 0 {
		interval = 10 * time.Second
	}
	client := &http.Client{Timeout: 3 * time.Second}
	t := time.NewTicker(interval)
	go func() {
		defer t.Stop()
		for {
			select {
			case <-stopCh:
				return
			case <-t.C:
				snap, _ := json.Marshal(s.Snapshot())
				for _, peer := range peers {
					u := strings.TrimRight(peer, "/") + "/api/v1/fleet/gossip"
					resp, err := client.Post(u, "application/json", bytes.NewReader(snap))
					if err != nil {
						continue
					}
					var remote []NodeSummary
					if err := json.NewDecoder(io.LimitReader(resp.Body, maxGossipBodyBytes)).Decode(&remote); err == nil {
						s.Merge(remote)
					}
					resp.Body.Close()
				}
			}
		}
	}()
}
