// Package fleet provides decentralized fleet visibility using a CRDT
// (Conflict-Free Replicated Data Type) node-summary state and HTTP gossip
// sync so multi-node deployments need no central database.
package fleet

import (
	"bytes"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"io"
	"net/http"
	"strings"
	"sync"
	"time"
)

const (
	maxGossipBodyBytes   = 4 << 20
	maxFleetNodes        = 1024
	maxClockSkew         = 5 * time.Minute
	maxAlertRuleKeyLen   = 128
	maxAlertRulesPerNode = 512
	gossipSigHeader      = "X-Kguard-Signature"
)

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
	mu        sync.RWMutex
	selfID    string
	nodes     map[string]*NodeSummary
	wb        witnessBook
	gossipKey []byte
}

// SetGossipKey sets the shared HMAC-SHA256 key used to authenticate fleet gossip.
func (s *State) SetGossipKey(key []byte) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if len(key) == 0 {
		s.gossipKey = nil
		return
	}
	cp := make([]byte, len(key))
	copy(cp, key)
	s.gossipKey = cp
}

func (s *State) getGossipKey() []byte {
	s.mu.RLock()
	defer s.mu.RUnlock()
	if len(s.gossipKey) == 0 {
		return nil
	}
	cp := make([]byte, len(s.gossipKey))
	copy(cp, s.gossipKey)
	return cp
}

func signBody(key, body []byte) string {
	mac := hmac.New(sha256.New, key)
	mac.Write(body)
	return "sha256=" + hex.EncodeToString(mac.Sum(nil))
}

func verifyBody(key, body []byte, header string) bool {
	const prefix = "sha256="
	if !strings.HasPrefix(header, prefix) {
		return false
	}
	got, err := hex.DecodeString(strings.TrimPrefix(header, prefix))
	if err != nil {
		return false
	}
	mac := hmac.New(sha256.New, key)
	mac.Write(body)
	want := mac.Sum(nil)
	return hmac.Equal(got, want)
}

func (s *State) sign(body []byte) string {
	key := s.getGossipKey()
	if len(key) == 0 {
		return ""
	}
	return signBody(key, body)
}

func (s *State) verify(body []byte, header string) bool {
	key := s.getGossipKey()
	if len(key) == 0 {
		return true
	}
	return verifyBody(key, body, header)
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

func isValidNodeID(id string) bool {
	if len(id) < 1 || len(id) > 253 {
		return false
	}
	for i := 0; i < len(id); i++ {
		c := id[i]
		ok := (c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') || c == '.' || c == '_' || c == '-'
		if !ok {
			return false
		}
	}
	return true
}

// Merge joins remote node summaries into local state using CRDT semantics:
// monotonic counters take max(), metadata takes latest UpdatedAtNs (LWW).
func (s *State) Merge(remote []NodeSummary) {
	var pend witnessPending
	defer func() { s.wb.deliver(pend) }()
	s.mu.Lock()
	defer s.mu.Unlock()

	nowNs := s.wb.now().UnixNano()
	maxFutureNs := nowNs + int64(maxClockSkew)

	for _, r := range remote {
		if r.NodeID == "" || r.NodeID == s.selfID {
			continue
		}
		if !isValidNodeID(r.NodeID) {
			continue
		}
		if r.UpdatedAtNs > maxFutureNs {
			continue
		}
		if r.AuditHash != "" {
			s.wb.observe(s.selfID, r, &pend)
		}
		cur, ok := s.nodes[r.NodeID]
		if !ok {
			if len(s.nodes) >= maxFleetNodes {
				continue
			}
			cp := r
			cp.AlertsByRule = make(map[string]uint64, len(r.AlertsByRule))
			for k, v := range r.AlertsByRule {
				if len(k) > maxAlertRuleKeyLen {
					continue
				}
				if len(cp.AlertsByRule) >= maxAlertRulesPerNode {
					break
				}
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
			if len(k) > maxAlertRuleKeyLen {
				continue
			}
			curVal, exists := cur.AlertsByRule[k]
			if !exists && len(cur.AlertsByRule) >= maxAlertRulesPerNode {
				continue
			}
			if v > curVal {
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
	key := s.getGossipKey()
	if len(key) > 0 {
		if r.Method != http.MethodPost {
			http.Error(w, "unauthorized", http.StatusUnauthorized)
			return
		}
		body, err := io.ReadAll(io.LimitReader(r.Body, maxGossipBodyBytes))
		if err != nil || !verifyBody(key, body, r.Header.Get(gossipSigHeader)) {
			http.Error(w, "unauthorized", http.StatusUnauthorized)
			return
		}
		var incoming []NodeSummary
		if err := json.Unmarshal(body, &incoming); err == nil {
			s.Merge(incoming)
		}
		outBytes, err := json.Marshal(s.Snapshot())
		if err != nil {
			http.Error(w, "internal error", http.StatusInternalServerError)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		w.Header().Set("X-Content-Type-Options", "nosniff")
		w.Header().Set(gossipSigHeader, signBody(key, outBytes))
		_, _ = w.Write(outBytes)
		return
	}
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
				key := s.getGossipKey()
				for _, peer := range peers {
					u := strings.TrimRight(peer, "/") + "/api/v1/fleet/gossip"
					req, err := http.NewRequest(http.MethodPost, u, bytes.NewReader(snap))
					if err != nil {
						continue
					}
					req.Header.Set("Content-Type", "application/json")
					if len(key) > 0 {
						req.Header.Set(gossipSigHeader, signBody(key, snap))
					}
					resp, err := client.Do(req)
					if err != nil {
						continue
					}
					body, readErr := io.ReadAll(io.LimitReader(resp.Body, maxGossipBodyBytes))
					resp.Body.Close()
					if readErr != nil || resp.StatusCode != http.StatusOK {
						continue
					}
					if len(key) > 0 && !verifyBody(key, body, resp.Header.Get(gossipSigHeader)) {
						continue
					}
					var remote []NodeSummary
					if err := json.Unmarshal(body, &remote); err == nil {
						s.Merge(remote)
					}
				}
			}
		}
	}()
}
