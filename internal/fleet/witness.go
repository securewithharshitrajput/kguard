package fleet

// Peer-witnessed audit logs.
//
// Each node's hash-chained audit log can detect an edited record, but a root
// user on that node can rewrite the whole file and recompute every hash, or
// cut records off the end, and the file alone cannot show it. To close that
// gap every node publishes the head of its chain (chain ID, seq, hash) in its
// fleet summary. Peers that receive it keep a receipt: "node X's chain C had
// record N with hash H at time T". Those receipts live on other machines, so
// an attacker on X cannot change them. Later, `kguard audit verify --witness`
// checks X's log against them: every witnessed record must still be there
// with the same hash. While gossip runs, peers also flag a node whose chain
// goes backwards (rollback) or shows two different hashes for one record
// (fork).
//
// Limits: records written in the last gossip interval before an attacker
// stops the agent are not yet witnessed, and receipts are not signed, so a
// malicious peer could relay a false head for another node (which shows up
// as a conflict, never as a clean result).

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"sort"
	"strings"
	"sync"
	"time"
)

const (
	// DefaultWitnessInterval is the minimum time between two receipts written
	// to the witness log for the same node. Only the newest receipt per node
	// is needed to anchor its whole chain; older ones add "existed by" times.
	DefaultWitnessInterval = 30 * time.Second

	maxReceiptHistory = 64
	maxConflicts      = 256
)

// Conflict kinds.
const (
	ConflictRollback = "rollback"  // chain head went back to a lower seq
	ConflictFork     = "fork"      // two different hashes for one seq
	ConflictNewChain = "new_chain" // node started a different chain (log replaced or rotated)
)

// WitnessReceipt records that a witness saw a node's audit-chain head.
type WitnessReceipt struct {
	Type          string `json:"type"` // always "receipt"
	NodeID        string `json:"node_id"`
	ChainID       string `json:"chain_id"`
	Seq           uint64 `json:"seq"`
	Hash          string `json:"hash"`
	NodeTimeNs    int64  `json:"node_time_ns"` // the node's own summary timestamp
	Witness       string `json:"witness"`
	WitnessedAtNs int64  `json:"witnessed_at_ns"` // the witness's clock
}

// WitnessConflict records a head that does not follow the witnessed one.
type WitnessConflict struct {
	Type         string         `json:"type"` // always "conflict"
	Kind         string         `json:"kind"`
	NodeID       string         `json:"node_id"`
	Witnessed    WitnessReceipt `json:"witnessed"`
	Claimed      WitnessReceipt `json:"claimed"`
	Witness      string         `json:"witness"`
	DetectedAtNs int64          `json:"detected_at_ns"`
	Detail       string         `json:"detail"`
}

// Serious reports whether the conflict points at tampering. A new chain can
// be a legitimate log rotation, so it is a notice, not a failure.
func (c WitnessConflict) Serious() bool { return c.Kind != ConflictNewChain }

// WitnessReport is what GET /api/v1/fleet/witness serves.
type WitnessReport struct {
	Witness   string            `json:"witness"`
	Receipts  []WitnessReceipt  `json:"receipts"`
	Conflicts []WitnessConflict `json:"conflicts"`
}

type witnessBook struct {
	latest      map[string]WitnessReceipt
	history     map[string][]WitnessReceipt
	conflicts   []WitnessConflict
	persisted   map[string]WitnessReceipt // newest receipt per node written to out
	lastPersist map[string]time.Time
	minInterval time.Duration
	now         func() time.Time

	// Guarded by outMu, not State.mu, so file I/O and callbacks run unlocked.
	outMu      sync.Mutex
	out        io.Writer
	onConflict func(WitnessConflict)
	writeErr   error
}

type witnessPending struct {
	records   []any
	conflicts []WitnessConflict
}

func newWitnessBook() witnessBook {
	return witnessBook{
		latest:      make(map[string]WitnessReceipt),
		history:     make(map[string][]WitnessReceipt),
		persisted:   make(map[string]WitnessReceipt),
		lastPersist: make(map[string]time.Time),
		minInterval: DefaultWitnessInterval,
		now:         time.Now,
	}
}

// observe checks a remote node's published head against what this witness
// already saw. Caller holds State.mu.
func (b *witnessBook) observe(self string, r NodeSummary, pend *witnessPending) {
	now := b.now().UTC()
	if r.UpdatedAtNs > now.UnixNano()+int64(maxClockSkew) {
		return
	}
	claimed := WitnessReceipt{
		Type:          "receipt",
		NodeID:        r.NodeID,
		ChainID:       r.AuditChainID,
		Seq:           r.AuditSeq,
		Hash:          r.AuditHash,
		NodeTimeNs:    r.UpdatedAtNs,
		Witness:       self,
		WitnessedAtNs: now.UnixNano(),
	}
	last, seen := b.latest[r.NodeID]
	hadConflict := false
	conflict := func(kind, detail string) {
		hadConflict = true
		for _, old := range b.conflicts {
			if old.Kind == kind && old.NodeID == r.NodeID && old.Claimed.ChainID == claimed.ChainID &&
				old.Claimed.Seq == claimed.Seq && old.Claimed.Hash == claimed.Hash && old.Witnessed.Hash == last.Hash {
				return // already reported; gossip can deliver the same pair again
			}
		}
		c := WitnessConflict{
			Type: "conflict", Kind: kind, NodeID: r.NodeID,
			Witnessed: last, Claimed: claimed, Witness: self,
			DetectedAtNs: now.UnixNano(), Detail: detail,
		}
		if len(b.conflicts) >= maxConflicts {
			b.conflicts = b.conflicts[1:]
		}
		b.conflicts = append(b.conflicts, c)
		pend.records = append(pend.records, c)
		pend.conflicts = append(pend.conflicts, c)
	}

	sameChain := seen && claimed.ChainID == last.ChainID
	switch {
	case !seen:
	case sameChain && claimed.Seq == last.Seq:
		if claimed.Hash == last.Hash {
			return // nothing new
		}
		conflict(ConflictFork, fmt.Sprintf("record %d of chain %s was witnessed with hash %s, now claimed as %s",
			claimed.Seq, short(claimed.ChainID), short(last.Hash), short(claimed.Hash)))
		if claimed.NodeTimeNs <= last.NodeTimeNs {
			return // keep the newer head; the older claim is on record as a conflict
		}
	case claimed.NodeTimeNs <= last.NodeTimeNs:
		return // an older summary relayed late by another peer: normal in gossip
	case !sameChain:
		conflict(ConflictNewChain, fmt.Sprintf("node moved from chain %s (witnessed up to record %d) to chain %s",
			short(last.ChainID), last.Seq, short(claimed.ChainID)))
	case claimed.Seq < last.Seq:
		conflict(ConflictRollback, fmt.Sprintf("chain %s was witnessed at record %d, now claims record %d",
			short(claimed.ChainID), last.Seq, claimed.Seq))
	}

	b.latest[r.NodeID] = claimed
	h := append(b.history[r.NodeID], claimed)
	if len(h) > maxReceiptHistory {
		h = h[len(h)-maxReceiptHistory:]
	}
	b.history[r.NodeID] = h

	p, wrote := b.persisted[r.NodeID]
	due := !wrote || p.ChainID != claimed.ChainID || hadConflict ||
		now.Sub(b.lastPersist[r.NodeID]) >= b.minInterval
	if due {
		b.persisted[r.NodeID] = claimed
		b.lastPersist[r.NodeID] = now
		pend.records = append(pend.records, claimed)
	}
}

// deliver writes pending records and runs conflict callbacks without State.mu.
func (b *witnessBook) deliver(p witnessPending) {
	if len(p.records) == 0 && len(p.conflicts) == 0 {
		return
	}
	b.outMu.Lock()
	out, cb := b.out, b.onConflict
	if out != nil {
		for _, rec := range p.records {
			line, err := json.Marshal(rec)
			if err != nil {
				continue
			}
			if _, err := out.Write(append(line, '\n')); err != nil {
				b.writeErr = err
			}
		}
	}
	b.outMu.Unlock()
	if cb != nil {
		for _, c := range p.conflicts {
			cb(c)
		}
	}
}

// EnableWitnessLog appends every receipt and conflict this node witnesses to
// w as JSON lines, at most one receipt per peer per minInterval (<= 0 uses
// DefaultWitnessInterval). Call before gossip starts.
func (s *State) EnableWitnessLog(w io.Writer, minInterval time.Duration) {
	if minInterval <= 0 {
		minInterval = DefaultWitnessInterval
	}
	s.mu.Lock()
	s.wb.minInterval = minInterval
	s.mu.Unlock()
	s.wb.outMu.Lock()
	s.wb.out = w
	s.wb.outMu.Unlock()
}

// OnWitnessConflict registers a callback for rollback, fork and new-chain
// findings. It runs without fleet locks held.
func (s *State) OnWitnessConflict(fn func(WitnessConflict)) {
	s.wb.outMu.Lock()
	s.wb.onConflict = fn
	s.wb.outMu.Unlock()
}

// WitnessLogError returns the last error writing the witness log, if any.
func (s *State) WitnessLogError() error {
	s.wb.outMu.Lock()
	defer s.wb.outMu.Unlock()
	return s.wb.writeErr
}

// FlushWitness writes the newest receipt for every peer that the rate limit
// held back, so the witness log ends with the latest heads. Call on shutdown.
func (s *State) FlushWitness() {
	var pend witnessPending
	s.mu.Lock()
	ids := make([]string, 0, len(s.wb.latest))
	for id := range s.wb.latest {
		ids = append(ids, id)
	}
	sort.Strings(ids)
	for _, id := range ids {
		l := s.wb.latest[id]
		if p, ok := s.wb.persisted[id]; ok && p.ChainID == l.ChainID && p.Seq == l.Seq && p.Hash == l.Hash {
			continue
		}
		s.wb.persisted[id] = l
		s.wb.lastPersist[id] = s.wb.now().UTC()
		pend.records = append(pend.records, l)
	}
	s.mu.Unlock()
	s.wb.deliver(pend)
}

// RecordAuditHead publishes the local audit-chain head in this node's summary.
func (s *State) RecordAuditHead(chainID string, seq uint64, hash string) {
	if hash == "" {
		return
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	n := s.nodes[s.selfID]
	if n.AuditChainID == chainID && n.AuditSeq == seq && n.AuditHash == hash {
		return
	}
	n.AuditChainID, n.AuditSeq, n.AuditHash = chainID, seq, hash
	n.UpdatedAtNs = time.Now().UTC().UnixNano()
}

// Witness returns the receipts this node holds (recent history per peer,
// oldest first) and the conflicts it detected.
func (s *State) Witness() WitnessReport {
	s.mu.RLock()
	defer s.mu.RUnlock()
	rep := WitnessReport{Witness: s.selfID, Receipts: []WitnessReceipt{}, Conflicts: []WitnessConflict{}}
	ids := make([]string, 0, len(s.wb.history))
	for id := range s.wb.history {
		ids = append(ids, id)
	}
	sort.Strings(ids)
	for _, id := range ids {
		rep.Receipts = append(rep.Receipts, s.wb.history[id]...)
	}
	rep.Conflicts = append(rep.Conflicts, s.wb.conflicts...)
	return rep
}

// HandleWitness serves GET /api/v1/fleet/witness.
func (s *State) HandleWitness(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(s.Witness())
}

// ReadWitnessLog parses a witness log written by EnableWitnessLog.
func ReadWitnessLog(r io.Reader) (WitnessReport, error) {
	var rep WitnessReport
	sc := bufio.NewScanner(r)
	sc.Buffer(make([]byte, 0, 64*1024), 1<<20)
	line := 0
	for sc.Scan() {
		line++
		b := bytes.TrimSpace(sc.Bytes())
		if len(b) == 0 {
			continue
		}
		var head struct {
			Type string `json:"type"`
		}
		if err := json.Unmarshal(b, &head); err != nil {
			return rep, fmt.Errorf("witness log line %d: %w", line, err)
		}
		switch head.Type {
		case "receipt":
			var rc WitnessReceipt
			if err := json.Unmarshal(b, &rc); err != nil {
				return rep, fmt.Errorf("witness log line %d: %w", line, err)
			}
			rep.Receipts = append(rep.Receipts, rc)
		case "conflict":
			var c WitnessConflict
			if err := json.Unmarshal(b, &c); err != nil {
				return rep, fmt.Errorf("witness log line %d: %w", line, err)
			}
			rep.Conflicts = append(rep.Conflicts, c)
		default:
			return rep, fmt.Errorf("witness log line %d: unknown record type %q", line, head.Type)
		}
	}
	return rep, sc.Err()
}

// FetchWitnessReport reads GET <baseURL>/api/v1/fleet/witness from a peer.
func FetchWitnessReport(ctx context.Context, baseURL string) (WitnessReport, error) {
	return FetchWitnessReportWithToken(ctx, baseURL, "")
}

// FetchWitnessReportWithToken reads GET <baseURL>/api/v1/fleet/witness from a peer,
// sending Authorization: Bearer <token> when token is non-empty.
func FetchWitnessReportWithToken(ctx context.Context, baseURL, token string) (WitnessReport, error) {
	var rep WitnessReport
	u := strings.TrimRight(baseURL, "/") + "/api/v1/fleet/witness"
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, u, nil)
	if err != nil {
		return rep, err
	}
	if token != "" {
		req.Header.Set("Authorization", "Bearer "+token)
	}
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		return rep, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return rep, fmt.Errorf("%s: HTTP %d", u, resp.StatusCode)
	}
	err = json.NewDecoder(io.LimitReader(resp.Body, maxGossipBodyBytes)).Decode(&rep)
	return rep, err
}

func short(h string) string {
	if len(h) > 16 {
		return h[:16]
	}
	return h
}
