// Package provenance maintains a bounded-memory causal graph across process,
// file, network, container, and user entities for deterministic attack-chain
// detection and forensic blast-radius investigation.
package provenance

import (
	"container/list"
	"fmt"
	"net"
	"strings"
	"sync"
	"syscall"
	"time"

	"github.com/harry/kguard/internal/events"
	"github.com/harry/kguard/internal/rules"
)

const (
	DefaultMaxNodes = 20000
	DefaultMaxEdges = 50000
)

type NodeKind string

const (
	NodeProcess   NodeKind = "process"
	NodeFile      NodeKind = "file"
	NodeNetwork   NodeKind = "network_endpoint"
	NodeContainer NodeKind = "container"
	NodeUser      NodeKind = "user"
)

type EdgeKind string

const (
	EdgeSpawned      EdgeKind = "spawned"
	EdgeOpened       EdgeKind = "opened"
	EdgeWroteTo      EdgeKind = "wrote_to"
	EdgeReadFrom     EdgeKind = "read_from"
	EdgeConnectedTo  EdgeKind = "connected_to"
	EdgeAcceptedFrom EdgeKind = "accepted_from"
	EdgeMounted      EdgeKind = "mounted"
	EdgePtraced      EdgeKind = "ptraced"
	EdgeEscalated    EdgeKind = "escalated"
	EdgeLoadedBPF    EdgeKind = "loaded_bpf"
)

type Node struct {
	ID          string            `json:"id"`
	Kind        NodeKind          `json:"kind"`
	Label       string            `json:"label"`
	Metadata    map[string]string `json:"metadata,omitempty"`
	FirstSeenAt time.Time         `json:"first_seen_at"`
	LastSeenAt  time.Time         `json:"last_seen_at"`

	elem *list.Element
}

type Edge struct {
	From      string    `json:"from"`
	To        string    `json:"to"`
	Kind      EdgeKind  `json:"kind"`
	Timestamp time.Time `json:"timestamp"`
}

// BlastRadiusReport describes everything upstream and downstream of a target process.
type BlastRadiusReport struct {
	RootPID    uint32   `json:"root_pid"`
	RootNodeID string   `json:"root_node_id"`
	Upstream   []Node   `json:"upstream"`
	Downstream []Node   `json:"downstream"`
	Edges      []Edge   `json:"edges"`
	Summary    []string `json:"summary"`
}

type edgeKey struct {
	from string
	to   string
	kind EdgeKind
}

// Graph is a bounded, concurrency-safe causal provenance graph with LRU eviction.
type Graph struct {
	mu       sync.RWMutex
	maxNodes int
	maxEdges int

	nodes        map[string]*Node
	lru          *list.List // front = most recently touched, back = LRU victim
	edges        []Edge
	edgeSet      map[edgeKey]struct{}
	outEdges     map[string]map[edgeKey]Edge
	inEdges      map[string]map[edgeKey]Edge
	evictions    uint64
	dedupMu      sync.Mutex
	patternDedup map[string]time.Time
}

// New creates a Graph with default memory bounds.
func New() *Graph {
	return NewWithLimits(DefaultMaxNodes, DefaultMaxEdges)
}

// NewWithLimits creates a Graph capped at maxNodes and maxEdges.
func NewWithLimits(maxNodes, maxEdges int) *Graph {
	if maxNodes <= 0 {
		maxNodes = DefaultMaxNodes
	}
	if maxEdges <= 0 {
		maxEdges = DefaultMaxEdges
	}
	return &Graph{
		maxNodes:     maxNodes,
		maxEdges:     maxEdges,
		nodes:        make(map[string]*Node),
		lru:          list.New(),
		edgeSet:      make(map[edgeKey]struct{}),
		outEdges:     make(map[string]map[edgeKey]Edge),
		inEdges:      make(map[string]map[edgeKey]Edge),
		patternDedup: make(map[string]time.Time),
	}
}

// Stats returns current (nodes, edges) counts.
func (g *Graph) Stats() (int, int) {
	g.mu.RLock()
	defer g.mu.RUnlock()
	return len(g.nodes), len(g.edges)
}

// Evictions returns total LRU node evictions.
func (g *Graph) Evictions() uint64 {
	g.mu.RLock()
	defer g.mu.RUnlock()
	return g.evictions
}

// HasNode reports whether node id is currently in the graph (without modifying LRU order).
func (g *Graph) HasNode(id string) bool {
	g.mu.RLock()
	defer g.mu.RUnlock()
	_, ok := g.nodes[id]
	return ok
}

// Record ingests an enriched event into the causal provenance graph.
func (g *Graph) Record(e *events.Event) {
	if g == nil || e == nil || e.Pid == 0 {
		return
	}
	ts := time.Now().UTC()
	if e.TsNs > 0 {
		ts = time.Unix(0, int64(e.TsNs)).UTC()
	}

	g.mu.Lock()
	defer g.mu.Unlock()

	procID := fmt.Sprintf("proc:%d", e.Pid)
	procMeta := map[string]string{
		"pid":  fmt.Sprintf("%d", e.Pid),
		"comm": e.Comm,
	}
	if e.Filename != "" && e.Kind == events.KindExec {
		procMeta["exe"] = e.Filename
	}
	if e.ContainerID != "" {
		procMeta["container_id"] = e.ContainerID
	}
	if e.Namespace != "" {
		procMeta["namespace"] = e.Namespace
	}
	procLabel := fmt.Sprintf("%s (pid=%d)", e.Comm, e.Pid)
	g.upsertNodeLocked(procID, NodeProcess, procLabel, procMeta, ts)

	if e.ContainerID != "" {
		ctrID := "ctr:" + e.ContainerID
		g.upsertNodeLocked(ctrID, NodeContainer, e.ContainerID, map[string]string{
			"namespace": e.Namespace,
			"pod":       e.PodName,
		}, ts)
		g.addEdgeLocked(ctrID, procID, EdgeSpawned, ts)
	}

	if e.Username != "" {
		userID := "user:" + e.Username
		g.upsertNodeLocked(userID, NodeUser, e.Username, nil, ts)
		g.addEdgeLocked(userID, procID, EdgeSpawned, ts)
	}

	if e.Ppid > 0 {
		parentID := fmt.Sprintf("proc:%d", e.Ppid)
		pLabel := fmt.Sprintf("pid=%d", e.Ppid)
		if e.ParentComm != "" {
			pLabel = fmt.Sprintf("%s (pid=%d)", e.ParentComm, e.Ppid)
		}
		g.upsertNodeLocked(parentID, NodeProcess, pLabel, map[string]string{
			"pid":  fmt.Sprintf("%d", e.Ppid),
			"comm": e.ParentComm,
		}, ts)
		g.addEdgeLocked(parentID, procID, EdgeSpawned, ts)
	}

	switch e.Kind {
	case events.KindFile:
		if e.Filename != "" {
			fid := "file:" + e.Filename
			g.upsertNodeLocked(fid, NodeFile, e.Filename, nil, ts)
			ek := EdgeReadFrom
			if (e.Flags & uint64(syscall.O_WRONLY|syscall.O_RDWR|syscall.O_CREAT|syscall.O_TRUNC|syscall.O_APPEND)) != 0 {
				ek = EdgeWroteTo
			}
			g.addEdgeLocked(procID, fid, EdgeOpened, ts)
			g.addEdgeLocked(procID, fid, ek, ts)
		}
	case events.KindConnect:
		if e.DstIP != nil {
			nid := fmt.Sprintf("net:%s:%d", e.DstIP.String(), e.Dport)
			g.upsertNodeLocked(nid, NodeNetwork, fmt.Sprintf("%s:%d", e.DstIP.String(), e.Dport), map[string]string{
				"ip":       e.DstIP.String(),
				"port":     fmt.Sprintf("%d", e.Dport),
				"external": fmt.Sprintf("%t", isExternalIP(e.DstIP)),
			}, ts)
			g.addEdgeLocked(procID, nid, EdgeConnectedTo, ts)
		}
	case events.KindAccept:
		if e.DstIP != nil {
			nid := fmt.Sprintf("net:%s:%d", e.DstIP.String(), e.Dport)
			g.upsertNodeLocked(nid, NodeNetwork, fmt.Sprintf("%s:%d", e.DstIP.String(), e.Dport), map[string]string{
				"ip":   e.DstIP.String(),
				"port": fmt.Sprintf("%d", e.Dport),
			}, ts)
			g.addEdgeLocked(nid, procID, EdgeAcceptedFrom, ts)
		}
	case events.KindMount:
		if e.Filename != "" {
			fid := "file:" + e.Filename
			g.upsertNodeLocked(fid, NodeFile, e.Filename, map[string]string{"source": e.Target}, ts)
			g.addEdgeLocked(procID, fid, EdgeMounted, ts)
		}
	case events.KindPtrace:
		if e.TargetPid > 0 {
			tid := fmt.Sprintf("proc:%d", e.TargetPid)
			g.upsertNodeLocked(tid, NodeProcess, fmt.Sprintf("pid=%d", e.TargetPid), map[string]string{
				"pid": fmt.Sprintf("%d", e.TargetPid),
			}, ts)
			g.addEdgeLocked(procID, tid, EdgePtraced, ts)
		}
	case events.KindPriv:
		uidID := fmt.Sprintf("user:uid=%d", e.TargetUid)
		g.upsertNodeLocked(uidID, NodeUser, fmt.Sprintf("uid=%d", e.TargetUid), nil, ts)
		g.addEdgeLocked(procID, uidID, EdgeEscalated, ts)
	case events.KindBPF:
		obj := e.Filename
		if obj == "" {
			obj = fmt.Sprintf("bpf_id_%d", e.AuxID)
		}
		bid := "file:bpf:" + obj
		g.upsertNodeLocked(bid, NodeFile, obj, map[string]string{"op": e.Op}, ts)
		g.addEdgeLocked(procID, bid, EdgeLoadedBPF, ts)
	case events.KindChdir:
		if e.Filename != "" {
			fid := "file:" + e.Filename
			g.upsertNodeLocked(fid, NodeFile, e.Filename, nil, ts)
			g.addEdgeLocked(procID, fid, EdgeOpened, ts)
		}
	case events.KindUnlink:
		if e.Filename != "" {
			fid := "file:" + e.Filename
			g.upsertNodeLocked(fid, NodeFile, e.Filename, nil, ts)
			g.addEdgeLocked(procID, fid, EdgeWroteTo, ts)
		}
	}
}

const patternDedupWindow = 60 * time.Second
const maxPatternDedupEntries = 4096

// MatchPatterns evaluates graph_pattern rules anchored at e's causal process lineage.
func (g *Graph) MatchPatterns(e *events.Event, set *rules.Set) []rules.Rule {
	if g == nil || e == nil || set == nil {
		return nil
	}
	ts := time.Now()
	if e.TsNs > 0 {
		ts = time.Unix(0, int64(e.TsNs))
	}
	var hits []rules.Rule
	for _, r := range set.Rules() {
		if r.GraphPattern == nil {
			continue
		}
		if g.matchesPattern(e, r.GraphPattern) && g.shouldEmitPatternDedup(r.ID, e.Pid, ts) {
			hits = append(hits, r)
		}
	}
	return hits
}

func (g *Graph) shouldEmitPatternDedup(ruleID string, pid uint32, ts time.Time) bool {
	key := fmt.Sprintf("%s|%d", ruleID, pid)
	g.dedupMu.Lock()
	defer g.dedupMu.Unlock()
	if g.patternDedup == nil {
		g.patternDedup = make(map[string]time.Time)
	}
	if last, ok := g.patternDedup[key]; ok {
		if ts.Before(last) {
			if last.Sub(ts) <= patternDedupWindow {
				return false
			}
		} else if ts.Sub(last) < patternDedupWindow {
			return false
		}
	}
	if len(g.patternDedup) >= maxPatternDedupEntries {
		for k, seen := range g.patternDedup {
			if !ts.Before(seen) && ts.Sub(seen) >= patternDedupWindow {
				delete(g.patternDedup, k)
			}
		}
		if len(g.patternDedup) >= maxPatternDedupEntries {
			for k := range g.patternDedup {
				delete(g.patternDedup, k)
				if len(g.patternDedup) < maxPatternDedupEntries/2 {
					break
				}
			}
		}
	}
	g.patternDedup[key] = ts
	return true
}

func (g *Graph) matchesPattern(e *events.Event, gp *rules.GraphPatternSpec) bool {
	if len(gp.Chain) < 2 {
		return false
	}
	scoped := false
	for _, stage := range gp.Chain {
		if strings.EqualFold(stage, "container") {
			scoped = true
			break
		}
	}
	if scoped && e.ContainerID == "" {
		return false
	}

	g.mu.RLock()
	defer g.mu.RUnlock()

	procID := fmt.Sprintf("proc:%d", e.Pid)
	maxDepth := gp.MaxDepth
	if maxDepth <= 0 {
		maxDepth = 6
	}

	neighborhood := make(map[string]*Node)
	var processChain []string

	allowedNode := func(n *Node) bool {
		if !scoped {
			return true
		}
		if n.Kind == NodeProcess && n.Metadata["container_id"] != e.ContainerID {
			return false
		}
		if n.Kind == NodeContainer && n.ID != "ctr:"+e.ContainerID {
			return false
		}
		return true
	}

	var collectUp func(id string, d int)
	collectUp = func(id string, d int) {
		if d > maxDepth {
			return
		}
		if _, seen := neighborhood[id]; seen {
			return
		}
		n, ok := g.nodes[id]
		if !ok || !allowedNode(n) {
			return
		}
		neighborhood[id] = n
		if n.Kind == NodeProcess && id != "proc:1" {
			processChain = append(processChain, id)
		}
		for _, ed := range g.inEdges[id] {
			collectUp(ed.From, d+1)
		}
	}

	var collectDown func(id string, d int)
	collectDown = func(id string, d int) {
		if d > maxDepth {
			return
		}
		if _, seen := neighborhood[id]; seen {
			return
		}
		n, ok := g.nodes[id]
		if !ok || !allowedNode(n) {
			return
		}
		neighborhood[id] = n
		for _, ed := range g.outEdges[id] {
			collectDown(ed.To, d+1)
		}
	}

	collectUp(procID, 0)
	// Walk downstream from the active process and its causal non-init process ancestors
	// (so multi-hop chains like container -> sh -> curl -> external IP match both sh's files and curl's egress).
	delete(neighborhood, procID)
	collectDown(procID, 0)
	for _, pidNode := range processChain {
		if pidNode == procID {
			continue
		}
		for _, ed := range g.outEdges[pidNode] {
			if _, seen := neighborhood[ed.To]; !seen {
				collectDown(ed.To, 1)
			}
		}
	}

	for _, stage := range gp.Chain {
		if !hasStage(neighborhood, stage, gp) {
			return false
		}
	}
	return true
}

func hasStage(nodes map[string]*Node, stage string, gp *rules.GraphPatternSpec) bool {
	switch strings.ToLower(stage) {
	case "container":
		for _, n := range nodes {
			if n.Kind == NodeContainer {
				return true
			}
		}
	case "shell":
		shells := map[string]bool{"sh": true, "bash": true, "dash": true, "zsh": true, "ash": true}
		for _, n := range nodes {
			if n.Kind == NodeProcess && shells[strings.ToLower(n.Metadata["comm"])] {
				return true
			}
		}
	case "webserver":
		webs := map[string]bool{"nginx": true, "apache2": true, "httpd": true, "php-fpm": true, "node": true, "tomcat": true}
		for _, n := range nodes {
			if n.Kind == NodeProcess && webs[strings.ToLower(n.Metadata["comm"])] {
				return true
			}
		}
	case "process":
		for _, n := range nodes {
			if n.Kind == NodeProcess {
				return true
			}
		}
	case "file":
		for _, n := range nodes {
			if n.Kind != NodeFile {
				continue
			}
			if len(gp.FilePrefix) == 0 {
				return true
			}
			for _, p := range gp.FilePrefix {
				if strings.HasPrefix(n.Label, p) {
					return true
				}
			}
		}
	case "network_endpoint":
		for _, n := range nodes {
			if n.Kind != NodeNetwork {
				continue
			}
			if !gp.ExternalIP || n.Metadata["external"] == "true" {
				return true
			}
		}
	}
	return false
}

// BlastRadius returns the upstream causal ancestors and all downstream touched
// processes, files, and network endpoints for pid.
func (g *Graph) BlastRadius(pid uint32, maxDepth int) BlastRadiusReport {
	if maxDepth <= 0 {
		maxDepth = 8
	}
	rootID := fmt.Sprintf("proc:%d", pid)
	rep := BlastRadiusReport{
		RootPID:    pid,
		RootNodeID: rootID,
	}

	g.mu.RLock()
	defer g.mu.RUnlock()

	seenUp := map[string]bool{rootID: true}
	var walkUp func(id string, d int)
	walkUp = func(id string, d int) {
		if d >= maxDepth {
			return
		}
		for _, ed := range g.inEdges[id] {
			rep.Edges = append(rep.Edges, ed)
			if !seenUp[ed.From] {
				seenUp[ed.From] = true
				if n, ok := g.nodes[ed.From]; ok {
					rep.Upstream = append(rep.Upstream, *n)
				}
				walkUp(ed.From, d+1)
			}
		}
	}
	walkUp(rootID, 0)

	seenDown := map[string]bool{rootID: true}
	var walkDown func(id string, d int)
	walkDown = func(id string, d int) {
		if d >= maxDepth {
			return
		}
		for _, ed := range g.outEdges[id] {
			rep.Edges = append(rep.Edges, ed)
			if !seenDown[ed.To] {
				seenDown[ed.To] = true
				if n, ok := g.nodes[ed.To]; ok {
					rep.Downstream = append(rep.Downstream, *n)
					rep.Summary = append(rep.Summary, fmt.Sprintf("%s -> [%s] %s", id, ed.Kind, n.Label))
				}
				walkDown(ed.To, d+1)
			}
		}
	}
	walkDown(rootID, 0)

	return rep
}

func (g *Graph) upsertNodeLocked(id string, kind NodeKind, label string, meta map[string]string, ts time.Time) {
	if existing, ok := g.nodes[id]; ok {
		existing.LastSeenAt = ts
		if label != "" {
			existing.Label = label
		}
		for k, v := range meta {
			if v != "" {
				if existing.Metadata == nil {
					existing.Metadata = make(map[string]string)
				}
				existing.Metadata[k] = v
			}
		}
		g.lru.MoveToFront(existing.elem)
		return
	}

	for len(g.nodes) >= g.maxNodes {
		back := g.lru.Back()
		if back == nil {
			break
		}
		victim := back.Value.(string)
		g.lru.Remove(back)
		g.evictNodeEdgesLocked(victim)
		delete(g.nodes, victim)
		g.evictions++
	}

	m := make(map[string]string, len(meta))
	for k, v := range meta {
		if v != "" {
			m[k] = v
		}
	}
	n := &Node{
		ID:          id,
		Kind:        kind,
		Label:       label,
		Metadata:    m,
		FirstSeenAt: ts,
		LastSeenAt:  ts,
	}
	n.elem = g.lru.PushFront(id)
	g.nodes[id] = n
}

func (g *Graph) evictNodeEdgesLocked(id string) {
	for ek, ed := range g.outEdges[id] {
		delete(g.edgeSet, ek)
		if m := g.inEdges[ed.To]; m != nil {
			delete(m, ek)
			if len(m) == 0 {
				delete(g.inEdges, ed.To)
			}
		}
	}
	for ek, ed := range g.inEdges[id] {
		delete(g.edgeSet, ek)
		if m := g.outEdges[ed.From]; m != nil {
			delete(m, ek)
			if len(m) == 0 {
				delete(g.outEdges, ed.From)
			}
		}
	}
	delete(g.outEdges, id)
	delete(g.inEdges, id)
}

func (g *Graph) addEdgeLocked(from, to string, kind EdgeKind, ts time.Time) {
	ek := edgeKey{from: from, to: to, kind: kind}
	if _, exists := g.edgeSet[ek]; exists {
		return
	}
	ed := Edge{From: from, To: to, Kind: kind, Timestamp: ts}
	if len(g.edges) >= g.maxEdges {
		dropCount := g.maxEdges / 4
		if dropCount < 1 {
			dropCount = 1
		}
		dropped := g.edges[:dropCount]
		g.edges = append([]Edge(nil), g.edges[dropCount:]...)
		for _, old := range dropped {
			oldKey := edgeKey{old.From, old.To, old.Kind}
			delete(g.edgeSet, oldKey)
			if m := g.outEdges[old.From]; m != nil {
				delete(m, oldKey)
				if len(m) == 0 {
					delete(g.outEdges, old.From)
				}
			}
			if m := g.inEdges[old.To]; m != nil {
				delete(m, oldKey)
				if len(m) == 0 {
					delete(g.inEdges, old.To)
				}
			}
		}
	}
	g.edgeSet[ek] = struct{}{}
	g.edges = append(g.edges, ed)
	if g.outEdges[from] == nil {
		g.outEdges[from] = make(map[edgeKey]Edge)
	}
	g.outEdges[from][ek] = ed
	if g.inEdges[to] == nil {
		g.inEdges[to] = make(map[edgeKey]Edge)
	}
	g.inEdges[to][ek] = ed
}

func isExternalIP(ip net.IP) bool {
	if ip == nil {
		return false
	}
	if ip.IsLoopback() || ip.IsPrivate() || ip.IsLinkLocalUnicast() || ip.IsUnspecified() {
		return false
	}
	return true
}
