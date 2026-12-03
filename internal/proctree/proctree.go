// Package proctree keeps a bounded, concurrency-safe in-memory view of the
// process hierarchy with LRU eviction so memory usage stays capped under
// fork-bombs or high-churn workloads.
package proctree

import (
	"container/list"
	"sync"
)

const DefaultMaxEntries = 50000

type node struct {
	pid  uint32
	ppid uint32
	comm string
	elem *list.Element
}

// Tree is a concurrency-safe, LRU-bounded process table.
type Tree struct {
	mu         sync.RWMutex
	maxEntries int
	nodes      map[uint32]*node
	lru        *list.List // front = most recent, back = oldest
	evictions  uint64
}

// New creates a Tree bounded to DefaultMaxEntries.
func New() *Tree {
	return NewWithLimit(DefaultMaxEntries)
}

// NewWithLimit creates a Tree bounded to maxEntries (<= 0 disables cap).
func NewWithLimit(maxEntries int) *Tree {
	return &Tree{
		maxEntries: maxEntries,
		nodes:      make(map[uint32]*node),
		lru:        list.New(),
	}
}

// Add records (or updates) a process and evicts the oldest entry if over cap.
func (t *Tree) Add(pid, ppid uint32, comm string) {
	t.mu.Lock()
	defer t.mu.Unlock()

	if existing, ok := t.nodes[pid]; ok {
		existing.ppid = ppid
		existing.comm = comm
		t.lru.MoveToFront(existing.elem)
		return
	}

	elem := t.lru.PushFront(pid)
	t.nodes[pid] = &node{pid: pid, ppid: ppid, comm: comm, elem: elem}

	if t.maxEntries > 0 {
		for len(t.nodes) > t.maxEntries {
			back := t.lru.Back()
			if back == nil {
				break
			}
			victimPID := back.Value.(uint32)
			t.lru.Remove(back)
			delete(t.nodes, victimPID)
			t.evictions++
		}
	}
}

// Remove drops a process once it has exited.
func (t *Tree) Remove(pid uint32) {
	t.mu.Lock()
	defer t.mu.Unlock()
	if n, ok := t.nodes[pid]; ok {
		t.lru.Remove(n.elem)
		delete(t.nodes, pid)
	}
}

// ParentComm returns the recorded command name of pid's parent, if known.
func (t *Tree) ParentComm(ppid uint32) string {
	t.mu.RLock()
	defer t.mu.RUnlock()
	if n, ok := t.nodes[ppid]; ok {
		return n.comm
	}
	return ""
}

// Ancestry walks up the tree from pid and returns comm names from the nearest
// ancestor outward, stopping at the root, a cycle, or maxDepth.
func (t *Tree) Ancestry(pid uint32, maxDepth int) []string {
	t.mu.RLock()
	defer t.mu.RUnlock()

	var out []string
	seen := make(map[uint32]bool)
	cur := pid
	for i := 0; i < maxDepth; i++ {
		n, ok := t.nodes[cur]
		if !ok || seen[cur] {
			break
		}
		seen[cur] = true
		if n.ppid == 0 || n.ppid == cur {
			break
		}
		if p, ok := t.nodes[n.ppid]; ok {
			out = append(out, p.comm)
			cur = n.ppid
		} else {
			break
		}
	}
	return out
}

// Len reports how many processes are currently tracked.
func (t *Tree) Len() int {
	t.mu.RLock()
	defer t.mu.RUnlock()
	return len(t.nodes)
}

// Evictions reports how many entries were evicted due to capacity limits.
func (t *Tree) Evictions() uint64 {
	t.mu.RLock()
	defer t.mu.RUnlock()
	return t.evictions
}
