package proctree

import "testing"

func TestBoundedLRUEviction(t *testing.T) {
	tr := NewWithLimit(3)
	tr.Add(1, 0, "systemd")
	tr.Add(2, 1, "nginx")
	tr.Add(3, 2, "bash")
	if tr.Len() != 3 {
		t.Fatalf("len = %d, want 3", tr.Len())
	}

	// Touching pid 1 promotes it; pid 2 becomes oldest and should be evicted next.
	tr.Add(1, 0, "systemd")
	tr.Add(4, 3, "curl")

	if tr.Len() != 3 {
		t.Fatalf("len after eviction = %d, want 3", tr.Len())
	}
	if tr.Evictions() != 1 {
		t.Fatalf("evictions = %d, want 1", tr.Evictions())
	}
	if tr.ParentComm(2) != "" {
		t.Fatalf("expected pid 2 to be evicted, still found")
	}
	if tr.ParentComm(1) != "systemd" {
		t.Fatalf("expected pid 1 to remain")
	}
	anc := tr.Ancestry(4, 8)
	if len(anc) != 1 || anc[0] != "bash" {
		t.Fatalf("unexpected ancestry for pid 4: %v", anc)
	}
}
