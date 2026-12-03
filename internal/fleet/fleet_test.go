package fleet

import (
	"testing"
)

func TestCRDTConvergence(t *testing.T) {
	a := NewState("node-a", "0.2.0")
	b := NewState("node-b", "0.2.0")

	a.RecordEvent()
	a.RecordEvent()
	a.RecordAlert("exec-from-tmp")

	b.RecordEvent()
	b.RecordDrops(2)
	b.RecordAlert("read-etc-shadow")

	// Merge in both directions; must be commutative and idempotent.
	a.Merge(b.Snapshot())
	a.Merge(b.Snapshot())
	b.Merge(a.Snapshot())

	snapA := a.Snapshot()
	snapB := b.Snapshot()
	if len(snapA) != 2 || len(snapB) != 2 {
		t.Fatalf("expected 2 nodes in fleet, got %d / %d", len(snapA), len(snapB))
	}
	for _, n := range snapA {
		if n.NodeID == "node-b" && (n.DropsTotal != 2 || n.AlertsByRule["read-etc-shadow"] != 1) {
			t.Fatalf("unexpected merged node-b on node-a: %+v", n)
		}
	}
}
