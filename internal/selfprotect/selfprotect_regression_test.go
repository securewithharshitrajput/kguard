package selfprotect

import (
	"testing"

	"github.com/harry/kguard/internal/events"
)

// Bug 8 regression: Legitimate BPF introspection/operations by Cilium or Tetragon
// targeting FOREIGN program/map IDs must NOT trigger selfprotect false positives.
func TestForeignBPFIntrospectionNoFalsePositive(t *testing.T) {
	g := New([]uint32{101, 102}, []uint32{201, 202}, "/sys/fs/bpf/kguard")

	benignOps := []struct {
		name string
		ev   *events.Event
	}{
		{
			name: "cilium_prog_get_fd_by_id_foreign",
			ev:   &events.Event{Kind: events.KindBPF, Op: "BPF_PROG_GET_FD_BY_ID", Pid: 9001, Comm: "cilium-agent", AuxID: 9999},
		},
		{
			name: "tetragon_map_freeze_foreign",
			ev:   &events.Event{Kind: events.KindBPF, Op: "BPF_MAP_FREEZE", Pid: 9002, Comm: "tetragon", AuxID: 8888},
		},
		{
			name: "cilium_map_update_foreign",
			ev:   &events.Event{Kind: events.KindBPF, Op: "BPF_MAP_UPDATE_ELEM", Pid: 9003, Comm: "cilium-agent", AuxID: 8888},
		},
		{
			name: "cilium_obj_pin_own_bpffs_dir",
			ev:   &events.Event{Kind: events.KindBPF, Op: "BPF_OBJ_PIN", Pid: 9004, Comm: "cilium-agent", Filename: "/sys/fs/bpf/tc/globals/cilium_lxc"},
		},
		{
			name: "systemd_cgroup_device_prog_load",
			ev:   &events.Event{Kind: events.KindBPF, Op: "BPF_PROG_LOAD", Pid: 1, Comm: "systemd", Filename: "sd_devices", AuxID: 15},
		},
		{
			name: "runc_container_cgroup_prog_load",
			ev:   &events.Event{Kind: events.KindBPF, Op: "BPF_PROG_LOAD", Pid: 5717, Comm: "runc", AuxID: 1},
		},
	}

	for _, tc := range benignOps {
		t.Run(tc.name, func(t *testing.T) {
			reason, hit := g.Inspect(tc.ev)
			if hit {
				t.Fatalf("false positive on legitimate foreign BPF op %s: %s", tc.name, reason)
			}
		})
	}
}
