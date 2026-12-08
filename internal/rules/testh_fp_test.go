package rules

import (
	"fmt"
	"testing"
	"time"

	"github.com/harry/kguard/internal/events"
)

func TestTestHFalsePositives(t *testing.T) {
	defSet := loadDefaultSet(t)
	base := time.Date(2026, 12, 7, 12, 0, 0, 0, time.UTC)

	evalCases := []struct {
		name     string
		ev       *events.Event
		ruleID   string
		wantFire bool
	}{
		{
			name: "01_bwrap_mount_userns_no_fire",
			ev: &events.Event{
				Kind:        events.KindMount,
				Pid:         1001,
				Uid:         1000,
				Comm:        "bwrap",
				InContainer: true,
				UserNS:      true,
				Filename:    "/newroot/usr",
				TsNs:        uint64(base.UnixNano()),
			},
			ruleID:   "mount-host-escape",
			wantFire: false,
		},
		{
			name: "02_pasta_mount_userns_no_fire",
			ev: &events.Event{
				Kind:        events.KindMount,
				Pid:         1002,
				Uid:         1000,
				Comm:        "pasta.avx2",
				InContainer: true,
				UserNS:      true,
				Filename:    "/",
				TsNs:        uint64(base.UnixNano()),
			},
			ruleID:   "mount-host-escape",
			wantFire: false,
		},
		{
			name: "03_pasta_namespace_userns_no_fire",
			ev: &events.Event{
				Kind:        events.KindNamespace,
				SubKind:     2,
				Op:          "unshare",
				Flags:       0x00020000, // CLONE_NEWNS
				Pid:         1003,
				Comm:        "pasta.avx2",
				InContainer: true,
				UserNS:      true,
				TsNs:        uint64(base.UnixNano()),
			},
			ruleID:   "namespace-escape-attempt",
			wantFire: false,
		},
		{
			name: "04_pasta_setuid_userns_no_fire",
			ev: &events.Event{
				Kind:      events.KindPriv,
				SubKind:   1,
				Op:        "setuid",
				Pid:       1004,
				Uid:       1000,
				TargetUid: 0,
				Comm:      "pasta.avx2",
				UserNS:    true,
				TsNs:      uint64(base.UnixNano()),
			},
			ruleID:   "priv-escalation-setuid-root",
			wantFire: false,
		},
		{
			name: "05_podman_mount_userns_no_fire",
			ev: &events.Event{
				Kind:        events.KindMount,
				Pid:         1005,
				Uid:         1000,
				Comm:        "podman",
				ContainerID: "06b16b928e3c",
				InContainer: true,
				UserNS:      true,
				Filename:    "/home/harry/.local/share/containers/storage/overlay",
				TsNs:        uint64(base.UnixNano()),
			},
			ruleID:   "mount-host-escape",
			wantFire: false,
		},
		{
			name: "06_short_lived_rootful_container_mount_fires",
			ev: &events.Event{
				Kind:        events.KindMount,
				Pid:         1006,
				Uid:         0,
				Comm:        "sh",
				InContainer: true,
				UserNS:      false,
				ContainerID: "",
				Filename:    "/mnt/host",
				TsNs:        uint64(base.UnixNano()),
			},
			ruleID:   "mount-host-escape",
			wantFire: true,
		},
		{
			name: "07_rootful_container_id_mount_fires",
			ev: &events.Event{
				Kind:        events.KindMount,
				Pid:         1007,
				Uid:         0,
				Comm:        "sh",
				InContainer: true,
				UserNS:      false,
				ContainerID: "abc123def456",
				Filename:    "/mnt/host",
				TsNs:        uint64(base.UnixNano()),
			},
			ruleID:   "mount-host-escape",
			wantFire: true,
		},
		{
			name: "08_exploit_setuid_init_userns_fires",
			ev: &events.Event{
				Kind:      events.KindPriv,
				SubKind:   1,
				Op:        "setuid",
				Pid:       1008,
				Uid:       1000,
				TargetUid: 0,
				Comm:      "exploit",
				UserNS:    false,
				TsNs:      uint64(base.UnixNano()),
			},
			ruleID:   "priv-escalation-setuid-root",
			wantFire: true,
		},
		{
			name: "09_podman_cleanup_runroot_no_fire",
			ev: &events.Event{
				Kind:        events.KindExec,
				Pid:         1009,
				Comm:        "podman",
				ContainerID: "",
				Args: []string{
					"podman", "--root", "/home/harry/.local/share/containers/storage",
					"--runroot", "/run/user/1000/containers", "--log-level", "warning",
					"container", "cleanup", "06b16b928e3c",
				},
				TsNs: uint64(base.UnixNano()),
			},
			ruleID:   "deploy-container-from-workload",
			wantFire: false,
		},
		{
			name: "10_kubectl_exec_in_container_fires",
			ev: &events.Event{
				Kind:        events.KindExec,
				Pid:         1010,
				Comm:        "kubectl",
				ContainerID: "abc123def456",
				InContainer: true,
				Args:        []string{"kubectl", "exec", "-it", "pod", "--", "sh"},
				TsNs:        uint64(base.UnixNano()),
			},
			ruleID:   "deploy-container-from-workload",
			wantFire: true,
		},
		{
			name: "11_podman_runroot_ps_no_fire",
			ev: &events.Event{
				Kind:        events.KindExec,
				Pid:         1011,
				Comm:        "podman",
				ContainerID: "abc123def456",
				InContainer: true,
				Args:        []string{"podman", "--runroot", "/x", "ps"},
				TsNs:        uint64(base.UnixNano()),
			},
			ruleID:   "deploy-container-from-workload",
			wantFire: false,
		},
	}

	for _, tc := range evalCases {
		t.Run(tc.name, func(t *testing.T) {
			en := NewEngine(defSet)
			got := hasRuleID(en.Evaluate(tc.ev), tc.ruleID)
			if got != tc.wantFire {
				t.Fatalf("%s: rule %q fired=%v, want %v", tc.name, tc.ruleID, got, tc.wantFire)
			}
		})
	}

	fsconfigCall := func(pid uint32, comm string, i int) *events.Event {
		var r testRawEvent
		r.Kind = uint8(events.KindFsconfig)
		r.Pid = pid
		r.Flags = 1 // FSCONFIG_SET_STRING
		r.TargetPid = uint32(len("source"))
		r.TargetUid = 255
		r.TsNs = uint64(base.Add(time.Duration(i) * 10 * time.Millisecond).UnixNano())
		copy(r.Comm[:], comm)
		copy(r.Filename[:], "source")
		return decodeRaw(t, r)
	}

	t.Run("12_crun_16_fsconfig_no_fire", func(t *testing.T) {
		en := NewEngine(defSet)
		for i := 0; i < 16; i++ {
			if hasRuleID(en.Evaluate(fsconfigCall(1012, "crun", i)), "container-escape-fsconfig") {
				t.Fatalf("crun fired at call %d", i+1)
			}
		}
	})

	t.Run("13_exploit_41_fsconfig_fires", func(t *testing.T) {
		en := NewEngine(defSet)
		for i := 0; i < 40; i++ {
			if hasRuleID(en.Evaluate(fsconfigCall(1013, "exploit", i)), "container-escape-fsconfig") {
				t.Fatalf("exploit fired early at call %d", i+1)
			}
		}
		if !hasRuleID(en.Evaluate(fsconfigCall(1013, "exploit", 40)), "container-escape-fsconfig") {
			t.Fatal("expected container-escape-fsconfig to fire on 41st call")
		}
	})

	t.Run("14_isContainerized_userns_true_is_false", func(t *testing.T) {
		ev := &events.Event{
			Kind:        events.KindExec,
			Pid:         1014,
			Comm:        "bash",
			Filename:    "/usr/bin/bash",
			InContainer: true,
			UserNS:      true,
			ContainerID: "",
			Exe:         "/usr/bin/bash",
		}
		if isContainerized(ev) {
			t.Fatalf("expected isContainerized=false when UserNS=true and ContainerID empty")
		}
	})

	t.Run("15_isContainerized_userns_false_is_true", func(t *testing.T) {
		ev := &events.Event{
			Kind:        events.KindExec,
			Pid:         1015,
			Comm:        "bash",
			Filename:    "/usr/bin/bash",
			InContainer: true,
			UserNS:      false,
			ContainerID: "",
			Exe:         "/usr/bin/bash",
		}
		if !isContainerized(ev) {
			t.Fatalf("expected isContainerized=true when InContainer=true and UserNS=false")
		}
	})

	t.Run("16_dnf5_userns_spoofed_exe_fires", func(t *testing.T) {
		en := NewEngine(defSet)
		counts := make(map[string]int)
		for i := 0; i < 101; i++ {
			ev := &events.Event{
				Kind:        events.KindUnlink,
				SubKind:     2,
				Op:          "unlink",
				Pid:         1016,
				Uid:         1000,
				Comm:        "dnf5",
				Exe:         "/usr/bin/dnf5",
				UserNS:      true,
				InContainer: false,
				ContainerID: "",
				Filename:    fmt.Sprintf("/home/u/f%d", i),
				TsNs:        uint64(base.Add(time.Duration(i) * time.Millisecond).UnixNano()),
			}
			for _, h := range en.Evaluate(ev) {
				counts[h.ID]++
			}
		}
		if counts["mass-file-deletion"] != 1 {
			t.Fatalf("16: expected 1 mass-file-deletion hit for spoofed userns /usr/bin/dnf5, got %d (all=%v)", counts["mass-file-deletion"], counts)
		}
	})

	t.Run("17_dnf5_real_host_exe_no_fire", func(t *testing.T) {
		en := NewEngine(defSet)
		counts := make(map[string]int)
		for i := 0; i < 101; i++ {
			ev := &events.Event{
				Kind:        events.KindUnlink,
				SubKind:     2,
				Op:          "unlink",
				Pid:         1017,
				Uid:         0,
				Comm:        "dnf5",
				Exe:         "/usr/bin/dnf5",
				ExeVerified: true,
				UserNS:      false,
				InContainer: false,
				ContainerID: "",
				Filename:    fmt.Sprintf("/home/u/f%d", i),
				TsNs:        uint64(base.Add(time.Duration(i) * time.Millisecond).UnixNano()),
			}
			for _, h := range en.Evaluate(ev) {
				counts[h.ID]++
			}
		}
		if counts["mass-file-deletion"] != 0 {
			t.Fatalf("17: expected 0 mass-file-deletion hits for real host /usr/bin/dnf5, got %d (all=%v)", counts["mass-file-deletion"], counts)
		}
	})

	t.Run("18_spoofed_go_tmp_fires", func(t *testing.T) {
		en := NewEngine(defSet)
		counts := make(map[string]int)
		for i := 0; i < 101; i++ {
			ev := &events.Event{
				Kind:        events.KindUnlink,
				SubKind:     2,
				Op:          "unlink",
				Pid:         1018,
				Uid:         1000,
				Comm:        "go",
				Exe:         "/tmp/x/go",
				UserNS:      false,
				InContainer: false,
				ContainerID: "",
				Filename:    fmt.Sprintf("/home/u/f%d", i),
				TsNs:        uint64(base.Add(time.Duration(i) * time.Millisecond).UnixNano()),
			}
			for _, h := range en.Evaluate(ev) {
				counts[h.ID]++
			}
		}
		if counts["mass-file-deletion"] != 1 {
			t.Fatalf("18: expected 1 mass-file-deletion hit for spoofed /tmp/x/go, got %d (all=%v)", counts["mass-file-deletion"], counts)
		}
	})

	t.Run("19_real_go_exe_no_fire", func(t *testing.T) {
		en := NewEngine(defSet)
		counts := make(map[string]int)
		for i := 0; i < 101; i++ {
			ev := &events.Event{
				Kind:        events.KindUnlink,
				SubKind:     2,
				Op:          "unlink",
				Pid:         1019,
				Uid:         1000,
				Comm:        "go",
				Exe:         "/usr/lib/golang/bin/go",
				ExeVerified: true,
				UserNS:      false,
				InContainer: false,
				ContainerID: "",
				Filename:    fmt.Sprintf("/home/u/f%d", i),
				TsNs:        uint64(base.Add(time.Duration(i) * time.Millisecond).UnixNano()),
			}
			for _, h := range en.Evaluate(ev) {
				counts[h.ID]++
			}
		}
		if counts["mass-file-deletion"] != 0 {
			t.Fatalf("19: expected 0 mass-file-deletion hits for real host /usr/lib/golang/bin/go, got %d (all=%v)", counts["mass-file-deletion"], counts)
		}
	})

	t.Run("20_rootless_podman_verified_userns_no_fire", func(t *testing.T) {
		en := NewEngine(defSet)
		counts := make(map[string]int)
		for i := 0; i < 101; i++ {
			ev := &events.Event{
				Kind:        events.KindUnlink,
				SubKind:     2,
				Op:          "unlink",
				Pid:         1020,
				Uid:         1000,
				Comm:        "podman",
				Exe:         "/usr/bin/podman",
				ExeVerified: true,
				UserNS:      true,
				InContainer: false,
				ContainerID: "",
				Filename:    fmt.Sprintf("/home/u/f%d", i),
				TsNs:        uint64(base.Add(time.Duration(i) * time.Millisecond).UnixNano()),
			}
			for _, h := range en.Evaluate(ev) {
				counts[h.ID]++
			}
		}
		if counts["mass-file-deletion"] != 0 {
			t.Fatalf("20: expected 0 mass-file-deletion hits for verified rootless podman, got %d (all=%v)", counts["mass-file-deletion"], counts)
		}
	})

	t.Run("21_dnf5_path_unverified_fires", func(t *testing.T) {
		en := NewEngine(defSet)
		counts := make(map[string]int)
		for i := 0; i < 101; i++ {
			ev := &events.Event{
				Kind:        events.KindUnlink,
				SubKind:     2,
				Op:          "unlink",
				Pid:         1021,
				Uid:         0,
				Comm:        "dnf5",
				Exe:         "/usr/bin/dnf5",
				ExeVerified: false,
				UserNS:      false,
				InContainer: false,
				ContainerID: "",
				Filename:    fmt.Sprintf("/home/u/f%d", i),
				TsNs:        uint64(base.Add(time.Duration(i) * time.Millisecond).UnixNano()),
			}
			for _, h := range en.Evaluate(ev) {
				counts[h.ID]++
			}
		}
		if counts["mass-file-deletion"] != 1 {
			t.Fatalf("21: expected 1 mass-file-deletion hit for unverified /usr/bin/dnf5, got %d (all=%v)", counts["mass-file-deletion"], counts)
		}
	})

	t.Run("22_dnf5_verified_in_container_fires", func(t *testing.T) {
		en := NewEngine(defSet)
		counts := make(map[string]int)
		for i := 0; i < 101; i++ {
			ev := &events.Event{
				Kind:        events.KindUnlink,
				SubKind:     2,
				Op:          "unlink",
				Pid:         1022,
				Uid:         0,
				Comm:        "dnf5",
				Exe:         "/usr/bin/dnf5",
				ExeVerified: true,
				UserNS:      false,
				InContainer: true,
				ContainerID: "abc123",
				Filename:    fmt.Sprintf("/home/u/f%d", i),
				TsNs:        uint64(base.Add(time.Duration(i) * time.Millisecond).UnixNano()),
			}
			for _, h := range en.Evaluate(ev) {
				counts[h.ID]++
			}
		}
		if counts["mass-file-deletion"] != 1 {
			t.Fatalf("22: expected 1 mass-file-deletion hit for verified /usr/bin/dnf5 in container, got %d (all=%v)", counts["mass-file-deletion"], counts)
		}
	})
}
