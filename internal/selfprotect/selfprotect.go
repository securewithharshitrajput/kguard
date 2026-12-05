// Package selfprotect monitors the eBPF subsystem itself for tampering:
// unloading/detaching kguard's probes, modifying kguard's maps, or loading
// unauthorized eBPF programs.
package selfprotect

import (
	"fmt"
	"os"
	"strings"
	"sync"

	"github.com/harry/kguard/internal/events"
	"github.com/harry/kguard/internal/rules"
)

// Guard tracks kguard's own eBPF program/map IDs and pin directory.
type Guard struct {
	mu      sync.RWMutex
	selfPID uint32
	progIDs map[uint32]bool
	mapIDs  map[uint32]bool
	pinDir  string
}

// New creates a Guard monitoring kguard's own eBPF objects.
func New(progIDs, mapIDs []uint32, pinDir string) *Guard {
	g := &Guard{
		selfPID: uint32(os.Getpid()),
		progIDs: make(map[uint32]bool, len(progIDs)),
		mapIDs:  make(map[uint32]bool, len(mapIDs)),
		pinDir:  pinDir,
	}
	for _, id := range progIDs {
		g.progIDs[id] = true
	}
	for _, id := range mapIDs {
		g.mapIDs[id] = true
	}
	return g
}

// TamperRule is the synthetic CRITICAL rule emitted on self-protection hits.
var TamperRule = rules.Rule{
	ID:          "selfprotect-bpf-tamper",
	Description: "Potential tampering against kguard eBPF probes, maps, or pin directory.",
	Severity:    rules.SevCritical,
	Mitre:       "T1562.001",
	Compliance:  []string{"CIS-5.7.3", "NSA-CISA-SensorIntegrity"},
}

// Inspect checks whether an event represents tampering with kguard or suspicious
// eBPF activity, returning a Reason string if tampered.
func (g *Guard) Inspect(e *events.Event) (string, bool) {
	if g == nil || e == nil || e.Pid == g.selfPID {
		return "", false
	}

	switch e.Kind {
	case events.KindFile:
		if g.pinDir != "" && strings.HasPrefix(e.Filename, g.pinDir) {
			return fmt.Sprintf("process %q (pid=%d) accessed kguard BPF pin path %s", e.Comm, e.Pid, e.Filename), true
		}
		if strings.HasPrefix(e.Filename, fmt.Sprintf("/proc/%d/maps", g.selfPID)) ||
			strings.HasPrefix(e.Filename, fmt.Sprintf("/proc/%d/mem", g.selfPID)) {
			return fmt.Sprintf("process %q (pid=%d) accessed kguard process memory/maps (%s)", e.Comm, e.Pid, e.Filename), true
		}
		return "", false

	case events.KindBPF:
		g.mu.RLock()
		isOwnProg := g.progIDs[e.AuxID]
		isOwnMap := g.mapIDs[e.AuxID]
		g.mu.RUnlock()

		switch e.Op {
		case "BPF_PROG_DETACH", "BPF_LINK_DETACH":
			if isOwnProg {
				return fmt.Sprintf("process %q (pid=%d) attempted to detach kguard BPF program id=%d", e.Comm, e.Pid, e.AuxID), true
			}
			return fmt.Sprintf("process %q (pid=%d) invoked %s (target=%d)", e.Comm, e.Pid, e.Op, e.AuxID), true

		case "BPF_MAP_UPDATE_ELEM", "BPF_MAP_DELETE_ELEM", "BPF_MAP_FREEZE", "BPF_MAP_GET_FD_BY_ID":
			if isOwnMap {
				return fmt.Sprintf("process %q (pid=%d) attempted %s on kguard BPF map id=%d", e.Comm, e.Pid, e.Op, e.AuxID), true
			}

		case "BPF_PROG_GET_FD_BY_ID":
			if isOwnProg {
				return fmt.Sprintf("process %q (pid=%d) opened kguard BPF program id=%d via %s", e.Comm, e.Pid, e.AuxID, e.Op), true
			}

		case "BPF_OBJ_PIN", "BPF_OBJ_GET":
			if g.pinDir != "" && strings.HasPrefix(e.Filename, g.pinDir) {
				return fmt.Sprintf("process %q (pid=%d) performed %s on kguard pin path %s", e.Comm, e.Pid, e.Op, e.Filename), true
			}
			if g.pinDir == "" && strings.HasPrefix(e.Filename, "/sys/fs/bpf/kguard") {
				return fmt.Sprintf("process %q (pid=%d) performed %s on kguard bpffs path (%s)", e.Comm, e.Pid, e.Op, e.Filename), true
			}

		case "BPF_PROG_LOAD":
			if isKnownBenignBPFLoader(e) {
				return "", false
			}
			return fmt.Sprintf("process %q (pid=%d) loaded an eBPF program (%s, prog_type=%d)", e.Comm, e.Pid, e.Filename, e.AuxID), true
		}
	}
	return "", false
}

// isKnownBenignBPFLoader excludes standard OS/container/CNI daemons that
// legitimately load cgroup device or networking eBPF programs during normal
// service restarts and container launches.
func isKnownBenignBPFLoader(e *events.Event) bool {
	const progTypeCgroupDevice = 15
	switch e.Comm {
	case "systemd":
		return e.Pid == 1 || e.AuxID == progTypeCgroupDevice || strings.HasPrefix(e.Filename, "sd_")
	case "runc", "crun", "containerd", "containerd-shim", "dockerd", "cilium-agent", "tetragon":
		return true
	}
	return false
}

// VerifyPinnedIntegrity checks that expected pinned map files still exist if pinDir is configured.
func (g *Guard) VerifyPinnedIntegrity() error {
	if g == nil || g.pinDir == "" {
		return nil
	}
	expected := []string{"events", "config_map", "file_prefix_map", "stats_map"}
	for _, name := range expected {
		if _, err := os.Stat(g.pinDir + "/" + name); err != nil {
			return fmt.Errorf("pinned kguard map %s/%s missing or inaccessible: %w", g.pinDir, name, err)
		}
	}
	return nil
}
