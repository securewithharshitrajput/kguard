package selfprotect

import (
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"github.com/harry/kguard/internal/events"
	"github.com/harry/kguard/internal/output"
	"github.com/harry/kguard/internal/rules"
)

func TestSelfProtectTamperMatrix(t *testing.T) {
	ownProgs := []uint32{401, 402}
	ownMaps := []uint32{501, 502}
	g := New(ownProgs, ownMaps, "/sys/fs/bpf/kguard")

	cases := []struct {
		name string
		ev   *events.Event
	}{
		{
			name: "5a_bpf_prog_detach",
			ev:   &events.Event{Kind: events.KindBPF, Op: "BPF_PROG_DETACH", Pid: 3001, Comm: "evil", AuxID: 401},
		},
		{
			name: "5a_bpf_link_detach",
			ev:   &events.Event{Kind: events.KindBPF, Op: "BPF_LINK_DETACH", Pid: 3002, Comm: "evil", AuxID: 402},
		},
		{
			name: "5a_bpf_prog_get_fd_by_id",
			ev:   &events.Event{Kind: events.KindBPF, Op: "BPF_PROG_GET_FD_BY_ID", Pid: 3003, Comm: "bpftool", AuxID: 401},
		},
		{
			name: "5b_bpf_map_update_elem",
			ev:   &events.Event{Kind: events.KindBPF, Op: "BPF_MAP_UPDATE_ELEM", Pid: 3004, Comm: "tamper", AuxID: 501},
		},
		{
			name: "5b_bpf_map_freeze",
			ev:   &events.Event{Kind: events.KindBPF, Op: "BPF_MAP_FREEZE", Pid: 3005, Comm: "tamper", AuxID: 502},
		},
		{
			name: "5d_sys_fs_bpf_access",
			ev:   &events.Event{Kind: events.KindFile, Pid: 3006, Comm: "rm", Filename: "/sys/fs/bpf/kguard/events"},
		},
		{
			name: "5d_proc_self_maps_access",
			ev:   &events.Event{Kind: events.KindFile, Pid: 3007, Comm: "cat", Filename: fmt.Sprintf("/proc/%d/maps", os.Getpid())},
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			reason, hit := g.Inspect(tc.ev)
			if !hit || reason == "" {
				t.Fatalf("expected tamper alert for %s", tc.name)
			}
			if !strings.Contains(reason, fmt.Sprintf("pid=%d", tc.ev.Pid)) {
				t.Fatalf("expected accessing PID in alert reason: %q", reason)
			}
			if TamperRule.Severity != rules.SevCritical {
				t.Fatalf("TamperRule severity = %q, want critical", TamperRule.Severity)
			}
		})
	}
}

func TestAuditChainCLIVerifyAndSingleByteTamper(t *testing.T) {
	logPath := filepath.Join(t.TempDir(), "audit-chain.jsonl")
	f, err := os.Create(logPath)
	if err != nil {
		t.Fatal(err)
	}
	sink := output.NewSink()
	sink.JSONLog = f
	sink.AuditChain = true

	for i := 0; i < 5; i++ {
		sink.Alert(&events.Event{
			Kind:     events.KindExec,
			Pid:      uint32(100 + i),
			Comm:     "implant",
			Filename: "/tmp/implant",
		}, []rules.Rule{{
			ID:       "exec-from-tmp",
			Severity: rules.SevHigh,
			Mitre:    "T1059",
		}})
	}
	f.Close()

	// 1. Untampered chain passes via `kguard audit verify` CLI.
	repoRoot := filepath.Join("..", "..")
	cmdOK := exec.Command("go", "run", "./cmd/kguard", "audit", "verify", "--log", logPath)
	cmdOK.Dir = repoRoot
	if out, err := cmdOK.CombinedOutput(); err != nil {
		t.Fatalf("audit verify failed on untampered log: %v\n%s", err, out)
	}

	// 2. Flip 1 byte in record 3 and verify `kguard audit verify` fails pinpointing line 3.
	raw, err := os.ReadFile(logPath)
	if err != nil {
		t.Fatal(err)
	}
	lines := strings.Split(strings.TrimSpace(string(raw)), "\n")
	if len(lines) != 5 {
		t.Fatalf("expected 5 lines, got %d", len(lines))
	}
	lines[2] = strings.Replace(lines[2], "implant", "implanX", 1)
	if err := os.WriteFile(logPath, []byte(strings.Join(lines, "\n")+"\n"), 0600); err != nil {
		t.Fatal(err)
	}

	cmdFail := exec.Command("go", "run", "./cmd/kguard", "audit", "verify", "--log", logPath)
	cmdFail.Dir = repoRoot
	out, err := cmdFail.CombinedOutput()
	if err == nil {
		t.Fatalf("expected audit verify to FAIL after single-byte tamper, exited 0:\n%s", out)
	}
	if !strings.Contains(string(out), "line 3") {
		t.Fatalf("expected failure message to identify line 3, got:\n%s", out)
	}
}
