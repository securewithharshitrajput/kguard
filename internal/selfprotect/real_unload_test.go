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

// Category D1/D2/D4: Adversarial self-protection tests using mock bpf() / file
// telemetry injection (live kernel bpftool prog unload requires CAP_BPF/root).
func TestAdversarialSelfProtectUnloadMapAndForeignPath(t *testing.T) {
	g := New([]uint32{701, 702}, []uint32{801, 802}, "/sys/fs/bpf/kguard")

	// D1: Attempt to unload/detach kguard's loaded BPF program from a foreign PID.
	reason, hit := g.Inspect(&events.Event{
		Kind:  events.KindBPF,
		Op:    "BPF_PROG_DETACH",
		Pid:   41414,
		Comm:  "bpftool",
		AuxID: 701,
	})
	if !hit || !strings.Contains(reason, "41414") || TamperRule.Severity != rules.SevCritical {
		t.Fatalf("D1 prog detach detection failed: hit=%v reason=%q", hit, reason)
	}

	// D2: Attempt to tamper with kguard's config/allowlist map from userspace.
	reason, hit = g.Inspect(&events.Event{
		Kind:  events.KindBPF,
		Op:    "BPF_MAP_UPDATE_ELEM",
		Pid:   41415,
		Comm:  "map_tamper",
		AuxID: 801,
	})
	if !hit || !strings.Contains(reason, "801") {
		t.Fatalf("D2 map tamper detection failed: hit=%v reason=%q", hit, reason)
	}

	// D4: Foreign PID accessing /sys/fs/bpf and /proc/<self>/maps.
	for _, path := range []string{
		"/sys/fs/bpf/kguard/config_map",
		fmt.Sprintf("/proc/%d/maps", os.Getpid()),
	} {
		reason, hit = g.Inspect(&events.Event{
			Kind:     events.KindFile,
			Pid:      51515,
			Comm:     "cat",
			Filename: path,
		})
		if !hit || !strings.Contains(reason, "51515") {
			t.Fatalf("D4 foreign access detection failed for %s: hit=%v reason=%q", path, hit, reason)
		}
	}
}

// Category D3: Generate 20 alerts with --audit-chain, flip 1 byte at record 14,
// verify `kguard audit verify` fails at line 14 with hash mismatch, and passes untampered.
func TestAuditChain20AlertsSingleByteFlip(t *testing.T) {
	logPath := filepath.Join(t.TempDir(), "audit20.jsonl")
	f, err := os.Create(logPath)
	if err != nil {
		t.Fatal(err)
	}
	sink := output.NewSink()
	sink.JSONLog = f
	sink.AuditChain = true

	for i := 0; i < 20; i++ {
		sink.Alert(&events.Event{
			Kind:     events.KindExec,
			Pid:      uint32(2000 + i),
			Comm:     fmt.Sprintf("proc_%02d", i),
			Filename: fmt.Sprintf("/tmp/payload_%02d", i),
		}, []rules.Rule{{
			ID:       "exec-from-tmp",
			Severity: rules.SevHigh,
			Mitre:    "T1059",
		}})
	}
	f.Close()

	repoRoot := filepath.Join("..", "..")
	okCmd := exec.Command("go", "run", "./cmd/kguard", "audit", "verify", "--log", logPath)
	okCmd.Dir = repoRoot
	if out, err := okCmd.CombinedOutput(); err != nil {
		t.Fatalf("expected untampered 20-alert chain to pass: %v\n%s", err, out)
	}

	// Flip 1 byte in record 14 (0-indexed 13).
	raw, err := os.ReadFile(logPath)
	if err != nil {
		t.Fatal(err)
	}
	lines := strings.Split(strings.TrimSpace(string(raw)), "\n")
	if len(lines) != 20 {
		t.Fatalf("expected 20 lines, got %d", len(lines))
	}
	lines[13] = strings.Replace(lines[13], "payload_13", "payloax_13", 1)
	if err := os.WriteFile(logPath, []byte(strings.Join(lines, "\n")+"\n"), 0600); err != nil {
		t.Fatal(err)
	}

	failCmd := exec.Command("go", "run", "./cmd/kguard", "audit", "verify", "--log", logPath)
	failCmd.Dir = repoRoot
	out, err := failCmd.CombinedOutput()
	if err == nil {
		t.Fatalf("expected audit verify to FAIL on 1-byte flip at line 14, exited 0:\n%s", out)
	}
	if !strings.Contains(string(out), "line 14") || !strings.Contains(string(out), "hash mismatch") {
		t.Fatalf("expected failure at line 14 with hash mismatch, got:\n%s", out)
	}
}
