package rules

import (
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/harry/kguard/internal/events"
)

func TestSequenceOrderingAndGroupIsolation(t *testing.T) {
	yamlSrc := `
rules:
  - id: tmp-exec-then-connect
    severity: critical
    mitre: T1059
    sequence:
      within: 10s
      group_by: pid
      steps:
        - as: step_a
          match:
            event: exec
            file_prefix: [/tmp/]
        - as: step_b
          match:
            event: connect
`
	p := filepath.Join(t.TempDir(), "seq.yaml")
	if err := os.WriteFile(p, []byte(yamlSrc), 0600); err != nil {
		t.Fatal(err)
	}
	s, err := Load(p)
	if err != nil {
		t.Fatal(err)
	}

	base := uint64(time.Date(2026, 6, 1, 12, 0, 0, 0, time.UTC).UnixNano())
	stepA := func(pid uint32, sec int) *events.Event {
		return &events.Event{Kind: events.KindExec, Pid: pid, Comm: "drop", Filename: "/tmp/drop", TsNs: base + uint64(time.Duration(sec)*time.Second)}
	}
	stepB := func(pid uint32, sec int) *events.Event {
		return &events.Event{Kind: events.KindConnect, Pid: pid, Comm: "drop", DstIP: net.ParseIP("185.1.1.1"), Dport: 4444, TsNs: base + uint64(time.Duration(sec)*time.Second)}
	}
	benign := func(pid uint32, sec int) *events.Event {
		return &events.Event{Kind: events.KindFile, Pid: pid, Comm: "drop", Filename: "/etc/hosts", TsNs: base + uint64(time.Duration(sec)*time.Second)}
	}

	// 1. Out-of-order: B then A -> must NOT fire.
	en := NewEngine(s)
	if h := en.Evaluate(stepB(10, 1)); len(h) != 0 {
		t.Fatalf("out-of-order B fired: %+v", h)
	}
	if h := en.Evaluate(stepA(10, 2)); len(h) != 0 {
		t.Fatalf("out-of-order A after B fired: %+v", h)
	}

	// 2. Cross-PID isolation: PID 20 does A, PID 21 does B -> must NOT fire.
	en = NewEngine(s)
	_ = en.Evaluate(stepA(20, 1))
	if h := en.Evaluate(stepB(21, 2)); len(h) != 0 {
		t.Fatalf("cross-PID sequence fired erroneously: %+v", h)
	}

	// 3. Duplicated A, interleaved benign, then B within 10s -> fires ONCE.
	en = NewEngine(s)
	_ = en.Evaluate(stepA(30, 1))
	_ = en.Evaluate(benign(30, 2))
	_ = en.Evaluate(stepA(30, 3))
	if h := en.Evaluate(stepB(30, 9)); len(h) != 1 {
		t.Fatalf("expected 1 hit on valid sequence, got %d", len(h))
	}
	// A->B->A: trailing A starts a fresh pending chain but does NOT fire without another B.
	if h := en.Evaluate(stepA(30, 10)); len(h) != 0 {
		t.Fatalf("trailing A in A->B->A fired prematurely: %+v", h)
	}
	// Extra B without a fresh A on separate pid must NOT re-fire.
	if h := en.Evaluate(stepB(31, 11)); len(h) != 0 {
		t.Fatalf("B on different pid fired: %+v", h)
	}

	// 4. Expired window: A at t=1s, B at t=12s (gap 11s > within 10s) -> must NOT fire.
	en = NewEngine(s)
	_ = en.Evaluate(stepA(40, 1))
	if h := en.Evaluate(stepB(40, 12)); len(h) != 0 {
		t.Fatalf("expired sequence fired at +11s gap (>10s): %+v", h)
	}

	// 5. Backward clock skew: A at t=20s, B with skewed t=15s -> must NOT advance A.
	en = NewEngine(s)
	_ = en.Evaluate(stepA(50, 20))
	if h := en.Evaluate(stepB(50, 15)); len(h) != 0 {
		t.Fatalf("backward-skewed B fired sequence started in future: %+v", h)
	}
}

func TestThresholdClockSkew(t *testing.T) {
	yamlSrc := `
rules:
  - id: burst-exec
    severity: medium
    mitre: T1059
    threshold:
      count: 3
      window: 10s
      group_by: pid
      match:
        event: exec
`
	p := filepath.Join(t.TempDir(), "thresh.yaml")
	if err := os.WriteFile(p, []byte(yamlSrc), 0600); err != nil {
		t.Fatal(err)
	}
	s, err := Load(p)
	if err != nil {
		t.Fatal(err)
	}
	en := NewEngine(s)
	base := uint64(time.Date(2026, 6, 1, 12, 0, 0, 0, time.UTC).UnixNano())
	evAt := func(sec int) *events.Event {
		return &events.Event{Kind: events.KindExec, Pid: 77, Comm: "sh", Filename: "/bin/sh", TsNs: base + uint64(time.Duration(sec)*time.Second)}
	}

	// Trigger once around t=100s (cooldown -> 110s).
	_ = en.Evaluate(evAt(98))
	_ = en.Evaluate(evAt(99))
	if h := en.Evaluate(evAt(100)); len(h) != 1 {
		t.Fatalf("expected initial trigger at t=100s, got %d", len(h))
	}

	// Backward clock jump to t=50s (much earlier than cooldown 110s).
	// Subsequent genuine burst with duplicate & ±5s jitter MUST still fire once.
	_ = en.Evaluate(evAt(51))
	_ = en.Evaluate(evAt(51)) // duplicate timestamp
	if h := en.Evaluate(evAt(53)); len(h) != 1 {
		t.Fatalf("expected trigger after backward clock skew + duplicate timestamp, got %d", len(h))
	}
	// Within cooldown (t=58s, +5s), further event must NOT double-fire.
	if h := en.Evaluate(evAt(58)); len(h) != 0 {
		t.Fatalf("double-fired inside 10s cooldown at +5s: %+v", h)
	}
}

func TestReplayHarnessNegativeMismatch(t *testing.T) {
	repoRoot := filepath.Join("..", "..")
	cmd := exec.Command("go", "run", "./cmd/kguard", "rules", "test",
		"-rules", "rules/default.yaml",
		"--replay", "testdata/benign_replay.jsonl",
		"--expect", "testdata/attack_expect.yaml",
	)
	cmd.Dir = repoRoot
	out, err := cmd.CombinedOutput()
	if err == nil {
		t.Fatalf("expected benign replay against attack expectations to FAIL, but exited 0:\n%s", out)
	}
	if !strings.Contains(string(out), "FAIL:") {
		t.Fatalf("expected clear FAIL mismatch output, got:\n%s", out)
	}
}
