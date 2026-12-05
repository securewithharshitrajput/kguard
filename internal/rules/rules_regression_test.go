package rules

import (
	"net"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/harry/kguard/internal/events"
)

// Bug 2 regression: !!null rule error must name both the file path and line number.
func TestNullRuleErrorNamesFileAndLine(t *testing.T) {
	p := filepath.Join(t.TempDir(), "null_rule.yaml")
	src := "rules:\n  - id: valid-one\n    match:\n      event: exec\n      comm: [ls]\n  - null\n"
	if err := os.WriteFile(p, []byte(src), 0600); err != nil {
		t.Fatal(err)
	}
	_, err := LoadRaw(p)
	if err == nil {
		t.Fatalf("expected LoadRaw error on !!null rule")
	}
	if !strings.Contains(err.Error(), "null_rule.yaml") || !strings.Contains(err.Error(), "line 6") {
		t.Fatalf("expected file name and line 6 in error, got: %v", err)
	}
}

// Bug 3 & Bug 4 regression: shipped rules fit well inside 4 MiB cap and <=24h durations.
func TestShippedRulesHeadroomAndDurations(t *testing.T) {
	paths := []string{
		filepath.Join("..", "..", "rules", "default.yaml"),
		filepath.Join("..", "..", "rules", "compliance-cis.yaml"),
	}
	var totalBytes int64
	for _, p := range paths {
		info, err := os.Stat(p)
		if err != nil {
			t.Fatal(err)
		}
		totalBytes += info.Size()
	}
	if totalBytes > maxRuleYAMLBytes/100 {
		t.Fatalf("shipped rules (%d bytes) unexpectedly close to 4 MiB cap (%d)", totalBytes, maxRuleYAMLBytes)
	}
	s, err := Load(paths...)
	if err != nil {
		t.Fatalf("shipped rules failed Load: %v", err)
	}
	if s.Len() == 0 {
		t.Fatalf("expected non-empty shipped ruleset")
	}
}

// Bug 5 regression: adversarial far-future event followed by far-past / normal
// sequence must NOT allow an attacker to hide or suppress a real sequence.
func TestAdversarialFarFuturePastClockSkewCannotHideSequence(t *testing.T) {
	yamlSrc := `
rules:
  - id: seq-skew-test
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
	p := filepath.Join(t.TempDir(), "skew.yaml")
	if err := os.WriteFile(p, []byte(yamlSrc), 0600); err != nil {
		t.Fatal(err)
	}
	s, err := Load(p)
	if err != nil {
		t.Fatal(err)
	}
	en := NewEngine(s)
	now := time.Date(2026, 6, 1, 12, 0, 0, 0, time.UTC)

	// Attacker injects a far-future step A (+100h) on pid 888, then executes the real A -> B at `now`.
	_ = en.Evaluate(&events.Event{
		Kind:     events.KindExec,
		Pid:      888,
		Comm:     "decoy",
		Filename: "/tmp/decoy",
		TsNs:     uint64(now.Add(100 * time.Hour).UnixNano()),
	})

	// Real A at `now` (far-past relative to +100h) must reset stale future state and start fresh at step 0.
	if h := en.Evaluate(&events.Event{
		Kind:     events.KindExec,
		Pid:      888,
		Comm:     "real",
		Filename: "/tmp/real",
		TsNs:     uint64(now.UnixNano()),
	}); len(h) != 0 {
		t.Fatalf("unexpected hit on real step A: %+v", h)
	}

	// Real B at `now + 2s` MUST still fire!
	if h := en.Evaluate(&events.Event{
		Kind:  events.KindConnect,
		Pid:   888,
		Comm:  "real",
		DstIP: net.ParseIP("185.1.2.3"),
		Dport: 4444,
		TsNs:  uint64(now.Add(2 * time.Second).UnixNano()),
	}); len(h) != 1 || h[0].ID != "seq-skew-test" {
		t.Fatalf("attacker poisoned sequence with far-future event and hid real sequence! hits=%+v", h)
	}
}

// Regression: Atomic Red Team false-negative closures replay fixture.
func TestAtomicRedTeamReplayExpectations(t *testing.T) {
	set, err := Load(filepath.Join("..", "..", "rules", "default.yaml"))
	if err != nil {
		t.Fatalf("load default.yaml: %v", err)
	}
	rep, err := ReplayFile(set, filepath.Join("..", "..", "testdata", "atomic_replay.jsonl"))
	if err != nil {
		t.Fatalf("atomic replay failed: %v", err)
	}
	exp, err := LoadExpectation(filepath.Join("..", "..", "testdata", "atomic_expect.yaml"))
	if err != nil {
		t.Fatalf("load atomic_expect.yaml: %v", err)
	}
	if failures := VerifyExpectations(rep, exp); len(failures) > 0 {
		t.Fatalf("atomic replay expectations failed: %v", failures)
	}
}
