package rules

import (
	"net"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/harry/kguard/internal/events"
)

func TestValidateCatchesScopingAndLogicBugs(t *testing.T) {
	yamlSrc := `
rules:
  - id: bad-port-on-exec
    severity: high
    match:
      event: exec
      dst_port: [4444]
  - id: bad-args-on-connect
    severity: high
    match:
      event: connect
      args_contains: ["|sh"]
  - id: contradictory-comm
    severity: medium
    match:
      event: exec
      comm: [bash]
      not_comm: [bash]
  - id: bad-uid-range
    severity: low
    match:
      event: file
      min_uid: 2000
      max_uid: 1000
  - id: bad-seq-steps
    severity: high
    sequence:
      within: 10s
      steps:
        - as: only_one
          match:
            event: exec
`
	tmp := filepath.Join(t.TempDir(), "bad.yaml")
	if err := os.WriteFile(tmp, []byte(yamlSrc), 0600); err != nil {
		t.Fatal(err)
	}
	s, err := LoadRaw(tmp)
	if err != nil {
		t.Fatal(err)
	}
	rep := s.Validate()
	if rep.OK() {
		t.Fatalf("expected validation errors, got none")
	}
	if len(rep.Errors) < 5 {
		t.Fatalf("expected at least 5 scoping/logic errors, got %d: %+v", len(rep.Errors), rep.Errors)
	}
}

func TestSequenceAndThresholdEvaluation(t *testing.T) {
	yamlSrc := `
rules:
  - id: tmp-exec-then-connect
    description: Exec from /tmp followed by outbound connect
    severity: critical
    mitre: T1059
    sequence:
      within: 30s
      group_by: pid
      steps:
        - as: drop_exec
          match:
            event: exec
            file_prefix: [/tmp/]
        - as: c2_connect
          match:
            event: connect
            not_dst_cidr: [127.0.0.0/8]
  - id: port-scan-distinct
    description: Rapid distinct destination port scan
    severity: high
    mitre: T1046
    threshold:
      count: 3
      window: 10s
      group_by: pid
      distinct: dst_port
      match:
        event: connect
`
	tmp := filepath.Join(t.TempDir(), "v2.yaml")
	if err := os.WriteFile(tmp, []byte(yamlSrc), 0600); err != nil {
		t.Fatal(err)
	}
	s, err := Load(tmp)
	if err != nil {
		t.Fatalf("Load failed: %v", err)
	}
	en := NewEngine(s)
	base := uint64(time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC).UnixNano())

	// Step 1: exec from /tmp
	hits := en.Evaluate(&events.Event{
		Kind:     events.KindExec,
		Pid:      500,
		Comm:     "implant",
		Filename: "/tmp/implant",
		TsNs:     base,
	})
	if len(hits) != 0 {
		t.Fatalf("expected 0 hits on step 1, got %v", hits)
	}

	// Step 2: connect to external IP within 5s -> sequence fires!
	hits = en.Evaluate(&events.Event{
		Kind:  events.KindConnect,
		Pid:   500,
		Comm:  "implant",
		DstIP: net.ParseIP("185.199.108.153"),
		Dport: 4444,
		TsNs:  base + uint64(5*time.Second),
	})
	if len(hits) != 1 || hits[0].ID != "tmp-exec-then-connect" {
		t.Fatalf("expected sequence rule hit, got %+v", hits)
	}

	// Distinct port scan threshold: 3 distinct ports within 10s
	for i, port := range []uint16{80, 443, 8080} {
		h := en.Evaluate(&events.Event{
			Kind:  events.KindConnect,
			Pid:   900,
			Comm:  "scanner",
			DstIP: net.ParseIP("10.0.0.5"),
			Dport: port,
			TsNs:  base + uint64(time.Duration(i)*time.Second),
		})
		if i < 2 && len(h) != 0 {
			t.Fatalf("unexpected hit before threshold on i=%d: %+v", i, h)
		}
		if i == 2 && (len(h) != 1 || h[0].ID != "port-scan-distinct") {
			t.Fatalf("expected port-scan-distinct on 3rd distinct port, got %+v", h)
		}
	}
}

func TestReplayHarness(t *testing.T) {
	rulesPath := filepath.Join("..", "..", "rules", "default.yaml")
	s, err := Load(rulesPath)
	if err != nil {
		t.Fatalf("load default rules: %v", err)
	}

	jsonl := `{"Kind":"exec","Pid":101,"Ppid":1,"Uid":33,"Comm":"nginx","Filename":"/usr/sbin/nginx","TsNs":1000000000}
{"Kind":"exec","Pid":102,"Ppid":101,"Uid":33,"Comm":"bash","Filename":"/usr/bin/bash","TsNs":2000000000}
{"Kind":"exec","Pid":200,"Ppid":1,"Uid":1000,"Comm":"ls","Filename":"/usr/bin/ls","TsNs":3000000000}
`
	evPath := filepath.Join(t.TempDir(), "events.jsonl")
	if err := os.WriteFile(evPath, []byte(jsonl), 0600); err != nil {
		t.Fatal(err)
	}
	res, err := ReplayFile(s, evPath)
	if err != nil {
		t.Fatal(err)
	}
	failures := VerifyExpectations(res, ReplayExpectation{
		ExpectFired:    []string{"webserver-spawns-shell"},
		ExpectNotFired: []string{"exec-from-tmp"},
	})
	if len(failures) > 0 {
		t.Fatalf("replay expectation failures: %v", failures)
	}
}
