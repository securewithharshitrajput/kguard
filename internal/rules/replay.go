package rules

import (
	"bufio"
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"strings"

	"github.com/harry/kguard/internal/events"
	"github.com/harry/kguard/internal/proctree"
	"gopkg.in/yaml.v3"
)

// ReplayHit records a single rule match during JSONL event replay.
type ReplayHit struct {
	Line   int           `json:"line"`
	RuleID string        `json:"rule_id"`
	Mitre  string        `json:"mitre,omitempty"`
	Event  *events.Event `json:"event"`
}

// ReplayResult summarizes a replay run across an events JSONL fixture.
type ReplayResult struct {
	EventsProcessed int
	Hits            []ReplayHit
	CountsByRule    map[string]int
}

// ReplayExpectation defines expected vs forbidden rule IDs for unit-testing rules.
type ReplayExpectation struct {
	ExpectFired    []string `yaml:"expect_fired"`
	ExpectNotFired []string `yaml:"expect_not_fired"`
}

// ReplayFile reads a JSONL file of events, maintains process lineage, evaluates
// all rules in set, and returns every alert fired.
func ReplayFile(set *Set, eventsPath string) (*ReplayResult, error) {
	f, err := os.Open(eventsPath)
	if err != nil {
		return nil, fmt.Errorf("open replay file: %w", err)
	}
	defer f.Close()

	tree := proctree.New()
	engine := NewEngine(set)
	res := &ReplayResult{
		CountsByRule: make(map[string]int),
	}

	sc := bufio.NewScanner(f)
	sc.Buffer(make([]byte, 0, 64*1024), 1024*1024)
	lineNo := 0
	for sc.Scan() {
		lineNo++
		line := strings.TrimSpace(sc.Text())
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		ev, err := decodeReplayLine([]byte(line))
		if err != nil {
			return nil, fmt.Errorf("%s:%d: %w", eventsPath, lineNo, err)
		}

		if ev.Kind == events.KindExec {
			tree.Add(ev.Pid, ev.Ppid, ev.Comm)
		}
		if ev.ParentComm == "" {
			ev.ParentComm = tree.ParentComm(ev.Ppid)
		}
		if len(ev.Ancestry) == 0 {
			ev.Ancestry = tree.Ancestry(ev.Pid, 8)
		}

		res.EventsProcessed++
		for _, r := range engine.Evaluate(ev) {
			res.Hits = append(res.Hits, ReplayHit{
				Line:   lineNo,
				RuleID: r.ID,
				Mitre:  r.Mitre,
				Event:  ev,
			})
			res.CountsByRule[r.ID]++
		}
		if ev.Kind == events.KindExit {
			tree.Remove(ev.Pid)
		}
	}
	if err := sc.Err(); err != nil {
		return nil, fmt.Errorf("scan replay file: %w", err)
	}
	return res, nil
}

// VerifyExpectations checks replay hits against an expectation file or explicit lists.
func VerifyExpectations(res *ReplayResult, exp ReplayExpectation) []string {
	var failures []string
	for _, id := range exp.ExpectFired {
		if res.CountsByRule[id] == 0 {
			failures = append(failures, fmt.Sprintf("expected rule %q to fire, but it did not", id))
		}
	}
	for _, id := range exp.ExpectNotFired {
		if n := res.CountsByRule[id]; n > 0 {
			failures = append(failures, fmt.Sprintf("expected rule %q to stay silent, but it fired %d time(s)", id, n))
		}
	}
	return failures
}

// LoadExpectation reads a YAML ReplayExpectation file with size & field checks.
func LoadExpectation(path string) (ReplayExpectation, error) {
	var exp ReplayExpectation
	b, err := os.ReadFile(path)
	if err != nil {
		return exp, err
	}
	if len(b) > maxRuleYAMLBytes {
		return exp, fmt.Errorf("expectation YAML exceeds %d bytes", maxRuleYAMLBytes)
	}
	dec := yaml.NewDecoder(bytes.NewReader(b))
	dec.KnownFields(true)
	if err := dec.Decode(&exp); err != nil && err != io.EOF {
		return exp, err
	}
	return exp, nil
}

func decodeReplayLine(b []byte) (*events.Event, error) {
	// Support both direct Event JSON and wrapped {"event": {...}} JSONL output.
	var probe struct {
		Event *events.Event `json:"event"`
	}
	if err := json.Unmarshal(b, &probe); err == nil && probe.Event != nil && probe.Event.Kind != 0 {
		return probe.Event, nil
	}
	var ev events.Event
	if err := json.Unmarshal(b, &ev); err != nil {
		return nil, err
	}
	if ev.Kind == 0 {
		return nil, fmt.Errorf("missing event Kind")
	}
	return &ev, nil
}
