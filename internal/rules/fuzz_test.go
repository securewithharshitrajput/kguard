package rules

import (
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
)

func FuzzRuleParse(f *testing.F) {
	seeds := []string{
		"",
		"rules:\n  - null\n",
		"rules:\n  - id: no-event\n    severity: high\n    match:\n      comm: [bash]\n",
		"rules:\n  - id: empty-not-comm\n    severity: medium\n    match:\n      event: exec\n      not_comm: []\n",
		"rules:\n  - id: cyclic-anc\n    severity: medium\n    match:\n      event: exec\n      not_ancestor: [a, b, a]\n",
		"rules:\n  - id: zero-within\n    sequence:\n      within: 0s\n      steps:\n        - as: s1\n          match: {event: exec}\n        - as: s2\n          match: {event: connect}\n",
		"rules:\n  - id: neg-within\n    sequence:\n      within: -5s\n      steps:\n        - as: s1\n          match: {event: exec}\n        - as: s2\n          match: {event: connect}\n",
		"rules:\n  - id: huge-within\n    sequence:\n      within: 999999h\n      steps:\n        - as: s1\n          match: {event: exec}\n        - as: s2\n          match: {event: connect}\n",
		"rules:\n  - id: zero-count\n    threshold:\n      count: 0\n      window: 10s\n      match: {event: exec}\n",
		"rules:\n  - id: neg-count\n    threshold:\n      count: -3\n      window: 10s\n      match: {event: exec}\n",
		"rules:\n  - id: bad-distinct\n    threshold:\n      count: 3\n      window: 10s\n      distinct: nonexistent_field\n      match: {event: exec}\n",
		"rules:\n  - id: bad-cidr-1\n    match:\n      event: connect\n      dst_cidr: [\"10.0.0.0/33\"]\n",
		"rules:\n  - id: bad-cidr-2\n    match:\n      event: connect\n      dst_cidr: [\"not-a-cidr\"]\n",
		"rules:\n  - id: bad-cidr-3\n    match:\n      event: connect\n      dst_cidr: [\"::1/129\"]\n",
		"rules:\n  - id: bad-uid\n    match:\n      event: exec\n      min_uid: 2000\n      max_uid: 1000\n",
		"rules:\n  - id: bad-port-range\n    match:\n      event: connect\n      min_port: 8080\n      max_port: 80\n",
		"rules:\n  - id: conflict\n    match:\n      event: exec\n      comm: [bash]\n      not_comm: [bash]\n",
		"rules:\n  - id: long-comm\n    match:\n      event: exec\n      comm: [\"" + strings.Repeat("a", 10000) + "\", \"🔥💀\", \"bad\\x00comm\"]\n",
		"a: &a [\"x\",\"x\",\"x\",\"x\",\"x\",\"x\",\"x\",\"x\",\"x\"]\nb: &b [*a,*a,*a,*a,*a,*a,*a,*a,*a]\nc: &c [*b,*b,*b,*b,*b,*b,*b,*b,*b]\nd: &d [*c,*c,*c,*c,*c,*c,*c,*c,*c]\n",
	}
	for _, s := range seeds {
		f.Add([]byte(s))
	}

	f.Fuzz(func(t *testing.T, data []byte) {
		rf, err := parseRuleYAML(data)
		if err != nil {
			return
		}
		s := &Set{rules: rf.Rules}
		for i := range s.rules {
			if s.rules[i].Severity == "" {
				s.rules[i].Severity = SevMedium
			}
		}
		rep := s.Validate()
		if rep.OK() {
			_ = s.compile()
		}
	})
}

func TestMalformedInputsRejectedWithoutLeak(t *testing.T) {
	beforeGoroutines := runtime.NumGoroutine()

	badCases := map[string]string{
		"null_rule":         "rules:\n  - null\n",
		"empty_match":       "rules:\n  - id: empty-match\n    severity: high\n",
		"zero_within":       "rules:\n  - id: z\n    sequence:\n      within: 0s\n      steps:\n        - {as: a, match: {event: exec}}\n        - {as: b, match: {event: connect}}\n",
		"neg_within":        "rules:\n  - id: n\n    sequence:\n      within: -5s\n      steps:\n        - {as: a, match: {event: exec}}\n        - {as: b, match: {event: connect}}\n",
		"absurd_within":     "rules:\n  - id: h\n    sequence:\n      within: 999999h\n      steps:\n        - {as: a, match: {event: exec}}\n        - {as: b, match: {event: connect}}\n",
		"zero_count":        "rules:\n  - id: c0\n    threshold:\n      count: 0\n      window: 10s\n      match: {event: exec}\n",
		"neg_count":         "rules:\n  - id: cn\n    threshold:\n      count: -2\n      window: 10s\n      match: {event: exec}\n",
		"bad_distinct":      "rules:\n  - id: bd\n    threshold:\n      count: 2\n      window: 10s\n      distinct: nope\n      match: {event: exec}\n",
		"invalid_cidr_v4":   "rules:\n  - id: c1\n    match: {event: connect, dst_cidr: [\"10.0.0.0/33\"]}\n",
		"invalid_cidr_str":  "rules:\n  - id: c2\n    match: {event: connect, dst_cidr: [\"not-a-cidr\"]}\n",
		"invalid_cidr_v6":   "rules:\n  - id: c3\n    match: {event: connect, dst_cidr: [\"::1/129\"]}\n",
		"min_gt_max_uid":    "rules:\n  - id: u\n    match: {event: exec, min_uid: 2000, max_uid: 1000}\n",
		"unknown_port_rng":  "rules:\n  - id: p\n    match: {event: connect, min_port: 8080, max_port: 80}\n",
		"conflict_comm":     "rules:\n  - id: cf\n    match: {event: exec, comm: [bash], not_comm: [bash]}\n",
		"nul_byte_comm":     "rules:\n  - id: nb\n    match:\n      event: exec\n      comm: [\"bad\\x00comm\"]\n",
		"billion_laughs":    "a: &a [\"x\",\"x\",\"x\",\"x\",\"x\",\"x\",\"x\",\"x\",\"x\"]\nb: &b [*a,*a,*a,*a,*a,*a,*a,*a,*a]\nc: &c [*b,*b,*b,*b,*b,*b,*b,*b,*b]\nd: &d [*c,*c,*c,*c,*c,*c,*c,*c,*c]\ne: &e [*d,*d,*d,*d,*d,*d,*d,*d,*d]\nf: &f [*e,*e,*e,*e,*e,*e,*e,*e,*e]\nrules:\n  - id: bl\n    match: {event: exec, comm: *f}\n",
	}

	dir := t.TempDir()
	for name, content := range badCases {
		p := filepath.Join(dir, name+".yaml")
		if err := os.WriteFile(p, []byte(content), 0600); err != nil {
			t.Fatal(err)
		}
		if _, err := Load(p); err == nil {
			t.Errorf("case %s: expected Load to fail, but it succeeded", name)
		}
	}

	afterGoroutines := runtime.NumGoroutine()
	if afterGoroutines > beforeGoroutines+2 {
		t.Fatalf("goroutine leak detected: before=%d after=%d", beforeGoroutines, afterGoroutines)
	}
}
