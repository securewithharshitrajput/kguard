package rules

import (
	"fmt"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/harry/kguard/internal/events"
)

func countRuleHits(hits []Rule, id string) int {
	n := 0
	for _, h := range hits {
		if h.ID == id {
			n++
		}
	}
	return n
}

func TestPartADetectionRules(t *testing.T) {
	defSet := loadDefaultSet(t)
	base := time.Date(2026, 12, 6, 12, 0, 0, 0, time.UTC)

	t.Run("A01_python_legacy_unlink_mass_deletion", func(t *testing.T) {
		en := NewEngine(defSet)
		counts := make(map[string]int)
		for i := 0; i < 101; i++ {
			ev := &events.Event{
				Kind:     events.KindUnlink,
				SubKind:  2,
				Op:       "unlink",
				Pid:      801,
				Uid:      1000,
				Comm:     "python3",
				Exe:      "/usr/bin/python3.13",
				Filename: fmt.Sprintf("/home/u/docs/f%d", i),
				TsNs:     uint64(base.Add(time.Duration(i) * time.Millisecond).UnixNano()),
			}
			for _, h := range en.Evaluate(ev) {
				counts[h.ID]++
			}
		}
		if counts["mass-file-deletion"] != 1 {
			t.Fatalf("A01: mass-file-deletion count = %d, want 1 (all counts=%v)", counts["mass-file-deletion"], counts)
		}
	})

	t.Run("A02_af_alg_unprivileged_host", func(t *testing.T) {
		en := NewEngine(defSet)
		ev := &events.Event{
			Kind:    events.KindSocket,
			SubKind: 38,
			Op:      "af_alg",
			Pid:     901,
			Uid:     1000,
			Comm:    "exploit",
			TsNs:    uint64(base.UnixNano()),
		}
		hits := en.Evaluate(ev)
		if countRuleHits(hits, "af-alg-socket-unprivileged") != 1 {
			t.Fatalf("A02: expected 1 af-alg-socket-unprivileged hit, got %+v", hits)
		}
		if countRuleHits(hits, "af-alg-socket-in-container") != 0 {
			t.Fatalf("A02: expected 0 af-alg-socket-in-container hits, got %+v", hits)
		}
	})

	t.Run("A03_af_alg_root_host_no_alert", func(t *testing.T) {
		en := NewEngine(defSet)
		ev := &events.Event{
			Kind:    events.KindSocket,
			SubKind: 38,
			Op:      "af_alg",
			Pid:     902,
			Uid:     0,
			Comm:    "exploit",
			TsNs:    uint64(base.UnixNano()),
		}
		hits := en.Evaluate(ev)
		if len(hits) != 0 {
			t.Fatalf("A03: expected 0 hits for root host AF_ALG, got %+v", hits)
		}
	})

	t.Run("A04_af_alg_in_container", func(t *testing.T) {
		en := NewEngine(defSet)
		ev := &events.Event{
			Kind:        events.KindSocket,
			SubKind:     38,
			Op:          "af_alg",
			Pid:         903,
			Uid:         0,
			Comm:        "exploit",
			ContainerID: "abc123def456",
			InContainer: true,
			TsNs:        uint64(base.UnixNano()),
		}
		hits := en.Evaluate(ev)
		if countRuleHits(hits, "af-alg-socket-in-container") != 1 {
			t.Fatalf("A04: expected 1 af-alg-socket-in-container hit, got %+v", hits)
		}
		if countRuleHits(hits, "af-alg-socket-unprivileged") != 0 {
			t.Fatalf("A04: expected 0 af-alg-socket-unprivileged hits, got %+v", hits)
		}
	})

	t.Run("A05_rpm_host_allowlisted", func(t *testing.T) {
		en := NewEngine(defSet)
		counts := make(map[string]int)
		for i := 0; i < 150; i++ {
			ev := &events.Event{
				Kind:        events.KindUnlink,
				SubKind:     2,
				Op:          "unlink",
				Pid:         904,
				Comm:        "rpm",
				Exe:         "/usr/bin/rpm",
				ExeVerified: true,
				ContainerID: "",
				Filename:    fmt.Sprintf("/var/lib/rpm/f%d", i),
				TsNs:        uint64(base.Add(time.Duration(i) * time.Millisecond).UnixNano()),
			}
			for _, h := range en.Evaluate(ev) {
				counts[h.ID]++
			}
		}
		if counts["mass-file-deletion"] != 0 {
			t.Fatalf("A05: expected 0 mass-file-deletion hits for /usr/bin/rpm, got %d", counts["mass-file-deletion"])
		}
	})

	t.Run("A06_spoofed_tmp_rpm_fires", func(t *testing.T) {
		en := NewEngine(defSet)
		counts := make(map[string]int)
		for i := 0; i < 150; i++ {
			ev := &events.Event{
				Kind:        events.KindUnlink,
				SubKind:     2,
				Op:          "unlink",
				Pid:         905,
				Comm:        "rpm",
				Exe:         "/tmp/rpm",
				ContainerID: "",
				Filename:    fmt.Sprintf("/home/u/f%d", i),
				TsNs:        uint64(base.Add(time.Duration(i) * time.Millisecond).UnixNano()),
			}
			for _, h := range en.Evaluate(ev) {
				counts[h.ID]++
			}
		}
		if counts["mass-file-deletion"] != 1 {
			t.Fatalf("A06: expected 1 mass-file-deletion hit for /tmp/rpm, got %d", counts["mass-file-deletion"])
		}
	})
}

func TestPartASocketRuleValidation(t *testing.T) {
	goodYAML := `
rules:
  - id: socket-ok
    description: valid socket op rule
    severity: high
    mitre: T1068
    match:
      event: socket
      op: [af_alg]
`
	goodPath := filepath.Join(t.TempDir(), "good_socket.yaml")
	if err := os.WriteFile(goodPath, []byte(goodYAML), 0600); err != nil {
		t.Fatal(err)
	}
	rawGood, err := LoadRaw(goodPath)
	if err != nil {
		t.Fatal(err)
	}
	if rep := rawGood.Validate(); !rep.OK() {
		t.Fatalf("expected valid socket rule to pass validation, got errors: %+v", rep.Errors)
	}

	badYAML := `
rules:
  - id: socket-bad-path
    description: socket event cannot use file_prefix
    severity: high
    mitre: T1068
    match:
      event: socket
      file_prefix: [/tmp/]
`
	badPath := filepath.Join(t.TempDir(), "bad_socket.yaml")
	if err := os.WriteFile(badPath, []byte(badYAML), 0600); err != nil {
		t.Fatal(err)
	}
	rawBad, err := LoadRaw(badPath)
	if err != nil {
		t.Fatal(err)
	}
	if rep := rawBad.Validate(); rep.OK() {
		t.Fatalf("expected validation error for file_prefix on socket event, got none")
	}
}

func TestPartALiveFixes(t *testing.T) {
	defSet := loadDefaultSet(t)
	base := time.Date(2026, 12, 6, 12, 30, 0, 0, time.UTC)

	t.Run("interpreter_dash_stdin_not_script_prefix", func(t *testing.T) {
		en := NewEngine(defSet)
		hits := en.Evaluate(&events.Event{
			Kind:     events.KindExec,
			Pid:      1001,
			Comm:     "python3",
			Filename: "/usr/bin/python3",
			Args:     []string{"python3", "-", "/tmp/kgA"},
			TsNs:     uint64(base.UnixNano()),
		})
		if hasRuleID(hits, "interpreter-exec-from-tmp") {
			t.Fatalf("expected interpreter-exec-from-tmp NOT to fire for python3 - /tmp/kgA, got %+v", hits)
		}

		hits2 := en.Evaluate(&events.Event{
			Kind:     events.KindExec,
			Pid:      1002,
			Comm:     "bash",
			Filename: "/usr/bin/bash",
			Args:     []string{"bash", "/tmp/x.sh"},
			TsNs:     uint64(base.UnixNano()),
		})
		if !hasRuleID(hits2, "interpreter-exec-from-tmp") {
			t.Fatalf("expected interpreter-exec-from-tmp to fire for bash /tmp/x.sh, got %+v", hits2)
		}
	})

	t.Run("stdin_script_matching", func(t *testing.T) {
		stTrue := true
		spec := &MatchSpec{Event: "exec", StdinScript: &stTrue}
		cases := []struct {
			args []string
			want bool
		}{
			{[]string{"bash", "-s", "stable"}, true},
			{[]string{"sh"}, true},
			{[]string{"sh", "-"}, true},
			{[]string{"bash", "-c", "echo hi"}, false},
		}
		for _, tc := range cases {
			got := matches(spec, &events.Event{Kind: events.KindExec, Args: tc.args})
			if got != tc.want {
				t.Fatalf("stdin_script match(%v) = %v, want %v", tc.args, got, tc.want)
			}
		}
	})

	t.Run("curl_then_bash_s_download_then_stdin_shell", func(t *testing.T) {
		en := NewEngine(defSet)
		hits1 := en.Evaluate(&events.Event{
			Kind:     events.KindExec,
			Pid:      2001,
			Ppid:     1500,
			Comm:     "curl",
			Filename: "/usr/bin/curl",
			Args:     []string{"curl", "-sL", "https://example.com/install.sh"},
			TsNs:     uint64(base.UnixNano()),
		})
		if hasRuleID(hits1, "download-then-stdin-shell") {
			t.Fatalf("unexpected hit on curl step: %+v", hits1)
		}
		hits2 := en.Evaluate(&events.Event{
			Kind:     events.KindExec,
			Pid:      2002,
			Ppid:     1500,
			Comm:     "bash",
			Filename: "/usr/bin/bash",
			Args:     []string{"bash", "-s", "stable"},
			TsNs:     uint64(base.Add(2 * time.Second).UnixNano()),
		})
		if !hasRuleID(hits2, "download-then-stdin-shell") {
			t.Fatalf("expected download-then-stdin-shell to fire for bash -s stable, got %+v", hits2)
		}
	})

	t.Run("read_etc_shadow_systemd_userwor", func(t *testing.T) {
		en := NewEngine(defSet)
		hitsAllow := en.Evaluate(&events.Event{
			Kind:     events.KindFile,
			Pid:      3001,
			Uid:      0,
			Comm:     "systemd-userwor",
			Filename: "/etc/shadow",
			TsNs:     uint64(base.UnixNano()),
		})
		if hasRuleID(hitsAllow, "read-etc-shadow") {
			t.Fatalf("expected systemd-userwor not to fire read-etc-shadow, got %+v", hitsAllow)
		}

		hitsCat := en.Evaluate(&events.Event{
			Kind:     events.KindFile,
			Pid:      3002,
			Uid:      0,
			Comm:     "cat",
			Filename: "/etc/shadow",
			TsNs:     uint64(base.UnixNano()),
		})
		if !hasRuleID(hitsCat, "read-etc-shadow") {
			t.Fatalf("expected cat reading /etc/shadow to fire read-etc-shadow, got %+v", hitsCat)
		}
	})

	t.Run("script_arg_evasions", func(t *testing.T) {
		cases := []struct {
			comm     string
			filename string
			args     []string
			wantFire bool
		}{
			{"python3", "/usr/bin/python3", []string{"python3", "-s", "/tmp/x.py"}, true},
			{"python3", "/usr/bin/python3", []string{"python3", "-X", "dev", "/tmp/x.py"}, true},
			{"python3", "/usr/bin/python3", []string{"python3", "-W", "ignore", "/tmp/x.py"}, true},
			{"python3", "/usr/bin/python3", []string{"python3", "/tmp/x.py"}, true},
			{"python3", "/usr/bin/python3", []string{"python3", "-", "/tmp/kgA"}, false},
			{"perl", "/usr/bin/perl", []string{"perl", "-s", "/tmp/x.pl"}, true},
			{"perl", "/usr/bin/perl", []string{"perl", "-I", "/usr", "/tmp/x.pl"}, true},
			{"perl", "/usr/bin/perl", []string{"perl", "-I", "/tmp/lib", "/usr/bin/tool.pl"}, false},
			{"ruby", "/usr/bin/ruby", []string{"ruby", "-r", "json", "/tmp/x.rb"}, true},
			{"bash", "/usr/bin/bash", []string{"bash", "-", "/tmp/x.sh"}, true},
			{"bash", "/usr/bin/bash", []string{"bash", "--", "/tmp/x.sh"}, true},
			{"bash", "/usr/bin/bash", []string{"bash", "-o", "pipefail", "/tmp/x.sh"}, true},
			{"bash", "/usr/bin/bash", []string{"bash", "-s", "/tmp/x.sh"}, false},
			{"bash", "/usr/bin/bash", []string{"bash", "-c", "cat /tmp/foo"}, false},
		}
		for i, tc := range cases {
			en := NewEngine(defSet)
			hits := en.Evaluate(&events.Event{
				Kind:     events.KindExec,
				Pid:      uint32(4000 + i),
				Comm:     tc.comm,
				Filename: tc.filename,
				Args:     tc.args,
				TsNs:     uint64(base.Add(time.Duration(i) * time.Second).UnixNano()),
			})
			got := hasRuleID(hits, "interpreter-exec-from-tmp")
			if got != tc.wantFire {
				t.Fatalf("case %d (%v): interpreter-exec-from-tmp fired=%v, want %v (hits=%+v)", i, tc.args, got, tc.wantFire, hits)
			}
		}

		stTrue := true
		spec := &MatchSpec{Event: "exec", StdinScript: &stTrue}
		stdinCases := []struct {
			args []string
			want bool
		}{
			{[]string{"bash", "-xs"}, true},
			{[]string{"bash", "-"}, true},
			{[]string{"bash", "-", "/tmp/x.sh"}, false},
			{[]string{"python3", "-s", "/tmp/x.py"}, false},
			{[]string{"python3", "-"}, true},
		}
		for _, tc := range stdinCases {
			got := matches(spec, &events.Event{Kind: events.KindExec, Args: tc.args})
			if got != tc.want {
				t.Fatalf("stdin_script match(%v, empty Comm) = %v, want %v", tc.args, got, tc.want)
			}
		}
	})
}
