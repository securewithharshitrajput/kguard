package rules

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/harry/kguard/internal/events"
)

func TestNotExeMassFileDeletion(t *testing.T) {
	defSet := loadDefaultSet(t)

	runBurst := func(exe, containerID string) bool {
		en := NewEngine(defSet)
		base := time.Date(2026, 12, 6, 12, 0, 0, 0, time.UTC)
		fired := false
		for i := 0; i < 101; i++ {
			ev := &events.Event{
				Kind:        events.KindUnlink,
				Pid:         4001,
				Comm:        "dockerd",
				Exe:         exe,
				ExeVerified: exe != "",
				ContainerID: containerID,
				Filename:    fmt.Sprintf("f%d", i),
				TsNs:        uint64(base.Add(time.Duration(i) * time.Millisecond).UnixNano()),
			}
			if hits := en.Evaluate(ev); hasRuleID(hits, "mass-file-deletion") {
				fired = true
			}
		}
		return fired
	}

	if runBurst("/usr/bin/dockerd", "") {
		t.Fatal("expected /usr/bin/dockerd on host not to fire mass-file-deletion")
	}
	if !runBurst("/tmp/dockerd", "") {
		t.Fatal("expected /tmp/dockerd to fire mass-file-deletion")
	}
	if !runBurst("/usr/bin/dockerd", "abc123") {
		t.Fatal("expected /usr/bin/dockerd inside container to fire mass-file-deletion")
	}
	if !runBurst("", "") {
		t.Fatal("expected unknown exe (empty) to fire mass-file-deletion")
	}
}

func TestArgsContainAnyAcrossElements(t *testing.T) {
	if !argsContainAny([]string{"find", "/", "-perm", "-4000"}, []string{"-perm -4000"}) {
		t.Fatal("expected split argv to match '-perm -4000'")
	}
	if !argsContainAny([]string{"crontab", "-l"}, []string{"crontab -l"}) {
		t.Fatal("expected split argv to match 'crontab -l'")
	}
	if argsContainAny([]string{"ls", "-la"}, []string{"-perm -4000"}) {
		t.Fatal("expected ls -la not to match '-perm -4000'")
	}
}

func TestPathCleaningInMatches(t *testing.T) {
	mTmp := &MatchSpec{Event: "exec", FilePrefix: []string{"/tmp/"}}
	if !matches(mTmp, &events.Event{Kind: events.KindExec, Filename: "/var/../tmp/implant"}) {
		t.Fatal("expected /var/../tmp/implant to match file_prefix /tmp/")
	}

	mShadow := &MatchSpec{Event: "file", FilePrefix: []string{"/etc/shadow"}}
	if !matches(mShadow, &events.Event{Kind: events.KindFile, Filename: "/etc//shadow"}) {
		t.Fatal("expected /etc//shadow to match file_prefix /etc/shadow")
	}
}

func TestFileRegexAndValidation(t *testing.T) {
	yamlSrc := `
rules:
  - id: regex-test
    description: test regex
    severity: high
    mitre: T1611
    match:
      event: chdir
      file_regex: ['^/proc/(self|[0-9]+)/fd/']
      not_file_regex: ['^/proc/999/fd/']
`
	p := filepath.Join(t.TempDir(), "re.yaml")
	if err := os.WriteFile(p, []byte(yamlSrc), 0600); err != nil {
		t.Fatal(err)
	}
	s, err := Load(p)
	if err != nil {
		t.Fatalf("Load failed: %v", err)
	}
	en := NewEngine(s)
	if hits := en.Evaluate(&events.Event{Kind: events.KindChdir, Pid: 1, Filename: "/proc/1/fd/7"}); len(hits) != 1 {
		t.Fatalf("expected regex-test to match /proc/1/fd/7, got %+v", hits)
	}
	if hits := en.Evaluate(&events.Event{Kind: events.KindChdir, Pid: 2, Filename: "/proc/999/fd/7"}); len(hits) != 0 {
		t.Fatalf("expected not_file_regex to exclude /proc/999/fd/7, got %+v", hits)
	}

	badYAML := `
rules:
  - id: bad-re-rule
    severity: high
    match:
      event: chdir
      file_regex: ['[']
`
	bp := filepath.Join(t.TempDir(), "bad_re.yaml")
	if err := os.WriteFile(bp, []byte(badYAML), 0600); err != nil {
		t.Fatal(err)
	}
	raw, err := LoadRaw(bp)
	if err != nil {
		t.Fatal(err)
	}
	if rep := raw.Validate(); rep.OK() {
		t.Fatal("expected Validate to reject invalid regex")
	}
	if _, err := Load(bp); err == nil || !strings.Contains(err.Error(), "bad-re-rule") {
		t.Fatalf("expected Load error naming rule, got %v", err)
	}
}

func TestOpenWriteScriptPrefixStdinScriptAndDedup(t *testing.T) {
	// Validate scoping of new DSL fields.
	badYAML := `
rules:
  - id: bad-not-exe-ev
    severity: high
    match:
      event: file
      not_exe: ["relative/path"]
  - id: bad-open-write
    severity: high
    match:
      event: exec
      open_write: true
  - id: bad-script-prefix
    severity: high
    match:
      event: file
      script_prefix: [/tmp/]
  - id: bad-stdin-script
    severity: high
    match:
      event: file
      stdin_script: true
  - id: bad-dedup
    severity: high
    dedup_window: notaduration
    match:
      event: exec
      comm: [sh]
`
	bp := filepath.Join(t.TempDir(), "bad_dsl.yaml")
	if err := os.WriteFile(bp, []byte(badYAML), 0600); err != nil {
		t.Fatal(err)
	}
	raw, err := LoadRaw(bp)
	if err != nil {
		t.Fatal(err)
	}
	rep := raw.Validate()
	if rep.OK() || len(rep.Errors) < 6 {
		t.Fatalf("expected at least 6 validation errors, got %d: %+v", len(rep.Errors), rep.Errors)
	}

	// open_write matching.
	owTrue := true
	owFalse := false
	if matches(&MatchSpec{Event: "file", OpenWrite: &owTrue}, &events.Event{Kind: events.KindFile, Flags: syscall.O_RDONLY}) {
		t.Fatal("O_RDONLY must not match open_write: true")
	}
	if !matches(&MatchSpec{Event: "file", OpenWrite: &owTrue}, &events.Event{Kind: events.KindFile, Flags: syscall.O_WRONLY | syscall.O_CREAT | syscall.O_TRUNC}) {
		t.Fatal("O_WRONLY|O_CREAT|O_TRUNC must match open_write: true")
	}
	if !matches(&MatchSpec{Event: "file", OpenWrite: &owFalse}, &events.Event{Kind: events.KindFile, Flags: syscall.O_RDONLY}) {
		t.Fatal("O_RDONLY must match open_write: false")
	}

	// script_prefix and stdin_script matching.
	sp := &MatchSpec{Event: "exec", ScriptPrefix: []string{"/tmp/"}}
	if matches(sp, &events.Event{Kind: events.KindExec, Args: []string{"bash", "-c", "tail -n 5 /tmp/build.log"}}) {
		t.Fatal("bash -c mentioning /tmp/ must not match script_prefix /tmp/")
	}
	if !matches(sp, &events.Event{Kind: events.KindExec, Args: []string{"bash", "/tmp/x.sh"}}) {
		t.Fatal("bash /tmp/x.sh must match script_prefix /tmp/")
	}
	if !matches(sp, &events.Event{Kind: events.KindExec, Args: []string{"python3", "-u", "/var/../tmp/x.py"}}) {
		t.Fatal("python3 -u /var/../tmp/x.py must match script_prefix /tmp/")
	}
	ss := &MatchSpec{Event: "exec", StdinScript: &owTrue}
	if !matches(ss, &events.Event{Kind: events.KindExec, Args: []string{"sh", "-e"}}) {
		t.Fatal("sh -e with no script arg must match stdin_script: true")
	}
	if matches(ss, &events.Event{Kind: events.KindExec, Args: []string{"sh", "/tmp/x.sh"}}) {
		t.Fatal("sh /tmp/x.sh must not match stdin_script: true")
	}

	// Engine dedup_window: 0s disables, default 30s suppresses repeat.
	dedupYAML := `
rules:
  - id: default-dedup
    description: default 30s
    severity: high
    mitre: T1059
    match:
      event: io_uring
      op: [enter]
  - id: zero-dedup
    description: disabled dedup
    severity: high
    mitre: T1059
    dedup_window: 0s
    match:
      event: chdir
      file_prefix: [/tmp/]
`
	dp := filepath.Join(t.TempDir(), "dedup.yaml")
	if err := os.WriteFile(dp, []byte(dedupYAML), 0600); err != nil {
		t.Fatal(err)
	}
	ds, err := Load(dp)
	if err != nil {
		t.Fatal(err)
	}
	en := NewEngine(ds)
	base := uint64(time.Date(2026, 12, 6, 12, 0, 0, 0, time.UTC).UnixNano())
	for i := 0; i < 5; i++ {
		h := en.Evaluate(&events.Event{Kind: events.KindIoUring, Op: "enter", Pid: 100, TsNs: base + uint64(i)})
		if i == 0 && len(h) != 1 {
			t.Fatalf("expected 1 hit on first call, got %d", len(h))
		}
		if i > 0 && len(h) != 0 {
			t.Fatalf("expected dedup suppression on call %d, got %d", i, len(h))
		}
	}
	if h := en.Evaluate(&events.Event{Kind: events.KindIoUring, Op: "enter", Pid: 101, TsNs: base + 10}); len(h) != 1 {
		t.Fatalf("expected different pid to fire, got %d", len(h))
	}
	if h := en.Evaluate(&events.Event{Kind: events.KindIoUring, Op: "enter", Pid: 100, TsNs: base + uint64(31*time.Second)}); len(h) != 1 {
		t.Fatalf("expected hit after 30s dedup window elapsed, got %d", len(h))
	}
	for i := 0; i < 3; i++ {
		if h := en.Evaluate(&events.Event{Kind: events.KindChdir, Pid: 200, Filename: "/tmp/a", TsNs: base + uint64(i)}); len(h) != 1 {
			t.Fatalf("expected dedup_window: 0s to fire every time, got %d on i=%d", len(h), i)
		}
	}
}
