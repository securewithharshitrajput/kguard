package enrich

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/harry/kguard/internal/events"
	"github.com/harry/kguard/internal/proctree"
)

func TestSameFile(t *testing.T) {
	dir := t.TempDir()
	a := filepath.Join(dir, "a")
	b := filepath.Join(dir, "b")
	aHard := filepath.Join(dir, "a_hard")
	aSym := filepath.Join(dir, "a_sym")
	missing := filepath.Join(dir, "missing")

	if err := os.WriteFile(a, []byte("a"), 0o600); err != nil {
		t.Fatalf("write a: %v", err)
	}
	if err := os.WriteFile(b, []byte("b"), 0o600); err != nil {
		t.Fatalf("write b: %v", err)
	}
	if err := os.Link(a, aHard); err != nil {
		t.Fatalf("link a_hard: %v", err)
	}
	if err := os.Symlink(a, aSym); err != nil {
		t.Fatalf("symlink a_sym: %v", err)
	}

	cases := []struct {
		name string
		p1   string
		p2   string
		want bool
	}{
		{name: "same_path", p1: a, p2: a, want: true},
		{name: "hard_link", p1: a, p2: aHard, want: true},
		{name: "symlink", p1: a, p2: aSym, want: true},
		{name: "distinct_files", p1: a, p2: b, want: false},
		{name: "second_missing", p1: a, p2: missing, want: false},
		{name: "first_missing", p1: missing, p2: a, want: false},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if got := sameFile(tc.p1, tc.p2); got != tc.want {
				t.Fatalf("sameFile(%q, %q) = %v, want %v", tc.p1, tc.p2, got, tc.want)
			}
		})
	}
}

func TestExeVerifiedHostRoot(t *testing.T) {
	exe, err := os.Executable()
	if err != nil {
		t.Fatalf("os.Executable: %v", err)
	}
	want, err := filepath.EvalSymlinks(exe)
	if err != nil {
		t.Fatalf("EvalSymlinks(%q): %v", exe, err)
	}

	pid := uint32(os.Getpid())

	// 1. hostRoot = "/" matches running binary.
	en1 := New(proctree.New())
	en1.hostRoot = "/"
	ev1 := &events.Event{
		Kind:     events.KindUnlink,
		Pid:      pid,
		Comm:     "enrich.test",
		Filename: "tmpfile",
	}
	en1.Apply(ev1)
	if ev1.Exe != want || !ev1.ExeVerified {
		t.Fatalf("case 1: got Exe=%q ExeVerified=%v, want Exe=%q ExeVerified=true", ev1.Exe, ev1.ExeVerified, want)
	}

	// 2. hostRoot = empty temp dir fails verification.
	en2 := New(proctree.New())
	en2.hostRoot = t.TempDir()
	ev2 := &events.Event{
		Kind:     events.KindUnlink,
		Pid:      pid,
		Comm:     "enrich.test",
		Filename: "tmpfile",
	}
	en2.Apply(ev2)
	if ev2.Exe != want || ev2.ExeVerified {
		t.Fatalf("case 2: got Exe=%q ExeVerified=%v, want Exe=%q ExeVerified=false", ev2.Exe, ev2.ExeVerified, want)
	}

	// 3. Cache check: switching hostRoot on en1 preserves cached ExeVerified=true.
	emptyRoot := t.TempDir()
	en1.hostRoot = emptyRoot
	ev3 := &events.Event{
		Kind:     events.KindUnlink,
		Pid:      pid,
		Comm:     "enrich.test",
		Filename: "tmpfile",
	}
	en1.Apply(ev3)
	if !ev3.ExeVerified {
		t.Fatalf("case 3: expected cached ExeVerified=true, got false")
	}

	// 4. Exit eviction: KindExit clears cache, so next unlink re-checks against emptyRoot -> false.
	en1.Apply(&events.Event{Kind: events.KindExit, Pid: pid})
	ev4 := &events.Event{
		Kind:     events.KindUnlink,
		Pid:      pid,
		Comm:     "enrich.test",
		Filename: "tmpfile",
	}
	en1.Apply(ev4)
	if ev4.ExeVerified {
		t.Fatalf("case 4: expected ExeVerified=false after KindExit eviction, got true")
	}
}
