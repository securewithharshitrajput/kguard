package rules

import (
	"bytes"
	"encoding/binary"
	"path/filepath"
	"testing"
	"time"

	"github.com/harry/kguard/internal/events"
)

func loadDefaultSet(t *testing.T) *Set {
	t.Helper()
	s, err := Load(filepath.Join("..", "..", "rules", "default.yaml"))
	if err != nil {
		t.Fatalf("load default.yaml: %v", err)
	}
	return s
}

func hasRuleID(hits []Rule, id string) bool {
	for _, h := range hits {
		if h.ID == id {
			return true
		}
	}
	return false
}

// Mirror of bpf/common.h struct event for binary Decode() round-trip testing.
type testRawEvent struct {
	Kind        uint8
	SubKind     uint8
	InContainer uint8
	_           [1]uint8
	Pid         uint32
	Ppid        uint32
	Uid         uint32
	Gid         uint32
	ExitCode    uint32
	TsNs        uint64
	Flags       uint64
	Saddr       uint32
	Daddr       uint32
	Sport       uint16
	Dport       uint16
	TargetPid   uint32
	TargetUid   uint32
	AuxID       uint32
	Comm        [16]byte
	Filename    [256]byte
	Args        [2048]byte
	Target      [128]byte
}

func decodeRaw(t *testing.T, r testRawEvent) *events.Event {
	t.Helper()
	var buf bytes.Buffer
	if err := binary.Write(&buf, binary.LittleEndian, &r); err != nil {
		t.Fatal(err)
	}
	ev, err := events.Decode(buf.Bytes())
	if err != nil {
		t.Fatalf("Decode failed: %v", err)
	}
	return ev
}

// TestIoUringHooksFire verifies FIX 3:
// io_uring_setup / io_uring_enter / io_uring_register decode cleanly and
// io-uring-activity fires on enter with to_submit >= 1 while honoring not_comm.
func TestIoUringHooksFire(t *testing.T) {
	en := NewEngine(loadDefaultSet(t))

	// Enter from non-standard process with to_submit=2 -> MUST fire.
	var r testRawEvent
	r.Kind = uint8(events.KindIoUring)
	r.SubKind = 2 // enter
	r.Pid = 5001
	r.AuxID = 3     // fd
	r.TargetPid = 2 // to_submit
	r.TargetUid = 1 // min_complete
	copy(r.Comm[:], "uring_evade")
	ev := decodeRaw(t, r)
	if ev.Op != "enter" || ev.ToSubmit != 2 || ev.MinComplete != 1 {
		t.Fatalf("unexpected decoded io_uring event: %+v", ev)
	}
	if hits := en.Evaluate(ev); !hasRuleID(hits, "io-uring-activity") {
		t.Fatalf("expected io-uring-activity to fire, got %+v", hits)
	}

	// Excluded daemon (postgres) -> MUST NOT fire.
	copy(r.Comm[:], "postgres\x00\x00\x00\x00\x00\x00\x00\x00")
	evExcluded := decodeRaw(t, r)
	if hits := en.Evaluate(evExcluded); hasRuleID(hits, "io-uring-activity") {
		t.Fatalf("expected postgres to be excluded from io-uring-activity")
	}

	// Setup op -> decodes op="setup", does not trigger enter-only rule.
	r.SubKind = 1
	copy(r.Comm[:], "uring_evade")
	evSetup := decodeRaw(t, r)
	if evSetup.Op != "setup" {
		t.Fatalf("expected Op=setup, got %q", evSetup.Op)
	}
	if hits := en.Evaluate(evSetup); hasRuleID(hits, "io-uring-activity") {
		t.Fatalf("expected setup op not to trigger enter-only rule")
	}
}

// TestFsconfigExploitArgsDetected verifies FIX 4 against the real CVE-2022-0185
// syscall pattern. The kernel caps fsconfig keys and values at 255 bytes
// (strndup_user(..., 256) in fs/fsopen.c), so an "oversized single argument"
// rule can never fire; the exploit instead repeats short FSCONFIG_SET_STRING
// calls until the legacy option buffer overflows. A normal mount (a few calls)
// must not fire.
func TestFsconfigExploitArgsDetected(t *testing.T) {
	en := NewEngine(loadDefaultSet(t))
	base := time.Date(2026, 12, 4, 12, 0, 0, 0, time.UTC)

	call := func(pid uint32, i int, key string, valLen uint32) *events.Event {
		var r testRawEvent
		r.Kind = uint8(events.KindFsconfig)
		r.Pid = pid
		r.Flags = 1 // FSCONFIG_SET_STRING
		r.TargetPid = uint32(len(key))
		r.TargetUid = valLen
		r.TsNs = uint64(base.Add(time.Duration(i) * 10 * time.Millisecond).UnixNano())
		copy(r.Comm[:], "exploit")
		copy(r.Filename[:], key)
		return decodeRaw(t, r)
	}

	first := call(6001, 0, "source", 255)
	if first.Op != "FSCONFIG_SET_STRING" || first.KeyLen != 6 || first.ValueLen != 255 {
		t.Fatalf("unexpected decoded fsconfig event: %+v", first)
	}
	if hasRuleID(en.Evaluate(first), "container-escape-fsconfig") {
		t.Fatal("fired on the first call")
	}
	for i := 1; i < 15; i++ {
		if hasRuleID(en.Evaluate(call(6001, i, "source", 255)), "container-escape-fsconfig") {
			t.Fatalf("fired early at call %d", i+1)
		}
	}
	if !hasRuleID(en.Evaluate(call(6001, 15, "source", 255)), "container-escape-fsconfig") {
		t.Fatal("expected container-escape-fsconfig on the 16th FSCONFIG_SET_STRING call within 10s")
	}

	// A normal overlay mount through the new mount API: a few options, one process.
	for i, key := range []string{"source", "lowerdir", "upperdir", "workdir"} {
		if hasRuleID(en.Evaluate(call(7001, i, key, 40)), "container-escape-fsconfig") {
			t.Fatalf("benign mount fired on option %q", key)
		}
	}
}

// TestChdirProcFdDetected verifies FIX 5:
// Container process calling chdir("/proc/self/fd/7") triggers container-cwd-escape
// (CVE-2024-21626), while host or normal chdir does not.
func TestChdirProcFdDetected(t *testing.T) {
	en := NewEngine(loadDefaultSet(t))

	// Container process: attribution comes from the in-kernel mount-ns flag
	// (InContainer), not a userspace /proc read, so it works for processes that
	// exit immediately.
	var r testRawEvent
	r.Kind = uint8(events.KindChdir)
	r.Pid = 7001
	r.InContainer = 1
	copy(r.Comm[:], "escape")
	copy(r.Filename[:], "/proc/self/fd/7")

	ev := decodeRaw(t, r)
	if !ev.InContainer {
		t.Fatalf("InContainer did not decode: %+v", ev)
	}
	if hits := en.Evaluate(ev); !hasRuleID(hits, "container-cwd-escape") {
		t.Fatalf("expected container-cwd-escape to fire, got %+v", hits)
	}

	// Host process (not containerized) must not trigger the container_only rule.
	r.InContainer = 0
	if hits := en.Evaluate(decodeRaw(t, r)); hasRuleID(hits, "container-cwd-escape") {
		t.Fatalf("host chdir must not trigger container_only rule")
	}
}

// TestModuleLoadDetected verifies FIX 6:
// init_module / finit_module triggers kernel-module-load for unexpected processes
// while excluding systemd-modules-load and modprobe.
func TestModuleLoadDetected(t *testing.T) {
	en := NewEngine(loadDefaultSet(t))

	var r testRawEvent
	r.Kind = uint8(events.KindModuleLoad)
	r.SubKind = 2 // finit_module
	r.Pid = 8001
	r.AuxID = 4
	copy(r.Comm[:], "insmod")
	copy(r.Filename[:], "nbd.ko")

	ev := decodeRaw(t, r)
	if ev.Op != "finit_module" || ev.Filename != "nbd.ko" {
		t.Fatalf("unexpected decoded module_load event: %+v", ev)
	}
	if hits := en.Evaluate(ev); !hasRuleID(hits, "kernel-module-load") {
		t.Fatalf("expected kernel-module-load to fire, got %+v", hits)
	}

	// Excluded modprobe -> must not fire.
	copy(r.Comm[:], "modprobe\x00\x00\x00\x00\x00\x00\x00\x00")
	evModprobe := decodeRaw(t, r)
	if hits := en.Evaluate(evModprobe); hasRuleID(hits, "kernel-module-load") {
		t.Fatalf("expected modprobe to be excluded from kernel-module-load")
	}
}

// TestUnlinkAndNamespaceHooks verifies FIX 7:
// > 100 unlinkat calls in 10s triggers mass-file-deletion, and setns/unshare
// with CLONE_NEWNS/CLONE_NEWPID/CLONE_NEWNET inside a container triggers
// namespace-escape-attempt.
func TestUnlinkAndNamespaceHooks(t *testing.T) {
	en := NewEngine(loadDefaultSet(t))
	base := time.Date(2026, 12, 4, 12, 0, 0, 0, time.UTC)

	// 100 unlinks must NOT fire (rule requires count_gt: 100).
	for i := 0; i < 100; i++ {
		var r testRawEvent
		r.Kind = uint8(events.KindUnlink)
		r.Pid = 9001
		r.TsNs = uint64(base.Add(time.Duration(i) * time.Millisecond).UnixNano())
		copy(r.Comm[:], "wiper")
		copy(r.Filename[:], "/var/log/syslog")
		ev := decodeRaw(t, r)
		if hits := en.Evaluate(ev); hasRuleID(hits, "mass-file-deletion") {
			t.Fatalf("mass-file-deletion fired early at count=%d", i+1)
		}
	}

	// 101st unlink within 10s MUST fire.
	var r101 testRawEvent
	r101.Kind = uint8(events.KindUnlink)
	r101.Pid = 9001
	r101.TsNs = uint64(base.Add(500 * time.Millisecond).UnixNano())
	copy(r101.Comm[:], "wiper")
	copy(r101.Filename[:], "/var/log/auth.log")
	if hits := en.Evaluate(decodeRaw(t, r101)); !hasRuleID(hits, "mass-file-deletion") {
		t.Fatalf("expected mass-file-deletion on 101st unlink, got %+v", hits)
	}

	// Namespace escape via unshare(CLONE_NEWNS | CLONE_NEWPID | CLONE_NEWNET) in container.
	var rns testRawEvent
	rns.Kind = uint8(events.KindNamespace)
	rns.SubKind = 2 // unshare
	rns.Pid = 9002
	rns.Flags = 0x00020000 | 0x20000000 | 0x40000000 // CLONE_NEWNS | CLONE_NEWPID | CLONE_NEWNET
	rns.InContainer = 1
	copy(rns.Comm[:], "unshare")
	evNS := decodeRaw(t, rns)
	if evNS.Op != "unshare" {
		t.Fatalf("expected Op=unshare, got %q", evNS.Op)
	}
	if hits := en.Evaluate(evNS); !hasRuleID(hits, "namespace-escape-attempt") {
		t.Fatalf("expected namespace-escape-attempt to fire, got %+v", hits)
	}

	// Host namespace call (not containerized) must not trigger container_only.
	rns.InContainer = 0
	if hits := en.Evaluate(decodeRaw(t, rns)); hasRuleID(hits, "namespace-escape-attempt") {
		t.Fatalf("host unshare must not trigger container_only rule")
	}

	// Container runtime (runc) creating namespaces during container start must
	// NOT alert, even though it is containerized and uses the watched flags.
	var rrunc testRawEvent
	rrunc.Kind = uint8(events.KindNamespace)
	rrunc.SubKind = 2
	rrunc.Pid = 9003
	rrunc.Flags = 0x00020000 | 0x20000000 | 0x40000000
	rrunc.InContainer = 1
	copy(rrunc.Comm[:], "runc:[1:CHILD]")
	if hits := en.Evaluate(decodeRaw(t, rrunc)); hasRuleID(hits, "namespace-escape-attempt") {
		t.Fatalf("runc container setup must not trigger namespace-escape-attempt (false positive), got %+v", hits)
	}
}
