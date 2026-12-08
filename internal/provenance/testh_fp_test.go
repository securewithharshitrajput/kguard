package provenance

import (
	"net"
	"path/filepath"
	"testing"
	"time"

	"github.com/harry/kguard/internal/events"
	"github.com/harry/kguard/internal/rules"
)

func TestTestHProvenanceContainerScoping(t *testing.T) {
	rs, err := rules.Load(filepath.Join("..", "..", "rules", "default.yaml"))
	if err != nil {
		t.Fatalf("load default.yaml: %v", err)
	}
	hasCredChain := func(hits []rules.Rule) bool {
		for _, r := range hits {
			if r.ID == "credential-dump-exfil-chain" {
				return true
			}
		}
		return false
	}

	g := New()
	base := uint64(time.Date(2026, 12, 7, 12, 0, 0, 0, time.UTC).UnixNano())

	// 1. Host shell: bash pid 100, ppid 1, no container.
	g.Record(&events.Event{
		Kind: events.KindExec,
		Pid:  100,
		Ppid: 1,
		Comm: "bash",
		TsNs: base,
	})
	// 2. Host sudo (pid 101, ppid 100) opens /etc/shadow.
	g.Record(&events.Event{
		Kind:       events.KindFile,
		Pid:        101,
		Ppid:       100,
		Comm:       "sudo",
		ParentComm: "bash",
		Filename:   "/etc/shadow",
		TsNs:       base + 1e9,
	})
	// 3. Host dnf5 (pid 102, ppid 100) connects to 185.199.108.153:443.
	g.Record(&events.Event{
		Kind:       events.KindConnect,
		Pid:        102,
		Ppid:       100,
		Comm:       "dnf5",
		ParentComm: "bash",
		DstIP:      net.ParseIP("185.199.108.153"),
		Dport:      443,
		TsNs:       base + 2e9,
	})
	// 4. Container ctrA: exec sh pid 200, ppid 1, ContainerID ctrA.
	g.Record(&events.Event{
		Kind:        events.KindExec,
		Pid:         200,
		Ppid:        1,
		Comm:        "sh",
		ContainerID: "ctrA",
		TsNs:        base + 3e9,
	})
	// 5. conmon pid 300, ppid 1, ContainerID "".
	g.Record(&events.Event{
		Kind: events.KindExec,
		Pid:  300,
		Ppid: 1,
		Comm: "conmon",
		TsNs: base + 4e9,
	})

	// 6a. Mount event from pid 300 (no container): must NOT fire.
	evMount := &events.Event{
		Kind:     events.KindMount,
		Pid:      300,
		Ppid:     1,
		Comm:     "conmon",
		Filename: "/tmp/mnt",
		TsNs:     base + 5e9,
	}
	g.Record(evMount)
	if hasCredChain(g.MatchPatterns(evMount, rs)) {
		t.Fatalf("credential-dump-exfil-chain must NOT fire on host conmon mount")
	}

	// 6b. Connect event from pid 200 in ctrA to 185.199.108.153: must NOT fire
	// (the /etc/shadow read happened on the host, not in ctrA).
	evCtrAConn := &events.Event{
		Kind:        events.KindConnect,
		Pid:         200,
		Ppid:        1,
		Comm:        "sh",
		ContainerID: "ctrA",
		DstIP:       net.ParseIP("185.199.108.153"),
		Dport:       4444,
		TsNs:        base + 6e9,
	}
	g.Record(evCtrAConn)
	if hasCredChain(g.MatchPatterns(evCtrAConn, rs)) {
		t.Fatalf("credential-dump-exfil-chain must NOT fire on ctrA using host /etc/shadow")
	}

	// Positive sibling case in ctrB: sh (400) -> cat (401) reads /etc/shadow,
	// sh (400) -> curl (402) connects to 185.199.108.153:4444.
	g.Record(&events.Event{
		Kind:        events.KindExec,
		Pid:         400,
		Ppid:        1,
		Comm:        "sh",
		ContainerID: "ctrB",
		TsNs:        base + 7e9,
	})
	g.Record(&events.Event{
		Kind:        events.KindFile,
		Pid:         401,
		Ppid:        400,
		Comm:        "cat",
		ParentComm:  "sh",
		Filename:    "/etc/shadow",
		ContainerID: "ctrB",
		TsNs:        base + 8e9,
	})
	evCurl := &events.Event{
		Kind:        events.KindConnect,
		Pid:         402,
		Ppid:        400,
		Comm:        "curl",
		ParentComm:  "sh",
		DstIP:       net.ParseIP("185.199.108.153"),
		Dport:       4444,
		ContainerID: "ctrB",
		TsNs:        base + 9e9,
	}
	g.Record(evCurl)
	if !hasCredChain(g.MatchPatterns(evCurl, rs)) {
		t.Fatalf("credential-dump-exfil-chain MUST fire for ctrB sibling shadow read + exfil")
	}
}
