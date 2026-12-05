package events

import (
	"bytes"
	"encoding/binary"
	"encoding/json"
	"testing"
)

func TestRawEventSize(t *testing.T) {
	// Must match C `struct event` in bpf/common.h (2512 bytes, 8-byte aligned).
	got := binary.Size(rawEvent{})
	if got != 2512 {
		t.Fatalf("rawEvent size = %d, want 2512", got)
	}
}

func TestDecodeExtendedKinds(t *testing.T) {
	r := rawEvent{
		Kind:      uint8(KindBPF),
		Pid:       1234,
		Ppid:      100,
		Uid:       0,
		TsNs:      999,
		Flags:     5, // BPF_PROG_LOAD
		TargetPid: 42,
		AuxID:     7,
	}
	copy(r.Comm[:], "bpftool")
	copy(r.Filename[:], "evil_prog")

	var buf bytes.Buffer
	if err := binary.Write(&buf, binary.LittleEndian, &r); err != nil {
		t.Fatal(err)
	}
	ev, err := Decode(buf.Bytes())
	if err != nil {
		t.Fatal(err)
	}
	if ev.Kind != KindBPF || ev.Op != "BPF_PROG_LOAD" {
		t.Fatalf("unexpected kind/op: %v / %q", ev.Kind, ev.Op)
	}
	if ev.Comm != "bpftool" || ev.Filename != "evil_prog" || ev.AuxID != 7 {
		t.Fatalf("unexpected decoded fields: %+v", ev)
	}
}

func TestKindJSONRoundTrip(t *testing.T) {
	ev := Event{Kind: KindMount, Pid: 10, Filename: "/mnt/host", Target: "/dev/sda1"}
	b, err := json.Marshal(ev)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Contains(b, []byte(`"Kind":"mount"`)) {
		t.Fatalf("expected string Kind in JSON, got %s", b)
	}
	var out Event
	if err := json.Unmarshal(b, &out); err != nil {
		t.Fatal(err)
	}
	if out.Kind != KindMount {
		t.Fatalf("round-trip kind = %v, want mount", out.Kind)
	}
}
