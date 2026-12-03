// Package events defines the event types shared with the kernel-side eBPF
// programs and the decoder that turns raw ring-buffer bytes into Go values.
package events

import (
	"bytes"
	"encoding/binary"
	"encoding/json"
	"fmt"
	"net"
	"strings"
)

// Kind mirrors enum event_kind in bpf/common.h.
type Kind uint8

const (
	KindExec         Kind = 1
	KindExit         Kind = 2
	KindConnect      Kind = 3
	KindAccept       Kind = 4
	KindFile         Kind = 5
	KindMount        Kind = 6
	KindUmount       Kind = 7
	KindPtrace       Kind = 8
	KindPriv         Kind = 9
	KindBPF          Kind = 10
	KindTelemetryGap Kind = 11 // userspace-synthesized when ringbuf drops events
)

var kindNames = map[Kind]string{
	KindExec:         "exec",
	KindExit:         "exit",
	KindConnect:      "connect",
	KindAccept:       "accept",
	KindFile:         "file",
	KindMount:        "mount",
	KindUmount:       "umount",
	KindPtrace:       "ptrace",
	KindPriv:         "priv",
	KindBPF:          "bpf",
	KindTelemetryGap: "telemetry_gap",
}

var nameToKind = func() map[string]Kind {
	m := make(map[string]Kind, len(kindNames))
	for k, v := range kindNames {
		m[v] = k
	}
	return m
}()

// String returns the canonical lowercase name of k.
func (k Kind) String() string {
	if s, ok := kindNames[k]; ok {
		return s
	}
	return "unknown"
}

// ParseKind resolves a kind name (case-insensitive) to a Kind.
func ParseKind(s string) (Kind, bool) {
	k, ok := nameToKind[strings.ToLower(strings.TrimSpace(s))]
	return k, ok
}

// AllKindNames returns all supported event kind strings.
func AllKindNames() []string {
	out := make([]string, 0, len(kindNames))
	for k := KindExec; k <= KindTelemetryGap; k++ {
		if s, ok := kindNames[k]; ok {
			out = append(out, s)
		}
	}
	return out
}

// MarshalJSON encodes Kind as its canonical string name (e.g. "exec").
func (k Kind) MarshalJSON() ([]byte, error) {
	return json.Marshal(k.String())
}

// UnmarshalJSON decodes Kind from either a string name ("exec") or numeric code.
func (k *Kind) UnmarshalJSON(data []byte) error {
	var s string
	if err := json.Unmarshal(data, &s); err == nil {
		if parsed, ok := ParseKind(s); ok {
			*k = parsed
			return nil
		}
		return fmt.Errorf("unknown event kind %q", s)
	}
	var num uint8
	if err := json.Unmarshal(data, &num); err != nil {
		return err
	}
	*k = Kind(num)
	return nil
}

const (
	taskCommLen    = 16
	maxFilenameLen = 256
	maxArgsLen     = 256
	maxTargetLen   = 128

	ptraceOpPtrace  uint8 = 1
	ptraceOpVMReadv uint8 = 2

	privOpSetuid uint8 = 1
	privOpSetgid uint8 = 2
	privOpCapset uint8 = 3
)

// rawEvent matches `struct event` in bpf/common.h byte for byte (720 bytes).
// The eBPF target is little-endian on the architectures we support (x86_64, arm64).
type rawEvent struct {
	Kind      uint8
	SubKind   uint8
	_         [2]uint8
	Pid       uint32
	Ppid      uint32
	Uid       uint32
	Gid       uint32
	ExitCode  uint32
	TsNs      uint64
	Flags     uint64
	Saddr     uint32
	Daddr     uint32
	Sport     uint16
	Dport     uint16
	TargetPid uint32
	TargetUid uint32
	AuxID     uint32
	Comm      [taskCommLen]byte
	Filename  [maxFilenameLen]byte
	Args      [maxArgsLen]byte
	Target    [maxTargetLen]byte
}

// Event is the decoded, user-friendly form passed around the pipeline.
type Event struct {
	Kind      Kind     `json:"Kind"`
	SubKind   uint8    `json:"SubKind,omitempty"`
	Op        string   `json:"Op,omitempty"`
	Pid       uint32   `json:"Pid"`
	Ppid      uint32   `json:"Ppid"`
	Uid       uint32   `json:"Uid"`
	Gid       uint32   `json:"Gid"`
	ExitCode  uint32   `json:"ExitCode,omitempty"`
	TsNs      uint64   `json:"TsNs"`
	Flags     uint64   `json:"Flags,omitempty"`
	SrcIP     net.IP   `json:"SrcIP,omitempty"`
	DstIP     net.IP   `json:"DstIP,omitempty"`
	Sport     uint16   `json:"Sport,omitempty"`
	Dport     uint16   `json:"Dport,omitempty"`
	TargetPid uint32   `json:"TargetPid,omitempty"`
	TargetUid uint32   `json:"TargetUid,omitempty"`
	AuxID     uint32   `json:"AuxID,omitempty"`
	Comm      string   `json:"Comm,omitempty"`
	Filename  string   `json:"Filename,omitempty"`
	Args      []string `json:"Args,omitempty"`
	Target    string   `json:"Target,omitempty"`

	// Filled in later by the enrich stage or synthetic telemetry.
	Username     string   `json:"Username,omitempty"`
	ContainerID  string   `json:"ContainerID,omitempty"`
	Namespace    string   `json:"Namespace,omitempty"`
	PodName      string   `json:"PodName,omitempty"`
	ExeSHA256    string   `json:"ExeSHA256,omitempty"`
	ParentComm   string   `json:"ParentComm,omitempty"`
	Ancestry     []string `json:"Ancestry,omitempty"`
	DroppedCount uint64   `json:"DroppedCount,omitempty"`
}

// Decode parses one ring-buffer record into an Event.
func Decode(raw []byte) (*Event, error) {
	var r rawEvent
	want := binary.Size(&r)
	if len(raw) < want {
		return nil, fmt.Errorf("short event: got %d bytes, want %d", len(raw), want)
	}
	if err := binary.Read(bytes.NewReader(raw), binary.LittleEndian, &r); err != nil {
		return nil, err
	}

	e := &Event{
		Kind:      Kind(r.Kind),
		SubKind:   r.SubKind,
		Pid:       r.Pid,
		Ppid:      r.Ppid,
		Uid:       r.Uid,
		Gid:       r.Gid,
		ExitCode:  r.ExitCode,
		TsNs:      r.TsNs,
		Flags:     r.Flags,
		Sport:     r.Sport,
		Dport:     r.Dport,
		TargetPid: r.TargetPid,
		TargetUid: r.TargetUid,
		AuxID:     r.AuxID,
		Comm:      cstr(r.Comm[:]),
		Filename:  cstr(r.Filename[:]),
		Target:    cstr(r.Target[:]),
	}
	if e.Kind == KindMount {
		// For mount, args buffer carries a single NUL-terminated fstype string.
		if fstype := cstr(r.Args[:]); fstype != "" {
			e.Args = []string{fstype}
		}
	} else {
		e.Args = splitArgs(r.Args[:])
	}
	if r.Saddr != 0 || r.Daddr != 0 {
		e.SrcIP = ipv4(r.Saddr)
		e.DstIP = ipv4(r.Daddr)
	}
	e.Op = resolveOp(e.Kind, e.SubKind, e.Flags)
	return e, nil
}

func resolveOp(kind Kind, subKind uint8, flags uint64) string {
	switch kind {
	case KindPtrace:
		switch subKind {
		case ptraceOpPtrace:
			return "ptrace"
		case ptraceOpVMReadv:
			return "process_vm_readv"
		}
	case KindPriv:
		switch subKind {
		case privOpSetuid:
			return "setuid"
		case privOpSetgid:
			return "setgid"
		case privOpCapset:
			return "capset"
		}
	case KindBPF:
		return bpfCmdName(uint32(flags))
	}
	return ""
}

var bpfCmdNames = map[uint32]string{
	0:  "BPF_MAP_CREATE",
	1:  "BPF_MAP_LOOKUP_ELEM",
	2:  "BPF_MAP_UPDATE_ELEM",
	3:  "BPF_MAP_DELETE_ELEM",
	4:  "BPF_MAP_GET_NEXT_KEY",
	5:  "BPF_PROG_LOAD",
	6:  "BPF_OBJ_PIN",
	7:  "BPF_OBJ_GET",
	8:  "BPF_PROG_ATTACH",
	9:  "BPF_PROG_DETACH",
	10: "BPF_PROG_RUN",
	11: "BPF_PROG_GET_NEXT_ID",
	12: "BPF_MAP_GET_NEXT_ID",
	13: "BPF_PROG_GET_FD_BY_ID",
	14: "BPF_MAP_GET_FD_BY_ID",
	15: "BPF_OBJ_GET_INFO_BY_FD",
	17: "BPF_RAW_TRACEPOINT_OPEN",
	21: "BPF_MAP_LOOKUP_AND_DELETE_ELEM",
	22: "BPF_MAP_FREEZE",
	28: "BPF_LINK_CREATE",
	29: "BPF_LINK_UPDATE",
	34: "BPF_LINK_DETACH",
	35: "BPF_PROG_BIND_MAP",
}

func bpfCmdName(cmd uint32) string {
	if s, ok := bpfCmdNames[cmd]; ok {
		return s
	}
	return fmt.Sprintf("BPF_CMD_%d", cmd)
}

func ipv4(addr uint32) net.IP {
	b := make([]byte, 4)
	binary.LittleEndian.PutUint32(b, addr)
	return net.IPv4(b[0], b[1], b[2], b[3])
}

func cstr(b []byte) string {
	if i := bytes.IndexByte(b, 0); i >= 0 {
		b = b[:i]
	}
	return string(b)
}

func splitArgs(b []byte) []string {
	b = bytes.TrimRight(b, "\x00")
	if len(b) == 0 {
		return nil
	}
	parts := bytes.Split(b, []byte{0})
	out := make([]string, 0, len(parts))
	for _, p := range parts {
		if len(p) > 0 {
			out = append(out, string(p))
		}
	}
	return out
}
