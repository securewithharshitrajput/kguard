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
	KindIoUring      Kind = 11
	KindFsconfig     Kind = 12
	KindChdir        Kind = 13
	KindModuleLoad   Kind = 14
	KindUnlink       Kind = 15
	KindNamespace    Kind = 16
	KindSocket       Kind = 17
	KindTelemetryGap Kind = 18 // userspace-synthesized when ringbuf drops events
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
	KindIoUring:      "io_uring",
	KindFsconfig:     "fsconfig",
	KindChdir:        "chdir",
	KindModuleLoad:   "module_load",
	KindUnlink:       "unlink",
	KindNamespace:    "namespace",
	KindSocket:       "socket",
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
	maxArgsLen     = 2048
	maxTargetLen   = 128

	ptraceOpPtrace  uint8 = 1
	ptraceOpVMReadv uint8 = 2

	privOpSetuid uint8 = 1
	privOpSetgid uint8 = 2
	privOpCapset uint8 = 3

	ioUringOpSetup    uint8 = 1
	ioUringOpEnter    uint8 = 2
	ioUringOpRegister uint8 = 3

	moduleOpInit  uint8 = 1
	moduleOpFinit uint8 = 2

	nsOpSetns   uint8 = 1
	nsOpUnshare uint8 = 2

	unlinkOpUnlinkat uint8 = 1
	unlinkOpUnlink   uint8 = 2
	unlinkOpRmdir    uint8 = 3
)

// rawEvent matches `struct event` in bpf/common.h byte for byte (2512 bytes).
// The eBPF target is little-endian on the architectures we support (x86_64, arm64).
type rawEvent struct {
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
	Comm        [taskCommLen]byte
	Filename    [maxFilenameLen]byte
	Args        [maxArgsLen]byte
	Target      [maxTargetLen]byte
}

// Event is the decoded, user-friendly form passed around the pipeline.
type Event struct {
	Kind        Kind     `json:"Kind"`
	SubKind     uint8    `json:"SubKind,omitempty"`
	InContainer bool     `json:"InContainer,omitempty"`
	UserNS      bool     `json:"UserNS,omitempty"`
	Op          string   `json:"Op,omitempty"`
	Pid         uint32   `json:"Pid"`
	Ppid        uint32   `json:"Ppid"`
	Uid         uint32   `json:"Uid"`
	Gid         uint32   `json:"Gid"`
	ExitCode    uint32   `json:"ExitCode,omitempty"`
	TsNs        uint64   `json:"TsNs"`
	Flags       uint64   `json:"Flags,omitempty"`
	SrcIP       net.IP   `json:"SrcIP,omitempty"`
	DstIP       net.IP   `json:"DstIP,omitempty"`
	Sport       uint16   `json:"Sport,omitempty"`
	Dport       uint16   `json:"Dport,omitempty"`
	TargetPid   uint32   `json:"TargetPid,omitempty"`
	TargetUid   uint32   `json:"TargetUid,omitempty"`
	AuxID       uint32   `json:"AuxID,omitempty"`
	Comm        string   `json:"Comm,omitempty"`
	Filename    string   `json:"Filename,omitempty"`
	Args        []string `json:"Args,omitempty"`
	Target      string   `json:"Target,omitempty"`

	// Filled in later by the enrich stage or synthetic telemetry.
	Username    string `json:"Username,omitempty"`
	ContainerID string `json:"ContainerID,omitempty"`
	Namespace   string `json:"Namespace,omitempty"`
	PodName     string `json:"PodName,omitempty"`
	ExeSHA256   string `json:"ExeSHA256,omitempty"`
	Exe         string `json:"Exe,omitempty"`
	// ExeVerified is true only when the enricher confirmed that the running binary
	// (/proc/<pid>/exe) is the same file (device + inode) as Exe in the host root
	// (/proc/1/root + Exe). not_exe allowlists apply only to verified paths.
	ExeVerified  bool     `json:"ExeVerified,omitempty"`
	ParentComm   string   `json:"ParentComm,omitempty"`
	Ancestry     []string `json:"Ancestry,omitempty"`
	DroppedCount uint64   `json:"DroppedCount,omitempty"`

	// Decoded semantic counters for io_uring and fsconfig.
	ToSubmit    uint32 `json:"ToSubmit,omitempty"`
	MinComplete uint32 `json:"MinComplete,omitempty"`
	KeyLen      uint32 `json:"KeyLen,omitempty"`
	ValueLen    uint32 `json:"ValueLen,omitempty"`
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
		Kind:        Kind(r.Kind),
		SubKind:     r.SubKind,
		Pid:         r.Pid,
		Ppid:        r.Ppid,
		Uid:         r.Uid,
		Gid:         r.Gid,
		ExitCode:    r.ExitCode,
		TsNs:        r.TsNs,
		Flags:       r.Flags,
		Sport:       r.Sport,
		Dport:       r.Dport,
		TargetPid:   r.TargetPid,
		TargetUid:   r.TargetUid,
		AuxID:       r.AuxID,
		Comm:        cstr(r.Comm[:]),
		Filename:    cstr(r.Filename[:]),
		Target:      cstr(r.Target[:]),
		InContainer: r.InContainer&0x1 != 0,
		UserNS:      r.InContainer&0x2 != 0,
	}
	if e.Kind == KindMount || e.Kind == KindModuleLoad {
		// For mount / module_load, args buffer carries a single NUL-terminated string (fstype / param_values).
		if single := cstr(r.Args[:]); single != "" {
			e.Args = []string{single}
		}
	} else {
		e.Args = splitArgs(r.Args[:])
	}
	switch e.Kind {
	case KindIoUring:
		if e.SubKind == ioUringOpEnter {
			e.ToSubmit = r.TargetPid
			e.MinComplete = r.TargetUid
		}
	case KindFsconfig:
		e.KeyLen = r.TargetPid
		e.ValueLen = r.TargetUid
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
	case KindIoUring:
		switch subKind {
		case ioUringOpSetup:
			return "setup"
		case ioUringOpEnter:
			return "enter"
		case ioUringOpRegister:
			return "register"
		}
	case KindFsconfig:
		return fsconfigCmdName(uint32(flags))
	case KindModuleLoad:
		switch subKind {
		case moduleOpInit:
			return "init_module"
		case moduleOpFinit:
			return "finit_module"
		}
	case KindNamespace:
		switch subKind {
		case nsOpSetns:
			return "setns"
		case nsOpUnshare:
			return "unshare"
		}
	case KindUnlink:
		switch subKind {
		case unlinkOpUnlinkat:
			return "unlinkat"
		case unlinkOpUnlink:
			return "unlink"
		case unlinkOpRmdir:
			return "rmdir"
		}
	case KindSocket:
		if subKind == 38 {
			return "af_alg"
		}
		return fmt.Sprintf("family_%d", subKind)
	}
	return ""
}

var fsconfigCmdNames = map[uint32]string{
	0: "FSCONFIG_SET_FLAG",
	1: "FSCONFIG_SET_STRING",
	2: "FSCONFIG_SET_BINARY",
	3: "FSCONFIG_SET_PATH",
	4: "FSCONFIG_SET_PATH_EMPTY",
	5: "FSCONFIG_SET_FD",
	6: "FSCONFIG_CMD_CREATE",
	7: "FSCONFIG_CMD_RECONFIGURE",
	8: "FSCONFIG_CMD_CREATE_EXCL",
}

func fsconfigCmdName(cmd uint32) string {
	if s, ok := fsconfigCmdNames[cmd]; ok {
		return s
	}
	return fmt.Sprintf("FSCONFIG_CMD_%d", cmd)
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
