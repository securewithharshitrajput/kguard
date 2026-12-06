// Package loader compiles-in the eBPF objects (via bpf2go) and attaches the
// programs to their kernel hooks. It exposes the ring buffer as a stream of
// raw event byte slices, runtime filter configuration, loss-accounting stats,
// and loaded object IDs for self-protection.
package loader

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"sync"
	"syscall"

	"github.com/cilium/ebpf"
	"github.com/cilium/ebpf/link"
	"github.com/cilium/ebpf/ringbuf"
	"github.com/cilium/ebpf/rlimit"
	"github.com/harry/kguard/internal/events"
)

//go:generate go run github.com/cilium/ebpf/cmd/bpf2go -cc clang -cflags "-O2 -g -Wall -Wno-missing-declarations -Wno-address-of-packed-member" -target amd64,arm64 kguard ../../bpf/kguard.bpf.c -- -I../../bpf

const (
	maxFilePrefixes = 16
	maxPrefixLen    = 60
	maxEventKinds   = 20
)

// bpfConfig mirrors `struct kguard_config` in bpf/common.h.
type bpfConfig struct {
	SelfPID       uint32
	FilterLevel   uint32
	FilterOpenAll uint32
	NumPrefixes   uint32
	HostMntNSInum uint32
}

// bpfPathPrefix mirrors `struct path_prefix` in bpf/common.h.
type bpfPathPrefix struct {
	Len    uint32
	Prefix [maxPrefixLen]byte
}

// bpfStats mirrors `struct kguard_stats` in bpf/common.h.
type bpfStats struct {
	Received               [maxEventKinds]uint64
	Dropped                uint64
	Filtered               uint64
	RingbufReserveFailures uint64
	StringReadFailures     uint64
}

// Stats holds aggregated kernel-side telemetry counts across all CPUs.
type Stats struct {
	ReceivedByKind         map[events.Kind]uint64
	TotalReceived          uint64
	Dropped                uint64
	Filtered               uint64
	RingbufReserveFailures uint64
	StringReadFailures     uint64
}

// Options configures eBPF attachment and in-kernel filtering behavior.
type Options struct {
	FilterOpenAll bool
	FilePrefixes  []string
	PinPath       string
	RingBufBytes  uint32 // overrides default 512 KiB ring buffer size (e.g. 65536 for 64 KiB tests)
}

// Loader owns the loaded objects and attached links.
type Loader struct {
	objs     kguardObjects
	links    []link.Link
	extraFDs []int
	reader   *ringbuf.Reader

	readerMu sync.RWMutex
	cfgMu    sync.Mutex
	cfg      bpfConfig
}

// New removes the memlock limit, loads the objects, applies initial filter
// configuration, attaches every program, and opens the ring buffer.
func New(opts ...Options) (*Loader, error) {
	if err := rlimit.RemoveMemlock(); err != nil {
		return nil, fmt.Errorf("remove memlock: %w", err)
	}

	var opt Options
	if len(opts) > 0 {
		opt = opts[0]
	}
	if opt.RingBufBytes == 0 {
		if envSize := os.Getenv("KGUARD_RINGBUF_SIZE"); envSize != "" {
			if n, err := strconv.ParseUint(envSize, 10, 32); err == nil && n > 0 {
				opt.RingBufBytes = uint32(n)
			}
		}
	}

	l := &Loader{}
	spec, err := loadKguard()
	if err != nil {
		return nil, fmt.Errorf("load bpf spec: %w", err)
	}
	if opt.RingBufBytes > 0 {
		if m, ok := spec.Maps["events"]; ok {
			m.MaxEntries = opt.RingBufBytes
		}
	}
	if err := spec.LoadAndAssign(&l.objs, nil); err != nil {
		return nil, fmt.Errorf("load bpf objects: %w", err)
	}

	l.cfg = bpfConfig{
		SelfPID:       uint32(os.Getpid()),
		HostMntNSInum: hostMntNSInum(),
	}
	if opt.FilterOpenAll {
		l.cfg.FilterOpenAll = 1
	}
	if err := l.SetFilePrefixes(opt.FilePrefixes); err != nil {
		l.Close()
		return nil, err
	}

	if err := l.attach(); err != nil {
		l.Close()
		return nil, err
	}

	if opt.PinPath != "" {
		if err := l.PinMaps(opt.PinPath); err != nil {
			fmt.Fprintf(os.Stderr, "warning: pin maps to %s failed: %v\n", opt.PinPath, err)
		}
	}

	rd, err := ringbuf.NewReader(l.objs.Events)
	if err != nil {
		l.Close()
		return nil, fmt.Errorf("open ringbuf: %w", err)
	}
	l.reader = rd
	return l, nil
}

// HookBinder abstracts tracepoint, kprobe, and fentry attachment so F5 unavailable-hook
// recovery can be tested without root / CAP_BPF.
type HookBinder interface {
	AttachTracepoint(group, name string, prog *ebpf.Program) (link.Link, error)
	AttachTracing(prog *ebpf.Program) (link.Link, error)
	AttachKretprobe(symbol string, prog *ebpf.Program) (link.Link, error)
}

type kernelHookBinder struct {
	extraFDs *[]int
}

func (k kernelHookBinder) AttachTracepoint(group, name string, prog *ebpf.Program) (link.Link, error) {
	lk, err := link.Tracepoint(group, name, prog, nil)
	if err != nil {
		return nil, err
	}
	if fds, extraErr := attachTracepointExtraCPUs(group, name, prog); extraErr == nil && len(fds) > 0 && k.extraFDs != nil {
		*k.extraFDs = append(*k.extraFDs, fds...)
	}
	return lk, nil
}

func (kernelHookBinder) AttachTracing(prog *ebpf.Program) (link.Link, error) {
	return link.AttachTracing(link.TracingOptions{Program: prog})
}

func (kernelHookBinder) AttachKretprobe(symbol string, prog *ebpf.Program) (link.Link, error) {
	return link.Kretprobe(symbol, prog, nil)
}

func (l *Loader) attach() error {
	_, err := l.attachWithBinder(kernelHookBinder{extraFDs: &l.extraFDs}, os.Stderr)
	return err
}

// AttachResult summarizes attached vs skipped optional hooks.
type AttachResult struct {
	Attached int
	Warnings []string
}

func (l *Loader) attachWithBinder(binder HookBinder, warnOut *os.File) (AttachResult, error) {
	var res AttachResult
	requiredTP := []struct {
		group string
		name  string
		prog  *ebpf.Program
	}{
		{"sched", "sched_process_exec", l.objs.HandleExec},
		{"sched", "sched_process_exit", l.objs.HandleExit},
	}
	for _, tp := range requiredTP {
		lk, err := binder.AttachTracepoint(tp.group, tp.name, tp.prog)
		if err != nil {
			return res, fmt.Errorf("attach %s/%s tracepoint: %w", tp.group, tp.name, err)
		}
		if lk != nil {
			l.links = append(l.links, lk)
		}
		res.Attached++
	}

	optionalTP := []struct {
		group string
		name  string
		prog  *ebpf.Program
	}{
		{"syscalls", "sys_enter_mount", l.objs.HandleMount},
		{"syscalls", "sys_enter_umount", l.objs.HandleUmount},
		{"syscalls", "sys_enter_ptrace", l.objs.HandlePtrace},
		{"syscalls", "sys_enter_process_vm_readv", l.objs.HandleProcessVmReadv},
		{"syscalls", "sys_enter_setuid", l.objs.HandleSetuid},
		{"syscalls", "sys_enter_setgid", l.objs.HandleSetgid},
		{"syscalls", "sys_enter_capset", l.objs.HandleCapset},
		{"syscalls", "sys_enter_bpf", l.objs.HandleBpf},
		{"syscalls", "sys_enter_io_uring_setup", l.objs.HandleIoUringSetup},
		{"syscalls", "sys_enter_io_uring_enter", l.objs.HandleIoUringEnter},
		{"syscalls", "sys_enter_io_uring_register", l.objs.HandleIoUringRegister},
		{"syscalls", "sys_enter_fsconfig", l.objs.HandleFsconfig},
		{"syscalls", "sys_enter_chdir", l.objs.HandleChdir},
		{"syscalls", "sys_enter_init_module", l.objs.HandleInitModule},
		{"syscalls", "sys_enter_finit_module", l.objs.HandleFinitModule},
		{"syscalls", "sys_enter_unlinkat", l.objs.HandleUnlinkat},
		{"syscalls", "sys_enter_unlink", l.objs.HandleUnlink},
		{"syscalls", "sys_enter_rmdir", l.objs.HandleRmdir},
		{"syscalls", "sys_enter_setns", l.objs.HandleSetns},
		{"syscalls", "sys_enter_unshare", l.objs.HandleUnshare},
	}
	for _, tp := range optionalTP {
		lk, err := binder.AttachTracepoint(tp.group, tp.name, tp.prog)
		if err != nil {
			msg := fmt.Sprintf("warning: %s/%s hook unavailable: %v", tp.group, tp.name, err)
			res.Warnings = append(res.Warnings, msg)
			if warnOut != nil {
				fmt.Fprintln(warnOut, msg)
			}
		} else {
			if lk != nil {
				l.links = append(l.links, lk)
			}
			res.Attached++
		}
	}

	if fo, err := binder.AttachTracing(l.objs.HandleOpenat); err != nil {
		msg := fmt.Sprintf("warning: do_sys_openat2 hook unavailable (falling back to sys_enter_openat2): %v", err)
		res.Warnings = append(res.Warnings, msg)
		if warnOut != nil {
			fmt.Fprintln(warnOut, msg)
		}
		if tp, tpErr := binder.AttachTracepoint("syscalls", "sys_enter_openat2", l.objs.HandleOpenat2); tpErr != nil {
			tpMsg := fmt.Sprintf("warning: syscalls/sys_enter_openat2 hook unavailable: %v", tpErr)
			res.Warnings = append(res.Warnings, tpMsg)
			if warnOut != nil {
				fmt.Fprintln(warnOut, tpMsg)
			}
		} else {
			if tp != nil {
				l.links = append(l.links, tp)
			}
			res.Attached++
		}
	} else {
		if fo != nil {
			l.links = append(l.links, fo)
		}
		res.Attached++
	}

	if fc, err := binder.AttachTracing(l.objs.HandleConnect); err != nil {
		msg := fmt.Sprintf("warning: tcp_connect hook unavailable (network connect events off): %v", err)
		res.Warnings = append(res.Warnings, msg)
		if warnOut != nil {
			fmt.Fprintln(warnOut, msg)
		}
	} else {
		if fc != nil {
			l.links = append(l.links, fc)
		}
		res.Attached++
	}
	if fa, err := binder.AttachKretprobe("inet_csk_accept", l.objs.HandleAccept); err != nil {
		msg := fmt.Sprintf("warning: inet_csk_accept hook unavailable (network accept events off): %v", err)
		res.Warnings = append(res.Warnings, msg)
		if warnOut != nil {
			fmt.Fprintln(warnOut, msg)
		}
	} else {
		if fa != nil {
			l.links = append(l.links, fa)
		}
		res.Attached++
	}

	if fs, err := binder.AttachTracing(l.objs.HandleSockCreate); err != nil {
		msg := fmt.Sprintf("warning: __sock_create hook unavailable (falling back to sys_enter_socket; io_uring IORING_OP_SOCKET not covered): %v", err)
		res.Warnings = append(res.Warnings, msg)
		if warnOut != nil {
			fmt.Fprintln(warnOut, msg)
		}
		if tp, tpErr := binder.AttachTracepoint("syscalls", "sys_enter_socket", l.objs.HandleSocketTp); tpErr != nil {
			tpMsg := fmt.Sprintf("warning: syscalls/sys_enter_socket hook unavailable: %v", tpErr)
			res.Warnings = append(res.Warnings, tpMsg)
			if warnOut != nil {
				fmt.Fprintln(warnOut, tpMsg)
			}
		} else {
			if tp != nil {
				l.links = append(l.links, tp)
			}
			res.Attached++
		}
	} else {
		if fs != nil {
			l.links = append(l.links, fs)
		}
		res.Attached++
	}
	return res, nil
}

// SetFilePrefixes pushes up to 16 path prefixes into the in-kernel openat filter map.
func (l *Loader) SetFilePrefixes(prefixes []string) error {
	l.cfgMu.Lock()
	defer l.cfgMu.Unlock()

	var count uint32
	for _, p := range prefixes {
		if p == "" || count >= maxFilePrefixes {
			continue
		}
		if len(p) > maxPrefixLen {
			p = p[:maxPrefixLen]
		}
		var entry bpfPathPrefix
		entry.Len = uint32(len(p))
		copy(entry.Prefix[:], p)
		idx := count
		if err := l.objs.FilePrefixMap.Put(&idx, &entry); err != nil {
			return fmt.Errorf("update file_prefix_map[%d]: %w", idx, err)
		}
		count++
	}
	l.cfg.NumPrefixes = count
	return l.writeConfigLocked()
}

// SetFilterLevel dynamically updates the in-kernel backpressure filter level
// (0=normal, 1=prefixes-only, 2=critical-only).
func (l *Loader) SetFilterLevel(level uint32) error {
	l.cfgMu.Lock()
	defer l.cfgMu.Unlock()
	if l.cfg.FilterLevel == level {
		return nil
	}
	l.cfg.FilterLevel = level
	return l.writeConfigLocked()
}

func (l *Loader) writeConfigLocked() error {
	var zero uint32
	if err := l.objs.ConfigMap.Put(&zero, &l.cfg); err != nil {
		return fmt.Errorf("update config_map: %w", err)
	}
	return nil
}

// SetInitialized flips the kernel-side initialized_map gate to 1 so hooks begin
// emitting events. Callers should invoke this ONLY after all hooks are attached and
// the ring-buffer consumer is running.
func (l *Loader) SetInitialized() error {
	if l.objs.InitializedMap == nil {
		return nil
	}
	var zero uint32
	one := uint32(1)
	if err := l.objs.InitializedMap.Put(&zero, &one); err != nil {
		return fmt.Errorf("update initialized_map: %w", err)
	}
	return nil
}

// hostMntNSInum returns the mount-namespace inode of PID 1, used by the eBPF
// programs to flag any task in a different mount namespace as containerized.
// Returns 0 (detection disabled) if it cannot be read, e.g. when kguard itself
// runs inside a container without host PID visibility.
func hostMntNSInum() uint32 {
	var st syscall.Stat_t
	if err := syscall.Stat("/proc/1/ns/mnt", &st); err != nil {
		return 0
	}
	return uint32(st.Ino)
}

// Stats aggregates per-CPU telemetry counters from the kernel stats_map.
func (l *Loader) Stats() (Stats, error) {
	var zero uint32
	var perCPU []bpfStats
	if err := l.objs.StatsMap.Lookup(&zero, &perCPU); err != nil {
		return Stats{}, err
	}
	out := Stats{
		ReceivedByKind: make(map[events.Kind]uint64),
	}
	for _, cpu := range perCPU {
		out.Dropped += cpu.Dropped
		out.Filtered += cpu.Filtered
		out.RingbufReserveFailures += cpu.RingbufReserveFailures
		out.StringReadFailures += cpu.StringReadFailures
		for k := 1; k < maxEventKinds; k++ {
			if cpu.Received[k] > 0 {
				kind := events.Kind(k)
				out.ReceivedByKind[kind] += cpu.Received[k]
				out.TotalReceived += cpu.Received[k]
			}
		}
	}
	return out, nil
}

// RingBufCapacity returns the configured ring buffer byte capacity.
func (l *Loader) RingBufCapacity() int {
	if l.reader == nil {
		return 0
	}
	return l.reader.BufferSize()
}

// ProgramIDs returns the kernel IDs of all loaded kguard eBPF programs.
func (l *Loader) ProgramIDs() []uint32 {
	progs := []*ebpf.Program{
		l.objs.HandleExec,
		l.objs.HandleExit,
		l.objs.HandleConnect,
		l.objs.HandleAccept,
		l.objs.HandleOpenat,
		l.objs.HandleOpenat2,
		l.objs.HandleMount,
		l.objs.HandleUmount,
		l.objs.HandlePtrace,
		l.objs.HandleProcessVmReadv,
		l.objs.HandleSetuid,
		l.objs.HandleSetgid,
		l.objs.HandleCapset,
		l.objs.HandleBpf,
		l.objs.HandleIoUringSetup,
		l.objs.HandleIoUringEnter,
		l.objs.HandleIoUringRegister,
		l.objs.HandleFsconfig,
		l.objs.HandleChdir,
		l.objs.HandleInitModule,
		l.objs.HandleFinitModule,
		l.objs.HandleUnlinkat,
		l.objs.HandleUnlink,
		l.objs.HandleRmdir,
		l.objs.HandleSetns,
		l.objs.HandleUnshare,
		l.objs.HandleSockCreate,
		l.objs.HandleSocketTp,
	}
	var ids []uint32
	for _, p := range progs {
		if p == nil {
			continue
		}
		if info, err := p.Info(); err == nil {
			if id, ok := info.ID(); ok {
				ids = append(ids, uint32(id))
			}
		}
	}
	return ids
}

// MapIDs returns the kernel IDs of all loaded kguard eBPF maps.
func (l *Loader) MapIDs() []uint32 {
	maps := []*ebpf.Map{
		l.objs.Events,
		l.objs.Scratch,
		l.objs.ZeroEventMap,
		l.objs.FsconfigScratch,
		l.objs.InitializedMap,
		l.objs.ConfigMap,
		l.objs.FilePrefixMap,
		l.objs.StatsMap,
	}
	var ids []uint32
	for _, m := range maps {
		if m == nil {
			continue
		}
		if info, err := m.Info(); err == nil {
			if id, ok := info.ID(); ok {
				ids = append(ids, uint32(id))
			}
		}
	}
	return ids
}

// PinMaps pins kguard's BPF maps under dir (e.g. /sys/fs/bpf/kguard).
func (l *Loader) PinMaps(dir string) error {
	if err := os.MkdirAll(dir, 0750); err != nil {
		return err
	}
	pins := map[string]*ebpf.Map{
		"events":          l.objs.Events,
		"config_map":      l.objs.ConfigMap,
		"file_prefix_map": l.objs.FilePrefixMap,
		"stats_map":       l.objs.StatsMap,
		"initialized_map": l.objs.InitializedMap,
	}
	for name, m := range pins {
		if m == nil {
			continue
		}
		path := filepath.Join(dir, name)
		_ = os.Remove(path)
		if err := m.Pin(path); err != nil {
			return fmt.Errorf("pin %s: %w", name, err)
		}
	}
	return nil
}

// Read blocks for the next raw event record. It returns ringbuf.ErrClosed
// after Close is called, which the caller should treat as a clean shutdown.
func (l *Loader) Read() ([]byte, error) {
	l.readerMu.RLock()
	rd := l.reader
	l.readerMu.RUnlock()
	if rd == nil {
		return nil, ringbuf.ErrClosed
	}
	rec, err := rd.Read()
	if err != nil {
		return nil, err
	}
	return rec.RawSample, nil
}

// Closed reports whether err means the reader was closed (clean shutdown).
func Closed(err error) bool {
	return errors.Is(err, ringbuf.ErrClosed)
}

// Close detaches everything and frees resources. Safe to call more than once.
func (l *Loader) Close() {
	l.readerMu.Lock()
	rd := l.reader
	l.reader = nil
	l.readerMu.Unlock()
	if rd != nil {
		rd.Close()
	}
	for _, lk := range l.links {
		lk.Close()
	}
	l.links = nil
	closeFDs(l.extraFDs)
	l.extraFDs = nil
	l.objs.Close()
}
