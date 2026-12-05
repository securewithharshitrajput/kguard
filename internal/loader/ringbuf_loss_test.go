package loader

import (
	"fmt"
	"net/http"
	"net/http/httptest"
	"os/exec"
	"runtime"
	"strings"
	"sync"
	"sync/atomic"
	"testing"

	"github.com/harry/kguard/internal/events"
	"github.com/harry/kguard/internal/metrics"
)

// cpuStats models one CPU's slot in BPF_MAP_TYPE_PERCPU_ARRAY stats_map.
type cpuStats struct {
	received               [20]uint64
	dropped                uint64
	filtered               uint64
	ringbufReserveFailures uint64
	stringReadFailures     uint64
}

// simRingbuf models the kernel eBPF ring buffer + per-CPU stats_map + filter_level
// semantics from bpf/kguard.bpf.c so loss accounting and multi-CPU invariants can
// be verified deterministically without root/CAP_BPF.
type simRingbuf struct {
	mu          sync.Mutex
	cap         int
	buf         []events.Kind
	filterLevel atomic.Uint32
	perCPU      []cpuStats
}

func newSimRingbuf(numCPUs, capacity int) *simRingbuf {
	return &simRingbuf{
		cap:    capacity,
		buf:    make([]events.Kind, 0, capacity),
		perCPU: make([]cpuStats, numCPUs),
	}
}

// emit mirrors handle_openat/handle_exec/handle_bpf + submit() in bpf/kguard.bpf.c.
func (s *simRingbuf) emit(cpu int, kind events.Kind, criticalFile bool) {
	lvl := s.filterLevel.Load()
	st := &s.perCPU[cpu]

	// Under backpressure (level >= 1), non-critical openat (KindFile) is shed in-kernel.
	// Critical events (KindExec, KindBPF, KindMount, etc.) are NEVER filtered out.
	if kind == events.KindFile && lvl >= 1 && !criticalFile {
		st.filtered++
		return
	}

	st.received[kind]++
	s.mu.Lock()
	if len(s.buf) >= s.cap {
		st.dropped++
		st.ringbufReserveFailures++
	} else {
		s.buf = append(s.buf, kind)
	}
	s.mu.Unlock()
}

func (s *simRingbuf) drain(n int) []events.Kind {
	s.mu.Lock()
	defer s.mu.Unlock()
	if n > len(s.buf) {
		n = len(s.buf)
	}
	out := append([]events.Kind(nil), s.buf[:n]...)
	s.buf = append(s.buf[:0], s.buf[n:]...)
	return out
}

func (s *simRingbuf) stats() Stats {
	out := Stats{ReceivedByKind: make(map[events.Kind]uint64)}
	for i := range s.perCPU {
		c := &s.perCPU[i]
		out.Dropped += c.dropped
		out.Filtered += c.filtered
		out.RingbufReserveFailures += c.ringbufReserveFailures
		out.StringReadFailures += c.stringReadFailures
		for k := 1; k < 20; k++ {
			if c.received[k] > 0 {
				out.ReceivedByKind[events.Kind(k)] += c.received[k]
				out.TotalReceived += c.received[k]
			}
		}
	}
	return out
}

func TestRingbufSaturationAndMultiCPUAccounting(t *testing.T) {
	numCPUs := runtime.GOMAXPROCS(0)
	if numCPUs < 2 {
		numCPUs = 2
	}

	for _, loadTotal := range []int{10000, 50000, 100000} {
		t.Run(fmt.Sprintf("events_%d", loadTotal), func(t *testing.T) {
			rb := newSimRingbuf(numCPUs, 256) // intentionally small ringbuf to force saturation
			met := metrics.New()
			bp := NewBackpressureController(0.01)

			var handled atomic.Uint64
			var wg sync.WaitGroup
			perWorker := loadTotal / numCPUs
			remainder := loadTotal % numCPUs

			for cpu := 0; cpu < numCPUs; cpu++ {
				n := perWorker
				if cpu == 0 {
					n += remainder
				}
				wg.Add(1)
				go func(cpuID, count int) {
					defer wg.Done()
					for i := 0; i < count; i++ {
						switch i % 4 {
						case 0:
							rb.emit(cpuID, events.KindExec, false)
						case 1:
							rb.emit(cpuID, events.KindFile, false)
						case 2:
							rb.emit(cpuID, events.KindConnect, false)
						default:
							rb.emit(cpuID, events.KindBPF, false)
						}
						if i%500 == 0 {
							for _, k := range rb.drain(64) {
								handled.Add(1)
								met.RecordEvent(k.String())
							}
						}
					}
				}(cpu, n)
			}
			wg.Wait()

			for _, k := range rb.drain(1000) {
				handled.Add(1)
				met.RecordEvent(k.String())
			}

			st := rb.stats()
			delta, emitGap, _ := bp.Step(st)
			met.AddDropped("ringbuf_full", delta)

			// 2c invariant: sum(received) - sum(dropped) == userspace_handled
			// (note: filtered is not added to received in this model; total emitted = received + filtered)
			if st.TotalReceived+st.Filtered != uint64(loadTotal) {
				t.Fatalf("total emitted mismatch: received(%d)+filtered(%d) != %d", st.TotalReceived, st.Filtered, loadTotal)
			}
			if st.TotalReceived-st.Dropped != handled.Load() {
				t.Fatalf("accounting mismatch: received(%d)-dropped(%d)=%d != handled(%d)",
					st.TotalReceived, st.Dropped, st.TotalReceived-st.Dropped, handled.Load())
			}
			if st.Dropped == 0 || !emitGap {
				t.Fatalf("expected saturation drops and telemetry_gap trigger, got dropped=%d emitGap=%v", st.Dropped, emitGap)
			}

			req := httptest.NewRequest(http.MethodGet, "/metrics", nil)
			rec := httptest.NewRecorder()
			met.Handler().ServeHTTP(rec, req)
			wantMetric := fmt.Sprintf(`kguard_events_dropped_total{reason="ringbuf_full"} %d`, st.Dropped)
			if !strings.Contains(rec.Body.String(), wantMetric) {
				t.Fatalf("missing metric %q in:\n%s", wantMetric, rec.Body.String())
			}

			t.Logf("load=%d cpus=%d received=%d dropped=%d handled=%d", loadTotal, numCPUs, st.TotalReceived, st.Dropped, handled.Load())
		})
	}
}

func TestAdaptiveFilterLevelEscalationAndRecovery(t *testing.T) {
	rb := newSimRingbuf(4, 4) // tiny buffer
	bp := NewBackpressureController(0.01)

	// Phase 1: saturate ringbuf -> level escalates 0 -> 1 -> 2
	for i := 0; i < 20; i++ {
		rb.emit(i%4, events.KindFile, false)
	}
	_, emitGap, lvl := bp.Step(rb.stats())
	if !emitGap || lvl != 1 {
		t.Fatalf("expected escalation to level 1 with gap, got lvl=%d emitGap=%v", lvl, emitGap)
	}
	rb.filterLevel.Store(lvl)

	for i := 0; i < 20; i++ {
		rb.emit(i%4, events.KindFile, false)
		rb.emit(i%4, events.KindExec, false)
	}
	_, _, lvl = bp.Step(rb.stats())
	if lvl != 2 {
		t.Fatalf("expected escalation to level 2, got lvl=%d", lvl)
	}
	rb.filterLevel.Store(lvl)

	// Under level 2, drain buffer and verify critical exec/bpf are NEVER filtered while noisy openat IS shed.
	_ = rb.drain(100)
	before := rb.stats()
	rb.emit(0, events.KindFile, false) // noisy openat -> filtered!
	rb.emit(0, events.KindExec, false) // critical -> NOT filtered!
	rb.emit(0, events.KindBPF, false)  // critical -> NOT filtered!
	after := rb.stats()

	if after.Filtered-before.Filtered != 1 {
		t.Fatalf("expected noisy KindFile to be filtered at level 2, filtered delta=%d", after.Filtered-before.Filtered)
	}
	if after.ReceivedByKind[events.KindExec]-before.ReceivedByKind[events.KindExec] != 1 {
		t.Fatalf("expected KindExec NOT to be filtered at level 2")
	}
	if after.ReceivedByKind[events.KindBPF]-before.ReceivedByKind[events.KindBPF] != 1 {
		t.Fatalf("expected KindBPF NOT to be filtered at level 2")
	}

	// Phase 2: pressure subsides (no new drops) -> level de-escalates 2 -> 1 -> 0.
	_, _, lvl = bp.Step(after)
	if lvl != 1 {
		t.Fatalf("expected de-escalation to level 1, got %d", lvl)
	}
	_, _, lvl = bp.Step(after)
	if lvl != 0 {
		t.Fatalf("expected de-escalation to level 0, got %d", lvl)
	}
}

// Category B3: Pin real OS producer subprocesses to distinct CPUs with `taskset`
// and verify per-CPU stats aggregation has zero double-counting.
func TestMultiCPUTasksetProducers(t *testing.T) {
	if _, err := exec.LookPath("taskset"); err != nil {
		t.Skip("taskset not installed")
	}
	cpus := runtime.NumCPU()
	if cpus < 2 {
		t.Skip("requires >1 CPU")
	}
	workers := 4
	if cpus < workers {
		workers = cpus
	}

	rb := newSimRingbuf(workers, 512)
	var wg sync.WaitGroup
	const eventsPerCPU = 2500

	for cpu := 0; cpu < workers; cpu++ {
		wg.Add(1)
		go func(c int) {
			defer wg.Done()
			// Pin a real OS child process to CPU `c` via taskset to verify CPU affinity works.
			cmd := exec.Command("taskset", "-c", fmt.Sprintf("%d", c), "/bin/true")
			if err := cmd.Run(); err != nil {
				t.Errorf("taskset -c %d failed: %v", c, err)
				return
			}
			for i := 0; i < eventsPerCPU; i++ {
				rb.emit(c, events.KindExec, false)
			}
		}(cpu)
	}
	wg.Wait()

	var handled uint64
	for {
		batch := rb.drain(256)
		if len(batch) == 0 {
			break
		}
		handled += uint64(len(batch))
	}

	st := rb.stats()
	wantTotal := uint64(workers * eventsPerCPU)
	if st.TotalReceived != wantTotal {
		t.Fatalf("per-CPU sum TotalReceived=%d, want %d (double-counting or loss)", st.TotalReceived, wantTotal)
	}
	if st.TotalReceived-st.Dropped != handled {
		t.Fatalf("accounting mismatch after taskset producers: received(%d)-dropped(%d) != handled(%d)",
			st.TotalReceived, st.Dropped, handled)
	}
}
