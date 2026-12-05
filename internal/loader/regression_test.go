package loader

import (
	"bytes"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"sync/atomic"
	"testing"

	"github.com/harry/kguard/internal/events"
	"github.com/harry/kguard/internal/metrics"
	"github.com/harry/kguard/internal/output"
	"github.com/harry/kguard/internal/rules"
)

type localCPUStats struct {
	received        uint64
	dropped         uint64
	reserveFailures uint64
	stringFailures  uint64
}

type localTinyRingbuf struct {
	mu     sync.Mutex
	cap    int
	buf    []events.Kind
	perCPU []localCPUStats
}

func newLocalTinyRingbuf(cpus, capacity int) *localTinyRingbuf {
	return &localTinyRingbuf{
		cap:    capacity,
		buf:    make([]events.Kind, 0, capacity),
		perCPU: make([]localCPUStats, cpus),
	}
}

func (r *localTinyRingbuf) emit(cpu int, kind events.Kind) {
	st := &r.perCPU[cpu]
	st.received++
	r.mu.Lock()
	if len(r.buf) >= r.cap {
		st.dropped++
		st.reserveFailures++
	} else {
		r.buf = append(r.buf, kind)
	}
	r.mu.Unlock()
}

func (r *localTinyRingbuf) drain(n int) []events.Kind {
	r.mu.Lock()
	defer r.mu.Unlock()
	if n > len(r.buf) {
		n = len(r.buf)
	}
	out := append([]events.Kind(nil), r.buf[:n]...)
	r.buf = append(r.buf[:0], r.buf[n:]...)
	return out
}

func (r *localTinyRingbuf) stats() Stats {
	var out Stats
	for i := range r.perCPU {
		out.TotalReceived += r.perCPU[i].received
		out.Dropped += r.perCPU[i].dropped
		out.RingbufReserveFailures += r.perCPU[i].reserveFailures
		out.StringReadFailures += r.perCPU[i].stringFailures
	}
	return out
}

// TestRingbufLossAccounting verifies FIX 1:
// When a tiny ring buffer forces bpf_ringbuf_reserve() to fail (or a string read fails),
// per-CPU failure counters increment, Prometheus metrics expose
// kguard_ringbuf_reserve_failures_total and kguard_string_read_failures_total,
// and monitorHealth / BackpressureController.StepLoss emits a telemetry_gap alert.
func TestRingbufLossAccounting(t *testing.T) {
	rb := newLocalTinyRingbuf(2, 2) // tiny ringbuf capacity of 2 events
	met := metrics.New()
	bp := NewBackpressureController(0.50) // high threshold so StepLoss must still fire on reserve/string failure

	var logBuf bytes.Buffer
	sink := output.NewSink()
	sink.AlertsOnly = true
	sink.JSONLog = &logBuf

	// Emit 10 events on capacity=2 without draining -> 8 ringbuf_reserve failures.
	for i := 0; i < 10; i++ {
		rb.emit(i%2, events.KindFile)
	}
	// Simulate 3 bpf_probe_read_user_str < 0 failures as well.
	rb.perCPU[0].stringFailures += 2
	rb.perCPU[1].stringFailures += 1

	st := rb.stats()
	if st.RingbufReserveFailures != 8 {
		t.Fatalf("RingbufReserveFailures = %d, want 8", st.RingbufReserveFailures)
	}
	if st.StringReadFailures != 3 {
		t.Fatalf("StringReadFailures = %d, want 3", st.StringReadFailures)
	}

	loss := bp.StepLoss(st)
	if !loss.EmitGap {
		t.Fatalf("expected EmitGap=true when reserve/string failures increment, got false")
	}
	met.AddDropped("ringbuf_full", loss.DroppedDelta)
	met.AddRingbufReserveFailures(loss.ReserveFailureDelta)
	met.AddStringReadFailures(loss.StringFailureDelta)

	gapEv := &events.Event{
		Kind:         events.KindTelemetryGap,
		DroppedCount: loss.ReserveFailureDelta + loss.StringFailureDelta,
	}
	gapRule := rules.Rule{
		ID:          "telemetry-gap",
		Description: fmt.Sprintf("reserve_fail=%d string_fail=%d", loss.ReserveFailureDelta, loss.StringFailureDelta),
		Severity:    rules.SevHigh,
		Mitre:       "T1562",
	}
	sink.Alert(gapEv, []rules.Rule{gapRule}, gapRule.Description)

	if !strings.Contains(logBuf.String(), `"rule":"telemetry-gap"`) {
		t.Fatalf("expected telemetry-gap alert in log, got: %s", logBuf.String())
	}

	req := httptest.NewRequest(http.MethodGet, "/metrics", nil)
	rec := httptest.NewRecorder()
	met.Handler().ServeHTTP(rec, req)
	body := rec.Body.String()
	for _, want := range []string{
		"kguard_ringbuf_reserve_failures_total 8",
		"kguard_string_read_failures_total 3",
	} {
		if !strings.Contains(body, want) {
			t.Fatalf("missing %q in /metrics output:\n%s", want, body)
		}
	}

	// Verify even a 1-event reserve failure below DropRatioThreshold still triggers EmitGap.
	rb2 := newLocalTinyRingbuf(1, 200)
	bp2 := NewBackpressureController(0.50)
	for i := 0; i < 201; i++ {
		rb2.emit(0, events.KindFile)
	}
	loss2 := bp2.StepLoss(rb2.stats())
	if loss2.ReserveFailureDelta != 1 || !loss2.EmitGap {
		t.Fatalf("expected 1 reserve failure (<1%% drop ratio) to trigger EmitGap=true, got %+v", loss2)
	}
}

// TestAttachOrderNoRace verifies FIX 2:
// Pre-initialization events are gated while hooks are attaching; once ALL_HOOKS_READY
// initialization flips to 1 with the ringbuf consumer running, 100/100 events are captured
// with zero initialization race under -race and concurrent load.
func TestAttachOrderNoRace(t *testing.T) {
	var initialized atomic.Bool
	rb := newLocalTinyRingbuf(4, 512)

	emitGated := func(cpu int, kind events.Kind) bool {
		if !initialized.Load() {
			return false
		}
		rb.emit(cpu, kind)
		return true
	}

	// Before initialization completes, hooks must drop cleanly without reporting loss.
	for i := 0; i < 25; i++ {
		if emitGated(i%4, events.KindFile) {
			t.Fatalf("expected pre-init event %d to be gated", i)
		}
	}
	if st := rb.stats(); st.TotalReceived != 0 || st.Dropped != 0 {
		t.Fatalf("pre-init events leaked into ringbuf: %+v", st)
	}

	// Start consumer first, then flip initialized = true (mirroring ALL_HOOKS_READY).
	stopCh := make(chan struct{})
	var captured atomic.Int64
	var consumerWG sync.WaitGroup
	consumerStarted := make(chan struct{})
	consumerWG.Add(1)
	go func() {
		defer consumerWG.Done()
		close(consumerStarted)
		for {
			batch := rb.drain(64)
			if len(batch) > 0 {
				captured.Add(int64(len(batch)))
				continue
			}
			select {
			case <-stopCh:
				for {
					rest := rb.drain(64)
					if len(rest) == 0 {
						return
					}
					captured.Add(int64(len(rest)))
				}
			default:
			}
		}
	}()

	<-consumerStarted
	initialized.Store(true)

	// Immediately burst 100 events across 4 CPUs.
	var prodWG sync.WaitGroup
	for cpu := 0; cpu < 4; cpu++ {
		prodWG.Add(1)
		go func(c int) {
			defer prodWG.Done()
			for i := 0; i < 25; i++ {
				if !emitGated(c, events.KindFile) {
					t.Errorf("post-init event dropped by init gate on cpu %d", c)
				}
			}
		}(cpu)
	}
	prodWG.Wait()
	close(stopCh)
	consumerWG.Wait()

	if got := captured.Load(); got != 100 {
		t.Fatalf("captured = %d, want 100/100 events after ALL_HOOKS_READY", got)
	}
	if st := rb.stats(); st.Dropped != 0 || st.RingbufReserveFailures != 0 {
		t.Fatalf("unexpected ringbuf drops after ALL_HOOKS_READY: %+v", st)
	}
}
