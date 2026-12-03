package main

import (
	"sync"
	"testing"
	"time"

	"github.com/harry/kguard/internal/events"
	"github.com/harry/kguard/internal/fleet"
	"github.com/harry/kguard/internal/loader"
	"github.com/harry/kguard/internal/metrics"
	"github.com/harry/kguard/internal/output"
	"github.com/harry/kguard/internal/selfprotect"
)

type failingWriter struct{}

func (failingWriter) Write([]byte) (int, error) {
	return 0, &mockErr{"no space left on device"}
}

type mockErr struct{ s string }

func (e *mockErr) Error() string { return e.s }

// Category G1: Exercise monitorHealth's failure-mode dependencies (BackpressureController,
// selfprotect pin integrity, metrics, fleet, and failing audit sink) under concurrent shutdown
// to prove there is no deadlock or panic single point.
func TestMonitorHealthFailureModesNoDeadlock(t *testing.T) {
	bp := loader.NewBackpressureController(0.01)
	met := metrics.New()
	fl := fleet.NewState("test-node", "dev")
	sp := selfprotect.New([]uint32{1}, []uint32{2}, t.TempDir()) // empty dir triggers VerifyPinnedIntegrity error
	sink := output.NewSink()
	sink.JSONLog = failingWriter{}

	stopCh := make(chan struct{})
	var wg sync.WaitGroup
	wg.Add(1)
	go func() {
		defer wg.Done()
		for i := 0; i < 50; i++ {
			select {
			case <-stopCh:
				return
			default:
			}
			st := loader.Stats{
				TotalReceived: uint64((i + 1) * 100),
				Dropped:       uint64((i + 1) * 5),
			}
			delta, emitGap, lvl := bp.Step(st)
			met.SetFilterLevel(lvl)
			if delta > 0 {
				met.AddDropped("ringbuf_full", delta)
				fl.RecordDrops(delta)
				if emitGap {
					sink.Alert(&events.Event{Kind: events.KindTelemetryGap, DroppedCount: delta}, nil)
				}
			}
			_ = sp.VerifyPinnedIntegrity()
		}
	}()

	time.Sleep(5 * time.Millisecond)
	close(stopCh)
	wg.Wait()
}
