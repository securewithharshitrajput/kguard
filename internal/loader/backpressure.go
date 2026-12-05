package loader

// BackpressureController computes ring-buffer drop deltas, decides when to
// emit a telemetry_gap alert, and escalates/relaxes the in-kernel filter_level
// (0 = normal, 1 = configured prefixes only, 2 = critical paths only).
type BackpressureController struct {
	DropRatioThreshold float64
	prevDropped        uint64
	prevReceived       uint64
	prevReserveFail    uint64
	prevStringFail     uint64
	level              uint32
}

// NewBackpressureController returns a controller with the given drop ratio threshold
// (e.g. 0.01 for 1%, or 0 to alert on every non-zero drop).
func NewBackpressureController(dropRatioThreshold float64) *BackpressureController {
	return &BackpressureController{DropRatioThreshold: dropRatioThreshold}
}

// Level returns the current filter_level (0..2).
func (b *BackpressureController) Level() uint32 {
	return b.level
}

// LossDeltas summarizes kernel-side failure counter increments since the last StepLoss call.
type LossDeltas struct {
	DroppedDelta        uint64
	ReserveFailureDelta uint64
	StringFailureDelta  uint64
	EmitGap             bool
	Level               uint32
}

// StepLoss updates backpressure state and computes deltas for dropped events,
// ringbuf_reserve_failures, and string_read_failures. EmitGap is true if the
// drop ratio breached DropRatioThreshold OR either failure counter increased.
func (b *BackpressureController) StepLoss(st Stats) LossDeltas {
	droppedDelta, emitGap, level := b.Step(st)

	var reserveDelta, stringDelta uint64
	if st.RingbufReserveFailures > b.prevReserveFail {
		reserveDelta = st.RingbufReserveFailures - b.prevReserveFail
		b.prevReserveFail = st.RingbufReserveFailures
	}
	if st.StringReadFailures > b.prevStringFail {
		stringDelta = st.StringReadFailures - b.prevStringFail
		b.prevStringFail = st.StringReadFailures
	}
	if reserveDelta > 0 || stringDelta > 0 {
		emitGap = true
	}

	return LossDeltas{
		DroppedDelta:        droppedDelta,
		ReserveFailureDelta: reserveDelta,
		StringFailureDelta:  stringDelta,
		EmitGap:             emitGap,
		Level:               level,
	}
}

// Step processes a new kernel Stats snapshot and returns:
//   - droppedDelta: newly dropped events since the previous snapshot
//   - emitGap: whether droppedDelta breached DropRatioThreshold
//   - level: the updated filter_level (0, 1, or 2)
func (b *BackpressureController) Step(st Stats) (droppedDelta uint64, emitGap bool, level uint32) {
	if st.Dropped > b.prevDropped {
		droppedDelta = st.Dropped - b.prevDropped
		b.prevDropped = st.Dropped
	}
	var recvDelta uint64
	if st.TotalReceived > b.prevReceived {
		recvDelta = st.TotalReceived - b.prevReceived
		b.prevReceived = st.TotalReceived
	}

	if droppedDelta > 0 {
		if b.level < 2 {
			b.level++
		}
		ratio := 1.0
		if recvDelta > 0 {
			ratio = float64(droppedDelta) / float64(recvDelta)
		}
		if ratio >= b.DropRatioThreshold {
			emitGap = true
		}
	} else if b.level > 0 {
		b.level--
	}

	return droppedDelta, emitGap, b.level
}
