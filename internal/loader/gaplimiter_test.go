package loader

import (
	"testing"
	"time"
)

func TestGapLimiterDecide(t *testing.T) {
	g := &GapLimiter{Every: 5 * time.Minute}
	t0 := time.Date(2026, 12, 8, 12, 0, 0, 0, time.UTC)

	steps := []struct {
		name         string
		now          time.Time
		deltas       LossDeltas
		wantEmit     bool
		wantHigh     bool
		wantStrFails uint64
	}{
		{
			name:         "step1_initial_string_failures",
			now:          t0,
			deltas:       LossDeltas{EmitGap: true, StringFailureDelta: 2},
			wantEmit:     true,
			wantHigh:     false,
			wantStrFails: 2,
		},
		{
			name:     "step2_rate_limited_1m",
			now:      t0.Add(1 * time.Minute),
			deltas:   LossDeltas{EmitGap: true, StringFailureDelta: 3},
			wantEmit: false,
		},
		{
			name:     "step3_rate_limited_2m",
			now:      t0.Add(2 * time.Minute),
			deltas:   LossDeltas{EmitGap: true, StringFailureDelta: 4},
			wantEmit: false,
		},
		{
			name:         "step4_window_elapsed_5m_carries_pending",
			now:          t0.Add(5 * time.Minute),
			deltas:       LossDeltas{EmitGap: true, StringFailureDelta: 1},
			wantEmit:     true,
			wantHigh:     false,
			wantStrFails: 8,
		},
		{
			name:         "step5_dropped_events_bypass_limiter_high",
			now:          t0.Add(6 * time.Minute),
			deltas:       LossDeltas{EmitGap: true, DroppedDelta: 5},
			wantEmit:     true,
			wantHigh:     true,
			wantStrFails: 0,
		},
		{
			name:         "step6_reserve_failures_bypass_limiter_high",
			now:          t0.Add(6 * time.Minute),
			deltas:       LossDeltas{EmitGap: true, ReserveFailureDelta: 2, StringFailureDelta: 1},
			wantEmit:     true,
			wantHigh:     true,
			wantStrFails: 1,
		},
		{
			name:     "step7_no_gap",
			now:      t0.Add(20 * time.Minute),
			deltas:   LossDeltas{EmitGap: false},
			wantEmit: false,
		},
		{
			name:         "step8_next_string_failure_medium",
			now:          t0.Add(21 * time.Minute),
			deltas:       LossDeltas{EmitGap: true, StringFailureDelta: 1},
			wantEmit:     true,
			wantHigh:     false,
			wantStrFails: 1,
		},
	}

	for _, tc := range steps {
		t.Run(tc.name, func(t *testing.T) {
			emit, high, strFails := g.Decide(tc.deltas, tc.now)
			if emit != tc.wantEmit {
				t.Fatalf("emit = %v, want %v", emit, tc.wantEmit)
			}
			if !emit {
				return
			}
			if high != tc.wantHigh || strFails != tc.wantStrFails {
				t.Fatalf("got (high=%v, strFails=%d), want (high=%v, strFails=%d)", high, strFails, tc.wantHigh, tc.wantStrFails)
			}
		})
	}
}
