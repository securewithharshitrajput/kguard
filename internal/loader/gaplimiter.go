package loader

import "time"

// GapLimiter decides, per loss step, whether a telemetry-gap alert is emitted.
// Lost events (ring buffer full, reserve failures) always alert at high severity.
// String-read failures alone mean the events were still delivered, only with an
// empty string field (often a user page that was not faulted in yet at syscall
// entry, but it can also be deliberate evasion). They alert at medium severity, at most
// once per Every. Skipped failures are carried into the next alert's count so none are hidden.
type GapLimiter struct {
	Every          time.Duration
	last           time.Time
	pendingStrings uint64
}

// Decide returns emit=false when no alert should be sent for this step. When emit is true,
// high selects severity high (events lost) or medium (string reads only), and strFails is the
// number of string-read failures to report (this step plus any skipped ones).
func (g *GapLimiter) Decide(l LossDeltas, now time.Time) (emit, high bool, strFails uint64) {
	if !l.EmitGap {
		return false, false, 0
	}
	g.pendingStrings += l.StringFailureDelta
	if l.DroppedDelta > 0 || l.ReserveFailureDelta > 0 {
		strFails, g.pendingStrings = g.pendingStrings, 0
		return true, true, strFails
	}
	if g.pendingStrings == 0 {
		return false, false, 0
	}
	if !g.last.IsZero() && now.Sub(g.last) < g.Every {
		return false, false, 0
	}
	g.last = now
	strFails, g.pendingStrings = g.pendingStrings, 0
	return true, false, strFails
}
