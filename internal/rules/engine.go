package rules

import (
	"fmt"
	"strconv"
	"sync"
	"time"

	"github.com/harry/kguard/internal/events"
)

const (
	maxTrackedKeysPerRule = 4096
	maxSamplesPerKey      = 256
)

// Engine evaluates stateless single-event rules as well as stateful v2
// sequence and threshold rules over a stream of events.
type Engine struct {
	set *Set

	mu           sync.Mutex
	seqStates    map[string]map[string]seqProgress
	threshStates map[string]map[string]*threshWindow
	dedupSeen    map[string]time.Time
}

type seqProgress struct {
	step      int
	startedAt time.Time
}

type threshSample struct {
	ts  time.Time
	val string
}

type threshWindow struct {
	samples  []threshSample
	cooldown time.Time
}

// NewEngine constructs a stateful rule evaluation engine for set.
func NewEngine(set *Set) *Engine {
	return &Engine{
		set:          set,
		seqStates:    make(map[string]map[string]seqProgress),
		threshStates: make(map[string]map[string]*threshWindow),
		dedupSeen:    make(map[string]time.Time),
	}
}

// Evaluate runs all single-event, sequence, and threshold rules against e
// and returns every rule that fires.
func (en *Engine) Evaluate(e *events.Event) []Rule {
	if en == nil || en.set == nil || e == nil {
		return nil
	}
	now := eventTime(e)
	var hits []Rule

	for _, r := range en.set.rules {
		if !namespaceAllowed(r.Namespaces, e.Namespace) {
			continue
		}
		if r.HasSingleMatch() {
			if matches(&r.Match, e) && en.shouldEmitDedup(&r, e, now) {
				hits = append(hits, r)
			}
			continue
		}
		if r.Sequence != nil {
			if en.evalSequence(&r, e, now) && en.shouldEmitDedup(&r, e, now) {
				hits = append(hits, r)
			}
			continue
		}
		if r.Threshold != nil {
			if en.evalThreshold(&r, e, now) && en.shouldEmitDedup(&r, e, now) {
				hits = append(hits, r)
			}
		}
	}
	return hits
}

func (en *Engine) shouldEmitDedup(r *Rule, e *events.Event, now time.Time) bool {
	dur := r.dedupDur
	if r.DedupWindow == "" && dur == 0 {
		dur = 30 * time.Second
	}
	if dur <= 0 {
		return true
	}
	key := r.ID + "|" + strconv.FormatUint(uint64(e.Pid), 10) + "|" + e.Filename

	en.mu.Lock()
	defer en.mu.Unlock()

	if last, ok := en.dedupSeen[key]; ok {
		if now.Before(last) {
			if last.Sub(now) <= dur {
				return false
			}
		} else if now.Sub(last) < dur {
			return false
		}
	}
	if len(en.dedupSeen) >= maxTrackedKeysPerRule {
		pruneDedupMap(en.dedupSeen, now, dur)
	}
	en.dedupSeen[key] = now
	return true
}

func pruneDedupMap(m map[string]time.Time, now time.Time, dur time.Duration) {
	for k, ts := range m {
		if !now.Before(ts) && now.Sub(ts) >= dur {
			delete(m, k)
		}
	}
	if len(m) >= maxTrackedKeysPerRule {
		for k := range m {
			delete(m, k)
			if len(m) < maxTrackedKeysPerRule/2 {
				break
			}
		}
	}
}

func (en *Engine) evalSequence(r *Rule, e *events.Event, now time.Time) bool {
	seq := r.Sequence
	if len(seq.Steps) < 2 {
		return false
	}
	key := groupKey(seq.GroupBy, e)

	en.mu.Lock()
	defer en.mu.Unlock()

	byKey, ok := en.seqStates[r.ID]
	if !ok {
		byKey = make(map[string]seqProgress)
		en.seqStates[r.ID] = byKey
	}
	if len(byKey) >= maxTrackedKeysPerRule {
		pruneSeqMap(byKey, now, seq.withinDur)
	}

	prog, hasProg := byKey[key]
	if hasProg && (now.Before(prog.startedAt) || now.Sub(prog.startedAt) > seq.withinDur) {
		delete(byKey, key)
		hasProg = false
	}

	// Advance existing progress if the next expected step matches.
	if hasProg && prog.step+1 < len(seq.Steps) && matches(&seq.Steps[prog.step+1].Match, e) {
		nextStep := prog.step + 1
		if nextStep == len(seq.Steps)-1 {
			delete(byKey, key)
			return true
		}
		byKey[key] = seqProgress{step: nextStep, startedAt: prog.startedAt}
		return false
	}

	// Start (or restart) from step 0 if step 0 matches.
	if matches(&seq.Steps[0].Match, e) {
		byKey[key] = seqProgress{step: 0, startedAt: now}
	}
	return false
}

func (en *Engine) evalThreshold(r *Rule, e *events.Event, now time.Time) bool {
	th := r.Threshold
	if !matches(&th.Match, e) {
		return false
	}
	key := groupKey(th.GroupBy, e)
	dval := distinctValue(th.Distinct, e)

	en.mu.Lock()
	defer en.mu.Unlock()

	byKey, ok := en.threshStates[r.ID]
	if !ok {
		byKey = make(map[string]*threshWindow)
		en.threshStates[r.ID] = byKey
	}
	if len(byKey) >= maxTrackedKeysPerRule {
		pruneThreshMap(byKey, now, th.windowDur)
	}

	w, ok := byKey[key]
	if !ok {
		w = &threshWindow{}
		byKey[key] = w
	}

	// Evict expired samples outside [now - windowDur, now] (handles clock skew cleanly).
	cutoff := now.Add(-th.windowDur)
	kept := w.samples[:0]
	for _, s := range w.samples {
		if !s.ts.Before(cutoff) && !s.ts.After(now) {
			kept = append(kept, s)
		}
	}
	w.samples = append(kept, threshSample{ts: now, val: dval})
	if len(w.samples) > maxSamplesPerKey {
		w.samples = w.samples[len(w.samples)-maxSamplesPerKey:]
	}

	if !w.cooldown.IsZero() {
		if w.cooldown.Sub(now) > th.windowDur {
			// Clock skewed backward past the cooldown horizon; reset cooldown.
			w.cooldown = time.Time{}
		} else if now.Before(w.cooldown) {
			return false
		}
	}

	metric := len(w.samples)
	if th.Distinct != "" {
		uniq := make(map[string]struct{}, len(w.samples))
		for _, s := range w.samples {
			if s.val != "" {
				uniq[s.val] = struct{}{}
			}
		}
		metric = len(uniq)
	}

	triggered := false
	if th.StrictGT {
		triggered = metric > th.Count
	} else {
		triggered = metric >= th.Count
	}
	if triggered {
		w.cooldown = now.Add(th.windowDur)
		return true
	}
	return false
}

func groupKey(by string, e *events.Event) string {
	switch by {
	case "", "pid":
		return strconv.FormatUint(uint64(e.Pid), 10)
	case "ppid":
		return strconv.FormatUint(uint64(e.Ppid), 10)
	case "uid":
		return strconv.FormatUint(uint64(e.Uid), 10)
	case "comm":
		return e.Comm
	case "container":
		if e.ContainerID != "" {
			return e.ContainerID
		}
		return "host"
	case "src_ip":
		if e.SrcIP != nil {
			return e.SrcIP.String()
		}
		return "0.0.0.0"
	case "ancestry_root":
		if len(e.Ancestry) > 0 {
			return fmt.Sprintf("%s:%d", e.Ancestry[len(e.Ancestry)-1], e.Uid)
		}
		return strconv.FormatUint(uint64(e.Pid), 10)
	case "global":
		return "global"
	default:
		return strconv.FormatUint(uint64(e.Pid), 10)
	}
}

func distinctValue(field string, e *events.Event) string {
	switch field {
	case "dst_port":
		return strconv.FormatUint(uint64(e.Dport), 10)
	case "dst_ip":
		if e.DstIP != nil {
			return e.DstIP.String()
		}
		return ""
	case "filename":
		return e.Filename
	case "comm":
		return e.Comm
	default:
		return ""
	}
}

func eventTime(e *events.Event) time.Time {
	if e.TsNs > 0 {
		return time.Unix(0, int64(e.TsNs))
	}
	return time.Now()
}

func pruneSeqMap(m map[string]seqProgress, now time.Time, within time.Duration) {
	for k, v := range m {
		if now.Sub(v.startedAt) > within {
			delete(m, k)
		}
	}
	if len(m) >= maxTrackedKeysPerRule {
		for k := range m {
			delete(m, k)
			if len(m) < maxTrackedKeysPerRule/2 {
				break
			}
		}
	}
}

func pruneThreshMap(m map[string]*threshWindow, now time.Time, window time.Duration) {
	cutoff := now.Add(-window)
	for k, w := range m {
		if len(w.samples) == 0 || w.samples[len(w.samples)-1].ts.Before(cutoff) {
			delete(m, k)
		}
	}
	if len(m) >= maxTrackedKeysPerRule {
		for k := range m {
			delete(m, k)
			if len(m) < maxTrackedKeysPerRule/2 {
				break
			}
		}
	}
}
