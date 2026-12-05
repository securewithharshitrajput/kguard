// Package metrics provides a zero-dependency Prometheus /metrics exporter,
// health endpoints, and a lightweight embedded "Why did this fire?" console.
package metrics

import (
	"encoding/json"
	"fmt"
	"net/http"
	"runtime"
	"sort"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"time"
)

const maxRecentAlerts = 200

// AlertRecord is a lightweight snapshot served on /api/v1/alerts and the UI.
type AlertRecord struct {
	Time        string   `json:"time"`
	Rule        string   `json:"rule"`
	Severity    string   `json:"severity"`
	Mitre       string   `json:"mitre,omitempty"`
	Compliance  []string `json:"compliance,omitempty"`
	Description string   `json:"description,omitempty"`
	Explanation string   `json:"explanation,omitempty"`
	Pid         uint32   `json:"pid"`
	Comm        string   `json:"comm"`
	Username    string   `json:"username,omitempty"`
	Filename    string   `json:"filename,omitempty"`
	ContainerID string   `json:"container_id,omitempty"`
	Namespace   string   `json:"namespace,omitempty"`
}

// Collector stores thread-safe counters and gauges exposed on /metrics.
type Collector struct {
	mu              sync.RWMutex
	eventsByType    map[string]uint64
	dropsByReason   map[string]uint64
	alertsByRuleSev map[alertKey]uint64
	recentAlerts    []AlertRecord

	rulesEvaluated         atomic.Uint64
	proctreeEntries        atomic.Int64
	proctreeEvicted        atomic.Uint64
	provenanceNodes        atomic.Int64
	provenanceEdges        atomic.Int64
	ringbufUtilMilli       atomic.Int64 // utilization ratio * 1000
	filterLevel            atomic.Uint32
	ringbufReserveFailures atomic.Uint64
	stringReadFailures     atomic.Uint64

	extraHandlersMu sync.RWMutex
	extraHandlers   map[string]http.HandlerFunc
}

type alertKey struct {
	rule     string
	severity string
}

// New creates an initialized metrics Collector.
func New() *Collector {
	return &Collector{
		eventsByType:    make(map[string]uint64),
		dropsByReason:   make(map[string]uint64),
		alertsByRuleSev: make(map[alertKey]uint64),
		extraHandlers:   make(map[string]http.HandlerFunc),
	}
}

// RegisterHandler mounts an optional API handler (e.g. /api/v1/blast-radius).
func (c *Collector) RegisterHandler(pattern string, h http.HandlerFunc) {
	c.extraHandlersMu.Lock()
	c.extraHandlers[pattern] = h
	c.extraHandlersMu.Unlock()
}

// RecordEvent increments kguard_events_received_total{type=kind}.
func (c *Collector) RecordEvent(kind string) {
	c.mu.Lock()
	c.eventsByType[kind]++
	c.mu.Unlock()
}

// AddDropped increments kguard_events_dropped_total{reason=reason} by n.
func (c *Collector) AddDropped(reason string, n uint64) {
	if n == 0 {
		return
	}
	c.mu.Lock()
	c.dropsByReason[reason] += n
	c.mu.Unlock()
}

// IncRulesEvaluated increments kguard_rules_evaluated_total by n.
func (c *Collector) IncRulesEvaluated(n uint64) {
	c.rulesEvaluated.Add(n)
}

// RecordAlert increments kguard_alerts_fired_total and keeps a bounded history.
func (c *Collector) RecordAlert(rec AlertRecord) {
	c.mu.Lock()
	c.alertsByRuleSev[alertKey{rule: rec.Rule, severity: rec.Severity}]++
	c.recentAlerts = append(c.recentAlerts, rec)
	if len(c.recentAlerts) > maxRecentAlerts {
		c.recentAlerts = c.recentAlerts[len(c.recentAlerts)-maxRecentAlerts:]
	}
	c.mu.Unlock()
}

// SetRingbufUtil records ring buffer utilization ratio in [0, 1].
func (c *Collector) SetRingbufUtil(ratio float64) {
	if ratio < 0 {
		ratio = 0
	}
	if ratio > 1 {
		ratio = 1
	}
	c.ringbufUtilMilli.Store(int64(ratio * 1000))
}

// SetProctreeStats updates process tree size & eviction counters.
func (c *Collector) SetProctreeStats(entries int, evictions uint64) {
	c.proctreeEntries.Store(int64(entries))
	c.proctreeEvicted.Store(evictions)
}

// SetProvenanceStats updates provenance graph node/edge gauges.
func (c *Collector) SetProvenanceStats(nodes, edges int) {
	c.provenanceNodes.Store(int64(nodes))
	c.provenanceEdges.Store(int64(edges))
}

// SetFilterLevel updates the active in-kernel backpressure filter level gauge.
func (c *Collector) SetFilterLevel(level uint32) {
	c.filterLevel.Store(level)
}

// AddRingbufReserveFailures increments kguard_ringbuf_reserve_failures_total by n.
func (c *Collector) AddRingbufReserveFailures(n uint64) {
	if n > 0 {
		c.ringbufReserveFailures.Add(n)
	}
}

// AddStringReadFailures increments kguard_string_read_failures_total by n.
func (c *Collector) AddStringReadFailures(n uint64) {
	if n > 0 {
		c.stringReadFailures.Add(n)
	}
}

// Handler returns an http.Handler serving /metrics, /healthz, /readyz, /api/v1/alerts, and /.
func (c *Collector) Handler() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("/metrics", c.handleMetrics)
	mux.HandleFunc("/healthz", func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte("ok\n"))
	})
	mux.HandleFunc("/readyz", func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte("ready\n"))
	})
	mux.HandleFunc("/api/v1/alerts", c.handleAlerts)
	mux.HandleFunc("/", c.handleConsole)

	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		c.extraHandlersMu.RLock()
		h, ok := c.extraHandlers[r.URL.Path]
		c.extraHandlersMu.RUnlock()
		if ok {
			h(w, r)
			return
		}
		mux.ServeHTTP(w, r)
	})
}

// ListenAndServe starts the metrics & console HTTP server in the background.
func (c *Collector) ListenAndServe(addr string) *http.Server {
	srv := &http.Server{
		Addr:              addr,
		Handler:           c.Handler(),
		ReadHeaderTimeout: 5 * time.Second,
	}
	go func() {
		_ = srv.ListenAndServe()
	}()
	return srv
}

func (c *Collector) handleAlerts(w http.ResponseWriter, r *http.Request) {
	c.mu.RLock()
	out := make([]AlertRecord, len(c.recentAlerts))
	copy(out, c.recentAlerts)
	c.mu.RUnlock()
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(out)
}

func (c *Collector) handleMetrics(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Content-Type", "text/plain; version=0.0.4; charset=utf-8")

	var sb strings.Builder
	c.mu.RLock()
	sb.WriteString("# HELP kguard_events_received_total Total kernel events received by type.\n")
	sb.WriteString("# TYPE kguard_events_received_total counter\n")
	evKeys := make([]string, 0, len(c.eventsByType))
	for k := range c.eventsByType {
		evKeys = append(evKeys, k)
	}
	sort.Strings(evKeys)
	for _, k := range evKeys {
		fmt.Fprintf(&sb, "kguard_events_received_total{type=%q} %d\n", k, c.eventsByType[k])
	}

	sb.WriteString("# HELP kguard_events_dropped_total Total events dropped due to ringbuf saturation or backpressure.\n")
	sb.WriteString("# TYPE kguard_events_dropped_total counter\n")
	dropKeys := make([]string, 0, len(c.dropsByReason))
	for k := range c.dropsByReason {
		dropKeys = append(dropKeys, k)
	}
	sort.Strings(dropKeys)
	for _, k := range dropKeys {
		fmt.Fprintf(&sb, "kguard_events_dropped_total{reason=%q} %d\n", k, c.dropsByReason[k])
	}

	sb.WriteString("# HELP kguard_alerts_fired_total Total detection alerts fired by rule and severity.\n")
	sb.WriteString("# TYPE kguard_alerts_fired_total counter\n")
	aKeys := make([]alertKey, 0, len(c.alertsByRuleSev))
	for k := range c.alertsByRuleSev {
		aKeys = append(aKeys, k)
	}
	sort.Slice(aKeys, func(i, j int) bool {
		if aKeys[i].rule != aKeys[j].rule {
			return aKeys[i].rule < aKeys[j].rule
		}
		return aKeys[i].severity < aKeys[j].severity
	})
	for _, k := range aKeys {
		fmt.Fprintf(&sb, "kguard_alerts_fired_total{rule=%q,severity=%q} %d\n",
			k.rule, k.severity, c.alertsByRuleSev[k])
	}
	c.mu.RUnlock()

	fmt.Fprintf(&sb, "# HELP kguard_ringbuf_utilisation_ratio Estimated eBPF ring buffer saturation ratio (0-1).\n")
	fmt.Fprintf(&sb, "# TYPE kguard_ringbuf_utilisation_ratio gauge\n")
	fmt.Fprintf(&sb, "kguard_ringbuf_utilisation_ratio %.3f\n", float64(c.ringbufUtilMilli.Load())/1000.0)

	fmt.Fprintf(&sb, "# HELP kguard_rules_evaluated_total Total rule evaluations executed.\n")
	fmt.Fprintf(&sb, "# TYPE kguard_rules_evaluated_total counter\n")
	fmt.Fprintf(&sb, "kguard_rules_evaluated_total %d\n", c.rulesEvaluated.Load())

	fmt.Fprintf(&sb, "# HELP kguard_proctree_entries Current process tree entries tracked.\n")
	fmt.Fprintf(&sb, "# TYPE kguard_proctree_entries gauge\n")
	fmt.Fprintf(&sb, "kguard_proctree_entries %d\n", c.proctreeEntries.Load())

	fmt.Fprintf(&sb, "# HELP kguard_proctree_evictions_total Total process tree LRU evictions.\n")
	fmt.Fprintf(&sb, "# TYPE kguard_proctree_evictions_total counter\n")
	fmt.Fprintf(&sb, "kguard_proctree_evictions_total %d\n", c.proctreeEvicted.Load())

	fmt.Fprintf(&sb, "# HELP kguard_provenance_nodes Current provenance graph nodes.\n")
	fmt.Fprintf(&sb, "# TYPE kguard_provenance_nodes gauge\n")
	fmt.Fprintf(&sb, "kguard_provenance_nodes %d\n", c.provenanceNodes.Load())

	fmt.Fprintf(&sb, "# HELP kguard_provenance_edges Current provenance graph edges.\n")
	fmt.Fprintf(&sb, "# TYPE kguard_provenance_edges gauge\n")
	fmt.Fprintf(&sb, "kguard_provenance_edges %d\n", c.provenanceEdges.Load())

	fmt.Fprintf(&sb, "# HELP kguard_filter_level Current in-kernel backpressure filter level (0=normal,1=prefix,2=critical).\n")
	fmt.Fprintf(&sb, "# TYPE kguard_filter_level gauge\n")
	fmt.Fprintf(&sb, "kguard_filter_level %d\n", c.filterLevel.Load())

	fmt.Fprintf(&sb, "# HELP kguard_ringbuf_reserve_failures_total Total eBPF bpf_ringbuf_reserve NULL failures.\n")
	fmt.Fprintf(&sb, "# TYPE kguard_ringbuf_reserve_failures_total counter\n")
	fmt.Fprintf(&sb, "kguard_ringbuf_reserve_failures_total %d\n", c.ringbufReserveFailures.Load())

	fmt.Fprintf(&sb, "# HELP kguard_string_read_failures_total Total eBPF bpf_probe_read_user_str negative failures.\n")
	fmt.Fprintf(&sb, "# TYPE kguard_string_read_failures_total counter\n")
	fmt.Fprintf(&sb, "kguard_string_read_failures_total %d\n", c.stringReadFailures.Load())

	var ru syscall.Rusage
	var cpuSec float64
	if err := syscall.Getrusage(syscall.RUSAGE_SELF, &ru); err == nil {
		cpuSec = float64(ru.Utime.Sec+ru.Stime.Sec) + float64(ru.Utime.Usec+ru.Stime.Usec)/1e6
	}
	fmt.Fprintf(&sb, "# HELP kguard_agent_cpu_seconds_total Total user and system CPU time spent by kguard.\n")
	fmt.Fprintf(&sb, "# TYPE kguard_agent_cpu_seconds_total counter\n")
	fmt.Fprintf(&sb, "kguard_agent_cpu_seconds_total %.6f\n", cpuSec)

	var ms runtime.MemStats
	runtime.ReadMemStats(&ms)
	fmt.Fprintf(&sb, "# HELP kguard_agent_memory_bytes Current allocated Go heap bytes.\n")
	fmt.Fprintf(&sb, "# TYPE kguard_agent_memory_bytes gauge\n")
	fmt.Fprintf(&sb, "kguard_agent_memory_bytes %d\n", ms.Alloc)

	_, _ = w.Write([]byte(sb.String()))
}

func (c *Collector) handleConsole(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	_, _ = w.Write([]byte(consoleHTML))
}

const consoleHTML = `<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8">
<title>kguard — Alert &amp; Provenance Console</title>
<style>
body { font-family: system-ui, sans-serif; background:#0f172a; color:#e2e8f0; margin:24px; }
h1 { color:#38bdf8; margin-bottom:4px; }
.sub { color:#94a3b8; margin-bottom:20px; }
.card { background:#1e293b; border:1px solid #334155; border-radius:8px; padding:14px; margin-bottom:12px; }
.sev-critical { border-left:4px solid #ef4444; }
.sev-high { border-left:4px solid #f59e0b; }
.sev-medium { border-left:4px solid #38bdf8; }
.sev-low { border-left:4px solid #94a3b8; }
button { background:#0284c7; color:#fff; border:none; border-radius:4px; padding:6px 10px; cursor:pointer; }
pre { background:#0b1120; padding:10px; border-radius:6px; overflow:auto; font-size:12px; }
</style>
</head>
<body>
<h1>kguard Runtime Console</h1>
<p class="sub">Real-time eBPF Alerts · <a href="/metrics" style="color:#38bdf8">/metrics</a> · <a href="/api/v1/fleet" style="color:#38bdf8">/api/v1/fleet</a></p>
<div id="alerts">Loading alerts...</div>
<script>
async function load() {
  const res = await fetch('/api/v1/alerts');
  const data = await res.json();
  const root = document.getElementById('alerts');
  if (!data || data.length === 0) { root.innerHTML = '<p>No alerts fired yet.</p>'; return; }
  root.innerHTML = data.slice().reverse().map(function(a, idx) {
    return '<div class="card sev-' + a.severity + '">' +
      '<strong>[' + a.severity.toUpperCase() + '] ' + a.rule + '</strong>' +
      (a.mitre ? ' · <code>' + a.mitre + '</code>' : '') +
      ' · pid=' + a.pid + ' comm=' + a.comm + ' user=' + (a.username || '-') + ' file=' + (a.filename || '-') +
      '<div style="margin-top:8px;">' +
        '<button onclick="why(' + idx + ')">Why did this fire?</button> ' +
        '<button onclick="blast(' + a.pid + ',' + idx + ')">Blast radius</button>' +
      '</div>' +
      '<div id="detail-' + idx + '" style="display:none;margin-top:8px;"></div>' +
    '</div>';
  }).join('');
  window._alerts = data.slice().reverse();
}
function why(idx) {
  const el = document.getElementById('detail-' + idx);
  const a = window._alerts[idx];
  el.style.display = 'block';
  el.innerHTML = '<pre>' + (a.explanation || a.description || 'Rule matched kernel event.') + '</pre>';
}
async function blast(pid, idx) {
  const el = document.getElementById('detail-' + idx);
  el.style.display = 'block';
  const r = await fetch('/api/v1/blast-radius?pid=' + pid);
  el.innerHTML = '<pre>' + await r.text() + '</pre>';
}
load(); setInterval(load, 5000);
</script>
</body>
</html>`
