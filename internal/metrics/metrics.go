// Package metrics provides a zero-dependency Prometheus /metrics exporter,
// health endpoints, and a lightweight embedded "Why did this fire?" console.
package metrics

import (
	"crypto/sha256"
	"crypto/subtle"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/http"
	"os"
	"runtime"
	"sort"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"time"
)

const maxRecentAlerts = 200

// APIMode controls authentication and visibility of /api/* and the web console.
type APIMode int

const (
	APIOpen     APIMode = iota // zero value: open access (used by existing tests / loopback default)
	APIToken                   // /api/* requires Authorization: Bearer <token>; console static assets remain accessible
	APIDisabled                // /api/* and the console return 404
)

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

	authMu       sync.RWMutex
	apiMode      APIMode
	apiTokenHash [32]byte
	hasAPIToken  bool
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

// SetAPIAuth configures authentication mode and Bearer token for /api/* and the console.
func (c *Collector) SetAPIAuth(mode APIMode, token string) {
	c.authMu.Lock()
	c.apiMode = mode
	if token != "" {
		c.apiTokenHash = sha256.Sum256([]byte(token))
		c.hasAPIToken = true
	} else {
		c.apiTokenHash = [32]byte{}
		c.hasAPIToken = false
	}
	c.authMu.Unlock()
}

// IsLoopbackAddr reports whether addr (host:port) binds exclusively to a loopback address.
func IsLoopbackAddr(addr string) bool {
	host, _, err := net.SplitHostPort(addr)
	if err != nil {
		return false
	}
	if host == "" || host == "0.0.0.0" || host == "::" {
		return false
	}
	if strings.EqualFold(host, "localhost") {
		return true
	}
	ip := net.ParseIP(host)
	return ip != nil && ip.IsLoopback()
}

func (c *Collector) authorize(r *http.Request) bool {
	c.authMu.RLock()
	has := c.hasAPIToken
	want := c.apiTokenHash
	c.authMu.RUnlock()
	if !has {
		return false
	}
	auth := r.Header.Get("Authorization")
	if !strings.HasPrefix(auth, "Bearer ") {
		return false
	}
	given := strings.TrimPrefix(auth, "Bearer ")
	if given == "" {
		return false
	}
	givenSum := sha256.Sum256([]byte(given))
	return subtle.ConstantTimeCompare(givenSum[:], want[:]) == 1
}

// Handler returns an http.Handler serving /metrics, /healthz, /readyz, /api/v1/alerts, /console.js, and /.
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
	mux.HandleFunc("/console.js", c.handleConsoleJS)
	mux.HandleFunc("/", c.handleConsole)

	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		p := r.URL.Path

		// 1. Always open observability/probe endpoints.
		if p == "/metrics" || p == "/healthz" || p == "/readyz" {
			mux.ServeHTTP(w, r)
			return
		}

		// 2. Peer route: fleet gossip does its own HMAC auth.
		if p == "/api/v1/fleet/gossip" {
			c.extraHandlersMu.RLock()
			h, ok := c.extraHandlers[p]
			c.extraHandlersMu.RUnlock()
			if !ok {
				http.NotFound(w, r)
				return
			}
			w.Header().Set("X-Content-Type-Options", "nosniff")
			h(w, r)
			return
		}

		c.authMu.RLock()
		mode := c.apiMode
		c.authMu.RUnlock()

		// 3. Static console assets.
		if p == "/" || p == "/console.js" {
			if mode == APIDisabled {
				http.NotFound(w, r)
				return
			}
			mux.ServeHTTP(w, r)
			return
		}

		// 4. Operator API endpoints.
		if strings.HasPrefix(p, "/api/") {
			switch mode {
			case APIDisabled:
				http.NotFound(w, r)
				return
			case APIToken:
				if !c.authorize(r) {
					w.Header().Set("WWW-Authenticate", "Bearer")
					http.Error(w, "unauthorized", http.StatusUnauthorized)
					return
				}
			}
			w.Header().Set("X-Content-Type-Options", "nosniff")
			c.extraHandlersMu.RLock()
			h, ok := c.extraHandlers[p]
			c.extraHandlersMu.RUnlock()
			if ok {
				h(w, r)
				return
			}
			if p == "/api/v1/alerts" {
				mux.ServeHTTP(w, r)
				return
			}
			http.NotFound(w, r)
			return
		}

		// 5. Reject unknown paths.
		http.NotFound(w, r)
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
		if err := srv.ListenAndServe(); err != nil && !errors.Is(err, http.ErrServerClosed) {
			fmt.Fprintf(os.Stderr, "kguard: metrics server on %s failed: %v\n", addr, err)
		}
	}()
	return srv
}

func (c *Collector) handleAlerts(w http.ResponseWriter, r *http.Request) {
	c.mu.RLock()
	out := make([]AlertRecord, len(c.recentAlerts))
	copy(out, c.recentAlerts)
	c.mu.RUnlock()
	w.Header().Set("X-Content-Type-Options", "nosniff")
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

const consoleCSP = "default-src 'none'; script-src 'self'; style-src 'unsafe-inline'; connect-src 'self'; frame-ancestors 'none'; base-uri 'none'; form-action 'none'"

func setConsoleSecurityHeaders(w http.ResponseWriter) {
	w.Header().Set("X-Content-Type-Options", "nosniff")
	w.Header().Set("Referrer-Policy", "no-referrer")
	w.Header().Set("Content-Security-Policy", consoleCSP)
}

func (c *Collector) handleConsole(w http.ResponseWriter, r *http.Request) {
	setConsoleSecurityHeaders(w)
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	_, _ = w.Write([]byte(consoleHTML))
}

func (c *Collector) handleConsoleJS(w http.ResponseWriter, r *http.Request) {
	setConsoleSecurityHeaders(w)
	w.Header().Set("Content-Type", "text/javascript; charset=utf-8")
	_, _ = w.Write([]byte(consoleJS))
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
<p class="sub">Real-time eBPF Alerts · <a href="/metrics" style="color:#38bdf8">/metrics</a></p>
<div id="alerts">Loading alerts...</div>
<script src="/console.js"></script>
</body>
</html>`

const consoleJS = `function esc(s){return String(s==null?'':s).replace(/[&<>"']/g,function(c){return {'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;',"'":'&#39;'}[c];});}
var sevAllow={critical:1,high:1,medium:1,low:1};
function apiFetch(url){
  var tok=sessionStorage.getItem('kguardToken')||'';
  var opts=tok?{headers:{'Authorization':'Bearer '+tok}}:{};
  return fetch(url,opts);
}
function renderAuthPrompt(root){
  root.textContent='';
  var p=document.createElement('p');
  p.textContent='API token required to view alerts: ';
  var inp=document.createElement('input');
  inp.type='password';
  inp.placeholder='Bearer token';
  inp.style.marginRight='8px';
  var btn=document.createElement('button');
  btn.textContent='Save';
  btn.addEventListener('click',function(){
    sessionStorage.setItem('kguardToken',inp.value.trim());
    load();
  });
  p.appendChild(inp);
  p.appendChild(btn);
  root.appendChild(p);
}
async function load(){
  var root=document.getElementById('alerts');
  var res=await apiFetch('/api/v1/alerts');
  if(res.status===401){renderAuthPrompt(root);return;}
  if(!res.ok){root.textContent='Error loading alerts: HTTP '+res.status;return;}
  var data=await res.json();
  if(!data||data.length===0){
    root.textContent='';
    var empty=document.createElement('p');
    empty.textContent='No alerts fired yet.';
    root.appendChild(empty);
    return;
  }
  var list=data.slice().reverse();
  window._alerts=list;
  root.textContent='';
  for(var i=0;i<list.length;i++){
    var a=list[i];
    var sev=sevAllow[a.severity]?a.severity:'low';
    var pid=Number(a.pid)|0;
    var card=document.createElement('div');
    card.className='card sev-'+sev;
    var title=document.createElement('strong');
    title.textContent='['+sev.toUpperCase()+'] '+String(a.rule||'');
    card.appendChild(title);
    if(a.mitre){
      card.appendChild(document.createTextNode(' · '));
      var code=document.createElement('code');
      code.textContent=String(a.mitre);
      card.appendChild(code);
    }
    card.appendChild(document.createTextNode(' · pid='+pid+' comm='+String(a.comm||'')+' user='+String(a.username||'-')+' file='+String(a.filename||'-')));
    var actions=document.createElement('div');
    actions.style.marginTop='8px';
    var bWhy=document.createElement('button');
    bWhy.textContent='Why did this fire?';
    bWhy.setAttribute('data-act','why');
    bWhy.setAttribute('data-idx',String(i));
    var bBlast=document.createElement('button');
    bBlast.textContent='Blast radius';
    bBlast.setAttribute('data-act','blast');
    bBlast.setAttribute('data-idx',String(i));
    bBlast.style.marginLeft='6px';
    actions.appendChild(bWhy);
    actions.appendChild(bBlast);
    card.appendChild(actions);
    var detail=document.createElement('div');
    detail.id='detail-'+i;
    detail.style.display='none';
    detail.style.marginTop='8px';
    card.appendChild(detail);
    root.appendChild(card);
  }
}
function showPre(el,text){
  el.style.display='block';
  el.textContent='';
  var pre=document.createElement('pre');
  pre.textContent=text;
  el.appendChild(pre);
}
function why(idx){
  var el=document.getElementById('detail-'+idx);
  var a=window._alerts&&window._alerts[idx];
  if(!el||!a)return;
  showPre(el,a.explanation||a.description||'Rule matched kernel event.');
}
async function blast(pid,idx){
  var el=document.getElementById('detail-'+idx);
  if(!el)return;
  var r=await apiFetch('/api/v1/blast-radius?pid='+(Number(pid)|0));
  if(r.status===401){renderAuthPrompt(document.getElementById('alerts'));return;}
  showPre(el,await r.text());
}
document.getElementById('alerts').addEventListener('click',function(ev){
  var btn=ev.target;
  if(!btn||!btn.getAttribute)return;
  var act=btn.getAttribute('data-act');
  if(!act)return;
  var idx=Number(btn.getAttribute('data-idx'))|0;
  var a=window._alerts&&window._alerts[idx];
  if(!a)return;
  if(act==='why'){why(idx);}else if(act==='blast'){blast(a.pid,idx);}
});
load();setInterval(load,5000);`
