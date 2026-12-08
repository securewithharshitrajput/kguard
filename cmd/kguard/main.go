// Command kguard is a lightweight, readable eBPF Linux endpoint & Kubernetes
// security monitor. It captures process, file, mount, ptrace, privilege,
// network, and bpf() telemetry, evaluates v1/v2 YAML + provenance graph rules,
// exports Prometheus/OTLP telemetry, and offers explainability, auto-profiles,
// compliance reporting, and decentralized CRDT fleet aggregation.
package main

import (
	"context"
	"encoding/json"
	"flag"
	"fmt"
	"net/http"
	"os"
	"os/signal"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"

	"github.com/harry/kguard/internal/enrich"
	"github.com/harry/kguard/internal/events"
	"github.com/harry/kguard/internal/explain"
	"github.com/harry/kguard/internal/fleet"
	"github.com/harry/kguard/internal/k8s"
	"github.com/harry/kguard/internal/loader"
	"github.com/harry/kguard/internal/metrics"
	"github.com/harry/kguard/internal/otel"
	"github.com/harry/kguard/internal/output"
	"github.com/harry/kguard/internal/proctree"
	"github.com/harry/kguard/internal/profile"
	"github.com/harry/kguard/internal/provenance"
	"github.com/harry/kguard/internal/rules"
	"github.com/harry/kguard/internal/selfprotect"
)

var version = "dev"

func main() {
	if len(os.Args) < 2 {
		usage()
		os.Exit(2)
	}
	switch os.Args[1] {
	case "run":
		runCmd(os.Args[2:])
	case "rules":
		rulesCmd(os.Args[2:])
	case "trace":
		traceCmd(os.Args[2:])
	case "triage":
		triageCmd(os.Args[2:])
	case "profile":
		profileCmd(os.Args[2:])
	case "compliance":
		complianceCmd(os.Args[2:])
	case "audit":
		auditCmd(os.Args[2:])
	case "version", "-v", "--version":
		fmt.Printf("kguard %s\n", version)
	case "help", "-h", "--help":
		usage()
	default:
		fmt.Fprintf(os.Stderr, "unknown command %q\n\n", os.Args[1])
		usage()
		os.Exit(2)
	}
}

func usage() {
	fmt.Fprint(os.Stderr, `kguard - eBPF Linux & Kubernetes security monitor

Commands:
  run                Start kernel eBPF monitoring (requires root / CAP_BPF)
  rules validate     Validate rule DSL v1/v2 scoping, CIDRs, durations, logic
  rules test         Validate rules and optionally replay events.jsonl fixtures
  rules generate     Translate natural-language idea into a validated YAML rule
  trace              Query causal blast radius for a PID from a JSONL log
  triage             Summarize alerts using local Ollama or deterministic triage
  profile generate   Generate Seccomp, NetworkPolicy, and deviation rules
  profile diff       Compare new telemetry against a baseline log
  compliance report  Generate CIS/NSA-CISA/PCI-DSS/SOC2 compliance report
  audit verify       Verify hash-chain integrity of JSONL logs (optionally against peer witnesses)
  version            Print version

Run "kguard <command> -h" for command flags.
`)
}

func runCmd(args []string) {
	fs := flag.NewFlagSet("run", flag.ExitOnError)
	rulesPaths := fs.String("rules", "rules/default.yaml", "comma-separated paths to rules YAML files")
	logPath := fs.String("log", "", "write JSONL events/alerts to this file")
	auditChain := fs.Bool("audit-chain", false, "wrap JSONL records in SHA-256 hash chain")
	webhook := fs.String("webhook", "", "POST alerts to this URL (Slack-compatible)")
	alertsOnly := fs.Bool("alerts-only", false, "only print alerts to console, not every event")
	noHash := fs.Bool("no-hash", false, "do not SHA-256 executables (lower overhead)")
	metricsAddr := fs.String("metrics-addr", "127.0.0.1:9090", "listen address for Prometheus /metrics, /api/*, and console (empty disables; non-loopback requires --api-token-file)")
	apiTokenFile := fs.String("api-token-file", "", "path to file containing Bearer token (>=32 chars) for /api/* and console")
	fleetKeyFile := fs.String("fleet-key-file", "", "path to file containing shared HMAC key (>=32 chars) for fleet gossip")
	otlpEndpoint := fs.String("otlp-endpoint", "", "OTLP/HTTP endpoint (e.g. http://localhost:4318)")
	openAll := fs.Bool("open-all", false, "stream all openat events when not under backpressure")
	pinMaps := fs.String("pin-maps", "", "optional bpffs directory to pin kguard maps (e.g. /sys/fs/bpf/kguard)")
	observe := fs.Bool("observe", false, "record workload baselines and write Seccomp/NetworkPolicy/rules on exit")
	observeOut := fs.String("observe-out", "./profiles", "directory for generated observe-mode profiles")
	fleetNode := fs.String("fleet-node", "", "local node name for CRDT fleet gossip (defaults to hostname)")
	fleetPeers := fs.String("fleet-peers", "", "comma-separated peer URLs (e.g. http://10.0.0.2:9090)")
	witnessLog := fs.String("witness-log", "", "append audit-chain receipts witnessed for fleet peers to this file (peer-witnessed logs)")
	k8sWatch := fs.Bool("k8s-watch", false, "watch KguardRule CRDs in-cluster and hot-reload rules")
	proctreeMax := fs.Int("proctree-max", proctree.DefaultMaxEntries, "max processes tracked in LRU process tree")
	_ = fs.Parse(args)

	var apiToken, fleetKey string
	if *apiTokenFile != "" {
		apiToken = readSecretFile(*apiTokenFile, "api token")
	}
	if *fleetKeyFile != "" {
		fleetKey = readSecretFile(*fleetKeyFile, "fleet key")
	}

	paths := splitCSV(*rulesPaths)
	ruleSet, err := rules.Load(paths...)
	if err != nil {
		fatal("loading rules: %v", err)
	}
	fmt.Printf("kguard %s - loaded %d rules from %s\n", version, ruleSet.Len(), *rulesPaths)

	var (
		ruleMu sync.RWMutex
		engine = rules.NewEngine(ruleSet)
	)

	sink := output.NewSink()
	sink.Console = true
	sink.AlertsOnly = *alertsOnly
	sink.WebhookURL = *webhook
	sink.AuditChain = *auditChain
	if *logPath != "" {
		f, err := os.OpenFile(*logPath, os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0640)
		if err != nil {
			fatal("opening log file: %v", err)
		}
		defer f.Close()
		sink.JSONLog = f
		if *auditChain {
			if err := sink.ResumeAuditChain(*logPath); err != nil {
				fmt.Fprintf(os.Stderr, "warning: cannot continue the audit chain in %s (%v); new records will not verify against it - use a new --log file\n", *logPath, err)
			} else if h := sink.Head(); h.Seq > 0 {
				fmt.Printf("audit chain resumed at record %d in %s\n", h.Seq, *logPath)
			}
		}
	}

	ld, err := loader.New(loader.Options{
		FilterOpenAll: *openAll,
		FilePrefixes:  ruleSet.FilePrefixes(),
		PinPath:       *pinMaps,
	})
	if err != nil {
		fatal("initializing eBPF (are you root?): %v", err)
	}
	defer ld.Close()

	nodeName := *fleetNode
	if nodeName == "" {
		if h, err := os.Hostname(); err == nil {
			nodeName = h
		} else {
			nodeName = "kguard-node"
		}
	}

	tree := proctree.NewWithLimit(*proctreeMax)
	en := enrich.New(tree)
	en.HashExecutables = !*noHash
	prov := provenance.New()
	spGuard := selfprotect.New(ld.ProgramIDs(), ld.MapIDs(), *pinMaps)
	met := metrics.New()
	fleetState := fleet.NewState(nodeName, version)
	if *witnessLog != "" {
		wf, err := os.OpenFile(*witnessLog, os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0640)
		if err != nil {
			fatal("opening witness log: %v", err)
		}
		defer wf.Close()
		fleetState.EnableWitnessLog(wf, fleet.DefaultWitnessInterval)
		defer fleetState.FlushWitness()
	}
	fleetState.OnWitnessConflict(func(c fleet.WitnessConflict) {
		fmt.Fprintf(os.Stderr, "kguard witness: %s on node %s: %s\n", c.Kind, c.NodeID, c.Detail)
		if !c.Serious() {
			return
		}
		r := witnessConflictRule
		r.Description = fmt.Sprintf("Audit log of node %s: %s.", c.NodeID, c.Detail)
		ev := &events.Event{Kind: events.KindBPF, Comm: "kguard", Op: "AUDIT_WITNESS_" + strings.ToUpper(c.Kind), Filename: c.NodeID, TsNs: uint64(time.Now().UnixNano())}
		sink.Alert(ev, []rules.Rule{r}, r.Description)
	})
	var otlpExp *otel.Exporter
	if *otlpEndpoint != "" {
		otlpExp = otel.NewExporter(*otlpEndpoint, "kguard", nodeName)
	}
	var observer *profile.Observer
	if *observe {
		observer = profile.NewObserver()
	}

	stopCh := make(chan struct{})
	defer close(stopCh)

	if fleetKey != "" {
		fleetState.SetGossipKey([]byte(fleetKey))
	}

	if *metricsAddr != "" {
		switch {
		case apiToken != "":
			met.SetAPIAuth(metrics.APIToken, apiToken)
		case metrics.IsLoopbackAddr(*metricsAddr):
			met.SetAPIAuth(metrics.APIOpen, "")
		default:
			met.SetAPIAuth(metrics.APIDisabled, "")
			fmt.Fprintf(os.Stderr, "kguard: warning: --metrics-addr %s is not loopback and --api-token-file is not set; /api/* and the console are disabled (/metrics, /healthz, /readyz stay open)\n", *metricsAddr)
		}

		met.RegisterHandler("/api/v1/blast-radius", func(w http.ResponseWriter, r *http.Request) {
			pidStr := r.URL.Query().Get("pid")
			pid64, err := strconv.ParseUint(pidStr, 10, 32)
			if err != nil {
				http.Error(w, "invalid pid", http.StatusBadRequest)
				return
			}
			rep := prov.BlastRadius(uint32(pid64), 6)
			w.Header().Set("Content-Type", "application/json")
			_ = json.NewEncoder(w).Encode(rep)
		})
		met.RegisterHandler("/api/v1/fleet", fleetState.HandleSummary)
		if fleetKey != "" || metrics.IsLoopbackAddr(*metricsAddr) {
			met.RegisterHandler("/api/v1/fleet/gossip", fleetState.HandleGossip)
		} else {
			fmt.Fprintf(os.Stderr, "kguard: warning: /api/v1/fleet/gossip disabled on non-loopback --metrics-addr %s without --fleet-key-file\n", *metricsAddr)
		}
		met.RegisterHandler("/api/v1/fleet/witness", fleetState.HandleWitness)
		srv := met.ListenAndServe(*metricsAddr)
		defer func() {
			ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
			defer cancel()
			_ = srv.Shutdown(ctx)
		}()
		fmt.Printf("metrics & console listening on %s\n", *metricsAddr)
	}

	if peers := splitCSV(*fleetPeers); len(peers) > 0 {
		if fleetKey == "" {
			fmt.Fprintln(os.Stderr, "kguard: warning: --fleet-peers ignored: --fleet-key-file is required for gossip")
		} else {
			fleetState.StartGossipLoop(peers, 10*time.Second, stopCh)
		}
	}

	if *k8sWatch {
		if kc, err := k8s.NewInClusterClient(); err != nil {
			fmt.Fprintf(os.Stderr, "warning: k8s-watch disabled: %v\n", err)
		} else {
			go watchK8sRules(kc, paths, stopCh, &ruleMu, &ruleSet, &engine, ld)
		}
	}

	// Background loss-accounting, backpressure, and self-protection integrity monitor.
	go monitorHealth(ld, spGuard, met, fleetState, sink, otlpExp, stopCh)

	type rawRec struct {
		data []byte
		err  error
	}
	readCh := make(chan rawRec, 256)
	go func() {
		for {
			raw, err := ld.Read()
			readCh <- rawRec{data: raw, err: err}
			if err != nil && loader.Closed(err) {
				return
			}
		}
	}()

	// Open the kernel-side gate only now that every hook is attached and the
	// ring-buffer reader goroutine is running, then announce readiness so
	// callers that wait for ALL_HOOKS_READY cannot start a workload early.
	if err := ld.SetInitialized(); err != nil {
		fatal("setting initialized flag: %v", err)
	}
	fmt.Println("ALL_HOOKS_READY")
	fmt.Println("kguard is running. Press Ctrl-C to stop.")

	sig := make(chan os.Signal, 1)
	signal.Notify(sig, syscall.SIGINT, syscall.SIGTERM)
	go func() {
		<-sig
		fmt.Println("\nshutting down...")
		ld.Close()
	}()

	for rec := range readCh {
		if rec.err != nil {
			if loader.Closed(rec.err) {
				break
			}
			fmt.Fprintf(os.Stderr, "read error: %v\n", rec.err)
			continue
		}
		raw := rec.data

		e, err := events.Decode(raw)
		if err != nil {
			fmt.Fprintf(os.Stderr, "decode error: %v\n", err)
			continue
		}

		met.RecordEvent(e.Kind.String())
		fleetState.RecordEvent()

		if e.Kind == events.KindExec {
			tree.Add(e.Pid, e.Ppid, e.Comm)
		}
		en.Apply(e)
		prov.Record(e)
		if observer != nil {
			observer.Record(e)
		}

		nNodes, nEdges := prov.Stats()
		met.SetProctreeStats(tree.Len(), tree.Evictions())
		met.SetProvenanceStats(nNodes, nEdges)

		ruleMu.RLock()
		curSet := ruleSet
		curEngine := engine
		ruleMu.RUnlock()

		hits := curEngine.Evaluate(e)
		if gpHits := prov.MatchPatterns(e, curSet); len(gpHits) > 0 {
			hits = append(hits, gpHits...)
		}
		if reason, tampered := spGuard.Inspect(e); tampered {
			r := selfprotect.TamperRule
			r.Description = reason
			hits = append(hits, r)
		}
		met.IncRulesEvaluated(uint64(curSet.Len()))

		if len(hits) > 0 {
			explanations := make([]string, len(hits))
			for i, r := range hits {
				ex := explain.ExplainAlert(r, e, prov)
				explanations[i] = ex
				met.RecordAlert(metrics.AlertRecord{
					Time:        time.Now().UTC().Format(time.RFC3339),
					Rule:        r.ID,
					Severity:    string(r.Severity),
					Mitre:       r.Mitre,
					Compliance:  r.Compliance,
					Description: r.Description,
					Explanation: ex,
					Pid:         e.Pid,
					Comm:        e.Comm,
					Username:    e.Username,
					Filename:    e.Filename,
					ContainerID: e.ContainerID,
					Namespace:   e.Namespace,
				})
				fleetState.RecordAlert(r.ID)
				if otlpExp != nil {
					go func(rule rules.Rule, ev *events.Event, expStr string) {
						ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
						defer cancel()
						_ = otlpExp.ExportAlert(ctx, rule, ev, expStr)
					}(r, e, ex)
				}
			}
			sink.Alert(e, hits, explanations...)
		} else {
			sink.Event(e)
		}

		if e.Kind == events.KindExit {
			tree.Remove(e.Pid)
		}
	}

	if observer != nil {
		if err := writeObservedProfiles(observer, *observeOut); err != nil {
			fmt.Fprintf(os.Stderr, "warning: writing observe profiles: %v\n", err)
		} else {
			fmt.Printf("wrote observe-mode security profiles to %s\n", *observeOut)
		}
	}
}

// witnessConflictRule is the synthetic alert raised when a peer's audit chain
// goes backwards or forks compared with what this node witnessed.
var witnessConflictRule = rules.Rule{
	ID:         "audit-witness-conflict",
	Severity:   rules.SevCritical,
	Mitre:      "T1070",
	Compliance: []string{"PCI-DSS-10.3.2", "SOC2-CC7.2"},
}

func monitorHealth(
	ld *loader.Loader,
	sp *selfprotect.Guard,
	met *metrics.Collector,
	fl *fleet.State,
	sink *output.Sink,
	otlpExp *otel.Exporter,
	stopCh <-chan struct{},
) {
	t := time.NewTicker(2 * time.Second)
	defer t.Stop()
	bp := loader.NewBackpressureController(0.01)
	gl := &loader.GapLimiter{Every: 5 * time.Minute}

	for {
		select {
		case <-stopCh:
			return
		case <-t.C:
			st, err := ld.Stats()
			if err != nil {
				continue
			}
			prevLevel := bp.Level()
			loss := bp.StepLoss(st)
			curLevel := loss.Level
			if curLevel != prevLevel {
				_ = ld.SetFilterLevel(curLevel)
				met.SetFilterLevel(curLevel)
			}
			if loss.ReserveFailureDelta > 0 {
				met.AddRingbufReserveFailures(loss.ReserveFailureDelta)
			}
			if loss.StringFailureDelta > 0 {
				met.AddStringReadFailures(loss.StringFailureDelta)
			}
			if loss.DroppedDelta > 0 {
				met.AddDropped("ringbuf_full", loss.DroppedDelta)
				fl.RecordDrops(loss.DroppedDelta)
			}
			if emit, high, strFails := gl.Decide(loss, time.Now()); emit {
				gapCount := loss.DroppedDelta
				if gapCount < loss.ReserveFailureDelta+strFails {
					gapCount = loss.ReserveFailureDelta + strFails
				}
				sev := rules.SevMedium
				if high {
					sev = rules.SevHigh
				}
				gapEv := &events.Event{
					Kind:         events.KindTelemetryGap,
					TsNs:         uint64(time.Now().UnixNano()),
					DroppedCount: gapCount,
				}
				gapRule := rules.Rule{
					ID: "telemetry-gap",
					Description: fmt.Sprintf(
						"Kernel telemetry loss detected (dropped=%d, ringbuf_reserve_failures=%d, string_read_failures=%d); backpressure filter_level=%d.",
						loss.DroppedDelta, loss.ReserveFailureDelta, strFails, curLevel,
					),
					Severity: sev,
					Mitre:    "T1562",
				}
				met.RecordAlert(metrics.AlertRecord{
					Time:        time.Now().UTC().Format(time.RFC3339),
					Rule:        gapRule.ID,
					Severity:    string(gapRule.Severity),
					Mitre:       gapRule.Mitre,
					Description: gapRule.Description,
				})
				sink.Alert(gapEv, []rules.Rule{gapRule}, gapRule.Description)
			}
			if err := sp.VerifyPinnedIntegrity(); err != nil {
				gapEv := &events.Event{Kind: events.KindBPF, Op: "PIN_VERIFY"}
				r := selfprotect.TamperRule
				r.Description = err.Error()
				sink.Alert(gapEv, []rules.Rule{r}, err.Error())
			}
			if sink.AuditChain {
				if h := sink.Head(); h.Seq > 0 {
					fl.RecordAuditHead(h.ChainID, h.Seq, h.Hash)
				}
			}
			if otlpExp != nil {
				ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
				_ = otlpExp.ExportMetrics(ctx, st.TotalReceived, st.Dropped)
				cancel()
			}
		}
	}
}

func watchK8sRules(
	kc *k8s.Client,
	basePaths []string,
	stopCh <-chan struct{},
	mu *sync.RWMutex,
	setPtr **rules.Set,
	engPtr **rules.Engine,
	ld *loader.Loader,
) {
	t := time.NewTicker(15 * time.Second)
	defer t.Stop()
	for {
		select {
		case <-stopCh:
			return
		case <-t.C:
			ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
			crdSet, err := kc.FetchRules(ctx, "")
			cancel()
			if err != nil {
				fmt.Fprintf(os.Stderr, "warning: k8s rule sync failed: %v\n", err)
				continue
			}
			merged, err := k8s.MergeWithBase(basePaths, crdSet)
			if err != nil {
				fmt.Fprintf(os.Stderr, "warning: k8s rule merge failed: %v\n", err)
				continue
			}
			mu.Lock()
			*setPtr = merged
			*engPtr = rules.NewEngine(merged)
			mu.Unlock()
			_ = ld.SetFilePrefixes(merged.FilePrefixes())
		}
	}
}

func writeObservedProfiles(obs *profile.Observer, outDir string) error {
	if err := os.MkdirAll(outDir, 0750); err != nil {
		return err
	}
	for name, b := range obs.Baselines() {
		safe := strings.ReplaceAll(name, "/", "_")
		if sec, err := profile.SeccompProfileJSON(b); err == nil {
			_ = os.WriteFile(filepath.Join(outDir, safe+"-seccomp.json"), sec, 0640)
		}
		if np, err := profile.NetworkPolicyYAML(b); err == nil {
			_ = os.WriteFile(filepath.Join(outDir, safe+"-netpol.yaml"), np, 0640)
		}
		if dev, err := profile.DeviationRulesYAML(b); err == nil {
			_ = os.WriteFile(filepath.Join(outDir, safe+"-rules.yaml"), dev, 0640)
		}
	}
	return nil
}

func splitCSV(s string) []string {
	if strings.TrimSpace(s) == "" {
		return nil
	}
	parts := strings.Split(s, ",")
	var out []string
	for _, p := range parts {
		if p = strings.TrimSpace(p); p != "" {
			out = append(out, p)
		}
	}
	return out
}

func readSecretFile(path, label string) string {
	b, err := os.ReadFile(path)
	if err != nil {
		fatal("reading %s %s: %v", label, path, err)
	}
	s := strings.TrimSpace(string(b))
	if len(s) < 32 {
		fatal("%s in %s is shorter than 32 characters", label, path)
	}
	return s
}

func fatal(format string, a ...any) {
	fmt.Fprintf(os.Stderr, "kguard: "+format+"\n", a...)
	os.Exit(1)
}
