package test

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/harry/kguard/internal/events"
	"github.com/harry/kguard/internal/fleet"
	"github.com/harry/kguard/internal/otel"
	"github.com/harry/kguard/internal/rules"
)

// Category H1: Offline LLM triage CLI fallback when Ollama is unreachable.
func TestOfflineTriageCLIFallback(t *testing.T) {
	repoRoot := filepath.Join("..")
	cmd := exec.Command("go", "run", "./cmd/kguard", "triage",
		"--log", "testdata/attack_replay.jsonl",
		"--ollama", "http://127.0.0.1:19999", // guaranteed unreachable
	)
	cmd.Dir = repoRoot
	out, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("kguard triage offline fallback failed: %v\n%s", err, out)
	}
	// Even on raw events without alert wrapper, must exit 0 cleanly without hanging.
	if len(strings.TrimSpace(string(out))) == 0 {
		t.Fatalf("expected non-empty triage output")
	}
}

// Category H2: Real OTLP/HTTP JSON collector verification for logs and metrics.
func TestOTLPHTTPCollectorEndToEnd(t *testing.T) {
	var mu sync.Mutex
	var gotLogs, gotMetrics map[string]any

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		defer mu.Unlock()
		var body map[string]any
		_ = json.NewDecoder(r.Body).Decode(&body)
		switch r.URL.Path {
		case "/v1/logs":
			gotLogs = body
		case "/v1/metrics":
			gotMetrics = body
		}
		w.WriteHeader(http.StatusOK)
	}))
	defer srv.Close()

	exp := otel.NewExporter(srv.URL, "kguard", "host-1")
	ctx := context.Background()
	if err := exp.ExportAlert(ctx, rules.Rule{
		ID:       "exec-from-tmp",
		Severity: rules.SevHigh,
		Mitre:    "T1059",
	}, &events.Event{
		Kind:     events.KindExec,
		Pid:      777,
		Comm:     "implant",
		Filename: "/tmp/implant",
	}, "Exec from /tmp detected"); err != nil {
		t.Fatal(err)
	}
	if err := exp.ExportMetrics(ctx, 100, 2); err != nil {
		t.Fatal(err)
	}

	mu.Lock()
	defer mu.Unlock()
	if gotLogs["resourceLogs"] == nil || gotMetrics["resourceMetrics"] == nil {
		t.Fatalf("OTLP schema incomplete: logs=%v metrics=%v", gotLogs, gotMetrics)
	}
}

// Category H3: 3 real fleet HTTP instances converging via CRDT gossip with no central DB.
func TestThreeNodeFleetCRDTGossipConvergence(t *testing.T) {
	nodes := []*fleet.State{
		fleet.NewState("node-1", "0.2.0"),
		fleet.NewState("node-2", "0.2.0"),
		fleet.NewState("node-3", "0.2.0"),
	}
	srvs := make([]*httptest.Server, 3)
	for i := 0; i < 3; i++ {
		mux := http.NewServeMux()
		mux.HandleFunc("/api/v1/fleet", nodes[i].HandleSummary)
		mux.HandleFunc("/api/v1/fleet/gossip", nodes[i].HandleGossip)
		srvs[i] = httptest.NewServer(mux)
		defer srvs[i].Close()
	}

	// Each node records a distinct alert locally.
	nodes[0].RecordAlert("exec-from-tmp")
	nodes[1].RecordAlert("read-etc-shadow")
	nodes[2].RecordAlert("mount-host-escape")

	stopCh := make(chan struct{})
	defer close(stopCh)

	// Wire mesh gossip loops across the 3 independent instances.
	nodes[0].StartGossipLoop([]string{srvs[1].URL, srvs[2].URL}, 20*time.Millisecond, stopCh)
	nodes[1].StartGossipLoop([]string{srvs[0].URL, srvs[2].URL}, 20*time.Millisecond, stopCh)
	nodes[2].StartGossipLoop([]string{srvs[0].URL, srvs[1].URL}, 20*time.Millisecond, stopCh)

	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		converged := true
		for i := 0; i < 3; i++ {
			snap := nodes[i].Snapshot()
			if len(snap) != 3 {
				converged = false
				break
			}
			rulesSeen := make(map[string]bool)
			for _, ns := range snap {
				for r := range ns.AlertsByRule {
					rulesSeen[r] = true
				}
			}
			if !rulesSeen["exec-from-tmp"] || !rulesSeen["read-etc-shadow"] || !rulesSeen["mount-host-escape"] {
				converged = false
				break
			}
		}
		if converged {
			return
		}
		time.Sleep(25 * time.Millisecond)
	}
	t.Fatalf("3-node fleet CRDT failed to converge within 2s")
}
