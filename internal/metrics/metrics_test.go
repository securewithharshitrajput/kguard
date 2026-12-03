package metrics

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestPrometheusMetricsOutput(t *testing.T) {
	c := New()
	c.RecordEvent("exec")
	c.RecordEvent("exec")
	c.AddDropped("ringbuf_full", 3)
	c.IncRulesEvaluated(10)
	c.SetRingbufUtil(0.42)
	c.SetProctreeStats(120, 4)
	c.RecordAlert(AlertRecord{
		Rule:     "exec-from-tmp",
		Severity: "high",
		Pid:      100,
		Comm:     "xmr",
	})

	req := httptest.NewRequest(http.MethodGet, "/metrics", nil)
	rec := httptest.NewRecorder()
	c.Handler().ServeHTTP(rec, req)

	if rec.Code != http.StatusOK {
		t.Fatalf("status = %d, want 200", rec.Code)
	}
	body := rec.Body.String()
	wantSubstrings := []string{
		`kguard_events_received_total{type="exec"} 2`,
		`kguard_events_dropped_total{reason="ringbuf_full"} 3`,
		`kguard_ringbuf_utilisation_ratio 0.420`,
		`kguard_rules_evaluated_total 10`,
		`kguard_alerts_fired_total{rule="exec-from-tmp",severity="high"} 1`,
		`kguard_agent_cpu_seconds_total`,
		`kguard_agent_memory_bytes`,
	}
	for _, want := range wantSubstrings {
		if !strings.Contains(body, want) {
			t.Errorf("metrics output missing %q\nbody:\n%s", want, body)
		}
	}
}
