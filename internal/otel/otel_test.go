package otel

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/harry/kguard/internal/events"
	"github.com/harry/kguard/internal/rules"
)

func TestExportAlertOTLP(t *testing.T) {
	var gotPath string
	var gotBody map[string]any

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotPath = r.URL.Path
		_ = json.NewDecoder(r.Body).Decode(&gotBody)
		w.WriteHeader(http.StatusOK)
	}))
	defer srv.Close()

	exp := NewExporter(srv.URL, "kguard", "node-1")
	err := exp.ExportAlert(context.Background(), rules.Rule{
		ID:       "exec-from-tmp",
		Severity: rules.SevHigh,
		Mitre:    "T1059",
	}, &events.Event{
		Kind:     events.KindExec,
		Pid:      123,
		Comm:     "xmr",
		Filename: "/tmp/xmr",
	}, "test explanation")
	if err != nil {
		t.Fatal(err)
	}
	if gotPath != "/v1/logs" || gotBody["resourceLogs"] == nil {
		t.Fatalf("unexpected OTLP request path=%s body=%v", gotPath, gotBody)
	}
}
