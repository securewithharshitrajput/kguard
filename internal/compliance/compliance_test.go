package compliance

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/harry/kguard/internal/rules"
)

func TestGenerateComplianceReport(t *testing.T) {
	s, err := rules.Load(filepath.Join("..", "..", "rules", "default.yaml"))
	if err != nil {
		t.Fatal(err)
	}
	logPath := filepath.Join(t.TempDir(), "alerts.jsonl")
	if err := os.WriteFile(logPath, []byte(`{"rule":"exec-from-tmp","severity":"high"}`+"\n"), 0600); err != nil {
		t.Fatal(err)
	}

	rep, err := GenerateReport("cis-k8s", s, logPath)
	if err != nil {
		t.Fatal(err)
	}
	if rep.ControlsCovered == 0 || rep.TotalAlerts != 1 {
		t.Fatalf("unexpected report: %+v", rep)
	}
	md, err := Format(rep, "markdown")
	if err != nil || !strings.Contains(md, "CIS-5.7.3") {
		t.Fatalf("unexpected markdown: %v / %s", err, md)
	}
}
