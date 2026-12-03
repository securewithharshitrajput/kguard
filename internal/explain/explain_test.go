package explain

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/harry/kguard/internal/events"
	"github.com/harry/kguard/internal/metrics"
	"github.com/harry/kguard/internal/rules"
)

func TestExplainAndOfflineTriageAndNLRule(t *testing.T) {
	r := rules.Rule{
		ID:          "read-etc-shadow",
		Description: "Credential dump attempt",
		Severity:    rules.SevCritical,
		Mitre:       "T1003.008",
		Compliance:  []string{"CIS-5.7.3"},
	}
	ev := &events.Event{
		Kind:        events.KindFile,
		Pid:         42,
		Comm:        "cat",
		ParentComm:  "bash",
		Username:    "www-data",
		Filename:    "/etc/shadow",
		ContainerID: "deadbeef1234",
		Ancestry:    []string{"bash", "nginx", "systemd"},
	}
	exp := ExplainAlert(r, ev, nil)
	if !strings.Contains(exp, "T1003.008") || !strings.Contains(exp, "systemd -> nginx -> bash -> cat") {
		t.Fatalf("unexpected explanation: %s", exp)
	}

	llm := NewLocalLLM("", "")
	triage, err := llm.TriageAlerts(context.Background(), []metrics.AlertRecord{{
		Rule:     "read-etc-shadow",
		Severity: "critical",
		Mitre:    "T1003.008",
	}})
	if err != nil || !strings.Contains(triage, "read-etc-shadow") {
		t.Fatalf("triage failed: %v / %s", err, triage)
	}

	yamlOut, err := llm.NaturalLanguageToRule(context.Background(), "alert when a pod opens /etc/shadow")
	if err != nil {
		t.Fatal(err)
	}
	tmp := filepath.Join(t.TempDir(), "nl.yaml")
	if err := os.WriteFile(tmp, []byte(yamlOut), 0600); err != nil {
		t.Fatal(err)
	}
	if _, err := rules.Load(tmp); err != nil {
		t.Fatalf("generated NL rule failed validation: %v\nYAML:\n%s", err, yamlOut)
	}
}
