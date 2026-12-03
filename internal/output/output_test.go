package output

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/harry/kguard/internal/events"
	"github.com/harry/kguard/internal/rules"
)

func TestAuditChainVerifyAndTamperDetection(t *testing.T) {
	logPath := filepath.Join(t.TempDir(), "audit.jsonl")
	f, err := os.Create(logPath)
	if err != nil {
		t.Fatal(err)
	}

	s := NewSink()
	s.JSONLog = f
	s.AuditChain = true

	s.Event(&events.Event{Kind: events.KindExec, Pid: 10, Comm: "ls", Filename: "/bin/ls"})
	s.Alert(&events.Event{Kind: events.KindExec, Pid: 11, Comm: "bash", Filename: "/tmp/x"}, []rules.Rule{{
		ID:       "exec-from-tmp",
		Severity: rules.SevHigh,
		Mitre:    "T1059",
	}}, "test explanation")
	f.Close()

	n, err := VerifyAuditLog(logPath)
	if err != nil || n != 2 {
		t.Fatalf("VerifyAuditLog = (%d, %v), want (2, nil)", n, err)
	}

	// Tamper with the log file and confirm verification fails.
	raw, _ := os.ReadFile(logPath)
	tampered := strings.Replace(string(raw), "/tmp/x", "/bin/x", 1)
	_ = os.WriteFile(logPath, []byte(tampered), 0600)

	if _, err := VerifyAuditLog(logPath); err == nil {
		t.Fatalf("expected VerifyAuditLog to detect tampering")
	}
}
