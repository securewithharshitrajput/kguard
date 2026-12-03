package output

import (
	"bytes"
	"strings"
	"syscall"
	"testing"

	"github.com/harry/kguard/internal/events"
	"github.com/harry/kguard/internal/rules"
)

type enospcFailWriter struct{}

func (enospcFailWriter) Write([]byte) (int, error) {
	return 0, syscall.ENOSPC
}

// Bug 7 regression: ENOSPC propagates to caller via OnWriteError/LastWriteError,
// buffers alerts without loss, and flushes cleanly when disk recovers.
func TestENOSPCPropagatesAndBuffersUntilRecovery(t *testing.T) {
	s := NewSink()
	s.JSONLog = enospcFailWriter{}
	s.AuditChain = true

	var propagated []error
	s.OnWriteError = func(err error) {
		propagated = append(propagated, err)
	}

	for i := 0; i < 3; i++ {
		s.Alert(&events.Event{Kind: events.KindExec, Pid: uint32(10 + i), Comm: "bash", Filename: "/tmp/x"},
			[]rules.Rule{{ID: "exec-from-tmp", Severity: rules.SevHigh}})
	}

	if len(propagated) != 3 || s.WriteErrors() != 3 {
		t.Fatalf("expected 3 propagated write errors, got cb=%d count=%d", len(propagated), s.WriteErrors())
	}
	if !strings.Contains(s.LastWriteError(), "no space left on device") {
		t.Fatalf("unexpected LastWriteError: %q", s.LastWriteError())
	}
	if s.FallbackCount() != 3 {
		t.Fatalf("expected 3 buffered fallback records, got %d", s.FallbackCount())
	}

	// Simulate disk space recovery and verify buffered alerts flush intact.
	var recovered bytes.Buffer
	s.JSONLog = &recovered
	flushed, err := s.FlushFallback()
	if err != nil || flushed != 3 {
		t.Fatalf("FlushFallback = (%d, %v), want (3, nil)", flushed, err)
	}
	if s.FallbackCount() != 0 || s.LastWriteError() != "" {
		t.Fatalf("expected cleared fallback after recovery, got count=%d err=%q", s.FallbackCount(), s.LastWriteError())
	}
	if lines := strings.Count(strings.TrimSpace(recovered.String()), "\n") + 1; lines != 3 {
		t.Fatalf("expected 3 flushed JSONL records, got %d", lines)
	}
}
