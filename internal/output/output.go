// Package output renders events and alerts to the console, a JSONL log file
// (with optional cryptographic SHA-256 hash chaining for tamper-evident audit
// trails), and an HTTP webhook such as Slack or a generic SIEM collector.
package output

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"os"
	"sync"
	"time"

	"github.com/harry/kguard/internal/events"
	"github.com/harry/kguard/internal/rules"
)

const (
	genesisHash        = "0000000000000000000000000000000000000000000000000000000000000000"
	maxFallbackRecords = 256
)

// Alert bundles an event with the rule(s) it tripped and explanation metadata.
type Alert struct {
	Time        string         `json:"time"`
	Rule        string         `json:"rule"`
	Severity    rules.Severity `json:"severity"`
	Mitre       string         `json:"mitre,omitempty"`
	Compliance  []string       `json:"compliance,omitempty"`
	Desc        string         `json:"description,omitempty"`
	Explanation string         `json:"explanation,omitempty"`
	Event       *events.Event  `json:"event"`
}

// AuditEnvelope wraps a log record with sequence and SHA-256 chain hashes.
type AuditEnvelope struct {
	Seq      uint64          `json:"seq"`
	PrevHash string          `json:"prev_hash"`
	Hash     string          `json:"hash"`
	Payload  json.RawMessage `json:"payload"`
}

// Sink is a set of destinations. Nil fields are skipped.
type Sink struct {
	mu sync.Mutex

	Console    bool
	JSONLog    io.Writer
	WebhookURL string
	AlertsOnly bool
	AuditChain bool

	OnAlert      func(a *Alert)
	OnWriteError func(err error)

	seq          uint64
	prevHash     string
	chainID      string
	writeErrors  uint64
	lastWriteErr string
	lastWarnAt   time.Time
	fallback     [][]byte
	client       *http.Client
}

// WriteErrors returns the count of failed JSONLog writes (e.g. ENOSPC).
func (s *Sink) WriteErrors() uint64 {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.writeErrors
}

// FallbackCount returns how many records are buffered in memory after write errors.
func (s *Sink) FallbackCount() int {
	s.mu.Lock()
	defer s.mu.Unlock()
	return len(s.fallback)
}

// LastWriteError returns the most recent JSONLog write error message, if any.
func (s *Sink) LastWriteError() string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.lastWriteErr
}

// FlushFallback attempts to flush buffered fallback records to JSONLog on recovery.
func (s *Sink) FlushFallback() (flushed int, err error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.JSONLog == nil || len(s.fallback) == 0 {
		return 0, nil
	}
	for i, rec := range s.fallback {
		if _, werr := s.JSONLog.Write(rec); werr != nil {
			s.fallback = append([][]byte(nil), s.fallback[i:]...)
			s.lastWriteErr = werr.Error()
			return flushed, werr
		}
		flushed++
	}
	s.fallback = nil
	s.lastWriteErr = ""
	return flushed, nil
}

func NewSink() *Sink {
	return &Sink{
		prevHash: genesisHash,
		client:   &http.Client{Timeout: 5 * time.Second},
	}
}

// Event handles a plain event (no rule hit).
func (s *Sink) Event(e *events.Event) {
	if s.JSONLog != nil {
		s.writeJSON(map[string]any{"type": "event", "event": e})
	}
	if s.Console && !s.AlertsOnly {
		fmt.Fprintln(os.Stderr, formatEvent(e))
	}
}

// Alert handles an event that tripped one or more rules, with an optional
// structured explanation string per rule index (or shared).
func (s *Sink) Alert(e *events.Event, hits []rules.Rule, explanations ...string) {
	for i, r := range hits {
		exp := ""
		if i < len(explanations) {
			exp = explanations[i]
		} else if len(explanations) == 1 {
			exp = explanations[0]
		}
		a := &Alert{
			Time:        time.Now().UTC().Format(time.RFC3339),
			Rule:        r.ID,
			Severity:    r.Severity,
			Mitre:       r.Mitre,
			Compliance:  r.Compliance,
			Desc:        r.Description,
			Explanation: exp,
			Event:       e,
		}
		if s.JSONLog != nil {
			s.writeJSON(a)
		}
		if s.Console {
			fmt.Fprintln(os.Stderr, formatAlert(a))
		}
		if s.WebhookURL != "" {
			s.postWebhook(a)
		}
		if s.OnAlert != nil {
			s.OnAlert(a)
		}
	}
}

func (s *Sink) writeJSON(v any) {
	b, err := json.Marshal(v)
	if err != nil {
		return
	}
	s.mu.Lock()
	defer s.mu.Unlock()

	var out []byte
	if s.AuditChain {
		s.seq++
		if s.prevHash == "" {
			s.prevHash = genesisHash
		}
		h := chainHash(s.seq, s.prevHash, b)
		env := AuditEnvelope{
			Seq:      s.seq,
			PrevHash: s.prevHash,
			Hash:     h,
			Payload:  json.RawMessage(b),
		}
		eb, err := json.Marshal(env)
		if err != nil {
			return
		}
		s.prevHash = h
		if s.seq == 1 {
			s.chainID = h
		}
		out = append(eb, '\n')
	} else {
		out = append(b, '\n')
	}

	if _, err := s.JSONLog.Write(out); err != nil {
		s.writeErrors++
		s.lastWriteErr = err.Error()
		if len(s.fallback) >= maxFallbackRecords {
			s.fallback = s.fallback[1:]
		}
		s.fallback = append(s.fallback, append([]byte(nil), out...))
		now := time.Now()
		if s.lastWarnAt.IsZero() || now.Sub(s.lastWarnAt) >= 5*time.Second {
			s.lastWarnAt = now
			fmt.Fprintf(os.Stderr, "kguard health warning: audit log write failed (%v); buffering gracefully\n", err)
		}
		if s.OnWriteError != nil {
			s.OnWriteError(err)
		}
	}
}

func chainHash(seq uint64, prevHash string, payload []byte) string {
	h := sha256.New()
	_, _ = fmt.Fprintf(h, "%d:%s:", seq, prevHash)
	h.Write(payload)
	return hex.EncodeToString(h.Sum(nil))
}

// VerifyAuditLog verifies every line of a hash-chained JSONL audit file.
// Returns the number of verified records or an error pointing to the tampered line.
func VerifyAuditLog(path string) (int, error) {
	res, err := VerifyAuditLogAgainst(path, nil)
	return res.Records, err
}

func (s *Sink) postWebhook(a *Alert) {
	payload := map[string]string{
		"text": fmt.Sprintf("[%s] %s (%s) pid=%d comm=%s user=%s file=%s",
			a.Severity, a.Rule, a.Mitre, a.Event.Pid, a.Event.Comm,
			a.Event.Username, a.Event.Filename),
	}
	b, _ := json.Marshal(payload)
	req, err := http.NewRequest(http.MethodPost, s.WebhookURL, bytes.NewReader(b))
	if err != nil {
		return
	}
	req.Header.Set("Content-Type", "application/json")
	resp, err := s.client.Do(req)
	if err != nil {
		fmt.Fprintf(os.Stderr, "webhook error: %v\n", err)
		return
	}
	resp.Body.Close()
}

const (
	colReset  = "\033[0m"
	colRed    = "\033[31m"
	colYellow = "\033[33m"
	colCyan   = "\033[36m"
	colGray   = "\033[90m"
)

func formatEvent(e *events.Event) string {
	switch e.Kind {
	case events.KindExec:
		return fmt.Sprintf("%sEXEC%s  pid=%d ppid=%d user=%s %s %v",
			colGray, colReset, e.Pid, e.Ppid, e.Username, e.Filename, e.Args)
	case events.KindExit:
		return fmt.Sprintf("%sEXIT%s  pid=%d code=%d comm=%s",
			colGray, colReset, e.Pid, e.ExitCode, e.Comm)
	case events.KindConnect:
		return fmt.Sprintf("%sCONN%s  pid=%d comm=%s -> %s:%d",
			colCyan, colReset, e.Pid, e.Comm, e.DstIP, e.Dport)
	case events.KindAccept:
		return fmt.Sprintf("%sACPT%s  pid=%d comm=%s <- %s:%d",
			colCyan, colReset, e.Pid, e.Comm, e.DstIP, e.Dport)
	case events.KindFile:
		return fmt.Sprintf("%sFILE%s  pid=%d comm=%s %s",
			colGray, colReset, e.Pid, e.Comm, e.Filename)
	case events.KindMount:
		return fmt.Sprintf("%sMNT%s   pid=%d comm=%s src=%s -> %s",
			colYellow, colReset, e.Pid, e.Comm, e.Target, e.Filename)
	case events.KindUmount:
		return fmt.Sprintf("%sUMNT%s  pid=%d comm=%s target=%s",
			colGray, colReset, e.Pid, e.Comm, e.Filename)
	case events.KindPtrace:
		return fmt.Sprintf("%sPTRC%s  pid=%d comm=%s op=%s target_pid=%d",
			colYellow, colReset, e.Pid, e.Comm, e.Op, e.TargetPid)
	case events.KindPriv:
		return fmt.Sprintf("%sPRIV%s  pid=%d comm=%s op=%s target_uid=%d",
			colYellow, colReset, e.Pid, e.Comm, e.Op, e.TargetUid)
	case events.KindBPF:
		return fmt.Sprintf("%sBPF%s   pid=%d comm=%s op=%s obj=%s id=%d",
			colYellow, colReset, e.Pid, e.Comm, e.Op, e.Filename, e.AuxID)
	case events.KindIoUring:
		return fmt.Sprintf("%sURING%s pid=%d comm=%s op=%s fd=%d to_submit=%d",
			colYellow, colReset, e.Pid, e.Comm, e.Op, e.AuxID, e.ToSubmit)
	case events.KindFsconfig:
		return fmt.Sprintf("%sFSCFG%s pid=%d comm=%s op=%s key=%s key_len=%d val_len=%d",
			colYellow, colReset, e.Pid, e.Comm, e.Op, e.Filename, e.KeyLen, e.ValueLen)
	case events.KindChdir:
		return fmt.Sprintf("%sCHDIR%s pid=%d comm=%s path=%s",
			colGray, colReset, e.Pid, e.Comm, e.Filename)
	case events.KindModuleLoad:
		return fmt.Sprintf("%sKMOD%s  pid=%d comm=%s op=%s mod=%s fd=%d",
			colYellow, colReset, e.Pid, e.Comm, e.Op, e.Filename, e.AuxID)
	case events.KindUnlink:
		return fmt.Sprintf("%sUNLK%s  pid=%d comm=%s path=%s",
			colGray, colReset, e.Pid, e.Comm, e.Filename)
	case events.KindNamespace:
		return fmt.Sprintf("%sNS%s    pid=%d comm=%s op=%s flags=0x%x",
			colYellow, colReset, e.Pid, e.Comm, e.Op, e.Flags)
	case events.KindSocket:
		return fmt.Sprintf("%sSOCK%s  pid=%d comm=%s op=%s type=%d",
			colYellow, colReset, e.Pid, e.Comm, e.Op, e.Flags)
	case events.KindTelemetryGap:
		return fmt.Sprintf("%sGAP%s   dropped=%d events",
			colRed, colReset, e.DroppedCount)
	default:
		return fmt.Sprintf("????  %+v", e)
	}
}

func formatAlert(a *Alert) string {
	color := colYellow
	if a.Severity == rules.SevHigh || a.Severity == rules.SevCritical {
		color = colRed
	}
	return fmt.Sprintf("%s>> ALERT [%s] %s%s %s | pid=%d comm=%s parent=%s user=%s file=%s %v",
		color, a.Severity, a.Rule, colReset, a.Mitre,
		a.Event.Pid, a.Event.Comm, a.Event.ParentComm, a.Event.Username,
		a.Event.Filename, a.Event.Args)
}
