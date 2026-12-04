package output

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/harry/kguard/internal/events"
)

func writeChain(t *testing.T, path string, n int, comm string) ChainHead {
	t.Helper()
	f, err := os.OpenFile(path, os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0600)
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	s := NewSink()
	s.JSONLog = f
	s.AuditChain = true
	if err := s.ResumeAuditChain(path); err != nil {
		t.Fatal(err)
	}
	for i := 0; i < n; i++ {
		s.Event(&events.Event{Kind: events.KindExec, Pid: uint32(100 + i), Comm: comm, Filename: "/bin/" + comm})
	}
	return s.Head()
}

func TestResumeAuditChainKeepsOneChainAcrossRestarts(t *testing.T) {
	path := filepath.Join(t.TempDir(), "audit.jsonl")
	h1 := writeChain(t, path, 3, "first")
	h2 := writeChain(t, path, 2, "second") // agent restarted, same file

	if h1.Seq != 3 || h2.Seq != 5 {
		t.Fatalf("heads = %d, %d; want 3, 5", h1.Seq, h2.Seq)
	}
	if h1.ChainID == "" || h1.ChainID != h2.ChainID {
		t.Fatalf("chain ID changed across restart: %q -> %q", h1.ChainID, h2.ChainID)
	}
	res, err := VerifyAuditLogAgainst(path, nil)
	if err != nil || res.Records != 5 || res.HeadHash != h2.Hash || res.ChainID != h1.ChainID {
		t.Fatalf("verify = %+v, %v", res, err)
	}
	if id, err := AuditLogChainID(path); err != nil || id != h1.ChainID {
		t.Fatalf("AuditLogChainID = %q, %v", id, err)
	}
}

func TestResumeAuditChainRejectsUnchainedOrBrokenFiles(t *testing.T) {
	dir := t.TempDir()
	missing := NewSink()
	if err := missing.ResumeAuditChain(filepath.Join(dir, "none.jsonl")); err != nil || missing.Head().Seq != 0 {
		t.Fatalf("missing file: head=%+v err=%v", missing.Head(), err)
	}

	plain := filepath.Join(dir, "plain.jsonl")
	_ = os.WriteFile(plain, []byte(`{"Kind":"exec"}`+"\n"), 0600)
	if err := NewSink().ResumeAuditChain(plain); err == nil {
		t.Fatal("expected error resuming a log without hash chain")
	}

	partial := filepath.Join(dir, "partial.jsonl")
	writeChain(t, partial, 2, "x")
	f, _ := os.OpenFile(partial, os.O_APPEND|os.O_WRONLY, 0600)
	_, _ = f.WriteString(`{"seq":3,"prev_hash":"ab`) // crash mid-write
	f.Close()
	if err := NewSink().ResumeAuditChain(partial); err == nil {
		t.Fatal("expected error resuming a log whose last record is incomplete")
	}
}

// A root attacker rewrites a record and recomputes every hash after it. The
// file alone still verifies; a checkpoint held by a witness does not.
func TestVerifyAgainstCheckpointsCatchesFullRewrite(t *testing.T) {
	path := filepath.Join(t.TempDir(), "audit.jsonl")
	writeChain(t, path, 6, "implant")
	witnessed := map[uint64]string{4: hashAt(t, path, 4)}
	if res, err := VerifyAuditLogAgainst(path, witnessed); err != nil || res.CheckpointsMatched != 1 || res.LastWitnessedSeq != 4 {
		t.Fatalf("clean log against checkpoint: %+v, %v", res, err)
	}

	rewriteChain(t, path, func(p []byte) []byte {
		return []byte(strings.Replace(string(p), "implant", "cron", -1))
	})
	if _, err := VerifyAuditLogAgainst(path, nil); err != nil {
		t.Fatalf("rewritten chain should still self-verify (that is the attack): %v", err)
	}
	if _, err := VerifyAuditLogAgainst(path, witnessed); err == nil || !strings.Contains(err.Error(), "rewritten") {
		t.Fatalf("expected witnessed-hash mismatch, got %v", err)
	}
}

func TestVerifyAgainstCheckpointsCatchesTruncation(t *testing.T) {
	path := filepath.Join(t.TempDir(), "audit.jsonl")
	writeChain(t, path, 5, "x")
	witnessed := map[uint64]string{5: hashAt(t, path, 5)}

	raw, _ := os.ReadFile(path)
	lines := strings.SplitAfter(strings.TrimRight(string(raw), "\n"), "\n")
	_ = os.WriteFile(path, []byte(strings.Join(lines[:3], "")), 0600) // drop records 4-5

	if _, err := VerifyAuditLog(path); err != nil {
		t.Fatalf("truncated chain should still self-verify (that is the attack): %v", err)
	}
	_, err := VerifyAuditLogAgainst(path, witnessed)
	if err == nil || !strings.Contains(err.Error(), "truncated") {
		t.Fatalf("expected truncation error, got %v", err)
	}
}

func hashAt(t *testing.T, path string, seq uint64) string {
	t.Helper()
	raw, _ := os.ReadFile(path)
	for _, l := range strings.Split(strings.TrimSpace(string(raw)), "\n") {
		var env AuditEnvelope
		if err := json.Unmarshal([]byte(l), &env); err != nil {
			t.Fatal(err)
		}
		if env.Seq == seq {
			return env.Hash
		}
	}
	t.Fatalf("seq %d not found", seq)
	return ""
}

// rewriteChain edits every payload and recomputes the whole chain, as an
// attacker with write access to the file could.
func rewriteChain(t *testing.T, path string, edit func([]byte) []byte) {
	t.Helper()
	raw, _ := os.ReadFile(path)
	prev := genesisHash
	var out strings.Builder
	for _, l := range strings.Split(strings.TrimSpace(string(raw)), "\n") {
		var env AuditEnvelope
		if err := json.Unmarshal([]byte(l), &env); err != nil {
			t.Fatal(err)
		}
		env.Payload = edit(env.Payload)
		env.PrevHash = prev
		env.Hash = chainHash(env.Seq, prev, env.Payload)
		prev = env.Hash
		b, _ := json.Marshal(env)
		out.Write(append(b, '\n'))
	}
	if err := os.WriteFile(path, []byte(out.String()), 0600); err != nil {
		t.Fatal(err)
	}
}
