package main

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/harry/kguard/internal/events"
	"github.com/harry/kguard/internal/fleet"
	"github.com/harry/kguard/internal/output"
)

// witnessedNode runs a node that writes n audit records and gossips its head
// to a witness after each record, the way the agent does every few seconds.
func witnessedNode(t *testing.T, path string, n int) (*fleet.State, *bytes.Buffer) {
	t.Helper()
	f, err := os.OpenFile(path, os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0600)
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	sink := output.NewSink()
	sink.JSONLog = f
	sink.AuditChain = true
	node := fleet.NewState("node-a", "test")
	witness := fleet.NewState("witness-b", "test")
	var wlog bytes.Buffer
	witness.EnableWitnessLog(&wlog, time.Nanosecond)
	for i := 0; i < n; i++ {
		sink.Event(&events.Event{Kind: events.KindExec, Pid: uint32(200 + i), Comm: "implant", Filename: "/tmp/implant"})
		h := sink.Head()
		node.RecordAuditHead(h.ChainID, h.Seq, h.Hash)
		time.Sleep(time.Microsecond) // distinct summary timestamps
		witness.Merge(node.Snapshot())
	}
	witness.FlushWitness()
	return witness, &wlog
}

func reportFrom(t *testing.T, wlog *bytes.Buffer) fleet.WitnessReport {
	t.Helper()
	rep, err := fleet.ReadWitnessLog(bytes.NewReader(wlog.Bytes()))
	if err != nil {
		t.Fatal(err)
	}
	return rep
}

func TestVerifyWithWitnessesCleanLog(t *testing.T) {
	path := filepath.Join(t.TempDir(), "audit.jsonl")
	_, wlog := witnessedNode(t, path, 5)
	v, err := verifyWithWitnesses(path, []fleet.WitnessReport{reportFrom(t, wlog)}, "node-a")
	if err != nil {
		t.Fatal(err)
	}
	if v.Result.Records != 5 || v.Result.LastWitnessedSeq != 5 || v.Receipts != 5 ||
		len(v.Witnesses) != 1 || v.Witnesses[0] != "witness-b" {
		t.Fatalf("verdict = %+v", v)
	}
}

func TestVerifyWithWitnessesCatchesRewriteTruncationAndReplacement(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "audit.jsonl")
	_, wlog := witnessedNode(t, path, 5)
	rep := []fleet.WitnessReport{reportFrom(t, wlog)}
	clean, _ := os.ReadFile(path)

	// 1. Root attacker edits records 2+ and recomputes the chain after them.
	rewriteFrom(t, path, 2, "/tmp/implant", "/usr/bin/cron")
	if _, err := output.VerifyAuditLog(path); err != nil {
		t.Fatalf("rewritten log should self-verify: %v", err)
	}
	if _, err := verifyWithWitnesses(path, rep, "node-a"); err == nil || !strings.Contains(err.Error(), "rewritten") {
		t.Fatalf("rewrite: got %v", err)
	}

	// 2. Attacker cuts the last two records.
	lines := strings.SplitAfter(strings.TrimRight(string(clean), "\n"), "\n")
	_ = os.WriteFile(path, []byte(strings.Join(lines[:3], "")), 0600)
	if _, err := verifyWithWitnesses(path, rep, "node-a"); err == nil || !strings.Contains(err.Error(), "truncated") {
		t.Fatalf("truncation: got %v", err)
	}

	// 3. Attacker replaces the file with a fresh, self-consistent chain.
	_ = os.Remove(path)
	f, _ := os.Create(path)
	s := output.NewSink()
	s.JSONLog = f
	s.AuditChain = true
	s.Event(&events.Event{Kind: events.KindExec, Pid: 1, Comm: "init"})
	f.Close()
	if _, err := output.VerifyAuditLog(path); err != nil {
		t.Fatalf("replacement log should self-verify: %v", err)
	}
	if _, err := verifyWithWitnesses(path, rep, "node-a"); err == nil || !strings.Contains(err.Error(), "not the log they witnessed") {
		t.Fatalf("replacement: got %v", err)
	}
	if _, err := verifyWithWitnesses(path, rep, ""); err == nil || !strings.Contains(err.Error(), "no witness receipt") {
		t.Fatalf("replacement without --node: got %v", err)
	}
}

func TestVerifyWithWitnessesFailsOnConflictsAndDisagreement(t *testing.T) {
	path := filepath.Join(t.TempDir(), "audit.jsonl")
	_, wlog := witnessedNode(t, path, 3)
	rep := reportFrom(t, wlog)
	chain := rep.Receipts[0].ChainID

	withConflict := rep
	withConflict.Conflicts = []fleet.WitnessConflict{{
		Type: "conflict", Kind: fleet.ConflictRollback, NodeID: "node-a", Witness: "witness-b",
		Witnessed: fleet.WitnessReceipt{ChainID: chain, Seq: 9}, Claimed: fleet.WitnessReceipt{ChainID: chain, Seq: 3},
		Detail: "rolled back",
	}}
	if _, err := verifyWithWitnesses(path, []fleet.WitnessReport{withConflict}, "node-a"); err == nil || !strings.Contains(err.Error(), "conflict") {
		t.Fatalf("conflict: got %v", err)
	}

	liar := fleet.WitnessReport{Witness: "witness-c", Receipts: []fleet.WitnessReceipt{{
		Type: "receipt", NodeID: "node-a", ChainID: chain, Seq: 2, Hash: strings.Repeat("f", 64), Witness: "witness-c",
	}}}
	if _, err := verifyWithWitnesses(path, []fleet.WitnessReport{rep, liar}, "node-a"); err == nil || !strings.Contains(err.Error(), "disagree") {
		t.Fatalf("disagreement: got %v", err)
	}

	notice := rep
	notice.Conflicts = []fleet.WitnessConflict{{Type: "conflict", Kind: fleet.ConflictNewChain, NodeID: "node-a",
		Witnessed: fleet.WitnessReceipt{ChainID: "old"}, Claimed: fleet.WitnessReceipt{ChainID: chain}}}
	v, err := verifyWithWitnesses(path, []fleet.WitnessReport{notice}, "node-a")
	if err != nil || len(v.Notices) != 1 {
		t.Fatalf("new_chain should be a notice: %+v, %v", v.Notices, err)
	}
}

func rewriteFrom(t *testing.T, path string, fromSeq uint64, from, to string) {
	t.Helper()
	raw, _ := os.ReadFile(path)
	prev := strings.Repeat("0", 64)
	var out strings.Builder
	for _, l := range strings.Split(strings.TrimSpace(string(raw)), "\n") {
		var env output.AuditEnvelope
		if err := json.Unmarshal([]byte(l), &env); err != nil {
			t.Fatal(err)
		}
		if env.Seq >= fromSeq {
			env.Payload = json.RawMessage(strings.ReplaceAll(string(env.Payload), from, to))
		}
		env.PrevHash = prev
		env.Hash = testChainHash(env.Seq, prev, env.Payload)
		prev = env.Hash
		b, _ := json.Marshal(env)
		out.Write(append(b, '\n'))
	}
	_ = os.WriteFile(path, []byte(out.String()), 0600)
}

// testChainHash mirrors output.chainHash, as an attacker would reimplement it.
func testChainHash(seq uint64, prev string, payload []byte) string {
	h := sha256.New()
	fmt.Fprintf(h, "%d:%s:", seq, prev)
	h.Write(payload)
	return hex.EncodeToString(h.Sum(nil))
}
