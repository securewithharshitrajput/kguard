package output

import (
	"bufio"
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"sort"
	"strings"
)

// maxResumeTailBytes bounds how much of an existing audit log is read on
// start-up to find the last record. Records are far smaller than this.
const maxResumeTailBytes = 8 << 20

// ChainHead identifies the newest record of a hash-chained audit log.
// ChainID is the hash of record 1, so it names one continuous chain for its
// whole life, across agent restarts.
type ChainHead struct {
	ChainID string `json:"chain_id"`
	Seq     uint64 `json:"seq"`
	Hash    string `json:"hash"`
}

// Head returns the newest record of the sink's audit chain. Seq is 0 until the
// first chained record has been written.
func (s *Sink) Head() ChainHead {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.seq == 0 {
		return ChainHead{}
	}
	return ChainHead{ChainID: s.chainID, Seq: s.seq, Hash: s.prevHash}
}

// ResumeAuditChain continues the chain already stored in path, so a restarted
// agent appending to the same file keeps one verifiable chain instead of
// starting again at seq 1. A missing or empty file is not an error.
func (s *Sink) ResumeAuditChain(path string) error {
	first, last, err := readChainEnds(path)
	if err != nil || last == nil {
		return err
	}
	if first.Seq != 1 || first.PrevHash != genesisHash {
		return fmt.Errorf("%s: first record is not the start of a hash chain", path)
	}
	if chainHash(last.Seq, last.PrevHash, last.Payload) != last.Hash {
		return fmt.Errorf("%s: last record (seq %d) fails its hash check", path, last.Seq)
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	s.seq = last.Seq
	s.prevHash = last.Hash
	s.chainID = first.Hash
	return nil
}

// AuditLogChainID returns the chain ID (the hash of record 1) of an audit log.
func AuditLogChainID(path string) (string, error) {
	first, _, err := readChainEnds(path)
	if err != nil {
		return "", err
	}
	if first == nil {
		return "", fmt.Errorf("%s: audit log is empty", path)
	}
	return first.Hash, nil
}

// readChainEnds returns the first and last audit envelopes in path. Both are
// nil when the file is missing or holds no records.
func readChainEnds(path string) (first, last *AuditEnvelope, err error) {
	f, err := os.Open(path)
	if errors.Is(err, os.ErrNotExist) {
		return nil, nil, nil
	}
	if err != nil {
		return nil, nil, err
	}
	defer f.Close()

	sc := bufio.NewScanner(f)
	sc.Buffer(make([]byte, 0, 64*1024), 4*1024*1024)
	for sc.Scan() {
		line := bytes.TrimSpace(sc.Bytes())
		if len(line) == 0 {
			continue
		}
		var env AuditEnvelope
		if err := json.Unmarshal(line, &env); err != nil || env.Hash == "" {
			return nil, nil, fmt.Errorf("%s: first record is not a hash-chained audit envelope", path)
		}
		first = &env
		break
	}
	if err := sc.Err(); err != nil {
		return nil, nil, err
	}
	if first == nil {
		return nil, nil, nil
	}

	st, err := f.Stat()
	if err != nil {
		return nil, nil, err
	}
	off := st.Size() - maxResumeTailBytes
	if off < 0 {
		off = 0
	}
	tail := make([]byte, st.Size()-off)
	if _, err := f.ReadAt(tail, off); err != nil && !errors.Is(err, io.EOF) {
		return nil, nil, err
	}
	tail = bytes.TrimRight(tail, " \t\r\n")
	if i := bytes.LastIndexByte(tail, '\n'); i >= 0 {
		tail = tail[i+1:]
	}
	var env AuditEnvelope
	if err := json.Unmarshal(bytes.TrimSpace(tail), &env); err != nil || env.Hash == "" {
		return nil, nil, fmt.Errorf("%s: last record is incomplete or not a hash-chained audit envelope", path)
	}
	return first, &env, nil
}

// AuditVerifyResult describes a verified audit log.
type AuditVerifyResult struct {
	Records            int    // records whose chain verified
	ChainID            string // hash of record 1
	HeadSeq            uint64 // newest record
	HeadHash           string
	CheckpointsMatched int    // witnessed checkpoints found in the log with the same hash
	LastWitnessedSeq   uint64 // highest matched checkpoint
}

// VerifyAuditLogAgainst verifies the hash chain in path and, for every
// checkpoint (seq -> hash) recorded by an independent witness, that the log
// still holds that record with that hash. A root user on the node can rewrite
// the whole file and recompute every hash, but cannot make the rewritten
// chain match hashes that other machines already hold. Checkpoints beyond the
// end of the log mean the log was truncated or rolled back.
func VerifyAuditLogAgainst(path string, checkpoints map[uint64]string) (AuditVerifyResult, error) {
	var res AuditVerifyResult
	f, err := os.Open(path)
	if err != nil {
		return res, err
	}
	defer f.Close()

	sc := bufio.NewScanner(f)
	sc.Buffer(make([]byte, 0, 64*1024), 4*1024*1024)
	expectedPrev := genesisHash
	var expectedSeq uint64

	for sc.Scan() {
		line := strings.TrimSpace(sc.Text())
		if line == "" {
			continue
		}
		expectedSeq++
		var env AuditEnvelope
		if err := json.Unmarshal([]byte(line), &env); err != nil {
			return res, fmt.Errorf("line %d: invalid audit envelope: %w", expectedSeq, err)
		}
		if env.Seq != expectedSeq {
			return res, fmt.Errorf("line %d: seq=%d, want %d", expectedSeq, env.Seq, expectedSeq)
		}
		if env.PrevHash != expectedPrev {
			return res, fmt.Errorf("line %d: prev_hash mismatch (got %s, want %s)", expectedSeq, env.PrevHash, expectedPrev)
		}
		wantHash := chainHash(env.Seq, env.PrevHash, env.Payload)
		if env.Hash != wantHash {
			return res, fmt.Errorf("line %d: hash mismatch (tampered payload)", expectedSeq)
		}
		if w, ok := checkpoints[env.Seq]; ok {
			if w != env.Hash {
				return res, fmt.Errorf("record %d: hash %s does not match the witnessed hash %s (log was rewritten after it was witnessed)",
					env.Seq, short(env.Hash), short(w))
			}
			res.CheckpointsMatched++
			res.LastWitnessedSeq = env.Seq
		}
		if env.Seq == 1 {
			res.ChainID = env.Hash
		}
		expectedPrev = env.Hash
		res.Records++
		res.HeadSeq = env.Seq
		res.HeadHash = env.Hash
	}
	if err := sc.Err(); err != nil {
		return res, err
	}
	if missing := checkpointsAfter(checkpoints, res.HeadSeq); len(missing) > 0 {
		return res, fmt.Errorf("log ends at record %d but witnesses saw record %d (log was truncated or rolled back)",
			res.HeadSeq, missing[len(missing)-1])
	}
	return res, nil
}

func checkpointsAfter(cps map[uint64]string, seq uint64) []uint64 {
	var out []uint64
	for s := range cps {
		if s > seq {
			out = append(out, s)
		}
	}
	sort.Slice(out, func(i, j int) bool { return out[i] < out[j] })
	return out
}

func short(h string) string {
	if len(h) > 16 {
		return h[:16]
	}
	return h
}
