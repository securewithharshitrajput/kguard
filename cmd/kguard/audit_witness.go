package main

import (
	"context"
	"fmt"
	"os"
	"sort"
	"strings"
	"time"

	"github.com/harry/kguard/internal/fleet"
	"github.com/harry/kguard/internal/output"
)

// witnessVerdict is the outcome of checking an audit log against peer receipts.
type witnessVerdict struct {
	Result    output.AuditVerifyResult
	Receipts  int      // receipts that name this log's chain
	Witnesses []string // distinct peers that hold them
	LastAt    time.Time
	Notices   []string // non-fatal findings
}

// loadWitnessReports reads each source: a witness log file written with
// --witness-log, or a live peer URL (http:// or https://).
func loadWitnessReports(sources []string, token string) ([]fleet.WitnessReport, error) {
	var out []fleet.WitnessReport
	for _, src := range sources {
		if strings.HasPrefix(src, "http://") || strings.HasPrefix(src, "https://") {
			ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
			rep, err := fleet.FetchWitnessReportWithToken(ctx, src, token)
			cancel()
			if err != nil {
				return nil, fmt.Errorf("witness %s: %w", src, err)
			}
			out = append(out, rep)
			continue
		}
		f, err := os.Open(src)
		if err != nil {
			return nil, fmt.Errorf("witness %s: %w", src, err)
		}
		rep, err := fleet.ReadWitnessLog(f)
		f.Close()
		if err != nil {
			return nil, fmt.Errorf("witness %s: %w", src, err)
		}
		out = append(out, rep)
	}
	return out, nil
}

// verifyWithWitnesses checks the log's own hash chain and that every record a
// peer witnessed is still present with the same hash. node, if set, is the
// fleet name of the machine that wrote the log; it lets the check notice when
// witnesses hold receipts for that node but none for this log's chain.
func verifyWithWitnesses(logPath string, reports []fleet.WitnessReport, node string) (witnessVerdict, error) {
	var v witnessVerdict
	chainID, err := output.AuditLogChainID(logPath)
	if err != nil {
		return v, err
	}

	checkpoints := make(map[uint64]string)
	witnesses := make(map[string]bool)
	otherChains := make(map[string]uint64) // chain -> highest witnessed seq, for node
	var serious []string
	for _, rep := range reports {
		for _, rc := range rep.Receipts {
			if rc.ChainID != chainID {
				if node != "" && rc.NodeID == node && rc.Seq > otherChains[rc.ChainID] {
					otherChains[rc.ChainID] = rc.Seq
				}
				continue
			}
			if prev, ok := checkpoints[rc.Seq]; ok && prev != rc.Hash {
				return v, fmt.Errorf("witnesses disagree on record %d of this chain (%s vs %s): the node showed different peers different logs",
					rc.Seq, shortHash(prev), shortHash(rc.Hash))
			}
			checkpoints[rc.Seq] = rc.Hash
			witnesses[rc.Witness] = true
			v.Receipts++
			if t := time.Unix(0, rc.WitnessedAtNs); t.After(v.LastAt) {
				v.LastAt = t
			}
		}
		for _, c := range rep.Conflicts {
			if c.Claimed.ChainID != chainID && c.Witnessed.ChainID != chainID && (node == "" || c.NodeID != node) {
				continue
			}
			msg := fmt.Sprintf("%s reported %s on node %s: %s", c.Witness, c.Kind, c.NodeID, c.Detail)
			if c.Serious() {
				serious = append(serious, msg)
			} else {
				v.Notices = append(v.Notices, msg)
			}
		}
	}
	for w := range witnesses {
		v.Witnesses = append(v.Witnesses, w)
	}
	sort.Strings(v.Witnesses)

	v.Result, err = output.VerifyAuditLogAgainst(logPath, checkpoints)
	if err != nil {
		return v, err
	}
	if len(serious) > 0 {
		return v, fmt.Errorf("witnesses recorded %d conflict(s) for this log:\n  %s", len(serious), strings.Join(serious, "\n  "))
	}
	if v.Receipts == 0 {
		if len(otherChains) > 0 {
			return v, fmt.Errorf("witnesses hold receipts for node %s, but none for this log's chain %s: this file is not the log they witnessed (replaced, or a rotated file - verify the older file too)",
				node, shortHash(chainID))
		}
		return v, fmt.Errorf("no witness receipt names this log's chain %s (has fleet gossip run with --audit-chain on this node?)", shortHash(chainID))
	}
	for c, seq := range otherChains {
		v.Notices = append(v.Notices, fmt.Sprintf("witnesses also hold chain %s for node %s (up to record %d): a rotated or replaced log - keep and verify that file as well",
			shortHash(c), node, seq))
	}
	sort.Strings(v.Notices)
	return v, nil
}

func shortHash(h string) string {
	if len(h) > 16 {
		return h[:16]
	}
	return h
}
