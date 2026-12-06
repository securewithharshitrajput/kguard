package main

import (
	"bufio"
	"context"
	"encoding/json"
	"flag"
	"fmt"
	"os"
	"strings"
	"time"

	"github.com/harry/kguard/internal/compliance"
	"github.com/harry/kguard/internal/events"
	"github.com/harry/kguard/internal/explain"
	"github.com/harry/kguard/internal/metrics"
	"github.com/harry/kguard/internal/output"
	"github.com/harry/kguard/internal/profile"
	"github.com/harry/kguard/internal/provenance"
	"github.com/harry/kguard/internal/rules"
)

func rulesCmd(args []string) {
	if len(args) < 1 {
		fmt.Fprintln(os.Stderr, "usage: kguard rules <validate|test|generate> [flags]")
		os.Exit(2)
	}
	switch args[0] {
	case "validate":
		fs := flag.NewFlagSet("rules validate", flag.ExitOnError)
		rulesPath := fs.String("rules", "rules/default.yaml", "comma-separated paths to rules YAML files")
		_ = fs.Parse(args[1:])

		rs, err := rules.LoadRaw(splitCSV(*rulesPath)...)
		if err != nil {
			fatal("%v", err)
		}
		rep := rs.Validate()
		for _, w := range rep.Warnings {
			fmt.Fprintf(os.Stderr, "WARN  %s\n", w.String())
		}
		for _, e := range rep.Errors {
			fmt.Fprintf(os.Stderr, "ERROR %s\n", e.String())
		}
		if !rep.OK() {
			fatal("validation failed with %d error(s)", len(rep.Errors))
		}
		fmt.Printf("OK: %s validated cleanly (%d rules, %d warning(s)).\n", *rulesPath, rs.Len(), len(rep.Warnings))

	case "test":
		fs := flag.NewFlagSet("rules test", flag.ExitOnError)
		rulesPath := fs.String("rules", "rules/default.yaml", "comma-separated paths to rules YAML files")
		replayPath := fs.String("replay", "", "optional JSONL events file to replay")
		expectPath := fs.String("expect", "", "optional YAML expectations file (expect_fired / expect_not_fired)")
		expectAlerts := fs.String("expect-alerts", "", "comma-separated rule IDs expected to fire during replay")
		_ = fs.Parse(args[1:])

		rs, err := rules.Load(splitCSV(*rulesPath)...)
		if err != nil {
			fatal("%v", err)
		}
		fmt.Printf("OK: %s parsed and validated cleanly (%d rules).\n", *rulesPath, rs.Len())

		if *replayPath != "" {
			res, err := rules.ReplayFile(rs, *replayPath)
			if err != nil {
				fatal("replay: %v", err)
			}
			fmt.Printf("Replayed %d event(s) -> %d alert(s) fired.\n", res.EventsProcessed, len(res.Hits))
			for _, h := range res.Hits {
				fmt.Printf("  line %-4d %-30s [%s] pid=%d comm=%s\n", h.Line, h.RuleID, h.Mitre, h.Event.Pid, h.Event.Comm)
			}
			var exp rules.ReplayExpectation
			if *expectPath != "" {
				exp, err = rules.LoadExpectation(*expectPath)
				if err != nil {
					fatal("loading expectations: %v", err)
				}
			}
			if *expectAlerts != "" {
				exp.ExpectFired = append(exp.ExpectFired, splitCSV(*expectAlerts)...)
			}
			if len(exp.ExpectFired) > 0 || len(exp.ExpectNotFired) > 0 {
				if fails := rules.VerifyExpectations(res, exp); len(fails) > 0 {
					for _, f := range fails {
						fmt.Fprintf(os.Stderr, "FAIL: %s\n", f)
					}
					os.Exit(1)
				}
				fmt.Println("PASS: all replay assertions succeeded.")
			}
		}

	case "generate":
		fs := flag.NewFlagSet("rules generate", flag.ExitOnError)
		prompt := fs.String("prompt", "", "natural-language description of the detection rule")
		ollama := fs.String("ollama", "", "optional local Ollama URL (e.g. http://127.0.0.1:11434)")
		model := fs.String("model", "llama3.2", "Ollama model name")
		_ = fs.Parse(args[1:])
		if strings.TrimSpace(*prompt) == "" {
			fatal("--prompt is required")
		}
		llm := explain.NewLocalLLM(*ollama, *model)
		ctx, cancel := context.WithTimeout(context.Background(), 25*time.Second)
		defer cancel()
		out, err := llm.NaturalLanguageToRule(ctx, *prompt)
		if err != nil {
			fatal("%v", err)
		}
		fmt.Println(out)

	default:
		fmt.Fprintln(os.Stderr, "usage: kguard rules <validate|test|generate> [flags]")
		os.Exit(2)
	}
}

func traceCmd(args []string) {
	fs := flag.NewFlagSet("trace", flag.ExitOnError)
	logPath := fs.String("log", "", "path to JSONL events log")
	pid := fs.Uint("pid", 0, "target PID for causal blast-radius query")
	depth := fs.Int("depth", 6, "max causal traversal hops")
	_ = fs.Parse(args)
	if *logPath == "" || *pid == 0 {
		fatal("both --log and --pid are required")
	}
	evs, err := readEventsJSONL(*logPath)
	if err != nil {
		fatal("%v", err)
	}
	g := provenance.New()
	for _, ev := range evs {
		g.Record(ev)
	}
	rep := g.BlastRadius(uint32(*pid), *depth)
	b, _ := json.MarshalIndent(rep, "", "  ")
	fmt.Println(string(b))
}

func triageCmd(args []string) {
	fs := flag.NewFlagSet("triage", flag.ExitOnError)
	logPath := fs.String("log", "", "path to JSONL alerts log")
	ollama := fs.String("ollama", "", "optional local Ollama URL (e.g. http://127.0.0.1:11434)")
	model := fs.String("model", "llama3.2", "Ollama model name")
	_ = fs.Parse(args)
	if *logPath == "" {
		fatal("--log is required")
	}
	alerts, err := readAlertsJSONL(*logPath)
	if err != nil {
		fatal("%v", err)
	}
	llm := explain.NewLocalLLM(*ollama, *model)
	ctx, cancel := context.WithTimeout(context.Background(), 25*time.Second)
	defer cancel()
	out, err := llm.TriageAlerts(ctx, alerts)
	if err != nil {
		fatal("%v", err)
	}
	fmt.Println(out)
}

func profileCmd(args []string) {
	if len(args) < 1 {
		fmt.Fprintln(os.Stderr, "usage: kguard profile <generate|diff> [flags]")
		os.Exit(2)
	}
	switch args[0] {
	case "generate":
		fs := flag.NewFlagSet("profile generate", flag.ExitOnError)
		logPath := fs.String("log", "", "path to JSONL events log")
		outDir := fs.String("out", "./profiles", "output directory for Seccomp/NetworkPolicy/rules")
		_ = fs.Parse(args[1:])
		if *logPath == "" {
			fatal("--log is required")
		}
		evs, err := readEventsJSONL(*logPath)
		if err != nil {
			fatal("%v", err)
		}
		obs := profile.NewObserver()
		for _, ev := range evs {
			obs.Record(ev)
		}
		if err := writeObservedProfiles(obs, *outDir); err != nil {
			fatal("%v", err)
		}
		fmt.Printf("Generated %d workload profile(s) in %s\n", len(obs.Baselines()), *outDir)

	case "diff":
		fs := flag.NewFlagSet("profile diff", flag.ExitOnError)
		basePath := fs.String("baseline", "", "baseline JSONL events log")
		logPath := fs.String("log", "", "new JSONL events log to compare")
		_ = fs.Parse(args[1:])
		if *basePath == "" || *logPath == "" {
			fatal("both --baseline and --log are required")
		}
		baseEvs, err := readEventsJSONL(*basePath)
		if err != nil {
			fatal("%v", err)
		}
		newEvs, err := readEventsJSONL(*logPath)
		if err != nil {
			fatal("%v", err)
		}
		obs := profile.NewObserver()
		for _, ev := range baseEvs {
			obs.Record(ev)
		}
		for name, b := range obs.Baselines() {
			diff := profile.Diff(b, newEvs)
			fmt.Printf("[%s] %s\n", name, diff.String())
		}

	default:
		fmt.Fprintln(os.Stderr, "usage: kguard profile <generate|diff> [flags]")
		os.Exit(2)
	}
}

func complianceCmd(args []string) {
	if len(args) < 1 || args[0] != "report" {
		fmt.Fprintln(os.Stderr, "usage: kguard compliance report --framework cis-k8s|nsa-cisa|pci-dss|soc2 [flags]")
		os.Exit(2)
	}
	fs := flag.NewFlagSet("compliance report", flag.ExitOnError)
	framework := fs.String("framework", "cis-k8s", "compliance framework (cis-k8s|nsa-cisa|pci-dss|soc2)")
	rulesPath := fs.String("rules", "rules/default.yaml", "comma-separated rules YAML paths")
	logPath := fs.String("log", "", "optional JSONL alerts log")
	format := fs.String("format", "markdown", "output format (markdown|json|html)")
	outFile := fs.String("output", "", "optional output file (defaults to stdout)")
	_ = fs.Parse(args[1:])

	rs, err := rules.Load(splitCSV(*rulesPath)...)
	if err != nil {
		fatal("%v", err)
	}
	rep, err := compliance.GenerateReport(*framework, rs, *logPath)
	if err != nil {
		fatal("%v", err)
	}
	rendered, err := compliance.Format(rep, *format)
	if err != nil {
		fatal("%v", err)
	}
	if *outFile != "" {
		if err := os.WriteFile(*outFile, []byte(rendered), 0640); err != nil {
			fatal("%v", err)
		}
		fmt.Printf("Compliance report written to %s\n", *outFile)
		return
	}
	fmt.Println(rendered)
}

func auditCmd(args []string) {
	if len(args) < 1 || args[0] != "verify" {
		fmt.Fprintln(os.Stderr, "usage: kguard audit verify --log kguard.jsonl [--witness witness.jsonl,http://peer:9090] [--node name]")
		os.Exit(2)
	}
	fs := flag.NewFlagSet("audit verify", flag.ExitOnError)
	logPath := fs.String("log", "", "hash-chained JSONL audit log")
	witness := fs.String("witness", "", "comma-separated witness logs (--witness-log files from peers) or peer URLs to check the log against")
	node := fs.String("node", "", "fleet node name that wrote the log (optional; detects a replaced log)")
	apiTokenFile := fs.String("api-token-file", "", "path to file containing Bearer token (>=32 chars) for peer HTTP witness queries")
	_ = fs.Parse(args[1:])
	if *logPath == "" {
		fatal("--log is required")
	}
	var apiToken string
	if *apiTokenFile != "" {
		apiToken = readSecretFile(*apiTokenFile, "api token")
	}
	sources := splitCSV(*witness)
	if len(sources) == 0 {
		n, err := output.VerifyAuditLog(*logPath)
		if err != nil {
			fatal("audit verification failed: %v", err)
		}
		fmt.Printf("OK: verified %d hash-chained audit record(s) in %s\n", n, *logPath)
		return
	}

	reports, err := loadWitnessReports(sources, apiToken)
	if err != nil {
		fatal("audit verification failed: %v", err)
	}
	v, err := verifyWithWitnesses(*logPath, reports, *node)
	for _, n := range v.Notices {
		fmt.Fprintf(os.Stderr, "notice: %s\n", n)
	}
	if err != nil {
		fatal("audit verification failed: %v", err)
	}
	r := v.Result
	fmt.Printf("OK: verified %d hash-chained audit record(s) in %s\n", r.Records, *logPath)
	fmt.Printf("    chain %s, newest record %d\n", shortHash(r.ChainID), r.HeadSeq)
	fmt.Printf("    %d witness receipt(s) from %d peer(s) [%s] match; witnessed up to record %d (latest receipt %s)\n",
		v.Receipts, len(v.Witnesses), strings.Join(v.Witnesses, ", "), r.LastWitnessedSeq, v.LastAt.UTC().Format(time.RFC3339))
	if r.HeadSeq > r.LastWitnessedSeq {
		fmt.Printf("    records %d-%d are hash-chained but not yet witnessed\n", r.LastWitnessedSeq+1, r.HeadSeq)
	}
}

func readEventsJSONL(path string) ([]*events.Event, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	var out []*events.Event
	sc := bufio.NewScanner(f)
	sc.Buffer(make([]byte, 0, 64*1024), 2*1024*1024)
	for sc.Scan() {
		line := strings.TrimSpace(sc.Text())
		if line == "" {
			continue
		}
		// Unwrap optional audit envelope if present.
		var env output.AuditEnvelope
		if err := json.Unmarshal([]byte(line), &env); err == nil && len(env.Payload) > 0 {
			line = string(env.Payload)
		}
		var wrapped struct {
			Event *events.Event `json:"event"`
		}
		if err := json.Unmarshal([]byte(line), &wrapped); err == nil && wrapped.Event != nil && wrapped.Event.Kind != 0 {
			out = append(out, wrapped.Event)
			continue
		}
		var ev events.Event
		if err := json.Unmarshal([]byte(line), &ev); err == nil && ev.Kind != 0 {
			out = append(out, &ev)
		}
	}
	return out, sc.Err()
}

func readAlertsJSONL(path string) ([]metrics.AlertRecord, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	var out []metrics.AlertRecord
	sc := bufio.NewScanner(f)
	sc.Buffer(make([]byte, 0, 64*1024), 2*1024*1024)
	for sc.Scan() {
		line := strings.TrimSpace(sc.Text())
		if line == "" {
			continue
		}
		var env output.AuditEnvelope
		if err := json.Unmarshal([]byte(line), &env); err == nil && len(env.Payload) > 0 {
			line = string(env.Payload)
		}
		var a output.Alert
		if err := json.Unmarshal([]byte(line), &a); err == nil && a.Rule != "" {
			rec := metrics.AlertRecord{
				Time:        a.Time,
				Rule:        a.Rule,
				Severity:    string(a.Severity),
				Mitre:       a.Mitre,
				Compliance:  a.Compliance,
				Description: a.Desc,
				Explanation: a.Explanation,
			}
			if a.Event != nil {
				rec.Pid = a.Event.Pid
				rec.Comm = a.Event.Comm
				rec.Username = a.Event.Username
				rec.Filename = a.Event.Filename
				rec.ContainerID = a.Event.ContainerID
				rec.Namespace = a.Event.Namespace
			}
			out = append(out, rec)
		}
	}
	return out, sc.Err()
}
