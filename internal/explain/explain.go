// Package explain generates structured, human-readable explanations for alerts
// from kernel ground truth and provenance context, and optionally integrates
// with a local Ollama LLM for incident triage and natural-language rule authoring.
package explain

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"strings"
	"time"

	"github.com/harry/kguard/internal/events"
	"github.com/harry/kguard/internal/metrics"
	"github.com/harry/kguard/internal/provenance"
	"github.com/harry/kguard/internal/rules"
)

// ExplainAlert produces a deterministic, structured explanation of why rule fired on e.
func ExplainAlert(r rules.Rule, e *events.Event, g *provenance.Graph) string {
	if e == nil {
		return r.Description
	}
	var parts []string

	who := fmt.Sprintf("Process %q (pid=%d", e.Comm, e.Pid)
	if e.ParentComm != "" {
		who += fmt.Sprintf(", parent=%q", e.ParentComm)
	}
	if e.Username != "" {
		who += fmt.Sprintf(", user=%q", e.Username)
	}
	if e.ContainerID != "" {
		who += fmt.Sprintf(", container=%s", e.ContainerID)
		if e.Namespace != "" {
			who += fmt.Sprintf(" ns=%s", e.Namespace)
		}
	}
	who += ")"

	switch e.Kind {
	case events.KindExec:
		parts = append(parts, fmt.Sprintf("%s executed %q with args %v.", who, e.Filename, e.Args))
	case events.KindFile:
		parts = append(parts, fmt.Sprintf("%s accessed file %q.", who, e.Filename))
	case events.KindConnect:
		parts = append(parts, fmt.Sprintf("%s opened outbound connection to %s:%d.", who, e.DstIP, e.Dport))
	case events.KindAccept:
		parts = append(parts, fmt.Sprintf("%s accepted inbound connection from %s:%d.", who, e.DstIP, e.Dport))
	case events.KindMount:
		parts = append(parts, fmt.Sprintf("%s mounted %q onto %q.", who, e.Target, e.Filename))
	case events.KindPtrace:
		parts = append(parts, fmt.Sprintf("%s invoked %s targeting pid=%d.", who, e.Op, e.TargetPid))
	case events.KindPriv:
		parts = append(parts, fmt.Sprintf("%s invoked privilege syscall %s (target_uid=%d).", who, e.Op, e.TargetUid))
	case events.KindBPF:
		parts = append(parts, fmt.Sprintf("%s invoked bpf(%s) object=%q id=%d.", who, e.Op, e.Filename, e.AuxID))
	case events.KindIoUring:
		parts = append(parts, fmt.Sprintf("%s invoked io_uring_%s (fd=%d, to_submit=%d, min_complete=%d).", who, e.Op, e.AuxID, e.ToSubmit, e.MinComplete))
	case events.KindFsconfig:
		parts = append(parts, fmt.Sprintf("%s invoked fsconfig(%s) key=%q key_len=%d value_len=%d.", who, e.Op, e.Filename, e.KeyLen, e.ValueLen))
	case events.KindChdir:
		parts = append(parts, fmt.Sprintf("%s changed working directory to %q.", who, e.Filename))
	case events.KindModuleLoad:
		parts = append(parts, fmt.Sprintf("%s invoked %s (module=%q, fd=%d).", who, e.Op, e.Filename, e.AuxID))
	case events.KindUnlink:
		parts = append(parts, fmt.Sprintf("%s unlinked path %q.", who, e.Filename))
	case events.KindNamespace:
		parts = append(parts, fmt.Sprintf("%s invoked %s with flags=0x%x.", who, e.Op, e.Flags))
	case events.KindSocket:
		parts = append(parts, fmt.Sprintf("%s created a %s socket (type=%d).", who, e.Op, e.Flags))
	default:
		parts = append(parts, fmt.Sprintf("%s emitted %s event.", who, e.Kind.String()))
	}

	if len(e.Ancestry) > 0 {
		chain := append([]string{}, e.Ancestry...)
		// Reverse ancestry so root -> ... -> parent -> self
		for i, j := 0, len(chain)-1; i < j; i, j = i+1, j-1 {
			chain[i], chain[j] = chain[j], chain[i]
		}
		chain = append(chain, e.Comm)
		parts = append(parts, fmt.Sprintf("Lineage: %s.", strings.Join(chain, " -> ")))
	}

	if r.Mitre != "" {
		parts = append(parts, fmt.Sprintf("MITRE ATT&CK: %s.", r.Mitre))
	}
	if len(r.Compliance) > 0 {
		parts = append(parts, fmt.Sprintf("Compliance controls: %s.", strings.Join(r.Compliance, ", ")))
	}
	parts = append(parts, fmt.Sprintf("Rule %q (%s): %s", r.ID, r.Severity, r.Description))

	if g != nil {
		br := g.BlastRadius(e.Pid, 4)
		if len(br.Downstream) > 0 {
			parts = append(parts, fmt.Sprintf("Observed downstream touches: %d artifact(s).", len(br.Downstream)))
		}
	}
	return strings.Join(parts, " ")
}

// LocalLLM connects to an optional local Ollama endpoint for privacy-preserving
// alert triage and natural-language rule generation.
type LocalLLM struct {
	Endpoint string // e.g. http://127.0.0.1:11434
	Model    string // e.g. llama3.2
	client   *http.Client
}

// NewLocalLLM creates a LocalLLM client. If endpoint is empty, offline deterministic fallbacks are used.
func NewLocalLLM(endpoint, model string) *LocalLLM {
	if model == "" {
		model = "llama3.2"
	}
	return &LocalLLM{
		Endpoint: strings.TrimRight(endpoint, "/"),
		Model:    model,
		client:   &http.Client{Timeout: 20 * time.Second},
	}
}

// TriageAlerts summarizes a batch of alerts into an incident narrative.
func (l *LocalLLM) TriageAlerts(ctx context.Context, alerts []metrics.AlertRecord) (string, error) {
	if len(alerts) == 0 {
		return "No alerts to triage.", nil
	}
	if l != nil && l.Endpoint != "" {
		b, _ := json.Marshal(alerts)
		prompt := "You are a Linux kernel security analyst. Summarize these eBPF alerts into a concise incident narrative, identify the likely attack chain, and recommend one rule tuning improvement:\n" + string(b)
		if out, err := l.generate(ctx, prompt); err == nil && strings.TrimSpace(out) != "" {
			return out, nil
		}
	}
	return offlineTriage(alerts), nil
}

// NaturalLanguageToRule converts an English detection idea into a validated YAML rule stub.
func (l *LocalLLM) NaturalLanguageToRule(ctx context.Context, idea string) (string, error) {
	if l != nil && l.Endpoint != "" {
		prompt := "Generate ONLY valid YAML for a kguard detection rule (top-level key `rules:`) matching this requirement. Allowed events: exec, exit, connect, accept, file, mount, umount, ptrace, priv, bpf. Allowed match fields: event, comm, not_comm, parent_comm, ancestor, user, not_user, file_prefix, file_contains, args_contains, dst_port, min_uid, max_uid, op, target_uid, container_only.\nRequirement: " + idea
		if out, err := l.generate(ctx, prompt); err == nil {
			cleaned := stripCodeFences(out)
			if strings.Contains(cleaned, "rules:") {
				return cleaned, nil
			}
		}
	}
	return offlineNLRule(idea), nil
}

func (l *LocalLLM) generate(ctx context.Context, prompt string) (string, error) {
	payload, _ := json.Marshal(map[string]any{
		"model":  l.Model,
		"prompt": prompt,
		"stream": false,
	})
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, l.Endpoint+"/api/generate", bytes.NewReader(payload))
	if err != nil {
		return "", err
	}
	req.Header.Set("Content-Type", "application/json")
	resp, err := l.client.Do(req)
	if err != nil {
		return "", err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return "", fmt.Errorf("ollama status %d", resp.StatusCode)
	}
	var res struct {
		Response string `json:"response"`
	}
	if err := json.NewDecoder(io.LimitReader(resp.Body, 4<<20)).Decode(&res); err != nil {
		return "", err
	}
	return res.Response, nil
}

func stripCodeFences(s string) string {
	s = strings.TrimSpace(s)
	s = strings.TrimPrefix(s, "```yaml")
	s = strings.TrimPrefix(s, "```yml")
	s = strings.TrimPrefix(s, "```")
	s = strings.TrimSuffix(s, "```")
	return strings.TrimSpace(s)
}

func offlineTriage(alerts []metrics.AlertRecord) string {
	byRule := make(map[string]int)
	bySev := make(map[string]int)
	var mitres []string
	seenMitre := make(map[string]bool)
	for _, a := range alerts {
		byRule[a.Rule]++
		bySev[a.Severity]++
		if a.Mitre != "" && !seenMitre[a.Mitre] {
			seenMitre[a.Mitre] = true
			mitres = append(mitres, a.Mitre)
		}
	}
	var sb strings.Builder
	fmt.Fprintf(&sb, "Incident Summary (deterministic triage across %d alerts):\n", len(alerts))
	fmt.Fprintf(&sb, "- Severities: critical=%d high=%d medium=%d low=%d\n",
		bySev["critical"], bySev["high"], bySev["medium"], bySev["low"])
	if len(mitres) > 0 {
		fmt.Fprintf(&sb, "- MITRE ATT&CK techniques observed: %s\n", strings.Join(mitres, ", "))
	}
	sb.WriteString("- Triggered rules:\n")
	for r, n := range byRule {
		fmt.Fprintf(&sb, "  * %s (%dx)\n", r, n)
	}
	sb.WriteString("- Recommended action: inspect blast radius for highest-severity PIDs via `kguard trace` and verify whether any repeated alerts belong in an allowlist (`not_comm` / `not_user`).\n")
	return sb.String()
}

func offlineNLRule(idea string) string {
	low := strings.ToLower(idea)
	ev := "exec"
	extra := "      comm: [sh, bash]"
	mitre := "T1059"
	sev := "high"
	if strings.Contains(low, "/etc/shadow") || strings.Contains(low, "open") || strings.Contains(low, "file") {
		ev = "file"
		extra = "      file_prefix: [/etc/shadow]"
		mitre = "T1003.008"
		sev = "critical"
	} else if strings.Contains(low, "mount") {
		ev = "mount"
		extra = "      not_user: [root]"
		mitre = "T1611"
	} else if strings.Contains(low, "ptrace") || strings.Contains(low, "inject") {
		ev = "ptrace"
		extra = "      op: [ptrace, process_vm_readv]"
		mitre = "T1055"
	} else if strings.Contains(low, "connect") || strings.Contains(low, "port") || strings.Contains(low, "network") {
		ev = "connect"
		extra = "      dst_port: [4444]"
		mitre = "T1071"
	}
	if strings.Contains(low, "pod") || strings.Contains(low, "container") {
		extra += "\n      container_only: true"
	}
	return fmt.Sprintf(`rules:
  - id: generated-custom-rule
    description: %q
    severity: %s
    mitre: %s
    match:
      event: %s
%s
`, idea, sev, mitre, ev, extra)
}
