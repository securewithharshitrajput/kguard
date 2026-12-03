// Package compliance maps kguard detection rules and runtime alerts onto
// standard security frameworks (CIS Kubernetes Benchmark, NSA/CISA Hardening
// Guide, PCI-DSS, SOC 2) and generates audit-ready reports.
package compliance

import (
	"bufio"
	"encoding/json"
	"fmt"
	"html"
	"os"
	"sort"
	"strings"
	"time"

	"github.com/harry/kguard/internal/rules"
)

// Control describes one compliance framework control and its mapped kguard evidence.
type Control struct {
	ID          string   `json:"id"`
	Title       string   `json:"title"`
	Framework   string   `json:"framework"`
	MappedRules []string `json:"mapped_rules"`
	AlertHits   int      `json:"alert_hits"`
	Status      string   `json:"status"` // covered | uncovered
}

// Report summarizes compliance coverage and observed runtime evidence.
type Report struct {
	Framework       string    `json:"framework"`
	GeneratedAt     string    `json:"generated_at"`
	ControlsTotal   int       `json:"controls_total"`
	ControlsCovered int       `json:"controls_covered"`
	TotalAlerts     int       `json:"total_alerts"`
	Controls        []Control `json:"controls"`
}

var frameworkCatalog = map[string][]Control{
	"cis-k8s": {
		{ID: "CIS-5.2.1", Title: "Minimize the admission of privileged containers / host mounts", Framework: "cis-k8s"},
		{ID: "CIS-5.2.5", Title: "Minimize the admission of containers with allowPrivilegeEscalation", Framework: "cis-k8s"},
		{ID: "CIS-5.7.3", Title: "Apply Security Context to Your Pods and Containers", Framework: "cis-k8s"},
		{ID: "CIS-5.3.2", Title: "Ensure that all Namespaces have Network Policies defined", Framework: "cis-k8s"},
	},
	"nsa-cisa": {
		{ID: "NSA-CISA-PrivExec", Title: "Prevent privileged execution and container escapes", Framework: "nsa-cisa"},
		{ID: "NSA-CISA-CredAccess", Title: "Protect host and container credentials (/etc/shadow, SSH keys)", Framework: "nsa-cisa"},
		{ID: "NSA-CISA-Network", Title: "Monitor and restrict unexpected egress traffic", Framework: "nsa-cisa"},
		{ID: "NSA-CISA-SensorIntegrity", Title: "Detect tampering with kernel/eBPF security sensors", Framework: "nsa-cisa"},
	},
	"pci-dss": {
		{ID: "PCI-DSS-10.2", Title: "Implement automated audit trails for system components", Framework: "pci-dss"},
		{ID: "PCI-DSS-11.5", Title: "Deploy file-integrity monitoring and unauthorized change detection", Framework: "pci-dss"},
	},
	"soc2": {
		{ID: "SOC2-CC7.2", Title: "Monitor system components for anomalies and security events", Framework: "soc2"},
	},
}

// GenerateReport builds a compliance Report from loaded rules and an optional JSONL alert log.
func GenerateReport(framework string, set *rules.Set, logPath string) (*Report, error) {
	fw := strings.ToLower(strings.TrimSpace(framework))
	baseControls, ok := frameworkCatalog[fw]
	if !ok {
		return nil, fmt.Errorf("unknown framework %q (supported: cis-k8s, nsa-cisa, pci-dss, soc2)", framework)
	}

	alertsByRule := make(map[string]int)
	totalAlerts := 0
	if logPath != "" {
		f, err := os.Open(logPath)
		if err != nil {
			return nil, fmt.Errorf("open alert log: %w", err)
		}
		defer f.Close()
		sc := bufio.NewScanner(f)
		sc.Buffer(make([]byte, 0, 64*1024), 1024*1024)
		for sc.Scan() {
			var row struct {
				Rule string `json:"rule"`
			}
			if err := json.Unmarshal(sc.Bytes(), &row); err == nil && row.Rule != "" {
				alertsByRule[row.Rule]++
				totalAlerts++
			}
		}
		if err := sc.Err(); err != nil {
			return nil, err
		}
	}

	ruleMap := make(map[string][]string)
	if set != nil {
		for _, r := range set.Rules() {
			for _, ctrl := range r.Compliance {
				ruleMap[ctrl] = append(ruleMap[ctrl], r.ID)
			}
			// Fallback heuristic mapping by MITRE/ID if explicit compliance tags are absent.
			if len(r.Compliance) == 0 {
				for _, ctrl := range inferControls(fw, r) {
					ruleMap[ctrl] = append(ruleMap[ctrl], r.ID)
				}
			}
		}
	}

	controls := make([]Control, 0, len(baseControls))
	covered := 0
	for _, c := range baseControls {
		mapped := dedupSorted(ruleMap[c.ID])
		hits := 0
		for _, rid := range mapped {
			hits += alertsByRule[rid]
		}
		status := "uncovered"
		if len(mapped) > 0 {
			status = "covered"
			covered++
		}
		c.MappedRules = mapped
		c.AlertHits = hits
		c.Status = status
		controls = append(controls, c)
	}

	return &Report{
		Framework:       fw,
		GeneratedAt:     time.Now().UTC().Format(time.RFC3339),
		ControlsTotal:   len(controls),
		ControlsCovered: covered,
		TotalAlerts:     totalAlerts,
		Controls:        controls,
	}, nil
}

// Format renders r as markdown, json, or html.
func Format(r *Report, format string) (string, error) {
	switch strings.ToLower(strings.TrimSpace(format)) {
	case "", "markdown", "md":
		var sb strings.Builder
		fmt.Fprintf(&sb, "# kguard Compliance Report (%s)\n\n", strings.ToUpper(r.Framework))
		fmt.Fprintf(&sb, "- Generated: %s\n", r.GeneratedAt)
		fmt.Fprintf(&sb, "- Controls covered: %d / %d\n", r.ControlsCovered, r.ControlsTotal)
		fmt.Fprintf(&sb, "- Observed alert events: %d\n\n", r.TotalAlerts)
		sb.WriteString("| Control ID | Title | Status | Mapped Rules | Alert Evidence |\n")
		sb.WriteString("|---|---|---|---|---|\n")
		for _, c := range r.Controls {
			fmt.Fprintf(&sb, "| %s | %s | %s | %s | %d |\n",
				c.ID, c.Title, c.Status, strings.Join(c.MappedRules, ", "), c.AlertHits)
		}
		return sb.String(), nil
	case "json":
		b, err := json.MarshalIndent(r, "", "  ")
		return string(b), err
	case "html":
		var sb strings.Builder
		sb.WriteString("<!doctype html><html><head><meta charset='utf-8'><title>kguard Compliance Report</title>")
		sb.WriteString("<style>body{font-family:sans-serif;margin:32px}table{border-collapse:collapse;width:100%}th,td{border:1px solid #cbd5e1;padding:8px;text-align:left}</style></head><body>")
		fmt.Fprintf(&sb, "<h1>kguard Compliance Report (%s)</h1>", html.EscapeString(strings.ToUpper(r.Framework)))
		fmt.Fprintf(&sb, "<p>Generated: %s | Controls covered: %d/%d | Alert events: %d</p>",
			html.EscapeString(r.GeneratedAt), r.ControlsCovered, r.ControlsTotal, r.TotalAlerts)
		sb.WriteString("<table><tr><th>Control</th><th>Title</th><th>Status</th><th>Mapped Rules</th><th>Hits</th></tr>")
		for _, c := range r.Controls {
			fmt.Fprintf(&sb, "<tr><td>%s</td><td>%s</td><td>%s</td><td>%s</td><td>%d</td></tr>",
				html.EscapeString(c.ID), html.EscapeString(c.Title), html.EscapeString(c.Status),
				html.EscapeString(strings.Join(c.MappedRules, ", ")), c.AlertHits)
		}
		sb.WriteString("</table></body></html>")
		return sb.String(), nil
	default:
		return "", fmt.Errorf("unsupported format %q (want markdown|json|html)", format)
	}
}

func inferControls(fw string, r rules.Rule) []string {
	var out []string
	switch fw {
	case "cis-k8s":
		if strings.Contains(r.ID, "mount") {
			out = append(out, "CIS-5.2.1")
		}
		if strings.Contains(r.ID, "priv") || strings.Contains(r.ID, "setuid") || strings.Contains(r.ID, "ptrace") {
			out = append(out, "CIS-5.2.5")
		}
		if strings.Contains(r.ID, "exec") || strings.Contains(r.ID, "shell") || strings.Contains(r.ID, "shadow") {
			out = append(out, "CIS-5.7.3")
		}
		if strings.Contains(r.ID, "connect") || strings.Contains(r.ID, "mining") {
			out = append(out, "CIS-5.3.2")
		}
	case "nsa-cisa":
		if strings.Contains(r.ID, "exec") || strings.Contains(r.ID, "mount") || strings.Contains(r.ID, "priv") {
			out = append(out, "NSA-CISA-PrivExec")
		}
		if strings.Contains(r.ID, "shadow") || strings.Contains(r.ID, "authorized") || strings.Contains(r.ID, "ptrace") {
			out = append(out, "NSA-CISA-CredAccess")
		}
		if strings.Contains(r.ID, "connect") {
			out = append(out, "NSA-CISA-Network")
		}
		if strings.Contains(r.ID, "bpf") {
			out = append(out, "NSA-CISA-SensorIntegrity")
		}
	case "pci-dss":
		out = append(out, "PCI-DSS-10.2")
		if strings.Contains(r.ID, "authorized") || strings.Contains(r.ID, "persistence") || strings.Contains(r.ID, "shadow") {
			out = append(out, "PCI-DSS-11.5")
		}
	case "soc2":
		out = append(out, "SOC2-CC7.2")
	}
	return out
}

func dedupSorted(in []string) []string {
	seen := make(map[string]bool, len(in))
	var out []string
	for _, s := range in {
		if !seen[s] {
			seen[s] = true
			out = append(out, s)
		}
	}
	sort.Strings(out)
	return out
}
