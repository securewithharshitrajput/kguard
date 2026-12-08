package rules

import (
	"fmt"
	"net"
	"regexp"
	"strings"
	"time"

	"github.com/harry/kguard/internal/events"
)

// ValidationIssue describes a single error or warning in a ruleset.
type ValidationIssue struct {
	RuleID  string `json:"rule_id"`
	Field   string `json:"field"`
	Message string `json:"message"`
}

func (v ValidationIssue) String() string {
	if v.RuleID != "" {
		return fmt.Sprintf("rule %q (%s): %s", v.RuleID, v.Field, v.Message)
	}
	return fmt.Sprintf("%s: %s", v.Field, v.Message)
}

// ValidationReport holds all errors and warnings produced by Validate.
type ValidationReport struct {
	Errors   []ValidationIssue `json:"errors"`
	Warnings []ValidationIssue `json:"warnings"`
}

// OK reports whether there are zero validation errors.
func (r ValidationReport) OK() bool { return len(r.Errors) == 0 }

var (
	validSeqGroupBy = map[string]bool{
		"": true, "pid": true, "ppid": true, "ancestry_root": true,
		"container": true, "uid": true, "comm": true,
	}
	validThresholdGroupBy = map[string]bool{
		"": true, "pid": true, "ppid": true, "uid": true, "comm": true,
		"container": true, "src_ip": true, "global": true,
	}
	validThresholdDistinct = map[string]bool{
		"": true, "dst_port": true, "dst_ip": true, "filename": true, "comm": true,
	}
	netEvents  = map[string]bool{"connect": true, "accept": true}
	pathEvents = map[string]bool{
		"exec": true, "file": true, "mount": true, "umount": true, "bpf": true,
		"fsconfig": true, "chdir": true, "module_load": true, "unlink": true,
	}
	argsEvents = map[string]bool{"exec": true, "mount": true, "module_load": true}
	opEvents   = map[string]bool{"ptrace": true, "priv": true, "bpf": true, "io_uring": true, "fsconfig": true, "module_load": true, "namespace": true, "socket": true}
)

// Validate checks every rule for structural errors, DSL scoping mismatches,
// logical contradictions, and missing metadata.
func (s *Set) Validate() ValidationReport {
	var rep ValidationReport
	seen := make(map[string]bool)

	for i, r := range s.rules {
		id := r.ID
		if id == "" {
			rep.Errors = append(rep.Errors, ValidationIssue{
				RuleID:  fmt.Sprintf("#%d", i),
				Field:   "id",
				Message: "rule has no id",
			})
			id = fmt.Sprintf("#%d", i)
		} else if seen[id] {
			rep.Errors = append(rep.Errors, ValidationIssue{
				RuleID:  id,
				Field:   "id",
				Message: "duplicate rule id",
			})
		} else {
			seen[id] = true
		}

		switch r.Severity {
		case SevLow, SevMedium, SevHigh, SevCritical, "":
		default:
			rep.Errors = append(rep.Errors, ValidationIssue{
				RuleID:  id,
				Field:   "severity",
				Message: fmt.Sprintf("invalid severity %q (want low|medium|high|critical)", r.Severity),
			})
		}

		if r.Mitre == "" {
			rep.Warnings = append(rep.Warnings, ValidationIssue{
				RuleID:  id,
				Field:   "mitre",
				Message: "missing MITRE ATT&CK technique ID",
			})
		}
		if strings.TrimSpace(r.Description) == "" {
			rep.Warnings = append(rep.Warnings, ValidationIssue{
				RuleID:  id,
				Field:   "description",
				Message: "missing rule description",
			})
		}

		if r.DedupWindow != "" {
			if d, err := time.ParseDuration(r.DedupWindow); err != nil || d < 0 || d > 24*time.Hour {
				rep.Errors = append(rep.Errors, ValidationIssue{
					RuleID:  id,
					Field:   "dedup_window",
					Message: fmt.Sprintf("invalid duration %q (must be >= 0 and <= 24h)", r.DedupWindow),
				})
			}
		}

		modes := 0
		if !isMatchEmpty(&r.Match) {
			modes++
		}
		if r.Sequence != nil {
			modes++
		}
		if r.Threshold != nil {
			modes++
		}
		if r.GraphPattern != nil {
			modes++
		}
		if modes == 0 {
			rep.Errors = append(rep.Errors, ValidationIssue{
				RuleID:  id,
				Field:   "match",
				Message: "rule defines neither match, sequence, threshold, nor graph_pattern",
			})
		} else if modes > 1 {
			rep.Errors = append(rep.Errors, ValidationIssue{
				RuleID:  id,
				Field:   "match",
				Message: "rule must specify exactly one of match, sequence, threshold, or graph_pattern",
			})
		}

		if !isMatchEmpty(&r.Match) {
			validateMatchSpec(id, "match", &r.Match, &rep)
		}

		if r.Sequence != nil {
			if r.Sequence.Within == "" {
				rep.Errors = append(rep.Errors, ValidationIssue{
					RuleID:  id,
					Field:   "sequence.within",
					Message: "sequence.within duration is required",
				})
			} else if d, err := time.ParseDuration(r.Sequence.Within); err != nil || d <= 0 || d > 24*time.Hour {
				rep.Errors = append(rep.Errors, ValidationIssue{
					RuleID:  id,
					Field:   "sequence.within",
					Message: fmt.Sprintf("invalid duration %q (must be > 0 and <= 24h)", r.Sequence.Within),
				})
			}
			if !validSeqGroupBy[r.Sequence.GroupBy] {
				rep.Errors = append(rep.Errors, ValidationIssue{
					RuleID:  id,
					Field:   "sequence.group_by",
					Message: fmt.Sprintf("unsupported group_by %q", r.Sequence.GroupBy),
				})
			}
			if len(r.Sequence.Steps) < 2 {
				rep.Errors = append(rep.Errors, ValidationIssue{
					RuleID:  id,
					Field:   "sequence.steps",
					Message: "sequence must have at least 2 steps",
				})
			}
			for j := range r.Sequence.Steps {
				stepPrefix := fmt.Sprintf("sequence.steps[%d].match", j)
				if isMatchEmpty(&r.Sequence.Steps[j].Match) {
					rep.Errors = append(rep.Errors, ValidationIssue{
						RuleID:  id,
						Field:   stepPrefix,
						Message: "sequence step match cannot be empty",
					})
				} else {
					validateMatchSpec(id, stepPrefix, &r.Sequence.Steps[j].Match, &rep)
				}
			}
		}

		if r.Threshold != nil {
			if r.Threshold.Count <= 0 {
				rep.Errors = append(rep.Errors, ValidationIssue{
					RuleID:  id,
					Field:   "threshold.count",
					Message: "threshold.count must be > 0",
				})
			}
			if r.Threshold.Window == "" {
				rep.Errors = append(rep.Errors, ValidationIssue{
					RuleID:  id,
					Field:   "threshold.window",
					Message: "threshold.window duration is required",
				})
			} else if d, err := time.ParseDuration(r.Threshold.Window); err != nil || d <= 0 || d > 24*time.Hour {
				rep.Errors = append(rep.Errors, ValidationIssue{
					RuleID:  id,
					Field:   "threshold.window",
					Message: fmt.Sprintf("invalid duration %q (must be > 0 and <= 24h)", r.Threshold.Window),
				})
			}
			if !validThresholdGroupBy[r.Threshold.GroupBy] {
				rep.Errors = append(rep.Errors, ValidationIssue{
					RuleID:  id,
					Field:   "threshold.group_by",
					Message: fmt.Sprintf("unsupported group_by %q", r.Threshold.GroupBy),
				})
			}
			if !validThresholdDistinct[r.Threshold.Distinct] {
				rep.Errors = append(rep.Errors, ValidationIssue{
					RuleID:  id,
					Field:   "threshold.distinct",
					Message: fmt.Sprintf("unsupported distinct field %q", r.Threshold.Distinct),
				})
			}
			if isMatchEmpty(&r.Threshold.Match) {
				rep.Errors = append(rep.Errors, ValidationIssue{
					RuleID:  id,
					Field:   "threshold.match",
					Message: "threshold.match cannot be empty",
				})
			} else {
				validateMatchSpec(id, "threshold.match", &r.Threshold.Match, &rep)
			}
		}

		if r.GraphPattern != nil {
			if len(r.GraphPattern.Chain) < 2 {
				rep.Errors = append(rep.Errors, ValidationIssue{
					RuleID:  id,
					Field:   "graph_pattern.chain",
					Message: "graph_pattern.chain must contain at least 2 node/role stages",
				})
			}
		}
	}

	return rep
}

func validateMatchSpec(ruleID, prefix string, m *MatchSpec, rep *ValidationReport) {
	ev := strings.ToLower(strings.TrimSpace(m.Event))
	if ev != "" {
		if _, ok := events.ParseKind(ev); !ok {
			rep.Errors = append(rep.Errors, ValidationIssue{
				RuleID:  ruleID,
				Field:   prefix + ".event",
				Message: fmt.Sprintf("unknown event kind %q (valid: %s)", m.Event, strings.Join(events.AllKindNames(), ", ")),
			})
			return
		}
		// DSL scoping checks catch field/event mismatches before deployment.
		if (len(m.DstPort) > 0 || len(m.NotDstPort) > 0 || len(m.SrcIP) > 0 || len(m.DstIP) > 0 || len(m.DstCIDR) > 0 || len(m.NotDstCIDR) > 0) && !netEvents[ev] {
			rep.Errors = append(rep.Errors, ValidationIssue{
				RuleID:  ruleID,
				Field:   prefix,
				Message: fmt.Sprintf("network fields (dst_port/src_ip/dst_ip/dst_cidr) are invalid on event=%q (only valid for connect/accept)", ev),
			})
		}
		if (len(m.FilePrefix) > 0 || len(m.NotFilePrefix) > 0 || len(m.FileContains) > 0 || len(m.NotFileContains) > 0 || len(m.FileRegex) > 0 || len(m.NotFileRegex) > 0) && !pathEvents[ev] {
			rep.Errors = append(rep.Errors, ValidationIssue{
				RuleID:  ruleID,
				Field:   prefix,
				Message: fmt.Sprintf("file path fields are invalid on event=%q", ev),
			})
		}
		if len(m.ArgsContains) > 0 && !argsEvents[ev] {
			rep.Errors = append(rep.Errors, ValidationIssue{
				RuleID:  ruleID,
				Field:   prefix + ".args_contains",
				Message: fmt.Sprintf("args_contains is invalid on event=%q (only valid for exec/mount)", ev),
			})
		}
		if (len(m.Op) > 0 || len(m.Cmd) > 0) && !opEvents[ev] {
			rep.Errors = append(rep.Errors, ValidationIssue{
				RuleID:  ruleID,
				Field:   prefix + ".op",
				Message: fmt.Sprintf("op/cmd is invalid on event=%q", ev),
			})
		}
		if m.MinToSubmit != nil && ev != "io_uring" {
			rep.Errors = append(rep.Errors, ValidationIssue{
				RuleID:  ruleID,
				Field:   prefix + ".min_to_submit",
				Message: fmt.Sprintf("min_to_submit is invalid on event=%q (only valid for io_uring)", ev),
			})
		}
		if (m.MinKeyLen != nil || m.MinValueLen != nil) && ev != "fsconfig" {
			rep.Errors = append(rep.Errors, ValidationIssue{
				RuleID:  ruleID,
				Field:   prefix,
				Message: fmt.Sprintf("min_key_len/min_value_len is invalid on event=%q (only valid for fsconfig)", ev),
			})
		}
		if m.TargetPID != nil && ev != "ptrace" {
			rep.Errors = append(rep.Errors, ValidationIssue{
				RuleID:  ruleID,
				Field:   prefix + ".target_pid",
				Message: fmt.Sprintf("target_pid is invalid on event=%q (only valid for ptrace)", ev),
			})
		}
		if m.TargetUID != nil && ev != "priv" && ev != "bpf" {
			rep.Errors = append(rep.Errors, ValidationIssue{
				RuleID:  ruleID,
				Field:   prefix + ".target_uid",
				Message: fmt.Sprintf("target_uid is invalid on event=%q (only valid for priv/bpf)", ev),
			})
		}
	}

	if len(m.NotExe) > 0 && ev != "unlink" && ev != "socket" {
		rep.Errors = append(rep.Errors, ValidationIssue{
			RuleID:  ruleID,
			Field:   prefix + ".not_exe",
			Message: fmt.Sprintf("not_exe is invalid on event=%q (only valid for unlink/socket)", ev),
		})
	}
	for _, p := range m.NotExe {
		if !strings.HasPrefix(p, "/") {
			rep.Errors = append(rep.Errors, ValidationIssue{
				RuleID:  ruleID,
				Field:   prefix + ".not_exe",
				Message: fmt.Sprintf("not_exe entry %q must be an absolute path", p),
			})
		}
	}
	if m.OpenWrite != nil && ev != "file" {
		rep.Errors = append(rep.Errors, ValidationIssue{
			RuleID:  ruleID,
			Field:   prefix + ".open_write",
			Message: fmt.Sprintf("open_write is invalid on event=%q (only valid for file)", ev),
		})
	}
	if len(m.ScriptPrefix) > 0 && ev != "exec" {
		rep.Errors = append(rep.Errors, ValidationIssue{
			RuleID:  ruleID,
			Field:   prefix + ".script_prefix",
			Message: fmt.Sprintf("script_prefix is invalid on event=%q (only valid for exec)", ev),
		})
	}
	if m.StdinScript != nil && ev != "exec" {
		rep.Errors = append(rep.Errors, ValidationIssue{
			RuleID:  ruleID,
			Field:   prefix + ".stdin_script",
			Message: fmt.Sprintf("stdin_script is invalid on event=%q (only valid for exec)", ev),
		})
	}
	if len(m.ArgvAny) > 0 && ev != "exec" {
		rep.Errors = append(rep.Errors, ValidationIssue{
			RuleID:  ruleID,
			Field:   prefix + ".argv_any",
			Message: fmt.Sprintf("argv_any is invalid on event=%q (only valid for exec)", ev),
		})
	}
	for _, pat := range m.FileRegex {
		if _, err := regexp.Compile(pat); err != nil {
			rep.Errors = append(rep.Errors, ValidationIssue{
				RuleID:  ruleID,
				Field:   prefix + ".file_regex",
				Message: fmt.Sprintf("invalid regex %q: %v", pat, err),
			})
		}
	}
	for _, pat := range m.NotFileRegex {
		if _, err := regexp.Compile(pat); err != nil {
			rep.Errors = append(rep.Errors, ValidationIssue{
				RuleID:  ruleID,
				Field:   prefix + ".not_file_regex",
				Message: fmt.Sprintf("invalid regex %q: %v", pat, err),
			})
		}
	}

	if m.MinUID != nil && m.MaxUID != nil && *m.MinUID > *m.MaxUID {
		rep.Errors = append(rep.Errors, ValidationIssue{
			RuleID:  ruleID,
			Field:   prefix + ".min_uid",
			Message: fmt.Sprintf("min_uid (%d) > max_uid (%d)", *m.MinUID, *m.MaxUID),
		})
	}

	for _, c := range m.DstCIDR {
		if _, _, err := net.ParseCIDR(c); err != nil {
			rep.Errors = append(rep.Errors, ValidationIssue{
				RuleID:  ruleID,
				Field:   prefix + ".dst_cidr",
				Message: fmt.Sprintf("invalid CIDR %q: %v", c, err),
			})
		}
	}
	for _, c := range m.NotDstCIDR {
		if _, _, err := net.ParseCIDR(c); err != nil {
			rep.Errors = append(rep.Errors, ValidationIssue{
				RuleID:  ruleID,
				Field:   prefix + ".not_dst_cidr",
				Message: fmt.Sprintf("invalid CIDR %q: %v", c, err),
			})
		}
	}
	for _, ip := range append(append([]string{}, m.SrcIP...), m.DstIP...) {
		if net.ParseIP(ip) == nil {
			rep.Errors = append(rep.Errors, ValidationIssue{
				RuleID:  ruleID,
				Field:   prefix,
				Message: fmt.Sprintf("invalid IP address %q", ip),
			})
		}
	}

	for _, f := range m.FlagsAny {
		if _, ok := parseFlagBit(f); !ok {
			rep.Errors = append(rep.Errors, ValidationIssue{
				RuleID:  ruleID,
				Field:   prefix + ".flags_any",
				Message: fmt.Sprintf("unknown flag %q in flags_any", f),
			})
		}
	}

	checkOverlap(ruleID, prefix+".comm", m.Comm, m.NotComm, &rep.Errors)
	checkOverlap(ruleID, prefix+".parent_comm", m.ParentComm, m.NotParentComm, &rep.Errors)
	checkOverlap(ruleID, prefix+".ancestor", m.Ancestor, m.NotAncestor, &rep.Errors)
	checkOverlap(ruleID, prefix+".user", m.User, m.NotUser, &rep.Errors)
	checkOverlap(ruleID, prefix+".file_prefix", m.FilePrefix, m.NotFilePrefix, &rep.Errors)

	for _, list := range [][]string{m.Comm, m.NotComm, m.NotExe, m.ParentComm, m.NotParentComm, m.Ancestor, m.NotAncestor, m.FilePrefix, m.NotFilePrefix, m.FileRegex, m.NotFileRegex, m.ScriptPrefix, m.ArgvAny} {
		for _, item := range list {
			if strings.ContainsRune(item, '\x00') {
				rep.Errors = append(rep.Errors, ValidationIssue{
					RuleID:  ruleID,
					Field:   prefix,
					Message: "match string must not contain NUL byte",
				})
			}
		}
	}
}

func checkOverlap(ruleID, field string, inc, exc []string, errs *[]ValidationIssue) {
	if len(inc) == 0 || len(exc) == 0 {
		return
	}
	for _, a := range inc {
		if containsFold(exc, a) {
			*errs = append(*errs, ValidationIssue{
				RuleID:  ruleID,
				Field:   field,
				Message: fmt.Sprintf("contradictory match: %q appears in both include and exclude lists", a),
			})
		}
	}
}

func isMatchEmpty(m *MatchSpec) bool {
	return m.Event == "" &&
		len(m.Comm) == 0 && len(m.NotComm) == 0 && len(m.NotCommPrefix) == 0 &&
		len(m.NotExe) == 0 &&
		len(m.ParentComm) == 0 && len(m.NotParentComm) == 0 &&
		len(m.Ancestor) == 0 && len(m.NotAncestor) == 0 &&
		len(m.User) == 0 && len(m.NotUser) == 0 &&
		len(m.FilePrefix) == 0 && len(m.NotFilePrefix) == 0 &&
		len(m.FileContains) == 0 && len(m.NotFileContains) == 0 &&
		len(m.FileRegex) == 0 && len(m.NotFileRegex) == 0 &&
		m.OpenWrite == nil && len(m.ScriptPrefix) == 0 && m.StdinScript == nil &&
		len(m.ArgsContains) == 0 && len(m.ArgvAny) == 0 &&
		len(m.DstPort) == 0 && len(m.NotDstPort) == 0 &&
		len(m.SrcIP) == 0 && len(m.DstIP) == 0 &&
		len(m.DstCIDR) == 0 && len(m.NotDstCIDR) == 0 &&
		len(m.Op) == 0 && len(m.Cmd) == 0 && m.TargetUID == nil && m.TargetPID == nil &&
		m.MinUID == nil && m.MaxUID == nil && m.MinToSubmit == nil &&
		m.MinKeyLen == nil && m.MinValueLen == nil && len(m.FlagsAny) == 0 &&
		m.ContainerOnly == nil && !m.InitUserNSOnly && len(m.Namespace) == 0
}
