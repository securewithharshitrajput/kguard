// Package rules implements a YAML-driven detection engine supporting both
// stateless single-event rules and stateful v2 sequence/threshold/graph rules.
package rules

import (
	"bytes"
	"fmt"
	"io"
	"net"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"syscall"
	"time"

	"github.com/harry/kguard/internal/events"
	"gopkg.in/yaml.v3"
)

// Severity levels, ordered.
type Severity string

const (
	SevLow      Severity = "low"
	SevMedium   Severity = "medium"
	SevHigh     Severity = "high"
	SevCritical Severity = "critical"
)

// MatchSpec is the condition block of a rule. All populated fields must be
// satisfied (logical AND). Within a field, a list means "any of" (OR).
type MatchSpec struct {
	Event           string   `yaml:"event"`
	Comm            []string `yaml:"comm"`
	NotComm         []string `yaml:"not_comm"`
	NotCommPrefix   []string `yaml:"not_comm_prefix"`
	NotExe          []string `yaml:"not_exe"`
	ParentComm      []string `yaml:"parent_comm"`
	NotParentComm   []string `yaml:"not_parent_comm"`
	Ancestor        []string `yaml:"ancestor"`
	NotAncestor     []string `yaml:"not_ancestor"`
	User            []string `yaml:"user"`
	NotUser         []string `yaml:"not_user"`
	FilePrefix      []string `yaml:"file_prefix"`
	NotFilePrefix   []string `yaml:"not_file_prefix"`
	FileContains    []string `yaml:"file_contains"`
	NotFileContains []string `yaml:"not_file_contains"`
	FileRegex       []string `yaml:"file_regex"`
	NotFileRegex    []string `yaml:"not_file_regex"`
	OpenWrite       *bool    `yaml:"open_write"`
	ScriptPrefix    []string `yaml:"script_prefix"`
	StdinScript     *bool    `yaml:"stdin_script"`
	ArgsContains    []string `yaml:"args_contains"`
	ArgvAny         []string `yaml:"argv_any"`
	DstPort         []uint16 `yaml:"dst_port"`
	NotDstPort      []uint16 `yaml:"not_dst_port"`
	SrcIP           []string `yaml:"src_ip"`
	DstIP           []string `yaml:"dst_ip"`
	DstCIDR         []string `yaml:"dst_cidr"`
	NotDstCIDR      []string `yaml:"not_dst_cidr"`
	Op              []string `yaml:"op"`
	Cmd             []string `yaml:"cmd"`
	TargetUID       *uint32  `yaml:"target_uid"`
	TargetPID       *uint32  `yaml:"target_pid"`
	MinUID          *uint32  `yaml:"min_uid"`
	MaxUID          *uint32  `yaml:"max_uid"`
	MinToSubmit     *uint32  `yaml:"min_to_submit"`
	MinKeyLen       *uint32  `yaml:"min_key_len"`
	MinValueLen     *uint32  `yaml:"min_value_len"`
	FlagsAny        []string `yaml:"flags_any"`
	ContainerOnly   *bool    `yaml:"container_only"`
	InitUserNSOnly  bool     `yaml:"init_userns_only"`
	Namespace       []string `yaml:"namespace"`

	// Pre-parsed CIDRs, regexes, and flag masks populated at compile time.
	dstNets        []*net.IPNet
	notDstNets     []*net.IPNet
	flagsMask      uint64
	fileRegexes    []*regexp.Regexp
	notFileRegexes []*regexp.Regexp
}

// SequenceStep is one stage in a multi-step stateful sequence rule.
type SequenceStep struct {
	As    string    `yaml:"as"`
	Match MatchSpec `yaml:"match"`
}

// SequenceSpec defines an ordered sequence of events within a time window.
type SequenceSpec struct {
	Within  string         `yaml:"within"`
	GroupBy string         `yaml:"group_by"` // pid | ppid | ancestry_root | container | uid | comm
	Steps   []SequenceStep `yaml:"steps"`

	withinDur time.Duration
}

// ThresholdSpec defines a count or distinct-value aggregation over a sliding window.
type ThresholdSpec struct {
	Match    MatchSpec `yaml:"match"`
	Count    int       `yaml:"count"`    // fires when >= Count (or > Count if StrictGT)
	StrictGT bool      `yaml:"gt"`       // when true, requires strictly > Count
	Window   string    `yaml:"window"`   // e.g. "10s"
	GroupBy  string    `yaml:"group_by"` // pid | uid | comm | container | src_ip | global
	Distinct string    `yaml:"distinct"` // "" | dst_port | dst_ip | filename | comm

	windowDur time.Duration
}

// GraphPatternSpec defines a deterministic attack-chain pattern evaluated
// against the causal provenance graph.
type GraphPatternSpec struct {
	Chain      []string `yaml:"chain"`       // e.g. ["container", "shell", "file", "network_endpoint"]
	FilePrefix []string `yaml:"file_prefix"` // sensitive file prefixes touched in the chain
	ExternalIP bool     `yaml:"external_ip"` // require non-RFC1918/non-loopback destination
	MaxDepth   int      `yaml:"max_depth"`   // max causal hops (default 6)
}

// Rule is one detection (single-event, sequence, threshold, or graph pattern).
type Rule struct {
	ID           string            `yaml:"id"`
	Description  string            `yaml:"description"`
	Severity     Severity          `yaml:"severity"`
	Mitre        string            `yaml:"mitre"`
	Compliance   []string          `yaml:"compliance"`
	Tags         []string          `yaml:"tags"`
	Namespaces   []string          `yaml:"namespaces"`
	DedupWindow  string            `yaml:"dedup_window"`
	Match        MatchSpec         `yaml:"match"`
	Sequence     *SequenceSpec     `yaml:"sequence"`
	Threshold    *ThresholdSpec    `yaml:"threshold"`
	GraphPattern *GraphPatternSpec `yaml:"graph_pattern"`

	dedupDur time.Duration
}

// HasSingleMatch reports whether the rule defines a single-event MatchSpec.
func (r *Rule) HasSingleMatch() bool {
	return r.Sequence == nil && r.Threshold == nil && r.GraphPattern == nil
}

// Set is a compiled, loaded collection of rules.
type Set struct {
	rules []Rule
}

type ruleFile struct {
	Rules []Rule `yaml:"rules"`
}

// Load reads rules from one or more YAML files, validates them strictly, and compiles helpers.
func Load(paths ...string) (*Set, error) {
	s, err := LoadRaw(paths...)
	if err != nil {
		return nil, err
	}
	rep := s.Validate()
	if len(rep.Errors) > 0 {
		return nil, fmt.Errorf("rule validation failed: %s", rep.Errors[0].String())
	}
	if err := s.compile(); err != nil {
		return nil, err
	}
	return s, nil
}

// LoadRaw parses rule files without failing on validation errors so `rules validate`
// can inspect and print every issue in one pass.
func LoadRaw(paths ...string) (*Set, error) {
	s := &Set{}
	for _, p := range paths {
		data, err := os.ReadFile(p)
		if err != nil {
			return nil, fmt.Errorf("read rules %s: %w", p, err)
		}
		rf, err := parseRuleYAML(data)
		if err != nil {
			return nil, fmt.Errorf("parse rules %s: %w", p, err)
		}
		s.rules = append(s.rules, rf.Rules...)
	}
	for i := range s.rules {
		if s.rules[i].Severity == "" {
			s.rules[i].Severity = SevMedium
		}
	}
	return s, nil
}

const maxRuleYAMLBytes = 4 << 20 // 4 MiB safety cap against oversized/billion-laughs inputs

func parseRuleYAML(data []byte) (ruleFile, error) {
	var rf ruleFile
	if len(data) > maxRuleYAMLBytes {
		return rf, fmt.Errorf("rule YAML exceeds %d bytes", maxRuleYAMLBytes)
	}
	if len(bytes.TrimSpace(data)) == 0 {
		return rf, nil
	}
	var nodeCheck struct {
		Rules []yaml.Node `yaml:"rules"`
	}
	if err := yaml.Unmarshal(data, &nodeCheck); err == nil {
		for i, n := range nodeCheck.Rules {
			if n.Kind == yaml.ScalarNode && n.Tag == "!!null" {
				return rf, fmt.Errorf("line %d: rule #%d cannot be null", n.Line, i)
			}
		}
	}
	dec := yaml.NewDecoder(bytes.NewReader(data))
	dec.KnownFields(true)
	if err := dec.Decode(&rf); err != nil && err != io.EOF {
		return rf, err
	}
	return rf, nil
}

func (s *Set) compile() error {
	for i := range s.rules {
		r := &s.rules[i]
		if r.DedupWindow == "" {
			r.dedupDur = 30 * time.Second
		} else {
			d, err := time.ParseDuration(r.DedupWindow)
			if err != nil || d < 0 {
				return fmt.Errorf("rule %q dedup_window: invalid duration %q", r.ID, r.DedupWindow)
			}
			r.dedupDur = d
		}
		if err := compileMatch(&r.Match); err != nil {
			return fmt.Errorf("rule %q: %w", r.ID, err)
		}
		if r.Sequence != nil {
			d, err := time.ParseDuration(r.Sequence.Within)
			if err != nil {
				return fmt.Errorf("rule %q sequence.within: %w", r.ID, err)
			}
			r.Sequence.withinDur = d
			if r.Sequence.GroupBy == "" {
				r.Sequence.GroupBy = "pid"
			}
			for j := range r.Sequence.Steps {
				if err := compileMatch(&r.Sequence.Steps[j].Match); err != nil {
					return fmt.Errorf("rule %q step %d: %w", r.ID, j, err)
				}
			}
		}
		if r.Threshold != nil {
			d, err := time.ParseDuration(r.Threshold.Window)
			if err != nil {
				return fmt.Errorf("rule %q threshold.window: %w", r.ID, err)
			}
			r.Threshold.windowDur = d
			if r.Threshold.GroupBy == "" {
				r.Threshold.GroupBy = "pid"
			}
			if err := compileMatch(&r.Threshold.Match); err != nil {
				return fmt.Errorf("rule %q threshold: %w", r.ID, err)
			}
		}
		if r.GraphPattern != nil && r.GraphPattern.MaxDepth <= 0 {
			r.GraphPattern.MaxDepth = 6
		}
	}
	return nil
}

func compileMatch(m *MatchSpec) error {
	for _, c := range m.DstCIDR {
		_, ipNet, err := net.ParseCIDR(c)
		if err != nil {
			return fmt.Errorf("invalid dst_cidr %q: %w", c, err)
		}
		m.dstNets = append(m.dstNets, ipNet)
	}
	for _, c := range m.NotDstCIDR {
		_, ipNet, err := net.ParseCIDR(c)
		if err != nil {
			return fmt.Errorf("invalid not_dst_cidr %q: %w", c, err)
		}
		m.notDstNets = append(m.notDstNets, ipNet)
	}
	m.flagsMask = 0
	for _, f := range m.FlagsAny {
		bit, ok := parseFlagBit(f)
		if !ok {
			return fmt.Errorf("unknown flag %q in flags_any", f)
		}
		m.flagsMask |= bit
	}
	m.fileRegexes = nil
	for _, pat := range m.FileRegex {
		re, err := regexp.Compile(pat)
		if err != nil {
			return fmt.Errorf("invalid file_regex %q: %w", pat, err)
		}
		m.fileRegexes = append(m.fileRegexes, re)
	}
	m.notFileRegexes = nil
	for _, pat := range m.NotFileRegex {
		re, err := regexp.Compile(pat)
		if err != nil {
			return fmt.Errorf("invalid not_file_regex %q: %w", pat, err)
		}
		m.notFileRegexes = append(m.notFileRegexes, re)
	}
	return nil
}

var namedCloneFlags = map[string]uint64{
	"CLONE_NEWTIME":   0x00000080,
	"CLONE_NEWNS":     0x00020000,
	"CLONE_NEWCGROUP": 0x02000000,
	"CLONE_NEWUTS":    0x04000000,
	"CLONE_NEWIPC":    0x08000000,
	"CLONE_NEWUSER":   0x10000000,
	"CLONE_NEWPID":    0x20000000,
	"CLONE_NEWNET":    0x40000000,
}

func parseFlagBit(name string) (uint64, bool) {
	k := strings.ToUpper(strings.TrimSpace(name))
	if bit, ok := namedCloneFlags[k]; ok {
		return bit, true
	}
	if v, err := strconv.ParseUint(k, 0, 64); err == nil && v != 0 {
		return v, true
	}
	return 0, false
}

// Rules returns a copy of the loaded rules slice.
func (s *Set) Rules() []Rule {
	out := make([]Rule, len(s.rules))
	copy(out, s.rules)
	return out
}

// Len returns the number of loaded rules.
func (s *Set) Len() int { return len(s.rules) }

// FilePrefixes returns distinct file_prefix entries from single-event, sequence,
// and threshold rules so the loader can push them to the in-kernel openat filter.
func (s *Set) FilePrefixes() []string {
	seen := make(map[string]bool)
	var out []string
	add := func(m *MatchSpec) {
		if m.Event != "" && m.Event != "file" {
			return
		}
		for _, p := range m.FilePrefix {
			if p != "" && !seen[p] {
				seen[p] = true
				out = append(out, p)
			}
		}
	}
	for i := range s.rules {
		r := &s.rules[i]
		add(&r.Match)
		if r.Sequence != nil {
			for j := range r.Sequence.Steps {
				add(&r.Sequence.Steps[j].Match)
			}
		}
		if r.Threshold != nil {
			add(&r.Threshold.Match)
		}
	}
	return out
}

// Match evaluates only stateless single-event rules (preserved for compatibility).
func (s *Set) Match(e *events.Event) []Rule {
	var hits []Rule
	for _, r := range s.rules {
		if !r.HasSingleMatch() {
			continue
		}
		if !namespaceAllowed(r.Namespaces, e.Namespace) {
			continue
		}
		if matches(&r.Match, e) {
			hits = append(hits, r)
		}
	}
	return hits
}

func namespaceAllowed(allowed []string, ns string) bool {
	if len(allowed) == 0 {
		return true
	}
	if ns == "" {
		return false
	}
	return containsFold(allowed, ns)
}

// isContainerized: a container ID from cgroups always counts. The kernel
// heuristic bit counts only in the initial user namespace, because unprivileged
// sandboxes (bwrap, flatpak, pasta, browsers) look like containers but are not.
func isContainerized(e *events.Event) bool {
	return e.ContainerID != "" || (e.InContainer && !e.UserNS)
}

func matches(m *MatchSpec, e *events.Event) bool {
	if m.Event != "" && !strings.EqualFold(m.Event, e.Kind.String()) {
		return false
	}
	if len(m.Namespace) > 0 && !containsFold(m.Namespace, e.Namespace) {
		return false
	}
	if m.InitUserNSOnly && e.UserNS {
		return false
	}
	if m.ContainerOnly != nil {
		// Trust the in-kernel mount-namespace flag first; it is set even for
		// processes that exit before userspace can read /proc/<pid>/cgroup.
		inContainer := isContainerized(e)
		if *m.ContainerOnly != inContainer {
			return false
		}
	}
	if len(m.Comm) > 0 && !containsFold(m.Comm, e.Comm) {
		return false
	}
	if len(m.NotComm) > 0 && containsFold(m.NotComm, e.Comm) {
		return false
	}
	if len(m.NotCommPrefix) > 0 && hasAnyPrefix(e.Comm, m.NotCommPrefix) {
		return false
	}
	// Exe comes from /proc/<pid>/exe, and a process in its own user+mount namespace can
	// fake that path with a bind mount (unshare -Urm + mount --bind wiper /usr/bin/dnf5).
	// The allowlist therefore applies only when the enricher verified that the running
	// binary is the same file (device+inode) as Exe in the host root. Verification happens
	// in userspace after the event, so it is racy; kernel exe identity is planned (Part B).
	if len(m.NotExe) > 0 && e.Exe != "" && e.ExeVerified && !isContainerized(e) {
		for _, x := range m.NotExe {
			if e.Exe == x {
				return false
			}
		}
	}
	if len(m.ParentComm) > 0 && !containsFold(m.ParentComm, e.ParentComm) {
		return false
	}
	if len(m.NotParentComm) > 0 && containsFold(m.NotParentComm, e.ParentComm) {
		return false
	}
	if len(m.Ancestor) > 0 && !anyInFold(m.Ancestor, e.Ancestry) {
		return false
	}
	if len(m.NotAncestor) > 0 && anyInFold(m.NotAncestor, e.Ancestry) {
		return false
	}
	if len(m.User) > 0 && !containsFold(m.User, e.Username) {
		return false
	}
	if len(m.NotUser) > 0 && containsFold(m.NotUser, e.Username) {
		return false
	}
	path := e.Filename
	if strings.HasPrefix(path, "/") {
		path = filepath.Clean(path)
	}
	if len(m.FilePrefix) > 0 && !hasAnyPrefix(path, m.FilePrefix) {
		return false
	}
	if len(m.NotFilePrefix) > 0 && hasAnyPrefix(path, m.NotFilePrefix) {
		return false
	}
	if len(m.FileContains) > 0 && !containsAny(path, m.FileContains) {
		return false
	}
	if len(m.NotFileContains) > 0 && containsAny(path, m.NotFileContains) {
		return false
	}
	if len(m.fileRegexes) > 0 && !matchesAnyRegex(path, m.fileRegexes) {
		return false
	}
	if len(m.notFileRegexes) > 0 && matchesAnyRegex(path, m.notFileRegexes) {
		return false
	}
	if m.OpenWrite != nil {
		const openWriteMask = uint64(syscall.O_WRONLY | syscall.O_RDWR | syscall.O_CREAT | syscall.O_TRUNC | syscall.O_APPEND)
		isWrite := (e.Flags & openWriteMask) != 0
		if *m.OpenWrite != isWrite {
			return false
		}
	}
	if len(m.ScriptPrefix) > 0 || m.StdinScript != nil {
		interp := e.Comm
		if interp == "" && len(e.Args) > 0 {
			interp = filepath.Base(e.Args[0])
		}
		scriptArg, hasScript := firstNonFlagArg(interp, e.Args)
		if len(m.ScriptPrefix) > 0 {
			if !hasScript || scriptArg == "-" {
				return false
			}
			if strings.HasPrefix(scriptArg, "/") {
				scriptArg = filepath.Clean(scriptArg)
			}
			if !hasAnyPrefix(scriptArg, m.ScriptPrefix) {
				return false
			}
		}
		if m.StdinScript != nil {
			isStdin := !hasScript || scriptArg == "-"
			if *m.StdinScript != isStdin {
				return false
			}
		}
	}
	if len(m.ArgsContains) > 0 && !argsContainAny(e.Args, m.ArgsContains) {
		return false
	}
	if len(m.ArgvAny) > 0 && !argvContainsExact(e.Args, m.ArgvAny) {
		return false
	}
	if len(m.DstPort) > 0 && !portIn(m.DstPort, e.Dport) {
		return false
	}
	if len(m.NotDstPort) > 0 && portIn(m.NotDstPort, e.Dport) {
		return false
	}
	if len(m.SrcIP) > 0 && (e.SrcIP == nil || !containsFold(m.SrcIP, e.SrcIP.String())) {
		return false
	}
	if len(m.DstIP) > 0 && (e.DstIP == nil || !containsFold(m.DstIP, e.DstIP.String())) {
		return false
	}
	if len(m.dstNets) > 0 && !ipInNets(e.DstIP, m.dstNets) {
		return false
	}
	if len(m.notDstNets) > 0 && ipInNets(e.DstIP, m.notDstNets) {
		return false
	}
	if len(m.Op) > 0 && !containsFold(m.Op, e.Op) {
		return false
	}
	if len(m.Cmd) > 0 && !containsFold(m.Cmd, e.Op) {
		return false
	}
	if m.TargetUID != nil && e.TargetUid != *m.TargetUID {
		return false
	}
	if m.TargetPID != nil && e.TargetPid != *m.TargetPID {
		return false
	}
	if m.MinUID != nil && e.Uid < *m.MinUID {
		return false
	}
	if m.MaxUID != nil && e.Uid > *m.MaxUID {
		return false
	}
	if m.MinToSubmit != nil && e.ToSubmit < *m.MinToSubmit {
		return false
	}
	if m.MinKeyLen != nil && e.KeyLen < *m.MinKeyLen {
		return false
	}
	if m.MinValueLen != nil && e.ValueLen < *m.MinValueLen {
		return false
	}
	if m.flagsMask != 0 && (e.Flags&m.flagsMask) == 0 {
		return false
	}
	return true
}

func ipInNets(ip net.IP, nets []*net.IPNet) bool {
	if ip == nil {
		return false
	}
	for _, n := range nets {
		if n.Contains(ip) {
			return true
		}
	}
	return false
}

func containsFold(list []string, v string) bool {
	for _, s := range list {
		if strings.EqualFold(s, v) {
			return true
		}
	}
	return false
}

func anyInFold(list, vals []string) bool {
	for _, v := range vals {
		if containsFold(list, v) {
			return true
		}
	}
	return false
}

func hasAnyPrefix(v string, prefixes []string) bool {
	for _, p := range prefixes {
		if strings.HasPrefix(v, p) {
			return true
		}
	}
	return false
}

func containsAny(v string, subs []string) bool {
	for _, s := range subs {
		if strings.Contains(v, s) {
			return true
		}
	}
	return false
}

func matchesAnyRegex(v string, res []*regexp.Regexp) bool {
	for _, re := range res {
		if re.MatchString(v) {
			return true
		}
	}
	return false
}

type interpKind uint8

const (
	interpPython interpKind = iota
	interpShell
	interpPerl
	interpRuby
)

func classifyInterp(interp string) interpKind {
	switch interp {
	case "sh", "bash", "dash", "zsh", "ash", "ksh", "mksh", "busybox":
		return interpShell
	}
	switch {
	case strings.HasPrefix(interp, "perl"):
		return interpPerl
	case strings.HasPrefix(interp, "ruby"):
		return interpRuby
	default:
		return interpPython
	}
}

func takesValueFlag(kind interpKind, arg string) bool {
	switch kind {
	case interpShell:
		return arg == "-o" || arg == "+o" || arg == "-O" || arg == "+O"
	case interpPython:
		return arg == "-W" || arg == "-X"
	case interpPerl:
		return arg == "-I"
	case interpRuby:
		return arg == "-r" || arg == "-I" || arg == "-C" || arg == "-E"
	default:
		return false
	}
}

func firstNonFlagArg(interp string, args []string) (string, bool) {
	if len(args) <= 1 {
		return "", false
	}
	kind := classifyInterp(interp)
	isShell := kind == interpShell
	for i := 1; i < len(args); i++ {
		a := args[i]
		if a == "--" {
			if i+1 < len(args) {
				return args[i+1], true
			}
			return "", false
		}
		if a == "-" {
			if isShell && i+1 < len(args) {
				return args[i+1], true
			}
			return "-", true
		}
		if isShell && strings.HasPrefix(a, "-") && !strings.HasPrefix(a, "--") && strings.ContainsRune(a[1:], 's') {
			return "-", true
		}
		if takesValueFlag(kind, a) {
			i++
			continue
		}
		if strings.HasPrefix(a, "-") || (isShell && strings.HasPrefix(a, "+")) {
			continue
		}
		return a, true
	}
	return "", false
}

func argsContainAny(args, subs []string) bool {
	for _, a := range args {
		if containsAny(a, subs) {
			return true
		}
	}
	if len(args) > 1 && containsAny(strings.Join(args, " "), subs) {
		return true
	}
	return false
}

func argvContainsExact(args, wants []string) bool {
	if len(args) < 2 {
		return false
	}
	for _, a := range args[1:] {
		for _, w := range wants {
			if a == w {
				return true
			}
		}
	}
	return false
}

func portIn(ports []uint16, p uint16) bool {
	for _, x := range ports {
		if x == p {
			return true
		}
	}
	return false
}
