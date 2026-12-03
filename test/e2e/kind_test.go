package e2e

import (
	"context"
	"encoding/json"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"sync"
	"testing"
	"time"

	"github.com/harry/kguard/internal/enrich"
	"github.com/harry/kguard/internal/events"
	"github.com/harry/kguard/internal/explain"
	"github.com/harry/kguard/internal/k8s"
	"github.com/harry/kguard/internal/output"
	"github.com/harry/kguard/internal/proctree"
	"github.com/harry/kguard/internal/provenance"
	"github.com/harry/kguard/internal/rules"
	"github.com/harry/kguard/internal/selfprotect"
)

func TestKindClusterE2E(t *testing.T) {
	if os.Getenv("KGUARD_E2E_KIND") != "1" {
		t.Skip("skipping real kind cluster e2e (set KGUARD_E2E_KIND=1 with Docker & kind available to run)")
	}
	for _, bin := range []string{"docker", "kind", "kubectl", "helm"} {
		if _, err := exec.LookPath(bin); err != nil {
			t.Skipf("missing %s: %v", bin, err)
		}
	}
	cmd := exec.Command("bash", filepath.Join("..", "..", "scripts", "e2e-kind.sh"))
	cmd.Dir = filepath.Join("..", "..")
	out, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("e2e-kind.sh failed: %v\n%s", err, out)
	}
}

func TestAttackMatrixPipelineEndToEnd(t *testing.T) {
	rs, err := rules.Load(filepath.Join("..", "..", "rules", "default.yaml"))
	if err != nil {
		t.Fatal(err)
	}
	eng := rules.NewEngine(rs)
	tree := proctree.New()
	en := enrich.New(tree)
	en.HashExecutables = false
	prov := provenance.New()
	sp := selfprotect.New([]uint32{11}, []uint32{22}, "/sys/fs/bpf/kguard")

	logPath := filepath.Join(t.TempDir(), "e2e-audit.jsonl")
	f, err := os.Create(logPath)
	if err != nil {
		t.Fatal(err)
	}
	sink := output.NewSink()
	sink.JSONLog = f
	sink.AuditChain = true

	fired := make(map[string]output.Alert)
	sink.OnAlert = func(a *output.Alert) {
		fired[a.Rule] = *a
	}

	base := uint64(time.Date(2026, 6, 1, 10, 0, 0, 0, time.UTC).UnixNano())
	matrix := []*events.Event{
		// Webserver -> bash -> /etc/shadow -> external IP (provenance chain + single rules)
		{Kind: events.KindExec, Pid: 100, Ppid: 1, Uid: 33, Username: "www-data", Comm: "nginx", Filename: "/usr/sbin/nginx", ContainerID: "ctr111222333", Namespace: "prod", PodName: "web-0", TsNs: base},
		{Kind: events.KindExec, Pid: 101, Ppid: 100, Uid: 1000, Username: "app", Comm: "bash", Filename: "/bin/bash", ContainerID: "ctr111222333", Namespace: "prod", PodName: "web-0", TsNs: base + 1e9},
		{Kind: events.KindFile, Pid: 101, Ppid: 100, Uid: 1000, Username: "app", Comm: "bash", Filename: "/etc/shadow", ContainerID: "ctr111222333", Namespace: "prod", PodName: "web-0", TsNs: base + 2e9},
		// Exec from /tmp -> connect to external IP
		{Kind: events.KindExec, Pid: 102, Ppid: 101, Uid: 1000, Username: "app", Comm: "implant", Filename: "/tmp/implant", ContainerID: "ctr111222333", Namespace: "prod", PodName: "web-0", TsNs: base + 3e9},
		{Kind: events.KindConnect, Pid: 102, Ppid: 101, Uid: 1000, Username: "app", Comm: "implant", DstIP: net.ParseIP("185.199.108.153"), Dport: 4444, ContainerID: "ctr111222333", Namespace: "prod", PodName: "web-0", TsNs: base + 4e9},
		// Mount hostPath inside container
		{Kind: events.KindMount, Pid: 103, Ppid: 101, Uid: 0, Username: "root", Comm: "mount", Filename: "/mnt/host", Target: "/dev/sda1", ContainerID: "ctr111222333", Namespace: "prod", PodName: "web-0", TsNs: base + 5e9},
		// ptrace sibling
		{Kind: events.KindPtrace, Pid: 104, Ppid: 101, Uid: 0, Username: "root", Op: "ptrace", Comm: "gdb", TargetPid: 100, ContainerID: "ctr111222333", Namespace: "prod", PodName: "web-0", TsNs: base + 6e9},
		// setuid(0) from non-root
		{Kind: events.KindPriv, Pid: 105, Ppid: 101, Uid: 1000, Username: "app", Op: "setuid", TargetUid: 0, Comm: "suid", ContainerID: "ctr111222333", Namespace: "prod", PodName: "web-0", TsNs: base + 7e9},
		// bpf(BPF_PROG_LOAD)
		{Kind: events.KindBPF, Pid: 106, Ppid: 101, Uid: 0, Username: "root", Op: "BPF_PROG_LOAD", Comm: "bpftool", Filename: "evil_prog", AuxID: 1, ContainerID: "ctr111222333", Namespace: "prod", PodName: "web-0", TsNs: base + 8e9},
	}

	for _, ev := range matrix {
		if ev.Kind == events.KindExec {
			tree.Add(ev.Pid, ev.Ppid, ev.Comm)
		}
		en.Apply(ev)
		prov.Record(ev)

		hits := eng.Evaluate(ev)
		hits = append(hits, prov.MatchPatterns(ev, rs)...)
		if reason, tampered := sp.Inspect(ev); tampered {
			r := selfprotect.TamperRule
			r.Description = reason
			hits = append(hits, r)
		}
		if len(hits) > 0 {
			exps := make([]string, len(hits))
			for i, r := range hits {
				exps[i] = explain.ExplainAlert(r, ev, prov)
			}
			sink.Alert(ev, hits, exps...)
		}
	}
	f.Close()

	wantRules := []string{
		"webserver-spawns-shell",
		"read-etc-shadow",
		"exec-from-tmp",
		"tmp-exec-then-external-connect",
		"mount-host-escape",
		"ptrace-credential-theft",
		"priv-escalation-setuid-root",
		"bpf-syscall-activity",
		"selfprotect-bpf-tamper",
		"credential-dump-exfil-chain",
	}
	for _, id := range wantRules {
		al, ok := fired[id]
		if !ok {
			t.Errorf("expected rule %q to fire in e2e matrix", id)
			continue
		}
		if al.Event.Namespace != "prod" || al.Event.PodName != "web-0" || al.Event.ContainerID == "" {
			t.Errorf("rule %q missing K8s enrichment: %+v", id, al.Event)
		}
		if al.Explanation == "" {
			t.Errorf("rule %q missing explanation", id)
		}
	}

	if n, err := output.VerifyAuditLog(logPath); err != nil || n == 0 {
		t.Fatalf("audit chain verify failed: n=%d err=%v", n, err)
	}
}

func TestK8sCRDLifecycleAndNamespaceIsolation(t *testing.T) {
	var mu sync.Mutex
	var crdList k8s.KguardRuleList

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		defer mu.Unlock()
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(crdList)
	}))
	defer srv.Close()

	kc := &k8s.Client{APIServer: srv.URL, HTTP: srv.Client()}
	ctx := context.Background()

	// 1. Apply KguardRule in namespace-a only.
	mu.Lock()
	crdList = k8s.KguardRuleList{
		Items: []k8s.KguardRuleCRD{{
			Metadata: struct {
				Name      string `json:"name"`
				Namespace string `json:"namespace"`
			}{Name: "ns-a-rule", Namespace: "namespace-a"},
			Spec: struct {
				Rules []rules.Rule `json:"rules"`
			}{Rules: []rules.Rule{{
				ID:          "ns-a-exec-sh",
				Description: "sh in namespace-a",
				Severity:    rules.SevHigh,
				Mitre:       "T1059",
				Match:       rules.MatchSpec{Event: "exec", Comm: []string{"sh"}},
			}}},
		}},
	}
	mu.Unlock()

	crdSet, err := kc.FetchRules(ctx, "")
	if err != nil {
		t.Fatal(err)
	}
	eng := rules.NewEngine(crdSet)

	// 3d Namespace isolation: fires in namespace-a, silent in namespace-b.
	if h := eng.Evaluate(&events.Event{Kind: events.KindExec, Comm: "sh", Namespace: "namespace-a"}); len(h) != 1 {
		t.Fatalf("expected rule to fire in namespace-a, got %d", len(h))
	}
	if h := eng.Evaluate(&events.Event{Kind: events.KindExec, Comm: "sh", Namespace: "namespace-b"}); len(h) != 0 {
		t.Fatalf("expected namespace isolation to block namespace-b, got %+v", h)
	}

	// 2. Modify CRD (change severity to critical, comm to dash) -> live reload.
	mu.Lock()
	crdList.Items[0].Spec.Rules[0].Severity = rules.SevCritical
	crdList.Items[0].Spec.Rules[0].Match.Comm = []string{"dash"}
	mu.Unlock()

	crdSet, err = kc.FetchRules(ctx, "")
	if err != nil {
		t.Fatal(err)
	}
	eng = rules.NewEngine(crdSet)
	if h := eng.Evaluate(&events.Event{Kind: events.KindExec, Comm: "dash", Namespace: "namespace-a"}); len(h) != 1 || h[0].Severity != rules.SevCritical {
		t.Fatalf("expected modified CRD rule to reload with critical severity, got %+v", h)
	}

	// 3. Delete CRD -> MergeWithBase removes CRD rule cleanly while keeping base rules.
	mu.Lock()
	crdList.Items = nil
	mu.Unlock()

	crdSet, err = kc.FetchRules(ctx, "")
	if err != nil {
		t.Fatal(err)
	}
	merged, err := k8s.MergeWithBase([]string{filepath.Join("..", "..", "rules", "default.yaml")}, crdSet)
	if err != nil {
		t.Fatal(err)
	}
	for _, r := range merged.Rules() {
		if r.ID == "ns-a-exec-sh" {
			t.Fatalf("deleted CRD rule still present after MergeWithBase")
		}
	}

	// 4. Invalid CRD spec -> FetchRules rejects with a clear scoping error.
	mu.Lock()
	crdList = k8s.KguardRuleList{
		Items: []k8s.KguardRuleCRD{{
			Metadata: struct {
				Name      string `json:"name"`
				Namespace string `json:"namespace"`
			}{Name: "invalid-rule", Namespace: "namespace-a"},
			Spec: struct {
				Rules []rules.Rule `json:"rules"`
			}{Rules: []rules.Rule{{
				ID:    "bad-scoping",
				Match: rules.MatchSpec{Event: "exec", DstPort: []uint16{4444}},
			}}},
		}},
	}
	mu.Unlock()

	if _, err := kc.FetchRules(ctx, ""); err == nil {
		t.Fatalf("expected FetchRules to reject invalid CRD spec")
	}
}
