package k8s

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"sync"
	"testing"

	"github.com/harry/kguard/internal/events"
	"github.com/harry/kguard/internal/rules"
)

// Bug 1 regression: deleting an entire namespace (and its KguardRule CRDs) must
// remove all ghost rules from that namespace via MergeWithBase.
func TestMergeWithBaseRemovesDeletedNamespaceRules(t *testing.T) {
	var mu sync.Mutex
	list := KguardRuleList{
		Items: []KguardRuleCRD{{
			Metadata: struct {
				Name      string `json:"name"`
				Namespace string `json:"namespace"`
			}{Name: "ephemeral-rule", Namespace: "temp-ns"},
			Spec: struct {
				Rules []rules.Rule `json:"rules"`
			}{Rules: []rules.Rule{{
				ID:          "temp-ns-only-exec",
				Description: "ephemeral rule",
				Severity:    rules.SevHigh,
				Mitre:       "T1059",
				Match:       rules.MatchSpec{Event: "exec", Comm: []string{"sleep"}},
			}}},
		}},
	}

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		defer mu.Unlock()
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(list)
	}))
	defer srv.Close()

	c := &Client{APIServer: srv.URL, HTTP: srv.Client()}
	base := []string{filepath.Join("..", "..", "rules", "default.yaml")}

	// Initially present.
	crdSet, err := c.FetchRules(context.Background(), "")
	if err != nil {
		t.Fatal(err)
	}
	merged, err := MergeWithBase(base, crdSet)
	if err != nil {
		t.Fatal(err)
	}
	eng := rules.NewEngine(merged)
	if hits := eng.Evaluate(&events.Event{Kind: events.KindExec, Comm: "sleep", Namespace: "temp-ns"}); len(hits) == 0 {
		t.Fatalf("expected temp-ns rule to fire before namespace deletion")
	}

	// Simulate namespace deletion (API returns empty CRD list).
	mu.Lock()
	list.Items = nil
	mu.Unlock()

	crdSet, err = c.FetchRules(context.Background(), "")
	if err != nil {
		t.Fatal(err)
	}
	merged, err = MergeWithBase(base, crdSet)
	if err != nil {
		t.Fatal(err)
	}
	eng = rules.NewEngine(merged)
	if hits := eng.Evaluate(&events.Event{Kind: events.KindExec, Comm: "sleep", Namespace: "temp-ns"}); len(hits) != 0 {
		t.Fatalf("ghost rule survived namespace deletion: %+v", hits)
	}
}
