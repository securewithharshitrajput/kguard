package k8s

import (
	"context"
	"net/http"
	"net/http/httptest"
	"testing"
)

func TestFetchRulesEnforcesNamespaceIsolation(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/apis/security.kguard.io/v1alpha1/kguardrules" {
			http.NotFound(w, r)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{
			"items": [{
				"metadata": {"name": "payments-rule", "namespace": "payments"},
				"spec": {
					"rules": [{
						"id": "payments-shell",
						"description": "shell in payments",
						"severity": "high",
						"mitre": "T1059",
						"match": {"event": "exec", "comm": ["bash"]}
					}]
				}
			}]
		}`))
	}))
	defer srv.Close()

	c := &Client{APIServer: srv.URL, HTTP: srv.Client()}
	set, err := c.FetchRules(context.Background(), "")
	if err != nil {
		t.Fatal(err)
	}
	if set.Len() != 1 {
		t.Fatalf("expected 1 rule, got %d", set.Len())
	}
	r := set.Rules()[0]
	if len(r.Namespaces) != 1 || r.Namespaces[0] != "payments" {
		t.Fatalf("expected automatic namespace isolation [payments], got %v", r.Namespaces)
	}
}
