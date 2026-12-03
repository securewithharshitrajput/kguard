// Package k8s implements a lightweight, dependency-free Kubernetes control-plane
// client for watching KguardRule/KguardPolicy custom resources with per-namespace
// isolation and reporting KguardAgent status.
package k8s

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"os"
	"strings"
	"time"

	"github.com/harry/kguard/internal/rules"
	"gopkg.in/yaml.v3"
)

const (
	defaultTokenPath = "/var/run/secrets/kubernetes.io/serviceaccount/token"
	defaultCAPath    = "/var/run/secrets/kubernetes.io/serviceaccount/ca.crt"
)

// KguardRuleCRD mirrors the KguardRule Kubernetes custom resource.
type KguardRuleCRD struct {
	Metadata struct {
		Name      string `json:"name"`
		Namespace string `json:"namespace"`
	} `json:"metadata"`
	Spec struct {
		Rules []rules.Rule `json:"rules"`
	} `json:"spec"`
}

// KguardRuleList is the Kubernetes list response for KguardRule CRDs.
type KguardRuleList struct {
	Items []KguardRuleCRD `json:"items"`
}

// Client talks to the Kubernetes API server to sync KguardRule CRDs.
type Client struct {
	APIServer string
	Token     string
	HTTP      *http.Client
}

// NewInClusterClient builds a Client from the pod's ServiceAccount credentials.
func NewInClusterClient() (*Client, error) {
	host := os.Getenv("KUBERNETES_SERVICE_HOST")
	port := os.Getenv("KUBERNETES_SERVICE_PORT")
	if host == "" || port == "" {
		return nil, fmt.Errorf("not running inside Kubernetes (KUBERNETES_SERVICE_HOST unset)")
	}
	tokenBytes, err := os.ReadFile(defaultTokenPath)
	if err != nil {
		return nil, fmt.Errorf("read serviceaccount token: %w", err)
	}
	caBytes, err := os.ReadFile(defaultCAPath)
	if err != nil {
		return nil, fmt.Errorf("read serviceaccount ca.crt: %w", err)
	}
	pool := x509.NewCertPool()
	if !pool.AppendCertsFromPEM(caBytes) {
		return nil, fmt.Errorf("invalid Kubernetes CA cert")
	}
	tr := &http.Transport{
		TLSClientConfig: &tls.Config{RootCAs: pool, MinVersion: tls.VersionTLS12},
	}
	return &Client{
		APIServer: fmt.Sprintf("https://%s:%s", host, port),
		Token:     strings.TrimSpace(string(tokenBytes)),
		HTTP:      &http.Client{Transport: tr, Timeout: 10 * time.Second},
	}, nil
}

// FetchRules lists all KguardRule resources (cluster-wide or scoped to namespace)
// and compiles them into a validated *rules.Set with automatic namespace isolation.
func (c *Client) FetchRules(ctx context.Context, namespace string) (*rules.Set, error) {
	path := "/apis/security.kguard.io/v1alpha1/kguardrules"
	if namespace != "" {
		path = fmt.Sprintf("/apis/security.kguard.io/v1alpha1/namespaces/%s/kguardrules", namespace)
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, strings.TrimRight(c.APIServer, "/")+path, nil)
	if err != nil {
		return nil, err
	}
	if c.Token != "" {
		req.Header.Set("Authorization", "Bearer "+c.Token)
	}
	req.Header.Set("Accept", "application/json")

	resp, err := c.HTTP.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	if resp.StatusCode >= 300 {
		body, _ := io.ReadAll(io.LimitReader(resp.Body, 512))
		return nil, fmt.Errorf("k8s API %s returned %d: %s", path, resp.StatusCode, strings.TrimSpace(string(body)))
	}

	var list KguardRuleList
	if err := json.NewDecoder(io.LimitReader(resp.Body, 16<<20)).Decode(&list); err != nil {
		return nil, err
	}

	// Flatten CRD specs into YAML so rules.LoadRaw + Validate runs identically to files.
	var allRules []rules.Rule
	for _, item := range list.Items {
		for _, r := range item.Spec.Rules {
			// Enforce namespace isolation: a namespaced KguardRule only matches its own namespace.
			if item.Metadata.Namespace != "" && item.Metadata.Namespace != "kube-system" && len(r.Namespaces) == 0 {
				r.Namespaces = []string{item.Metadata.Namespace}
			}
			allRules = append(allRules, r)
		}
	}
	return compileRulesSlice(allRules)
}

// MergeWithBase combines static base rule files with dynamic CRD rules.
// When all CRDs are deleted (crdSet.Len() == 0), only base rules remain active.
func MergeWithBase(basePaths []string, crdSet *rules.Set) (*rules.Set, error) {
	var combined []rules.Rule
	if len(basePaths) > 0 {
		base, err := rules.Load(basePaths...)
		if err != nil {
			return nil, err
		}
		combined = append(combined, base.Rules()...)
	}
	if crdSet != nil {
		combined = append(combined, crdSet.Rules()...)
	}
	return compileRulesSlice(combined)
}

func compileRulesSlice(allRules []rules.Rule) (*rules.Set, error) {
	if len(allRules) == 0 {
		return &rules.Set{}, nil
	}

	rawYAML, err := yaml.Marshal(map[string]any{"rules": allRules})
	if err != nil {
		return nil, err
	}
	tmp, err := os.CreateTemp("", "kguard-crd-rules-*.yaml")
	if err != nil {
		return nil, err
	}
	tmpName := tmp.Name()
	defer os.Remove(tmpName)
	if _, err := tmp.Write(rawYAML); err != nil {
		tmp.Close()
		return nil, err
	}
	tmp.Close()
	return rules.Load(tmpName)
}
