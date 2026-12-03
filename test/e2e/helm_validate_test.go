package e2e

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"gopkg.in/yaml.v3"
)

func TestHelmChartAndPresetsStructure(t *testing.T) {
	helmDir := filepath.Join("..", "..", "deploy", "helm", "kguard")

	// Validate Chart.yaml and values.yaml parse cleanly as YAML.
	for _, rel := range []string{"Chart.yaml", "values.yaml", filepath.Join("crds", "kguard-crds.yaml")} {
		p := filepath.Join(helmDir, rel)
		b, err := os.ReadFile(p)
		if err != nil {
			t.Fatalf("read %s: %v", rel, err)
		}
		var doc any
		if err := yaml.Unmarshal(b, &doc); err != nil {
			t.Fatalf("invalid YAML in %s: %v", rel, err)
		}
	}

	dsBytes, err := os.ReadFile(filepath.Join(helmDir, "templates", "daemonset.yaml"))
	if err != nil {
		t.Fatal(err)
	}
	ds := string(dsBytes)

	// Verify hardened distro handling (tracefs, BTF, bpffs, leastPrivilege capabilities).
	required := []string{
		"/sys/kernel/tracing",
		"/sys/kernel/btf",
		"/sys/fs/bpf",
		`.Values.hardenedDistro`,
		`eq $distro "standard"`,
		`"BPF", "PERFMON", "SYS_PTRACE"`,
		"/healthz",
		"/readyz",
	}
	for _, needle := range required {
		if !strings.Contains(ds, needle) {
			t.Errorf("daemonset.yaml missing required stanza %q", needle)
		}
	}

	// Check CRD names in crds/kguard-crds.yaml.
	crdBytes, err := os.ReadFile(filepath.Join(helmDir, "crds", "kguard-crds.yaml"))
	if err != nil {
		t.Fatal(err)
	}
	for _, crd := range []string{"kguardrules.security.kguard.io", "kguardpolicies.security.kguard.io", "kguardagents.security.kguard.io"} {
		if !strings.Contains(string(crdBytes), crd) {
			t.Errorf("kguard-crds.yaml missing CRD %q", crd)
		}
	}
}
