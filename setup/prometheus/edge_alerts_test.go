package prometheus_test

import (
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"

	"gopkg.in/yaml.v3"
)

// TestEdgeCertAlertRule lints the edge certificate alert (plans/managed-
// sandbox-plane.md ER15, Phase 7 item 8): it is the only rule of its group,
// it is complete, it reads only aerolvm_edge_cert_not_after_unix (which the
// Go tree registers), it ignores a sandboxd that has read no certificate
// yet, it keeps firing once the certificate has expired, and its runbook_url
// lands on a heading of setup/runbooks/kubernetes.md. promtool proves the
// expression in TestEdgeCertAlertFires.
func TestEdgeCertAlertRule(t *testing.T) {
	root := repoRoot(t)
	raw, err := os.ReadFile(filepath.Join(root, "setup", "prometheus", "sandboxd-alerts.yml"))
	if err != nil {
		t.Fatal(err)
	}
	var rules ruleFile
	if err := yaml.Unmarshal(raw, &rules); err != nil {
		t.Fatalf("sandboxd-alerts.yml does not parse: %v", err)
	}
	runbook, err := os.ReadFile(filepath.Join(root, "setup", "runbooks", "kubernetes.md"))
	if err != nil {
		t.Fatal(err)
	}
	anchors := map[string]bool{}
	for _, line := range strings.Split(string(runbook), "\n") {
		if heading, ok := strings.CutPrefix(line, "## "); ok {
			anchors[githubAnchor(heading)] = true
		}
	}
	registered := goMetricLiterals(t, root)
	metricRE := regexp.MustCompile(`aerolvm_[a-z0-9_]+`)
	const runbookURL = "https://github.com/aerol-ai/microvm/blob/main/setup/runbooks/kubernetes.md#"

	var found int
	for _, g := range rules.Groups {
		if g.Name != "sandboxd.edge" {
			continue
		}
		for _, r := range g.Rules {
			if r.Alert != "SandboxdEdgeCertExpiring" {
				t.Errorf("unexpected alert %q in the edge group", r.Alert)
				continue
			}
			found++
			if r.For == "" || r.Labels["severity"] != "warning" || r.Labels["component"] != "edge" ||
				r.Annotations["summary"] == "" || r.Annotations["description"] == "" {
				t.Errorf("incomplete rule %+v", r)
			}
			anchor, ok := strings.CutPrefix(r.Annotations["runbook_url"], runbookURL)
			if !ok || !anchors[anchor] {
				t.Errorf("runbook_url %q is not a heading of kubernetes.md", r.Annotations["runbook_url"])
			}
			for _, name := range metricRE.FindAllString(r.Expr, -1) {
				if name != "aerolvm_edge_cert_not_after_unix" || !registered[name] {
					t.Errorf("queries %s; want aerolvm_edge_cert_not_after_unix, registered in the Go tree", name)
				}
			}
			// 0 is "no certificate read yet", not an expiry in 1970.
			if !strings.Contains(r.Expr, "aerolvm_edge_cert_not_after_unix > 0") {
				t.Errorf("the expression lost its not-read-yet guard: %s", r.Expr)
			}
			// SandboxdClusterCertExpiring's "> time()" clause stops it at
			// expiry; an expired edge certificate must still page.
			if strings.Contains(r.Expr, "> time()") {
				t.Errorf("the expression stops firing once the certificate expires: %s", r.Expr)
			}
		}
	}
	if found != 1 {
		t.Fatalf("SandboxdEdgeCertExpiring found %d times in group sandboxd.edge, want 1", found)
	}
}

// TestEdgeCertAlertFires runs promtool's unit tests for the alert
// (testdata/sandboxd-edge-cert.test.yaml) on the setup file and again on
// the chart's copy. It needs promtool on PATH (or PROMTOOL), and skips
// without it unless AEROLVM_CHART_TOOLS=require.
func TestEdgeCertAlertFires(t *testing.T) {
	root := repoRoot(t)
	promtool := chartTool(t, "PROMTOOL", "promtool")
	tests := filepath.Join(root, "setup", "prometheus", "testdata", "sandboxd-edge-cert.test.yaml")
	t.Run("setup", func(t *testing.T) {
		if _, err := runTool(t, root, promtool, "test", "rules", tests); err != nil {
			t.Fatal(err)
		}
	})
	t.Run("chart", func(t *testing.T) {
		raw, err := os.ReadFile(tests)
		if err != nil {
			t.Fatal(err)
		}
		const setupRules = "  - ../sandboxd-alerts.yml\n"
		if n := strings.Count(string(raw), setupRules); n != 1 {
			t.Fatalf("%s names ../sandboxd-alerts.yml %d times in rule_files, want 1", tests, n)
		}
		chartTests := filepath.Join(t.TempDir(), "chart-edge-cert.test.yaml")
		swapped := strings.Replace(string(raw), setupRules, "  - "+chartRulesPath(root)+"\n", 1)
		if err := os.WriteFile(chartTests, []byte(swapped), 0o600); err != nil {
			t.Fatal(err)
		}
		if _, err := runTool(t, root, promtool, "test", "rules", chartTests); err != nil {
			t.Fatal(err)
		}
	})
}
