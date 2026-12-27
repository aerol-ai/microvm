package prometheus_test

import (
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
)

// TestWasmAuditCapabilityAlertRule lints SandboxdWasmAuditCapabilityExpiring
// (#2059): it sits with the other audit alerts, warns after an hour, the
// metric it reads is one sandboxd registers, and its runbook_url lands on
// a heading of setup/runbooks/secrets-and-audit.md. promtool proves the
// expression in TestWasmAuditCapabilityAlertFires.
func TestWasmAuditCapabilityAlertRule(t *testing.T) {
	root := repoRoot(t)
	const name = "SandboxdWasmAuditCapabilityExpiring"
	rule, ok := alertsByName(t, filepath.Join(root, "setup", "prometheus", "sandboxd-alerts.yml"))[name]
	if !ok {
		t.Fatalf("setup/prometheus/sandboxd-alerts.yml has no %s", name)
	}
	if rule.Labels["severity"] != "warning" || rule.Labels["component"] != "secrets-audit" || rule.For != "1h" {
		t.Fatalf("%s: labels %v for %q, want a secrets-audit warning after 1h", name, rule.Labels, rule.For)
	}
	if rule.Annotations["summary"] == "" || rule.Annotations["description"] == "" {
		t.Fatalf("%s: incomplete annotations %v", name, rule.Annotations)
	}
	registered := goMetricLiterals(t, root)
	for _, metric := range regexp.MustCompile(`aerolvm_[a-z0-9_]+`).FindAllString(rule.Expr+" "+rule.Annotations["description"], -1) {
		if !registered[metric] {
			t.Errorf("%s names %s, which no Go file registers", name, metric)
		}
	}
	runbook, err := os.ReadFile(filepath.Join(root, "setup", "runbooks", "secrets-and-audit.md"))
	if err != nil {
		t.Fatal(err)
	}
	anchors := map[string]bool{}
	for _, line := range strings.Split(string(runbook), "\n") {
		if heading, ok := strings.CutPrefix(line, "## "); ok {
			anchors[githubAnchor(heading)] = true
		}
	}
	const prefix = "https://github.com/aerol-ai/microvm/blob/main/setup/runbooks/secrets-and-audit.md#"
	anchor, ok := strings.CutPrefix(rule.Annotations["runbook_url"], prefix)
	if !ok || !anchors[anchor] {
		t.Fatalf("%s: runbook_url %q is not a heading of secrets-and-audit.md", name, rule.Annotations["runbook_url"])
	}
}

// TestWasmAuditCapabilityAlertFires runs promtool's unit tests for the
// alert (testdata/sandboxd-wasm-audit-capability.test.yaml): a week of
// failed refreshes fires after an hour, a short one does not. It needs
// promtool on PATH (or PROMTOOL), and skips without it unless
// AEROLVM_CHART_TOOLS=require.
func TestWasmAuditCapabilityAlertFires(t *testing.T) {
	root := repoRoot(t)
	promtool := chartTool(t, "PROMTOOL", "promtool")
	tests := filepath.Join(root, "setup", "prometheus", "testdata", "sandboxd-wasm-audit-capability.test.yaml")
	if out, err := runTool(t, root, promtool, "test", "rules", tests); err != nil {
		t.Fatalf("%v\n%s", err, out)
	}
}
