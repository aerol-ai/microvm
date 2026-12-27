package prometheus_test

import (
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
)

// wasmAuditCapabilityAlerts are the #2059 alerts on WASM egress audit
// capabilities, with the label, wait and promtool tests each must have.
var wasmAuditCapabilityAlerts = []struct {
	name, severity, wait, promtoolTests string
}{
	{"SandboxdWasmAuditCapabilityExpiring", "warning", "1h", "sandboxd-wasm-audit-capability.test.yaml"},
	// A forged capability, or a hard cut's old workers: no wait.
	{"SandboxdAuditIngestUnknownKey", "critical", "0m", "sandboxd-audit-ingest-unknown-key.test.yaml"},
}

// TestWasmAuditCapabilityAlertRule lints the #2059 alerts: each sits with
// the other audit alerts, has its severity and wait, the metrics it reads
// are ones sandboxd registers, and its runbook_url lands on a heading of
// setup/runbooks/secrets-and-audit.md. promtool proves the expressions in
// TestWasmAuditCapabilityAlertFires.
func TestWasmAuditCapabilityAlertRule(t *testing.T) {
	root := repoRoot(t)
	rules := alertsByName(t, filepath.Join(root, "setup", "prometheus", "sandboxd-alerts.yml"))
	registered := goMetricLiterals(t, root)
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
	for _, want := range wasmAuditCapabilityAlerts {
		t.Run(want.name, func(t *testing.T) {
			rule, ok := rules[want.name]
			if !ok {
				t.Fatalf("setup/prometheus/sandboxd-alerts.yml has no %s", want.name)
			}
			if rule.Labels["severity"] != want.severity || rule.Labels["component"] != "secrets-audit" || rule.For != want.wait {
				t.Fatalf("labels %v for %q, want a secrets-audit %s after %s", rule.Labels, rule.For, want.severity, want.wait)
			}
			if rule.Annotations["summary"] == "" || rule.Annotations["description"] == "" {
				t.Fatalf("incomplete annotations %v", rule.Annotations)
			}
			for _, metric := range regexp.MustCompile(`aerolvm_[a-z0-9_]+`).FindAllString(rule.Expr+" "+rule.Annotations["description"], -1) {
				if !registered[metric] {
					t.Errorf("names %s, which no Go file registers", metric)
				}
			}
			anchor, ok := strings.CutPrefix(rule.Annotations["runbook_url"], prefix)
			if !ok || !anchors[anchor] {
				t.Fatalf("runbook_url %q is not a heading of secrets-and-audit.md", rule.Annotations["runbook_url"])
			}
		})
	}
}

// TestWasmAuditCapabilityAlertFires runs promtool's unit tests for the
// #2059 alerts (testdata/sandboxd-wasm-audit-capability.test.yaml and
// testdata/sandboxd-audit-ingest-unknown-key.test.yaml). It needs promtool
// on PATH (or PROMTOOL), and skips without it unless
// AEROLVM_CHART_TOOLS=require.
func TestWasmAuditCapabilityAlertFires(t *testing.T) {
	root := repoRoot(t)
	promtool := chartTool(t, "PROMTOOL", "promtool")
	for _, want := range wasmAuditCapabilityAlerts {
		tests := filepath.Join(root, "setup", "prometheus", "testdata", want.promtoolTests)
		if out, err := runTool(t, root, promtool, "test", "rules", tests); err != nil {
			t.Fatalf("%s: %v\n%s", want.name, err, out)
		}
	}
}
