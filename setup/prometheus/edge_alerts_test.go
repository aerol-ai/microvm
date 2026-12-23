package prometheus_test

import (
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"testing"

	"gopkg.in/yaml.v3"
)

// edgeSetupAlerts are the sandboxd.edge group's alerts and the one metric
// each reads (plans/managed-sandbox-plane.md ER15, Phase 7 item 8; review
// of #1940, P2-1 and P3-4; the edge lab's Caddy wedge).
var edgeSetupAlerts = map[string]string{
	"SandboxdEdgeCertExpiring":      "aerolvm_edge_cert_not_after_unix",
	"SandboxdEdgeCertReloadFailing": "aerolvm_edge_cert_reload_failures_total",
	"SandboxdEdgeCertWrongNames":    "aerolvm_edge_cert_names_missing",
	"SandboxdEdgeTLSDown":           "aerolvm_edge_tls_ok",
	"SandboxdEdgeCertReadFailing":   "aerolvm_edge_cert_read_failures_total",
}

// edgeSetupSeverity is critical for an edge that serves no TLS at all
// (every client fails now) and warning for the rest.
func edgeSetupSeverity(alert string) string {
	if alert == "SandboxdEdgeTLSDown" {
		return "critical"
	}
	return "warning"
}

// TestEdgeCertAlertRule lints the edge certificate alerts: they are the
// only rules of their group, each is complete, reads only its metric
// (which the Go tree registers) and has its runbook_url on a heading of
// setup/runbooks/kubernetes.md. The expiry alert ignores a sandboxd that
// has read no certificate yet and keeps firing once the certificate has
// expired. promtool proves the expressions in TestEdgeCertAlertFires.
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

	var found []string
	for _, g := range rules.Groups {
		if g.Name != "sandboxd.edge" {
			continue
		}
		for _, r := range g.Rules {
			metric, ok := edgeSetupAlerts[r.Alert]
			if !ok {
				t.Errorf("unexpected alert %q in the edge group", r.Alert)
				continue
			}
			found = append(found, r.Alert)
			if r.For == "" || r.Labels["severity"] != edgeSetupSeverity(r.Alert) || r.Labels["component"] != "edge" ||
				r.Annotations["summary"] == "" || r.Annotations["description"] == "" {
				t.Errorf("incomplete rule %+v", r)
			}
			anchor, ok := strings.CutPrefix(r.Annotations["runbook_url"], runbookURL)
			if !ok || anchor != strings.ToLower(r.Alert) || !anchors[anchor] {
				t.Errorf("%s: runbook_url %q is not its own heading of kubernetes.md", r.Alert, r.Annotations["runbook_url"])
			}
			for _, name := range metricRE.FindAllString(r.Expr, -1) {
				if name != metric || !registered[name] {
					t.Errorf("%s queries %s; want %s, registered in the Go tree", r.Alert, name, metric)
				}
			}
			if r.Alert == "SandboxdEdgeTLSDown" && r.For != "10m" {
				// One failed handshake is not an outage; 10 in a row is.
				t.Errorf("SandboxdEdgeTLSDown waits %q, want 10m of failed handshakes", r.For)
			}
			if r.Alert != "SandboxdEdgeCertExpiring" {
				continue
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
	sort.Strings(found)
	if got := strings.Join(found, ","); got != "SandboxdEdgeCertExpiring,SandboxdEdgeCertReadFailing,SandboxdEdgeCertReloadFailing,SandboxdEdgeCertWrongNames,SandboxdEdgeTLSDown" {
		t.Fatalf("group sandboxd.edge has %s", got)
	}
}

// TestEdgeCertAlertFires runs promtool's unit tests for the alerts
// (testdata/sandboxd-edge-cert.test.yaml). The chart's per-cluster
// versions are in testdata/k8s-chart-rules.test.yaml. It needs promtool
// on PATH (or PROMTOOL), and skips without it unless
// AEROLVM_CHART_TOOLS=require.
func TestEdgeCertAlertFires(t *testing.T) {
	root := repoRoot(t)
	promtool := chartTool(t, "PROMTOOL", "promtool")
	tests := filepath.Join(root, "setup", "prometheus", "testdata", "sandboxd-edge-cert.test.yaml")
	if _, err := runTool(t, root, promtool, "test", "rules", tests); err != nil {
		t.Fatal(err)
	}
}
