package prometheus_test

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"gopkg.in/yaml.v3"
)

// TestCellLinkAlertRule lints the cell-link group (plans/managed-sandbox-
// plane.md Phase 7 item 8): SandboxdCellLinkDown alone, complete, on a
// metric the Go tree registers, per node (no aggregation, so a partial
// cut names its node). Its runbook_url lands on a heading of
// setup/runbooks/kubernetes.md, and that section sends the reader to the
// AerolVMCellUnreachable steps, so the link-down steps live in one place.
// The chart has its own per-data-plane and per-gateway rules and does not
// carry this one.
func TestCellLinkAlertRule(t *testing.T) {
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
	sections := map[string]string{}
	for _, part := range strings.Split(string(runbook), "\n## ")[1:] {
		heading, body, _ := strings.Cut(part, "\n")
		sections[githubAnchor(heading)] = body
	}
	registered := goMetricLiterals(t, root)

	var found int
	for _, g := range rules.Groups {
		for _, r := range g.Rules {
			if r.Alert != "SandboxdCellLinkDown" {
				if g.Name == "sandboxd.cell-link" {
					t.Errorf("unexpected rule %q in sandboxd.cell-link", r.Alert)
				}
				continue
			}
			found++
			if g.Name != "sandboxd.cell-link" || r.For != "5m" || r.Labels["severity"] != "critical" || r.Labels["component"] != "byoc" ||
				r.Annotations["summary"] == "" || r.Annotations["description"] == "" {
				t.Errorf("incomplete rule in group %s: %+v", g.Name, r)
			}
			if got := strings.TrimSpace(r.Expr); got != "aerolvm_cluster_cell_link_up == 0" {
				t.Errorf("expr %q, want the per-node aerolvm_cluster_cell_link_up == 0", got)
			}
			if !registered["aerolvm_cluster_cell_link_up"] {
				t.Error("aerolvm_cluster_cell_link_up is not registered in the Go tree")
			}
			anchor, ok := strings.CutPrefix(r.Annotations["runbook_url"], k8sRunbookURL)
			body, has := sections[anchor]
			if !ok || !has {
				t.Fatalf("runbook_url %q is not a heading of kubernetes.md", r.Annotations["runbook_url"])
			}
			if !strings.Contains(body, "(#aerolvmcellunreachable)") {
				t.Errorf("the #%s section does not send the reader to the AerolVMCellUnreachable steps", anchor)
			}
		}
	}
	if found != 1 {
		t.Errorf("%d SandboxdCellLinkDown rules, want 1", found)
	}
	for _, g := range loadChartRules(t, root).Groups {
		for _, r := range g.Rules {
			if r.Alert == "SandboxdCellLinkDown" {
				t.Errorf("the chart carries SandboxdCellLinkDown; its own AerolVMCellUnreachable and AerolVMGatewayCellLinkDown cover it")
			}
		}
	}
}

// TestCellLinkAlertFires runs promtool's unit tests for the alert
// (testdata/sandboxd-cell-link.test.yaml): a node whose link stays down for
// 5 minutes fires, one alert per node; a node with the link up, or one
// whose link comes back every other minute, does not. It needs promtool on
// PATH (or PROMTOOL), and skips without it unless AEROLVM_CHART_TOOLS=require.
func TestCellLinkAlertFires(t *testing.T) {
	root := repoRoot(t)
	promtool := chartTool(t, "PROMTOOL", "promtool")
	tests := filepath.Join(root, "setup", "prometheus", "testdata", "sandboxd-cell-link.test.yaml")
	if _, err := runTool(t, root, promtool, "test", "rules", tests); err != nil {
		t.Fatal(err)
	}
}
