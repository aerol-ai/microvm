package prometheus_test

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"gopkg.in/yaml.v3"
)

// TestCutoffFilterAlertRule lints SandboxdCutoffTombstoneFilterFilling
// (#2111): it is the sandboxd.cutoff group's one rule, complete, reads only
// the gauge internal/cluster registers, takes one value per cell (every
// server reports the same), fires at 10,000 ppm (the 1 % the gauge's own
// test pins as the alert's fill, TestCutoffFilterFillGauge), and its
// runbook_url lands on a heading of setup/runbooks/kubernetes.md. The
// chart does not carry it.
func TestCutoffFilterAlertRule(t *testing.T) {
	root := repoRoot(t)
	var rules ruleFile
	raw, err := os.ReadFile(filepath.Join(root, "setup", "prometheus", "sandboxd-alerts.yml"))
	if err != nil {
		t.Fatal(err)
	}
	if err := yaml.Unmarshal(raw, &rules); err != nil {
		t.Fatalf("sandboxd-alerts.yml does not parse: %v", err)
	}
	var found int
	for _, g := range rules.Groups {
		if g.Name != "sandboxd.cutoff" {
			continue
		}
		for _, r := range g.Rules {
			if r.Alert != "SandboxdCutoffTombstoneFilterFilling" {
				t.Errorf("unexpected rule %q in sandboxd.cutoff", r.Alert)
				continue
			}
			found++
			if r.For != "5m" || r.Labels["severity"] != "warning" || r.Labels["component"] != "cluster" ||
				r.Annotations["summary"] == "" || r.Annotations["description"] == "" {
				t.Errorf("incomplete rule %+v", r)
			}
			const want = "max by (aerolvm_cluster) (aerolvm_cutoff_filter_false_positive_ppm) >= 10000"
			if got := strings.Join(strings.Fields(r.Expr), " "); got != want {
				t.Errorf("expr %q, want %q", got, want)
			}
			// The expression is pinned above, so its one metric is the
			// gauge; aerolvm_cluster in it is the external label, not a
			// metric, so a scan of every aerolvm_ name would flag it.
			const gauge = "aerolvm_cutoff_filter_false_positive_ppm"
			if !goMetricLiterals(t, root)[gauge] {
				t.Errorf("queries %s, which no Go code registers", gauge)
			}
			runbook, err := os.ReadFile(filepath.Join(root, "setup", "runbooks", "kubernetes.md"))
			if err != nil {
				t.Fatal(err)
			}
			headings := map[string]bool{}
			for _, line := range strings.Split(string(runbook), "\n") {
				if h, ok := strings.CutPrefix(line, "## "); ok {
					headings[githubAnchor(h)] = true
				}
			}
			const runbookURL = "https://github.com/aerol-ai/microvm/blob/main/setup/runbooks/kubernetes.md#"
			if anchor, ok := strings.CutPrefix(r.Annotations["runbook_url"], runbookURL); !ok || !headings[anchor] {
				t.Errorf("runbook_url %q is not a heading of kubernetes.md", r.Annotations["runbook_url"])
			}
		}
	}
	if found != 1 {
		t.Errorf("%d SandboxdCutoffTombstoneFilterFilling rules, want 1", found)
	}
	if _, ok := alertsByName(t, chartRulesPath(root))["SandboxdCutoffTombstoneFilterFilling"]; ok {
		t.Error("the chart carries SandboxdCutoffTombstoneFilterFilling; add it to chartSetupAlerts instead")
	}
}

// TestCutoffFilterAlertFires runs promtool's unit tests for the alert
// (testdata/sandboxd-cutoff-filter.test.yaml): 10,000 ppm held for 5
// minutes fires once per cell; 9,999 ppm never does. It needs promtool on
// PATH (or PROMTOOL), and skips without it unless AEROLVM_CHART_TOOLS=require.
func TestCutoffFilterAlertFires(t *testing.T) {
	root := repoRoot(t)
	promtool := chartTool(t, "PROMTOOL", "promtool")
	tests := filepath.Join(root, "setup", "prometheus", "testdata", "sandboxd-cutoff-filter.test.yaml")
	if _, err := runTool(t, root, promtool, "test", "rules", tests); err != nil {
		t.Fatal(err)
	}
}
