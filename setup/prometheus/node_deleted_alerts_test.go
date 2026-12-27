package prometheus_test

import (
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
)

// TestClusterNodeDeletedAlertRule lints the two alerts of a deleted node
// that still runs (#2010). SandboxdClusterNodeDeleted pages: the node
// stopped its sandboxes, and whoever deleted it may not know it still ran.
// SandboxdClusterNodeDeletedKeptRunning is the note beside it: the node
// left sandboxes running because a stop would lose their files. Each
// exists once, is complete, reads only gauges internal/ registers, and its
// runbook_url lands on a heading of setup/runbooks/cluster-node-deleted.md.
// TestChartCarriesSetupAlertsAsIs keeps the chart's copies equal to them.
func TestClusterNodeDeletedAlertRule(t *testing.T) {
	root := repoRoot(t)
	rules := alertsByName(t, filepath.Join(root, "setup", "prometheus", "sandboxd-alerts.yml"))
	registered := goMetricLiterals(t, root)
	runbook, err := os.ReadFile(filepath.Join(root, "setup", "runbooks", "cluster-node-deleted.md"))
	if err != nil {
		t.Fatal(err)
	}
	anchors := map[string]bool{}
	for _, line := range strings.Split(string(runbook), "\n") {
		if heading, ok := strings.CutPrefix(line, "## "); ok {
			anchors[githubAnchor(heading)] = true
		}
	}
	const runbookURL = "https://github.com/aerol-ai/microvm/blob/main/setup/runbooks/cluster-node-deleted.md#"
	cases := []struct {
		name     string
		expr     string
		severity string
	}{
		{"SandboxdClusterNodeDeleted", "aerolvm_cluster_self_deleted == 1", "critical"},
		{"SandboxdClusterNodeDeletedKeptRunning", "aerolvm_cluster_self_deleted_kept_running > 0", "warning"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			r, ok := rules[tc.name]
			if !ok {
				t.Fatalf("alert %s missing", tc.name)
			}
			if r.For != "1m" || r.Labels["severity"] != tc.severity || r.Labels["component"] != "cluster" ||
				r.Annotations["summary"] == "" || r.Annotations["description"] == "" {
				t.Fatalf("incomplete rule %+v", r)
			}
			if strings.Join(strings.Fields(r.Expr), " ") != tc.expr {
				t.Fatalf("expr %q, want %q", r.Expr, tc.expr)
			}
			for _, m := range regexp.MustCompile(`aerolvm_[a-z0-9_]+`).FindAllString(r.Expr+" "+r.Annotations["description"], -1) {
				if !registered[m] {
					t.Fatalf("names %s, which no Go code registers", m)
				}
			}
			if anchor, ok := strings.CutPrefix(r.Annotations["runbook_url"], runbookURL); !ok || !anchors[anchor] {
				t.Fatalf("runbook_url %q does not land on a cluster-node-deleted.md heading", r.Annotations["runbook_url"])
			}
			if !chartSetupAlerts[tc.name] {
				t.Fatalf("the chart carries %s as a copy: keep it in chartSetupAlerts", tc.name)
			}
		})
	}
}

// TestClusterNodeDeletedAlertFires runs promtool's unit tests for both
// alerts (testdata/sandboxd-cluster-node-deleted.test.yaml) on the setup
// file and on the chart's copy: a node whose latch is set pages after 1
// minute, with its own labels, until its sandboxd restarts under a new
// identity; a node never deleted does not; a deleted node that left
// sandboxes running also raises the note. Like the other promtool tests it
// needs promtool, and go-tests CI requires it.
func TestClusterNodeDeletedAlertFires(t *testing.T) {
	promtoolOnSetupAndChart(t, "sandboxd-cluster-node-deleted.test.yaml")
}
