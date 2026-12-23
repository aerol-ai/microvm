package prometheus_test

import (
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"testing"

	"gopkg.in/yaml.v3"
)

// TestClusterBrakeAlertRules lints the mass-death brake alert group
// (plans/managed-sandbox-plane.md Phase 3): the alerts exist with their
// severities, every rule is complete, every metric it queries is
// registered in the Go tree, labels are the positional key an expvar map
// exports, every rule groups by the cell (aerolvm_cluster) so one
// Prometheus keeps many cells apart, a gauge only the leader sets is read
// with max, and every runbook_url lands on a heading of
// setup/runbooks/cluster-brake.md. TestChartCarriesSetupAlertsAsIs keeps
// the chart's copies equal to these.
// leaderGauges are the brake gauges only the Raft leader sets; every other
// server reports 0.
var leaderGauges = []string{
	"aerolvm_cluster_brake_held",
	"aerolvm_cluster_brake_held_nodes",
	"aerolvm_cluster_brake_oldest_unheard_seconds",
	"aerolvm_cluster_liveness_veto_oldest_seconds",
	"aerolvm_cluster_dead_owner_grace_raised",
	"aerolvm_cluster_link_servers_missing",
}

func TestClusterBrakeAlertRules(t *testing.T) {
	root := repoRoot(t)
	raw, err := os.ReadFile(filepath.Join(root, "setup", "prometheus", "sandboxd-alerts.yml"))
	if err != nil {
		t.Fatal(err)
	}
	var rules ruleFile
	if err := yaml.Unmarshal(raw, &rules); err != nil {
		t.Fatalf("sandboxd-alerts.yml does not parse: %v", err)
	}
	runbook, err := os.ReadFile(filepath.Join(root, "setup", "runbooks", "cluster-brake.md"))
	if err != nil {
		t.Fatal(err)
	}
	anchors := map[string]bool{}
	for _, line := range strings.Split(string(runbook), "\n") {
		if strings.HasPrefix(line, "## ") {
			anchors[strings.ToLower(strings.ReplaceAll(strings.TrimPrefix(line, "## "), " ", "-"))] = true
		}
	}
	want := map[string]string{
		"SandboxdClusterBrakeHeld":              "critical",
		"SandboxdClusterNodeUnheardTooLong":     "critical",
		"SandboxdClusterGatewayVeto":            "warning",
		"SandboxdClusterLivenessViewsDisagree":  "warning",
		"SandboxdClusterLivenessReportsRefused": "warning",
		"SandboxdClusterGraceBelowWorkerLease":  "warning",
		"SandboxdClusterLinkServersMissing":     "warning",
	}
	registered := goMetricLiterals(t, root)
	metricRE := regexp.MustCompile(`aerolvm_[a-z0-9_]+`)
	labelRE := regexp.MustCompile(`\{([a-z_0-9]+)=`)
	const runbookURL = "https://github.com/aerol-ai/microvm/blob/main/setup/runbooks/cluster-brake.md#"
	seen := map[string]bool{}
	for _, g := range rules.Groups {
		if g.Name != "sandboxd.cluster-brake" {
			continue
		}
		for _, r := range g.Rules {
			seen[r.Alert] = true
			if sev, ok := want[r.Alert]; !ok || r.Labels["severity"] != sev {
				t.Errorf("%s: unexpected, or severity %q", r.Alert, r.Labels["severity"])
			}
			if r.Expr == "" || r.For == "" || r.Labels["component"] != "cluster-brake" || r.Annotations["summary"] == "" || r.Annotations["description"] == "" {
				t.Errorf("%s: incomplete rule %+v", r.Alert, r)
			}
			anchor, ok := strings.CutPrefix(r.Annotations["runbook_url"], runbookURL)
			if !ok || !anchors[anchor] {
				t.Errorf("%s: runbook_url %q is not a heading of cluster-brake.md", r.Alert, r.Annotations["runbook_url"])
			}
			for _, name := range metricRE.FindAllString(r.Expr, -1) {
				if slices.Contains(chartTargetLabels, name) {
					continue
				}
				if !registered[name] {
					t.Errorf("%s queries %s, which no Go file registers", r.Alert, name)
				}
			}
			for _, m := range labelRE.FindAllStringSubmatch(r.Expr, -1) {
				if m[1] != "key" {
					t.Errorf("%s uses label %s; expvar maps export only key", r.Alert, m[1])
				}
			}
			if !strings.Contains(r.Expr, " by (aerolvm_cluster) (") {
				t.Errorf("%s does not group by aerolvm_cluster: one Prometheus scraping many cells would mix them", r.Alert)
			}
			for _, g := range leaderGauges {
				if strings.Contains(r.Expr, g+")") && !strings.Contains(r.Expr, "max by (aerolvm_cluster) ("+g+")") {
					t.Errorf("%s reads %s without max: every server but the leader reports 0", r.Alert, g)
				}
			}
		}
	}
	for name := range want {
		if !seen[name] {
			t.Errorf("alert %s missing", name)
		}
	}
}
