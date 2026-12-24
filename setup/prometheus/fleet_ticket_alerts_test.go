package prometheus_test

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"gopkg.in/yaml.v3"
)

// TestFleetTicketAlertRules lints the fleet-ticket group: the two skew
// alerts exist and are complete, and fire above 5 s either way (the ticket
// fence holds to 10 s), on sandboxd's clock and on node_exporter's, each
// against the scrape's timestamp; the not-synced alert catches a host
// that stopped syncing before it drifts that far. Each runbook_url lands on
// a heading of setup/runbooks/byoc-fleet-tickets.md that the clock
// paragraph links to.
func TestFleetTicketAlertRules(t *testing.T) {
	root := repoRoot(t)
	raw, err := os.ReadFile(filepath.Join(root, "setup", "prometheus", "sandboxd-alerts.yml"))
	if err != nil {
		t.Fatal(err)
	}
	var rules ruleFile
	if err := yaml.Unmarshal(raw, &rules); err != nil {
		t.Fatalf("sandboxd-alerts.yml does not parse: %v", err)
	}
	runbook, err := os.ReadFile(filepath.Join(root, "setup", "runbooks", "byoc-fleet-tickets.md"))
	if err != nil {
		t.Fatal(err)
	}
	anchors := map[string]bool{}
	for _, line := range strings.Split(string(runbook), "\n") {
		if heading, ok := strings.CutPrefix(line, "## "); ok {
			anchors[githubAnchor(heading)] = true
		}
	}
	const runbookURL = "https://github.com/aerol-ai/microvm/blob/main/setup/runbooks/byoc-fleet-tickets.md#"
	// The clock paragraph under the replay fence is where a reader learns
	// the fence needs good clocks, so it links to every clock alert's
	// section; a link from another section does not count.
	_, replays, _ := strings.Cut(string(runbook), "\n## Replays and the leader\n")
	replays, _, _ = strings.Cut(replays, "\n## ")

	want := map[string]struct {
		severity string
		expr     string
	}{
		// sandboxd's own clock, so an install with no node_exporter has it.
		"SandboxdClockSkew": {"warning", "abs(aerolvm_time_seconds - timestamp(aerolvm_time_seconds)) > 5"},
		// Never node_timex_offset_seconds: Linux holds it within 0.5 s.
		"SandboxdServerClockOffset": {"warning", "abs(node_time_seconds - timestamp(node_time_seconds)) > 5"},
		// A host that stopped syncing, before it drifts 5 s.
		"SandboxdServerClockNotSynced": {"warning", "min_over_time(node_timex_sync_status[5m]) == 0 and node_timex_maxerror_seconds >= 16"},
	}
	seen := map[string]bool{}
	for _, g := range rules.Groups {
		for _, r := range g.Rules {
			w, ok := want[r.Alert]
			if !ok {
				continue
			}
			seen[r.Alert] = true
			if g.Name != "sandboxd.fleet-tickets" || r.For == "" || r.Labels["severity"] != w.severity || r.Labels["component"] != "fleet-tickets" ||
				r.Annotations["summary"] == "" || r.Annotations["description"] == "" {
				t.Errorf("%s: incomplete rule in group %s: %+v", r.Alert, g.Name, r)
			}
			if strings.TrimSpace(r.Expr) != w.expr {
				t.Errorf("%s: expr %q, want %q", r.Alert, r.Expr, w.expr)
			}
			anchor, ok := strings.CutPrefix(r.Annotations["runbook_url"], runbookURL)
			if !ok || !anchors[anchor] {
				t.Errorf("%s: runbook_url %q is not a heading of byoc-fleet-tickets.md", r.Alert, r.Annotations["runbook_url"])
			}
			if !strings.Contains(replays, "(#"+anchor+")") {
				t.Errorf("%s: the replay fence's clock paragraph does not link to its section #%s", r.Alert, anchor)
			}
		}
	}
	for name := range want {
		if !seen[name] {
			t.Errorf("no %s rule", name)
		}
	}
}

// TestFleetTicketClockAlertsFire runs promtool's unit tests for the clock
// alerts: a clock 7 s ahead or behind the scrape fires each skew alert and
// 4 s does not, and a host that stopped syncing fires the not-synced alert
// before it drifts. Both files run on the setup rules. The Helm chart
// carries SandboxdClockSkew only, so its copy runs again under
// testdata/sandboxd-clock-skew.test.yaml, in a group with no 30s interval
// of its own. It needs promtool on PATH (or PROMTOOL), and skips without
// it unless AEROLVM_CHART_TOOLS=require.
func TestFleetTicketClockAlertsFire(t *testing.T) {
	root := repoRoot(t)
	promtool := chartTool(t, "PROMTOOL", "promtool")
	dir := filepath.Join(root, "setup", "prometheus", "testdata")
	skew := filepath.Join(dir, "sandboxd-clock-skew.test.yaml")
	node := filepath.Join(dir, "sandboxd-fleet-ticket-clock.test.yaml")
	t.Run("setup", func(t *testing.T) {
		if _, err := runTool(t, root, promtool, "test", "rules", skew, node); err != nil {
			t.Fatal(err)
		}
	})
	t.Run("chart", func(t *testing.T) {
		raw, err := os.ReadFile(skew)
		if err != nil {
			t.Fatal(err)
		}
		const setupRules = "  - ../sandboxd-alerts.yml\n"
		if n := strings.Count(string(raw), setupRules); n != 1 {
			t.Fatalf("%s names ../sandboxd-alerts.yml %d times in rule_files, want 1", skew, n)
		}
		chartTests := filepath.Join(t.TempDir(), "chart-clock-skew.test.yaml")
		swapped := strings.Replace(string(raw), setupRules, "  - "+chartRulesPath(root)+"\n", 1)
		if err := os.WriteFile(chartTests, []byte(swapped), 0o600); err != nil {
			t.Fatal(err)
		}
		if _, err := runTool(t, root, promtool, "test", "rules", chartTests); err != nil {
			t.Fatal(err)
		}
	})
}

// TestChartLeavesOutNodeClockAlerts pins what the chart carries of the
// fleet-ticket group. Its two node_exporter alerts have no selector, so on
// a shared cluster they would fire for every node. kube-prometheus-stack's
// NodeClockNotSynchronising is the same check as the not-synced alert; its
// NodeClockSkewDetected sees only a clock still being slewed, under half a
// second. SandboxdClockSkew reads sandboxd's own clock, so only nodes
// that run sandboxd can fire it, and it is the chart's skew check.
func TestChartLeavesOutNodeClockAlerts(t *testing.T) {
	chart := alertsByName(t, chartRulesPath(repoRoot(t)))
	for name, want := range map[string]bool{
		"SandboxdClockSkew":            true,
		"SandboxdServerClockOffset":    false,
		"SandboxdServerClockNotSynced": false,
	} {
		if _, got := chart[name]; got != want {
			t.Errorf("the chart carries %s: %v, want %v", name, got, want)
		}
	}
	for name, r := range chart {
		if strings.Contains(r.Expr, "node_time") {
			t.Errorf("%s reads node_exporter's clock (%s); leave it to kube-prometheus-stack's node alerts", name, r.Expr)
		}
	}
}
