package prometheus_test

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"gopkg.in/yaml.v3"
)

// TestFleetTicketAlertRules lints the fleet-ticket group: the server clock
// alert exists and is complete, fires above 5 s either way (the ticket
// fence holds to 10 s) and reads node_exporter's offset; the not-synced
// alert catches the host whose offset went stale. Each runbook_url lands on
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

	want := map[string]struct {
		severity string
		expr     string
	}{
		"SandboxdServerClockOffset": {"warning", "abs(node_timex_offset_seconds) > 5"},
		// The offset goes stale once a host stops syncing; this one sees that.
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
			if !strings.Contains(string(runbook), "(#"+anchor+")") {
				t.Errorf("%s: the runbook never links to its own section #%s", r.Alert, anchor)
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
// alerts (testdata/sandboxd-fleet-ticket-clock.test.yaml). The case that
// matters: a host that stopped syncing reads a stale offset of 0, so the
// offset alert stays quiet while the not-synced alert fires. It needs
// promtool on PATH (or PROMTOOL), and skips without it unless
// AEROLVM_CHART_TOOLS=require.
func TestFleetTicketClockAlertsFire(t *testing.T) {
	root := repoRoot(t)
	promtool := chartTool(t, "PROMTOOL", "promtool")
	tests := filepath.Join(root, "setup", "prometheus", "testdata", "sandboxd-fleet-ticket-clock.test.yaml")
	if _, err := runTool(t, root, promtool, "test", "rules", tests); err != nil {
		t.Fatal(err)
	}
}
