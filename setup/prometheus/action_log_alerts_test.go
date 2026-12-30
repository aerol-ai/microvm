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

// actionLogCellTotals are the outbox's replicated counts: every server
// sets them from its copy, and a server that restarts reports 0 until it
// applies a write. increase() would read that as a rise, so a rule reads
// them only against their own max over a day, and against the last value
// above 0 each node reported (a restore can take the count down).
var actionLogCellTotals = []string{"aerolvm_action_log_gap_total", "aerolvm_action_log_fork_total"}

// actionLogGatewayCounters are a node's own counters: the gateway's, and
// each node's counts of the cell's commands (R2b): those no event shows,
// those nothing could check, those it could not record, and its index's
// restarts. A node can count its first one before its first scrape, so
// each rule that reads them keeps one first-sample clause for each.
var actionLogGatewayCounters = []string{
	"aerolvm_action_log_export_forks_total", "aerolvm_action_log_export_chain_breaks_total",
	"aerolvm_action_log_export_gap_events_total", "aerolvm_action_log_export_rewinds_total",
	"aerolvm_action_log_export_cursor_missing_total",
	"aerolvm_action_log_commands_unlogged_total", "aerolvm_action_log_commands_unverified_total",
	"aerolvm_action_log_command_record_failures_total", "aerolvm_action_log_command_records_dropped_total",
	"aerolvm_action_log_index_jump_restarts_total", "aerolvm_action_log_command_gate_held_total",
}

// actionLogKindSelector is the one label selector the group may use: the
// cursor-missing counter's readback (key2), "no" for an export that cannot
// be read back, as its backend answers (#2652 review P3-4, #2687 review
// P3-1).
const actionLogKindSelector = `aerolvm_action_log_export_cursor_missing_total{key2="no"}`

// TestActionLogAlertRules lints the action-log group (BYOC Phase 4g, gap
// rows R3 and R2b): the thirteen alerts exist with their severities, every rule is
// complete, every metric it reads is registered in the Go tree, it groups
// by the cell (aerolvm_cluster) so one Prometheus keeps many cells apart,
// it reads the cell's replicated totals against their max over a day and
// their last value above 0, never through increase() or rate(), its
// gateway counters keep the first-sample clause, and every runbook_url
// lands on a heading of setup/runbooks/action-log.md.
// TestChartCarriesSetupAlertsAsIs keeps the chart's copies equal to these.
func TestActionLogAlertRules(t *testing.T) {
	root := repoRoot(t)
	raw, err := os.ReadFile(filepath.Join(root, "setup", "prometheus", "sandboxd-alerts.yml"))
	if err != nil {
		t.Fatal(err)
	}
	var rules ruleFile
	if err := yaml.Unmarshal(raw, &rules); err != nil {
		t.Fatalf("sandboxd-alerts.yml does not parse: %v", err)
	}
	runbook, err := os.ReadFile(filepath.Join(root, "setup", "runbooks", "action-log.md"))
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
	byRE := regexp.MustCompile(`by \(([^)]*)\)`)
	const runbookURL = "https://github.com/aerol-ai/microvm/blob/main/setup/runbooks/action-log.md#"

	want := map[string]string{
		"SandboxdActionLogOutboxFilling": "warning",
		"SandboxdActionLogGap":           "critical",
		"SandboxdActionLogFork":          "critical",
		"SandboxdActionLogChainBreak":    "critical",
		"SandboxdActionLogExportRewound": "critical",
		"SandboxdActionLogExportStalled": "warning",
		// #2652 review P3-4: a gateway on an export that cannot be read
		// back lost its cursor.
		"SandboxdActionLogExportCursorLost": "warning",
		// R2b: a command the cell ran on a node that no event shows, and
		// the ways the check fails open (#2671's review): a command
		// nothing could check, one unchecked for 2 hours, one not
		// recorded, and a gateway's index that started again.
		"SandboxdActionLogCommandUnlogged":    "critical",
		"SandboxdActionLogCommandUnverified":  "warning",
		"SandboxdActionLogCommandCheckStuck":  "warning",
		"SandboxdActionLogCommandNotRecorded": "warning",
		"SandboxdActionLogIndexRestarted":     "warning",
		// #2691: a node kept a command-call gate on that the cell now
		// reports off.
		"SandboxdActionLogCellVersionsDown": "warning",
	}
	seen := map[string]bool{}
	for _, g := range rules.Groups {
		if g.Name != "sandboxd.action-log" {
			for _, r := range g.Rules {
				if strings.HasPrefix(r.Alert, "SandboxdActionLog") {
					t.Errorf("%s is in group %s, not sandboxd.action-log", r.Alert, g.Name)
				}
			}
			continue
		}
		for _, r := range g.Rules {
			seen[r.Alert] = true
			sev, ok := want[r.Alert]
			if !ok {
				t.Errorf("unexpected alert %q in the action-log group", r.Alert)
				continue
			}
			if r.Labels["severity"] != sev {
				t.Errorf("%s: severity %q, want %q", r.Alert, r.Labels["severity"], sev)
			}
			if r.Expr == "" || r.For == "" || r.Labels["component"] != "action-log" ||
				r.Annotations["summary"] == "" || r.Annotations["description"] == "" {
				t.Errorf("%s: incomplete rule %+v", r.Alert, r)
			}
			anchor, ok := strings.CutPrefix(r.Annotations["runbook_url"], runbookURL)
			if !ok || !anchors[anchor] {
				t.Errorf("%s: runbook_url %q is not a heading of action-log.md", r.Alert, r.Annotations["runbook_url"])
			}
			expr := strings.Join(strings.Fields(r.Expr), " ")
			for _, name := range metricRE.FindAllString(expr, -1) {
				if slices.Contains(chartTargetLabels, name) {
					continue
				}
				if !registered[name] {
					t.Errorf("%s queries %s, which no Go file registers", r.Alert, name)
				}
			}
			if strings.Contains(strings.ReplaceAll(expr, actionLogKindSelector, ""), "{") {
				t.Errorf("%s selects by a label; these metrics carry none but the link gauge's key and the cursor-missing counter's readback", r.Alert)
			}
			bys := byRE.FindAllStringSubmatch(expr, -1)
			if len(bys) == 0 {
				t.Errorf("%s does not group by aerolvm_cluster", r.Alert)
			}
			for _, m := range bys {
				if !strings.Contains(m[1], "aerolvm_cluster") {
					t.Errorf("%s groups by (%s), without aerolvm_cluster: one Prometheus scraping many cells would mix them", r.Alert, m[1])
				}
			}
			for _, total := range actionLogCellTotals {
				if !strings.Contains(expr, total) {
					continue
				}
				if strings.Contains(expr, "increase("+total) || strings.Contains(expr, "rate("+total) {
					t.Errorf("%s reads %s through increase() or rate(): a restarted server would read as a rise", r.Alert, total)
				}
				if !strings.Contains(expr, "max by (aerolvm_cluster) ("+total+") > max by (aerolvm_cluster) (max_over_time("+total+"[1d] offset 10m))") {
					t.Errorf("%s does not compare %s with its own max over a day", r.Alert, total)
				}
				if !strings.Contains(expr, "max by (aerolvm_cluster) ("+total+") > max by (aerolvm_cluster) (last_over_time("+total+"[1d] offset 10m) > 0)") {
					t.Errorf("%s does not compare %s with the last value above 0 each node reported", r.Alert, total)
				}
			}
			counters := 0
			for _, counter := range actionLogGatewayCounters {
				if !strings.Contains(expr, counter) {
					continue
				}
				counters++
				// The counter may carry a selector (the cursor-missing
				// counter's export kind).
				sel := `(\{[^}]*\})?\[`
				if !regexp.MustCompile(`increase\(`+counter+sel).MatchString(expr) || !regexp.MustCompile(`unless max_over_time\(`+counter+sel).MatchString(expr) {
					t.Errorf("%s pages on %s without both increase() and its first-sample clause", r.Alert, counter)
				}
			}
			if _, windows := firstSampleProblems(expr); counters > 0 && windows != counters {
				t.Errorf("%s reads %d node counters with %d first-sample clauses; want one each", r.Alert, counters, windows)
			}
		}
	}
	for name := range want {
		if !seen[name] {
			t.Errorf("alert %s missing", name)
		}
	}
}

// TestActionLogAlertsFire runs promtool's unit tests for the group
// (testdata/sandboxd-action-log.test.yaml), on the setup rules and on the
// chart's copies: each alert fires once per cell (the stall once per
// gateway); a server restart, a steady count, a gateway whose link is
// down and a node that runs no exporter fire nothing. It needs promtool,
// and go-tests CI requires it.
func TestActionLogAlertsFire(t *testing.T) {
	promtoolOnSetupAndChart(t, "sandboxd-action-log.test.yaml")
}
