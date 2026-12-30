package prometheus_test

import (
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"

	"gopkg.in/yaml.v3"
)

// auditFsyncFastBuckets are the buckets SandboxdAuditFsyncSlow counts as
// at or below its 100 ms line: the bounds of aerolvm_audit_fsync_seconds
// up to 100 ms (internal/service/audit_disk_metrics.go). That file's
// TestAuditFsyncBucketNames holds the bounds to these names; a bound added
// under 100 ms must be added here and to the rule, or its fsyncs would
// count as slow.
var auditFsyncFastBuckets = []string{"le_1ms", "le_5ms", "le_10ms", "le_25ms", "le_50ms", "le_100ms"}

// TestAuditDiskAlertRules lints the two alerts of #2610, and
// SandboxdAuditMoveImportUnwitnessed (#2705's follow-up), the way
// TestAuditWasmSpillAlertRules lints its own: each is once in the
// secrets-audit group with its severity and wait, links to a heading of
// secrets-and-audit.md, and queries only its own metric, which the Go tree
// registers. SandboxdAuditFsyncSlow excludes exactly the buckets at or
// below 100 ms and fires above 1%; SandboxdAuditMoveHandoffUnpinned and
// SandboxdAuditMoveImportUnwitnessed keep the clause that fires on a
// series born above 0. The chart's runbook links to every heading.
func TestAuditDiskAlertRules(t *testing.T) {
	root := repoRoot(t)
	raw, err := os.ReadFile(filepath.Join(root, "setup", "prometheus", "sandboxd-alerts.yml"))
	if err != nil {
		t.Fatal(err)
	}
	var rules ruleFile
	if err := yaml.Unmarshal(raw, &rules); err != nil {
		t.Fatalf("sandboxd-alerts.yml does not parse: %v", err)
	}
	runbook, err := os.ReadFile(filepath.Join(root, "setup", "runbooks", "secrets-and-audit.md"))
	if err != nil {
		t.Fatal(err)
	}
	anchors := map[string]bool{}
	for _, line := range strings.Split(string(runbook), "\n") {
		for _, prefix := range []string{"## ", "### "} {
			if heading, ok := strings.CutPrefix(line, prefix); ok {
				anchors[githubAnchor(heading)] = true
			}
		}
	}
	registered := goMetricLiterals(t, root)
	metricRE := regexp.MustCompile(`aerolvm_[a-z0-9_]+`)
	const runbookURL = "https://github.com/aerol-ai/microvm/blob/main/setup/runbooks/secrets-and-audit.md#"
	want := map[string]struct {
		forDur, metric, anchor string
		// clauses must all be in the expression.
		clauses []string
	}{
		"SandboxdAuditFsyncSlow": {"10m", "aerolvm_audit_fsync_seconds_bucket", "slow-audit-disk-sandboxdauditfsyncslow", []string{
			`rate(aerolvm_audit_fsync_seconds_bucket{key!~"` + strings.Join(auditFsyncFastBuckets, "|") + `"}[5m])`,
			"sum by (instance) (rate(aerolvm_audit_fsync_seconds_bucket[5m]))",
			"> 0.01",
		}},
		"SandboxdAuditMoveHandoffUnpinned": {"0m", "aerolvm_audit_move_handoff_unpinned_total", "handoffs-not-pinned-sandboxdauditmovehandoffunpinned", []string{
			"increase(aerolvm_audit_move_handoff_unpinned_total[15m])",
			"unless max_over_time(aerolvm_audit_move_handoff_unpinned_total[15m] offset 15m)",
		}},
		"SandboxdAuditMoveImportUnwitnessed": {"0m", "aerolvm_audit_move_import_unwitnessed_total", "imports-without-a-witnessed-head-sandboxdauditmoveimportunwitnessed", []string{
			"increase(aerolvm_audit_move_import_unwitnessed_total[15m])",
			"unless max_over_time(aerolvm_audit_move_import_unwitnessed_total[15m] offset 15m)",
		}},
	}
	found := map[string]int{}
	for _, g := range rules.Groups {
		for _, r := range g.Rules {
			w, ok := want[r.Alert]
			if !ok {
				continue
			}
			found[r.Alert]++
			if g.Name != "sandboxd.secrets-audit" {
				t.Errorf("%s is in group %q, want sandboxd.secrets-audit", r.Alert, g.Name)
			}
			if r.For != w.forDur || r.Labels["severity"] != "warning" || r.Labels["component"] != "secrets-audit" ||
				r.Annotations["summary"] == "" || r.Annotations["description"] == "" {
				t.Errorf("%s: incomplete rule, or not for %s: %+v", r.Alert, w.forDur, r)
			}
			if r.Annotations["runbook_url"] != runbookURL+w.anchor || !anchors[w.anchor] {
				t.Errorf("%s: runbook_url %q, want the secrets-and-audit.md heading #%s", r.Alert, r.Annotations["runbook_url"], w.anchor)
			}
			for _, name := range metricRE.FindAllString(r.Expr, -1) {
				if name != w.metric || !registered[name] {
					t.Errorf("%s queries %s; want %s, registered in the Go tree", r.Alert, name, w.metric)
				}
			}
			expr := strings.Join(strings.Fields(r.Expr), " ")
			for _, clause := range w.clauses {
				if !strings.Contains(expr, clause) {
					t.Errorf("%s lost %q: %s", r.Alert, clause, expr)
				}
			}
		}
	}
	for alert := range want {
		if found[alert] != 1 {
			t.Errorf("%s found %d times, want 1", alert, found[alert])
		}
	}

	// The buckets the rule leaves out end at its line.
	if auditFsyncFastBuckets[len(auditFsyncFastBuckets)-1] != "le_100ms" {
		t.Errorf("the fast buckets %v must end at le_100ms, the alert's line", auditFsyncFastBuckets)
	}

	k8s, err := os.ReadFile(filepath.Join(root, "setup", "runbooks", "kubernetes.md"))
	if err != nil {
		t.Fatal(err)
	}
	for _, w := range want {
		if !strings.Contains(string(k8s), "secrets-and-audit.md#"+w.anchor) {
			t.Errorf("setup/runbooks/kubernetes.md does not link to secrets-and-audit.md#%s", w.anchor)
		}
	}
}

// TestAuditDiskAlertsFire runs promtool's unit tests for
// SandboxdAuditFsyncSlow, SandboxdAuditMoveHandoffUnpinned and
// SandboxdAuditMoveImportUnwitnessed
// (testdata/sandboxd-audit-disk.test.yaml, #2610), on the setup rules and
// on the chart's copies. Planted slow disks fire 10 minutes after over 1%
// of their fsyncs pass 100 ms; at most 1%, one stall, no fsyncs, or every
// fsync at the line, do not. An unpinned handoff fires, the first one too
// (a series born above 0), and a counter that stays 0, a restart, or a
// short scrape gap does not; so for an import with no witnessed head
// before it. Same tools rule as
// TestRootHelperRefusalAlertFires.
func TestAuditDiskAlertsFire(t *testing.T) {
	promtoolOnSetupAndChart(t, "sandboxd-audit-disk.test.yaml")
}
