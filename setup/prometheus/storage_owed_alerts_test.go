package prometheus_test

import (
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"testing"
)

// TestStorageOwedNoJobAlertRule lints SandboxdStorageOwedNoJob (the #2683
// review's follow-up): it exists once, is complete, reads only the gauge
// internal/cluster registers, keeps one series per node across the
// servers that each hold the same value (max by the node's key), waits
// 30 minutes so a live node's debt in flight never warns, and its
// runbook_url lands on its heading of setup/runbooks/secrets-and-audit.md,
// which lists it in its alert table. The chart carries no secrets-audit
// alert, so this one is the setup file's only.
func TestStorageOwedNoJobAlertRule(t *testing.T) {
	root := repoRoot(t)
	r, ok := alertsByName(t, filepath.Join(root, "setup", "prometheus", "sandboxd-alerts.yml"))["SandboxdStorageOwedNoJob"]
	if !ok {
		t.Fatal("alert SandboxdStorageOwedNoJob missing")
	}
	if r.For != "30m" || r.Labels["severity"] != "warning" || r.Labels["component"] != "secrets-audit" ||
		r.Annotations["summary"] == "" || !strings.Contains(r.Annotations["description"], "{{ $labels.key }}") {
		t.Fatalf("incomplete rule %+v", r)
	}
	registered := goMetricLiterals(t, root)
	for _, m := range regexp.MustCompile(`aerolvm_[a-z0-9_]+`).FindAllString(r.Expr, -1) {
		if !slices.Contains(chartTargetLabels, m) && !registered[m] {
			t.Fatalf("queries %s, which no Go code registers", m)
		}
	}
	if !strings.Contains(r.Expr, "max by (aerolvm_cluster, key) (aerolvm_storage_obligations_owed_no_job)") || !strings.HasSuffix(strings.TrimSpace(r.Expr), "> 0") {
		t.Fatalf("expr %q must keep one series per cluster and node, and fire on any debt", r.Expr)
	}
	raw, err := os.ReadFile(filepath.Join(root, "setup", "runbooks", "secrets-and-audit.md"))
	if err != nil {
		t.Fatal(err)
	}
	runbook := string(raw)
	const heading = "Deletes owed with no job (`SandboxdStorageOwedNoJob`)"
	if !strings.Contains(runbook, "\n## "+heading+"\n") {
		t.Fatalf("secrets-and-audit.md has no heading %q", heading)
	}
	if want := "https://github.com/aerol-ai/microvm/blob/main/setup/runbooks/secrets-and-audit.md#" + githubAnchor(heading); r.Annotations["runbook_url"] != want {
		t.Fatalf("runbook_url %q, want %q", r.Annotations["runbook_url"], want)
	}
	if !strings.Contains(runbook, "| `SandboxdStorageOwedNoJob` |") {
		t.Fatal("secrets-and-audit.md's alert table does not list SandboxdStorageOwedNoJob")
	}
	if _, inChart := alertsByName(t, chartRulesPath(root))["SandboxdStorageOwedNoJob"]; inChart {
		t.Fatal("the chart now carries SandboxdStorageOwedNoJob: add it to chartSetupAlerts and run its promtool test on the chart too")
	}
}

// TestStorageOwedNoJobAlertFires runs promtool's unit tests for the alert
// (testdata/sandboxd-storage-owed-no-job.test.yaml): a debt that stays 30
// minutes warns once per node, whatever the number of servers reporting
// it; one paid in time does not; and the alert ends when the series goes,
// as the FSM deletes it once the node is owed nothing.
func TestStorageOwedNoJobAlertFires(t *testing.T) {
	root := repoRoot(t)
	promtool := chartTool(t, "PROMTOOL", "promtool")
	tests := filepath.Join(root, "setup", "prometheus", "testdata", "sandboxd-storage-owed-no-job.test.yaml")
	if _, err := runTool(t, root, promtool, "test", "rules", tests); err != nil {
		t.Fatal(err)
	}
}
