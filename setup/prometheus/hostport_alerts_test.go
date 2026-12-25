package prometheus_test

import (
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
)

// TestHostPortFlushOwedAlertRule lints SandboxdHostPortFlushOwed (#2116):
// it exists once, is complete, reads only the gauge the hostport package
// registers, waits long enough for a retry to work, and its runbook_url
// lands on a heading of setup/runbooks/slo-breach.md. The chart carries no
// ingress alert, so this one is the setup file's only.
func TestHostPortFlushOwedAlertRule(t *testing.T) {
	root := repoRoot(t)
	r, ok := alertsByName(t, filepath.Join(root, "setup", "prometheus", "sandboxd-alerts.yml"))["SandboxdHostPortFlushOwed"]
	if !ok {
		t.Fatal("alert SandboxdHostPortFlushOwed missing")
	}
	if r.For != "30m" || r.Labels["severity"] != "warning" || r.Labels["component"] != "ingress" ||
		r.Annotations["summary"] == "" || r.Annotations["description"] == "" {
		t.Fatalf("incomplete rule %+v", r)
	}
	registered := goMetricLiterals(t, root)
	for _, m := range regexp.MustCompile(`aerolvm_[a-z0-9_]+`).FindAllString(r.Expr, -1) {
		if !registered[m] {
			t.Fatalf("queries %s, which no Go code registers", m)
		}
	}
	if !strings.Contains(r.Expr, "aerolvm_hostport_flush_owed") || !strings.Contains(r.Expr, "> 0") {
		t.Fatalf("expr %q must fire on any owed port", r.Expr)
	}
	runbook, err := os.ReadFile(filepath.Join(root, "setup", "runbooks", "slo-breach.md"))
	if err != nil {
		t.Fatal(err)
	}
	const runbookURL = "https://github.com/aerol-ai/microvm/blob/main/setup/runbooks/slo-breach.md#"
	anchor, ok := strings.CutPrefix(r.Annotations["runbook_url"], runbookURL)
	if !ok || !strings.Contains(string(runbook), "\n### "+headingFor(anchor)+"\n") {
		t.Fatalf("runbook_url %q does not land on a slo-breach.md heading", r.Annotations["runbook_url"])
	}
	if _, inChart := alertsByName(t, chartRulesPath(root))["SandboxdHostPortFlushOwed"]; inChart {
		t.Fatal("the chart now carries SandboxdHostPortFlushOwed: add it to chartSetupAlerts and run its promtool test on the chart too")
	}
}

// headingFor turns a lower-case, dash-joined anchor back into the heading
// it was made from, first letter up ("owed-conntrack-flushes" → "Owed
// conntrack flushes").
func headingFor(anchor string) string {
	h := strings.ReplaceAll(anchor, "-", " ")
	if h == "" {
		return h
	}
	return strings.ToUpper(h[:1]) + h[1:]
}

// TestHostPortFlushOwedAlertFires runs promtool's unit tests for the alert
// (testdata/sandboxd-hostport-flush-owed.test.yaml): 30 minutes owed fires
// on that node only, a flush that works on the next try does not, and the
// alert ends once the gauge is back at 0. Like the other promtool tests it
// needs promtool, and go-tests CI requires it.
func TestHostPortFlushOwedAlertFires(t *testing.T) {
	root := repoRoot(t)
	promtool := chartTool(t, "PROMTOOL", "promtool")
	tests := filepath.Join(root, "setup", "prometheus", "testdata", "sandboxd-hostport-flush-owed.test.yaml")
	if _, err := runTool(t, root, promtool, "test", "rules", tests); err != nil {
		t.Fatal(err)
	}
}
