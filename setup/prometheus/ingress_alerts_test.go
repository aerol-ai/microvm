package prometheus_test

import (
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
)

// TestIngressOwnerUnplacedAlertRule lints SandboxdIngressOwnerUnplaced
// (#2198): it exists once, is complete, reads only the counter the
// ingress proxy registers, groups by instance (the gossip view is the
// gateway's own), waits past a move or a worker restart, and its
// runbook_url lands on a heading of setup/runbooks/byoc-route-wall.md. The
// chart carries no ingress alert, so this one is the setup file's only.
func TestIngressOwnerUnplacedAlertRule(t *testing.T) {
	root := repoRoot(t)
	r, ok := alertsByName(t, filepath.Join(root, "setup", "prometheus", "sandboxd-alerts.yml"))["SandboxdIngressOwnerUnplaced"]
	if !ok {
		t.Fatal("alert SandboxdIngressOwnerUnplaced missing")
	}
	if r.For != "10m" || r.Labels["severity"] != "warning" || r.Labels["component"] != "ingress" ||
		r.Annotations["summary"] == "" || r.Annotations["description"] == "" {
		t.Fatalf("incomplete rule %+v", r)
	}
	registered := goMetricLiterals(t, root)
	for _, m := range regexp.MustCompile(`aerolvm_[a-z0-9_]+`).FindAllString(r.Expr, -1) {
		if !registered[m] {
			t.Fatalf("queries %s, which no Go code registers", m)
		}
	}
	if !strings.Contains(r.Expr, "aerolvm_ingress_owner_unplaced_total") || !strings.Contains(r.Expr, "by (instance)") {
		t.Fatalf("expr %q must read the counter per gateway", r.Expr)
	}
	runbook, err := os.ReadFile(filepath.Join(root, "setup", "runbooks", "byoc-route-wall.md"))
	if err != nil {
		t.Fatal(err)
	}
	anchors := map[string]bool{}
	for _, line := range strings.Split(string(runbook), "\n") {
		if heading, ok := strings.CutPrefix(line, "## "); ok {
			anchors[githubAnchor(heading)] = true
		}
	}
	const runbookURL = "https://github.com/aerol-ai/microvm/blob/main/setup/runbooks/byoc-route-wall.md#"
	if anchor, ok := strings.CutPrefix(r.Annotations["runbook_url"], runbookURL); !ok || !anchors[anchor] {
		t.Fatalf("runbook_url %q does not land on a byoc-route-wall.md heading", r.Annotations["runbook_url"])
	}
	if _, inChart := alertsByName(t, chartRulesPath(root))["SandboxdIngressOwnerUnplaced"]; inChart {
		t.Fatal("the chart now carries SandboxdIngressOwnerUnplaced: add it to chartSetupAlerts and run its promtool test on the chart too")
	}
}

// TestIngressOwnerUnplacedAlertFires runs promtool's unit tests for the
// alert (testdata/sandboxd-ingress-owner-unplaced.test.yaml): 10 minutes
// in flux for an owner the gateway cannot place fires on that gateway
// only, a worker restart does not, and the alert ends once the gateway
// places the owner again. Like the other promtool tests it needs promtool,
// and go-tests CI requires it.
func TestIngressOwnerUnplacedAlertFires(t *testing.T) {
	root := repoRoot(t)
	promtool := chartTool(t, "PROMTOOL", "promtool")
	tests := filepath.Join(root, "setup", "prometheus", "testdata", "sandboxd-ingress-owner-unplaced.test.yaml")
	if _, err := runTool(t, root, promtool, "test", "rules", tests); err != nil {
		t.Fatal(err)
	}
}
