package prometheus_test

import (
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
)

// TestCustomDomainCertAlertRule lints SandboxdCustomDomainCertRetrying
// (#2489): it exists once, is complete, reads only the gauge the ask
// handler registers, groups by instance (the run of asks is one Caddy's),
// and its runbook_url lands on a heading of setup/runbooks/slo-breach.md.
// The alert it replaced, SandboxdACMELockStuck, and its gauge are gone: the
// gauge counted up from a domain's first ask and nothing stopped it, and
// certmagic-s3 holds no lock. The chart carries no custom-domain alert, so
// this one is the setup file's only.
func TestCustomDomainCertAlertRule(t *testing.T) {
	root := repoRoot(t)
	path := filepath.Join(root, "setup", "prometheus", "sandboxd-alerts.yml")
	alerts := alertsByName(t, path)
	r, ok := alerts["SandboxdCustomDomainCertRetrying"]
	if !ok {
		t.Fatal("alert SandboxdCustomDomainCertRetrying missing")
	}
	if r.For != "2m" || r.Labels["severity"] != "warning" || r.Labels["component"] != "custom-domains" ||
		r.Annotations["summary"] == "" || r.Annotations["description"] == "" {
		t.Fatalf("incomplete rule %+v", r)
	}
	registered := goMetricLiterals(t, root)
	for _, m := range regexp.MustCompile(`aerolvm_[a-z0-9_]+`).FindAllString(r.Expr, -1) {
		if !registered[m] {
			t.Fatalf("queries %s, which no Go code registers", m)
		}
	}
	if !strings.Contains(r.Expr, "aerolvm_custom_domain_cert_ask_span_seconds") || !strings.Contains(r.Expr, "by (instance)") {
		t.Fatalf("expr %q must read the ask-span gauge per node", r.Expr)
	}
	runbook, err := os.ReadFile(filepath.Join(root, "setup", "runbooks", "slo-breach.md"))
	if err != nil {
		t.Fatal(err)
	}
	anchors := map[string]bool{}
	for _, line := range strings.Split(string(runbook), "\n") {
		if heading, ok := strings.CutPrefix(line, "## "); ok {
			anchors[githubAnchor(heading)] = true
		}
	}
	const runbookURL = "https://github.com/aerol-ai/microvm/blob/main/setup/runbooks/slo-breach.md#"
	if anchor, ok := strings.CutPrefix(r.Annotations["runbook_url"], runbookURL); !ok || !anchors[anchor] {
		t.Fatalf("runbook_url %q does not land on a slo-breach.md heading", r.Annotations["runbook_url"])
	}
	if !strings.Contains(string(runbook), "`SandboxdCustomDomainCertRetrying`") {
		t.Fatal("slo-breach.md does not name SandboxdCustomDomainCertRetrying")
	}

	if _, ok := alerts["SandboxdACMELockStuck"]; ok {
		t.Error("sandboxd-alerts.yml still has SandboxdACMELockStuck")
	}
	for name, a := range alerts {
		if strings.Contains(a.Expr, "aerolvm_acme_lock_") {
			t.Errorf("%s still reads an aerolvm_acme_lock_ series: %s", name, a.Expr)
		}
	}
	if registered["aerolvm_acme_lock_held_seconds"] {
		t.Error("Go still registers aerolvm_acme_lock_held_seconds")
	}
	if _, inChart := alertsByName(t, chartRulesPath(root))["SandboxdCustomDomainCertRetrying"]; inChart {
		t.Fatal("the chart now carries SandboxdCustomDomainCertRetrying: add it to chartSetupAlerts and run its promtool test on the chart too")
	}
}

// TestCustomDomainCertAlertFires runs promtool's unit tests for the alert
// (testdata/sandboxd-custom-domain-cert.test.yaml): a run of asks past 5
// minutes fires on that node after the 2-minute hold and ends when the run
// drops away; single asks, and a run of exactly 5 minutes, never fire.
// Like the other promtool tests it needs promtool, and go-tests CI
// requires it.
func TestCustomDomainCertAlertFires(t *testing.T) {
	root := repoRoot(t)
	promtool := chartTool(t, "PROMTOOL", "promtool")
	tests := filepath.Join(root, "setup", "prometheus", "testdata", "sandboxd-custom-domain-cert.test.yaml")
	if _, err := runTool(t, root, promtool, "test", "rules", tests); err != nil {
		t.Fatal(err)
	}
}
