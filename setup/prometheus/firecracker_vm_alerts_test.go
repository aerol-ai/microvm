package prometheus_test

import (
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"

	"gopkg.in/yaml.v3"
)

// TestFirecrackerStuckVMAlertRules lints the alerts on microVMs that will
// not stop: a sandbox's (aerolvm_firecracker_stuck_vms) and a Nitro parked
// pool's (aerolvm_nitro_pool_stuck). Both exist in their group, are
// complete, query only metrics the Go tree registers, fire per node, and
// link to a heading of setup/runbooks/firecracker-stuck-vms.md.
func TestFirecrackerStuckVMAlertRules(t *testing.T) {
	root := repoRoot(t)
	raw, err := os.ReadFile(filepath.Join(root, "setup", "prometheus", "sandboxd-alerts.yml"))
	if err != nil {
		t.Fatal(err)
	}
	var rules ruleFile
	if err := yaml.Unmarshal(raw, &rules); err != nil {
		t.Fatal(err)
	}
	runbook, err := os.ReadFile(filepath.Join(root, "setup", "runbooks", "firecracker-stuck-vms.md"))
	if err != nil {
		t.Fatal(err)
	}
	anchors := map[string]bool{}
	for _, line := range strings.Split(string(runbook), "\n") {
		if heading, ok := strings.CutPrefix(line, "## "); ok {
			anchors[strings.ToLower(strings.ReplaceAll(strings.TrimSpace(heading), " ", "-"))] = true
		}
	}
	registered := goMetricLiterals(t, root)
	metricRE := regexp.MustCompile(`aerolvm_[a-z0-9_]+`)
	const runbookURL = "https://github.com/aerol-ai/microvm/blob/main/setup/runbooks/firecracker-stuck-vms.md#"

	want := map[string]string{
		"SandboxdFirecrackerStuckVMs": "aerolvm_firecracker_stuck_vms",
		"SandboxdNitroParkedVMsStuck": "aerolvm_nitro_pool_stuck",
	}
	seen := map[string]bool{}
	for _, g := range rules.Groups {
		if g.Name != "sandboxd.firecracker-vms" {
			continue
		}
		for _, r := range g.Rules {
			metric, ok := want[r.Alert]
			if !ok {
				continue
			}
			seen[r.Alert] = true
			if r.For == "" || r.Labels["severity"] != "warning" || r.Labels["component"] != "firecracker" ||
				r.Annotations["summary"] == "" || r.Annotations["description"] == "" {
				t.Errorf("%s: incomplete rule %+v", r.Alert, r)
			}
			if !strings.Contains(r.Expr, metric) || !strings.Contains(r.Expr, "by (instance)") || !strings.Contains(r.Expr, "> 0") {
				t.Errorf("%s: expr %q must fire per node when %s is above 0", r.Alert, r.Expr, metric)
			}
			for _, m := range metricRE.FindAllString(r.Expr, -1) {
				if !registered[m] {
					t.Errorf("%s: queries %s, which no Go code registers", r.Alert, m)
				}
			}
			anchor, ok := strings.CutPrefix(r.Annotations["runbook_url"], runbookURL)
			if !ok || !anchors[anchor] {
				t.Errorf("%s: runbook_url %q is not a heading of firecracker-stuck-vms.md", r.Alert, r.Annotations["runbook_url"])
			}
		}
	}
	for name := range want {
		if !seen[name] {
			t.Errorf("alert %s missing from group sandboxd.firecracker-vms", name)
		}
	}
}
