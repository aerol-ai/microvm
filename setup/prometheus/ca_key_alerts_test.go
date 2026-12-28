package prometheus_test

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"gopkg.in/yaml.v3"
)

// caKeyAlert pages when fewer than two servers of a cluster hold the
// cluster CA key (#2473).
const caKeyAlert = "SandboxdClusterCAKeyOnTooFewServers"

// TestCAKeyHolderAlertRule lints SandboxdClusterCAKeyOnTooFewServers: one
// rule, complete, on the gauge sandboxd registers, grouped by job (one
// cluster per job in the setup Prometheus), counting a holder for 30
// minutes after its last report so a restart or a down machine is not a
// page here, and held quiet by its count on a one-server cluster. It reads a level, so it has no first-event clause. Its runbook
// section gives the check and both fixes, says who is at risk by how
// they joined, and what to do with several clusters in one job; its
// description points at the --ca-key fix for when no holder is left. The chart does not carry it:
// Kubernetes servers join with tokens, which hand over the key.
func TestCAKeyHolderAlertRule(t *testing.T) {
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
	sections := map[string]string{}
	for _, part := range strings.Split(string(runbook), "\n## ")[1:] {
		heading, body, _ := strings.Cut(part, "\n")
		sections[githubAnchor(heading)] = body
	}
	const (
		runbookURL = "https://github.com/aerol-ai/microvm/blob/main/setup/runbooks/secrets-and-audit.md#"
		wantExpr   = "sum by (job) (max_over_time(aerolvm_cluster_ca_key_held[30m])) < 2 and count by (job) (max_over_time(aerolvm_cluster_ca_key_held[30m])) >= 2"
	)
	registered := goMetricLiterals(t, root)
	found := 0
	for _, g := range rules.Groups {
		for _, r := range g.Rules {
			if r.Alert != caKeyAlert {
				continue
			}
			found++
			if g.Name != "sandboxd.secrets-audit" || r.For != "30m" || r.Labels["severity"] != "warning" || r.Labels["component"] != "cluster-mtls" ||
				r.Annotations["summary"] == "" || !strings.Contains(r.Annotations["description"], "sudo sandboxd adopt") ||
				!strings.Contains(r.Annotations["description"], "sudo sandboxd adopt --ca-key") {
				t.Errorf("incomplete rule in group %s: %+v", g.Name, r)
			}
			if got := strings.Join(strings.Fields(r.Expr), " "); got != wantExpr {
				t.Errorf("expr %q, want %q", got, wantExpr)
			}
			if !registered["aerolvm_cluster_ca_key_held"] {
				t.Error("aerolvm_cluster_ca_key_held is not registered in the Go tree")
			}
			if problems, windows := firstSampleProblems(r.Expr); len(problems) > 0 || windows != 0 {
				t.Errorf("a level check needs no first-event clause: %v, %d windows", problems, windows)
			}
			anchor, ok := strings.CutPrefix(r.Annotations["runbook_url"], runbookURL)
			body, has := sections[anchor]
			if !ok || !has {
				t.Fatalf("runbook_url %q is not a heading of secrets-and-audit.md", r.Annotations["runbook_url"])
			}
			for _, want := range []string{
				"sudo test -s /etc/sandboxd/cluster-ca/ca.key", "sudo sandboxd adopt\n", "sudo sandboxd adopt --ca-key",
				"one_line_join = false", "Terraform/root", "external CA", "aerolvm describe node",
				// Who is at risk is how a server joined, not a version.
				"two-pass\n`cluster-join.sh`, on any version",
				// One job per cluster, or a cluster label in its place.
				"group by\nyour cluster label",
			} {
				if !strings.Contains(body, want) {
					t.Errorf("the #%s section lacks %q", anchor, want)
				}
			}
			if !strings.Contains(string(runbook), "| `"+caKeyAlert+"` |") {
				t.Errorf("the runbook's alert table has no %s row", caKeyAlert)
			}
		}
	}
	if found != 1 {
		t.Errorf("%d %s rules, want 1", found, caKeyAlert)
	}
	if _, ok := alertsByName(t, chartRulesPath(root))[caKeyAlert]; ok {
		t.Errorf("the chart carries %s; Kubernetes servers join with tokens and hold the key", caKeyAlert)
	}
}

// TestCAKeyHolderAlertFires runs promtool's unit tests for the alert
// (testdata/sandboxd-ca-key-holders.test.yaml) on the setup rules: one
// holder of three fires after 30 minutes, two holders do not, a
// one-server cluster does not, a holder's restart or failed scrapes do
// not, and a holder whose machine stays down counts for 30 minutes after
// its last report. It needs promtool on PATH (or PROMTOOL), and skips
// without it unless AEROLVM_CHART_TOOLS=require.
func TestCAKeyHolderAlertFires(t *testing.T) {
	root := repoRoot(t)
	promtool := chartTool(t, "PROMTOOL", "promtool")
	tests := filepath.Join(root, "setup", "prometheus", "testdata", "sandboxd-ca-key-holders.test.yaml")
	if _, err := runTool(t, root, promtool, "test", "rules", tests); err != nil {
		t.Fatal(err)
	}
}
