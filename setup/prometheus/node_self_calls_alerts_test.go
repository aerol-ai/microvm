package prometheus_test

import (
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"testing"

	"gopkg.in/yaml.v3"
)

// TestNodeSelfCallAlertRules lints the sandboxd.node-self-calls group
// (#2015, #2406): the six alerts exist with their severities, every rule is
// complete, every metric it reads is registered in the Go tree, it uses
// only the key label an expvar map exports, the counter rules keep the
// clause that fires on a counter's first sample and wait for nothing, and
// every runbook_url lands on a heading of setup/runbooks/node-self-calls.md.
func TestNodeSelfCallAlertRules(t *testing.T) {
	root := repoRoot(t)
	raw, err := os.ReadFile(filepath.Join(root, "setup", "prometheus", "sandboxd-alerts.yml"))
	if err != nil {
		t.Fatal(err)
	}
	var rules ruleFile
	if err := yaml.Unmarshal(raw, &rules); err != nil {
		t.Fatalf("sandboxd-alerts.yml does not parse: %v", err)
	}
	runbook, err := os.ReadFile(filepath.Join(root, "setup", "runbooks", "node-self-calls.md"))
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
	labelRE := regexp.MustCompile(`([a-z_0-9]+)(=~|!=|=)"`)
	byRE := regexp.MustCompile(`by \(([^)]*)\)`)
	const runbookURL = "https://github.com/aerol-ai/microvm/blob/main/setup/runbooks/node-self-calls.md#"

	// severity, and whether the rule fires on a counter's first sample.
	want := map[string]struct {
		severity string
		first    bool
	}{
		"SandboxdNodeSelfCallRefused":    {"critical", true},
		"SandboxdNodeSelfCallObserved":   {"warning", true},
		"SandboxdNodeSelfCallsObserveOn": {"warning", false},
		"SandboxdNodeUnlistedCallSent":   {"warning", true},
		"SandboxdNodeForwardRefused":     {"critical", true},
		"SandboxdNodeForwardObserved":    {"warning", true},
	}
	seen := map[string]bool{}
	for _, g := range rules.Groups {
		if g.Name != "sandboxd.node-self-calls" {
			continue
		}
		for _, r := range g.Rules {
			seen[r.Alert] = true
			w, ok := want[r.Alert]
			if !ok {
				t.Errorf("unexpected alert %q in the node-self-calls group", r.Alert)
				continue
			}
			if r.Labels["severity"] != w.severity {
				t.Errorf("%s: severity %q, want %q", r.Alert, r.Labels["severity"], w.severity)
			}
			if r.Expr == "" || r.For == "" || r.Labels["component"] != "node-self-calls" ||
				r.Annotations["summary"] == "" || r.Annotations["description"] == "" {
				t.Errorf("%s: incomplete rule %+v", r.Alert, r)
			}
			anchor, ok := strings.CutPrefix(r.Annotations["runbook_url"], runbookURL)
			if !ok || !anchors[anchor] {
				t.Errorf("%s: runbook_url %q is not a heading of node-self-calls.md", r.Alert, r.Annotations["runbook_url"])
			}
			names := metricRE.FindAllString(r.Expr, -1)
			if len(names) == 0 {
				t.Errorf("%s reads no aerolvm_ metric: %s", r.Alert, r.Expr)
			}
			for _, name := range names {
				if !registered[name] {
					t.Errorf("%s queries %s, which no Go file registers", r.Alert, name)
				}
			}
			for _, m := range labelRE.FindAllStringSubmatch(r.Expr, -1) {
				t.Errorf("%s matches on label %q; these series need no label match", r.Alert, m[1])
			}
			for _, m := range byRE.FindAllStringSubmatch(r.Expr, -1) {
				for _, label := range strings.Split(m[1], ",") {
					if l := strings.TrimSpace(label); l != "instance" && l != "key" {
						t.Errorf("%s groups by %q; the counters export key only", r.Alert, l)
					}
				}
			}
			// A count's series is born at 1, where increase() sees no rise:
			// without this clause a node's first refusal, often its only
			// one, never fires.
			if first := strings.Contains(r.Expr, "offset 5m") && strings.Contains(r.Expr, "unless"); first != w.first {
				t.Errorf("%s: first-sample clause %v, want %v: %s", r.Alert, first, w.first, r.Expr)
			}
			if w.first && r.For != "0m" {
				t.Errorf("%s fires at once, but waits %s", r.Alert, r.For)
			}
		}
	}
	var missing []string
	for name := range want {
		if !seen[name] {
			missing = append(missing, name)
		}
	}
	sort.Strings(missing)
	if len(missing) > 0 {
		t.Fatalf("node-self-calls alerts missing: %v", missing)
	}
}

// TestNodeSelfCallAlertsFire runs promtool's unit tests for the group
// (testdata/sandboxd-node-self-calls.test.yaml), on the setup rules and on
// the chart's copies: a node's first refusal fires at once and a later
// one fires again, each route on its own; a restart that drops the
// counter does not fire; one failed scrape, or a gap of up to 5
// minutes, does not page again (#2447); observe mode fires after an hour
// on, and not before. Same tools rule as TestRootHelperRefusalAlertFires.
func TestNodeSelfCallAlertsFire(t *testing.T) {
	promtoolOnSetupAndChart(t, "sandboxd-node-self-calls.test.yaml")
}
