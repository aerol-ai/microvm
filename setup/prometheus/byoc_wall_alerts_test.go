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

// TestBYOCWallAlertRules lints the BYOC wall group (route-wall review P3):
// the seven alerts exist with their severities, every rule is complete,
// every metric it reads is registered in the Go tree, it uses only the
// positional key/key2 labels an expvar map exports, the page-at-once rules
// keep the clause that fires on a counter's first refusal, and every
// runbook_url lands on a heading of setup/runbooks/byoc-route-wall.md.
func TestBYOCWallAlertRules(t *testing.T) {
	root := repoRoot(t)
	raw, err := os.ReadFile(filepath.Join(root, "setup", "prometheus", "sandboxd-alerts.yml"))
	if err != nil {
		t.Fatal(err)
	}
	var rules ruleFile
	if err := yaml.Unmarshal(raw, &rules); err != nil {
		t.Fatalf("sandboxd-alerts.yml does not parse: %v", err)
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
	registered := goMetricLiterals(t, root)
	metricRE := regexp.MustCompile(`aerolvm_[a-z0-9_]+`)
	labelRE := regexp.MustCompile(`([a-z_0-9]+)(=~|!=|=)"`)
	byRE := regexp.MustCompile(`by \(([^)]*)\)`)
	const runbookURL = "https://github.com/aerol-ai/microvm/blob/main/setup/runbooks/byoc-route-wall.md#"

	// severity, and whether the rule pages on a series' first sample.
	want := map[string]struct {
		severity string
		first    bool
	}{
		"SandboxdOrchestratorCallRefused":    {"critical", true},
		"SandboxdPeerCertificateWithoutRole": {"warning", true},
		"SandboxdRemoteForwardRefused":       {"critical", true},
		"SandboxdRemoteForwardToCell":        {"critical", true},
		"SandboxdRemoteForwardWorkerUnseen":  {"warning", false},
		"SandboxdLinkRelayRefused":           {"warning", false},
		"SandboxdSandboxRouteRefused":        {"warning", false},
	}
	seen := map[string]bool{}
	for _, g := range rules.Groups {
		if g.Name != "sandboxd.byoc-wall" {
			continue
		}
		for _, r := range g.Rules {
			seen[r.Alert] = true
			w, ok := want[r.Alert]
			if !ok {
				t.Errorf("unexpected alert %q in the byoc-wall group", r.Alert)
				continue
			}
			if r.Labels["severity"] != w.severity {
				t.Errorf("%s: severity %q, want %q", r.Alert, r.Labels["severity"], w.severity)
			}
			if r.Expr == "" || r.For == "" || r.Labels["component"] != "byoc-wall" ||
				r.Annotations["summary"] == "" || r.Annotations["description"] == "" {
				t.Errorf("%s: incomplete rule %+v", r.Alert, r)
			}
			anchor, ok := strings.CutPrefix(r.Annotations["runbook_url"], runbookURL)
			if !ok || !anchors[anchor] {
				t.Errorf("%s: runbook_url %q is not a heading of byoc-route-wall.md", r.Alert, r.Annotations["runbook_url"])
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
				if m[1] != "key" && m[1] != "key2" {
					t.Errorf("%s uses label %q; these counters export key/key2 only", r.Alert, m[1])
				}
			}
			for _, m := range byRE.FindAllStringSubmatch(r.Expr, -1) {
				for _, label := range strings.Split(m[1], ",") {
					if l := strings.TrimSpace(label); l != "instance" && l != "key" && l != "key2" {
						t.Errorf("%s groups by %q", r.Alert, l)
					}
				}
			}
			// A refusal's series is born at 1, where increase() sees no
			// rise: without this clause a node's first refusal, often its
			// only one, never pages.
			if first := strings.Contains(r.Expr, "offset 5m") && strings.Contains(r.Expr, "unless"); first != w.first {
				t.Errorf("%s: first-refusal clause %v, want %v: %s", r.Alert, first, w.first, r.Expr)
			}
			if w.first && r.For != "0m" {
				t.Errorf("%s pages at once, but waits %s", r.Alert, r.For)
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
		t.Fatalf("byoc-wall alerts missing: %v", missing)
	}
}
