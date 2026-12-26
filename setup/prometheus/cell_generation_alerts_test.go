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

// TestCellGenerationAlertRules lints the cell generation group (BYOC Phase
// 3 item 7): the thirteen alerts exist with their severities, every rule is
// complete, every metric it reads is registered in the Go tree, it uses
// only the positional key label an expvar map exports and groups by
// instance (the marker and the hold are per node), the page-at-once rules
// keep the clause that fires on a counter's first sample, and every
// runbook_url lands on a heading of setup/runbooks/cell-generation.md.
func TestCellGenerationAlertRules(t *testing.T) {
	root := repoRoot(t)
	raw, err := os.ReadFile(filepath.Join(root, "setup", "prometheus", "sandboxd-alerts.yml"))
	if err != nil {
		t.Fatal(err)
	}
	var rules ruleFile
	if err := yaml.Unmarshal(raw, &rules); err != nil {
		t.Fatalf("sandboxd-alerts.yml does not parse: %v", err)
	}
	runbook, err := os.ReadFile(filepath.Join(root, "setup", "runbooks", "cell-generation.md"))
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
	const runbookURL = "https://github.com/aerol-ai/microvm/blob/main/setup/runbooks/cell-generation.md#"

	want := map[string]struct {
		severity string
		first    bool
	}{
		"SandboxdCellGenerationPending":       {"critical", false},
		"SandboxdCellGenerationWentBack":      {"critical", true},
		"SandboxdCellGenerationUnconfirmed":   {"warning", false},
		"SandboxdCellGenerationMarkerSkipped": {"warning", true},
		// B2 (token reset): a copy that never reloads, and a carry that
		// could not hold every revoke. The carry counters are registered
		// at 0 at start, so increase() sees their first rise.
		"SandboxdCellGenerationResetStuck":           {"warning", false},
		"SandboxdCellGenerationTokenCarryIncomplete": {"critical", false},
		// C3: holds and frozen rows after a restore that wait for the
		// admin, at an hour and again at a week (plan 11.5).
		"SandboxdRestoreHoldsWaiting":     {"warning", false},
		"SandboxdRestoreHoldsWaitingWeek": {"critical", false},
		// Answers with no id, refused for 15 minutes: an obsolete server,
		// or a call that must skip the rule taking it (#2197).
		"SandboxdCellGenerationAnswersRefused": {"critical", false},
		// N1: delete records that wait for their nodes, at half the
		// safety cap and at the cap, and a node whose confirms fail.
		"SandboxdDeleteProofsHigh":          {"warning", false},
		"SandboxdDeleteProofsAtCap":         {"critical", false},
		"SandboxdDeleteProofConfirmFailing": {"warning", false},
		// N1 point 1: a remote cell's worker holds sandboxes it cannot
		// prove deleted.
		"SandboxdUnprovenCopiesHeld": {"warning", false},
	}
	seen := map[string]bool{}
	for _, g := range rules.Groups {
		if g.Name != "sandboxd.cell-generation" {
			continue
		}
		for _, r := range g.Rules {
			seen[r.Alert] = true
			w, ok := want[r.Alert]
			if !ok {
				t.Errorf("unexpected alert %q in the cell-generation group", r.Alert)
				continue
			}
			if r.Labels["severity"] != w.severity {
				t.Errorf("%s: severity %q, want %q", r.Alert, r.Labels["severity"], w.severity)
			}
			if r.Expr == "" || r.For == "" || r.Labels["component"] != "cell-generation" ||
				r.Annotations["summary"] == "" || r.Annotations["description"] == "" {
				t.Errorf("%s: incomplete rule %+v", r.Alert, r)
			}
			anchor, ok := strings.CutPrefix(r.Annotations["runbook_url"], runbookURL)
			if !ok || !anchors[anchor] {
				t.Errorf("%s: runbook_url %q is not a heading of cell-generation.md", r.Alert, r.Annotations["runbook_url"])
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
				if m[1] != "key" {
					t.Errorf("%s uses label %q; these metrics export key only", r.Alert, m[1])
				}
			}
			for _, m := range byRE.FindAllStringSubmatch(r.Expr, -1) {
				for _, label := range strings.Split(m[1], ",") {
					if l := strings.TrimSpace(label); l != "instance" && l != "key" {
						t.Errorf("%s groups by %q", r.Alert, l)
					}
				}
			}
			// A refusal's series is born at 1, where increase() sees no
			// rise: without this clause a node's first refusal, often its
			// only one, never pages.
			if first := strings.Contains(r.Expr, "offset 5m") && strings.Contains(r.Expr, "unless"); first != w.first {
				t.Errorf("%s: first-sample clause %v, want %v: %s", r.Alert, first, w.first, r.Expr)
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
		t.Fatalf("cell-generation alerts missing: %v", missing)
	}
	// The pending and unconfirmed rules wait 15 minutes: the marker's op
	// commits in one Raft round trip, and a node's probe in one call, so a
	// shorter wait pages on every restore.
	for _, g := range rules.Groups {
		for _, r := range g.Rules {
			if (r.Alert == "SandboxdCellGenerationPending" || r.Alert == "SandboxdCellGenerationUnconfirmed") && r.For != "15m" {
				t.Errorf("%s waits %s, want 15m", r.Alert, r.For)
			}
		}
	}
}

// TestCellGenerationAnswersRefusedAlertFires runs promtool's unit tests for
// SandboxdCellGenerationAnswersRefused
// (testdata/sandboxd-cell-generation-answers.test.yaml): 15 minutes of
// answers refused for no id fires on that node only, a short run of them
// and the rule's other refusals do not, and the alert ends once they stop.
// Like the other promtool tests it needs promtool, and go-tests CI
// requires it.
func TestCellGenerationAnswersRefusedAlertFires(t *testing.T) {
	root := repoRoot(t)
	promtool := chartTool(t, "PROMTOOL", "promtool")
	tests := filepath.Join(root, "setup", "prometheus", "testdata", "sandboxd-cell-generation-answers.test.yaml")
	if _, err := runTool(t, root, promtool, "test", "rules", tests); err != nil {
		t.Fatal(err)
	}
}

// TestUnprovenCopiesHeldAlertFires runs promtool's unit tests for
// SandboxdUnprovenCopiesHeld (testdata/sandboxd-unproven-copies.test.yaml):
// unproven holds kept 5 minutes fire on that worker with their count; a
// hold decided at once, and holds of another reason, do not; and the alert
// ends once the admin decides them. A rule that reads another key fails it.
func TestUnprovenCopiesHeldAlertFires(t *testing.T) {
	root := repoRoot(t)
	promtool := chartTool(t, "PROMTOOL", "promtool")
	tests := filepath.Join(root, "setup", "prometheus", "testdata", "sandboxd-unproven-copies.test.yaml")
	if _, err := runTool(t, root, promtool, "test", "rules", tests); err != nil {
		t.Fatal(err)
	}
}
