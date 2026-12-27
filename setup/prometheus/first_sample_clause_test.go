package prometheus_test

import (
	"path/filepath"
	"regexp"
	"strings"
	"testing"
)

// A rule that pages on a counter's first event reads
// "x unless max_over_time(x[W] offset W)": it fires while the series has no
// sample in the W minutes before the last W. "x unless x offset W" reads
// one instant instead. When a scrape fails, Prometheus writes a stale
// marker for each of the node's series; W minutes later that lookup lands
// on the marker, finds no series, and the alert pages again for an event it
// already paged for (#2447). max_over_time skips stale markers.
var (
	// promSelector is a metric name with an optional label selector, whose
	// quoted values may hold braces (key="DELETE /v1/sandboxes/{id}").
	promSelector = `[a-zA-Z_:][a-zA-Z0-9_:]*\s*(?:\{(?:[^}"]|"(?:[^"\\]|\\.)*")*\})?`
	// instantFirstSampleRE finds "unless x offset W", with or without a
	// selector, an on() or ignoring() clause, or a parenthesis.
	instantFirstSampleRE = regexp.MustCompile(`\bunless\s+(?:(?:on|ignoring)\s*\([^)]*\)\s*)?\(?\s*` + promSelector + `\s*offset\b`)
	// windowFirstSampleRE finds "x unless max_over_time(y[W] offset O)" and
	// captures x, y, W and O.
	windowFirstSampleRE = regexp.MustCompile(`([a-zA-Z_:][a-zA-Z0-9_:]*)\s*(?:\{(?:[^}"]|"(?:[^"\\]|\\.)*")*\})?\s*(?:>\s*0\s*)?unless\s+max_over_time\(\s*([a-zA-Z_:][a-zA-Z0-9_:]*)\s*(?:\{(?:[^}"]|"(?:[^"\\]|\\.)*")*\})?\s*\[([0-9]+[smhd])\]\s*offset\s+([0-9]+[smhd])\s*\)`)
)

// TestFirstSampleClausesLookBackOverAWindow holds every alert of
// setup/prometheus/sandboxd-alerts.yml and of the chart's rules to the
// window form (#2447): no "unless x offset W" at an instant, and each
// window reads the metric that fires, over as long as its offset. It also
// counts the windows, so a rewrite the expressions below no longer match
// fails here rather than passing quietly. promtool proves the form per
// alert: each one's testdata has a failed scrape that must not page.
func TestFirstSampleClausesLookBackOverAWindow(t *testing.T) {
	root := repoRoot(t)
	for _, f := range []struct {
		name, path string
		// The windows the file has: 19 alerts (#2447) and the two WASM
		// spill alerts (#2446) in setup, 13 and 2 in the chart.
		windows int
	}{
		{"setup/prometheus/sandboxd-alerts.yml", filepath.Join(root, "setup", "prometheus", "sandboxd-alerts.yml"), 21},
		{"charts/aerolvm/monitoring/rules.yaml", chartRulesPath(root), 15},
	} {
		windows := 0
		for name, r := range alertsByName(t, f.path) {
			expr := strings.Join(strings.Fields(r.Expr), " ")
			if m := instantFirstSampleRE.FindString(expr); m != "" {
				t.Errorf("%s: %s looks back at an instant (%q); one failed scrape pages it again. Use \"x unless max_over_time(x[W] offset W)\"", f.name, name, m)
			}
			for _, m := range windowFirstSampleRE.FindAllStringSubmatch(expr, -1) {
				windows++
				if m[1] != m[2] {
					t.Errorf("%s: %s pages on %s, but its window reads %s", f.name, name, m[1], m[2])
				}
				if m[3] != m[4] {
					t.Errorf("%s: %s looks back over [%s] at offset %s; want the same, as every first-event clause", f.name, name, m[3], m[4])
				}
			}
		}
		if windows != f.windows {
			t.Errorf("%s: %d first-event windows, want %d. A new one: raise the count, and give its testdata a failed scrape that must not page", f.name, windows, f.windows)
		}
	}
}

// TestFirstSampleLintCatchesTheInstantForm runs the lint's expressions on
// the shapes they must tell apart, so a change to them that stops catching
// the old clause fails here.
func TestFirstSampleLintCatchesTheInstantForm(t *testing.T) {
	for _, tc := range []struct {
		expr             string
		instant, windows bool
	}{
		{`count by (instance, key) (a_total unless a_total offset 15m)`, true, false},
		{`count by (instance) (a_total{key=~"x|y"} unless a_total{key=~"x|y"} offset 5m)`, true, false},
		{`count by (instance, key) (a_total{key!~"r"} unless a_total offset 15m)`, true, false},
		{`count (a_total unless on (instance) a_total offset 5m)`, true, false},
		{`count (a_total unless (a_total offset 5m))`, true, false},
		{`count (a_total{key="DELETE /v1/sandboxes/{id}"} unless a_total{key="DELETE /v1/sandboxes/{id}"} offset 5m)`, true, false},
		{`count by (instance) (a_total > 0 unless max_over_time(a_total[15m] offset 15m))`, false, true},
		{`count by (instance, key) (a_total{key="DELETE /v1/sandboxes/{id}"} unless max_over_time(a_total{key="DELETE /v1/sandboxes/{id}"}[5m] offset 5m))`, false, true},
		{`sum(rate(a_total[1d] offset 15m)) > 0`, false, false},
	} {
		if got := instantFirstSampleRE.MatchString(tc.expr); got != tc.instant {
			t.Errorf("instant form found %v in %s, want %v", got, tc.expr, tc.instant)
		}
		if got := windowFirstSampleRE.MatchString(tc.expr); got != tc.windows {
			t.Errorf("window form found %v in %s, want %v", got, tc.expr, tc.windows)
		}
	}
}

// TestClusterFirstRefusalAlertsFire runs promtool's unit tests for the six
// cluster alerts that page on a counter's first refusal
// (testdata/sandboxd-cluster-first-refusal.test.yaml, #2447): a first
// refusal fires at once and for 5 minutes, a later one and one after a
// restart fire through increase(), and one failed scrape or a gap of up to
// 5 minutes does not page again. The chart does not carry these alerts, so
// it runs on the setup rules only. Same tools rule as
// TestRootHelperRefusalAlertFires.
func TestClusterFirstRefusalAlertsFire(t *testing.T) {
	root := repoRoot(t)
	promtool := chartTool(t, "PROMTOOL", "promtool")
	tests := filepath.Join(root, "setup", "prometheus", "testdata", "sandboxd-cluster-first-refusal.test.yaml")
	if _, err := runTool(t, root, promtool, "test", "rules", tests); err != nil {
		t.Fatal(err)
	}
}
