package prometheus_test

import (
	"fmt"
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
	promSelector = `[a-zA-Z_:][a-zA-Z0-9_:]*(?:\s*\{(?:[^}"]|"(?:[^"\\]|\\.)*")*\})?`
	// promQuoted is a quoted string, blanked before the keyword checks so
	// a label value never reads as one.
	promQuoted = regexp.MustCompile(`"(?:[^"\\]|\\.)*"`)
	// offsetWord is an offset modifier. PromQL keywords take any case.
	offsetWord = regexp.MustCompile(`(?i)\boffset\b`)
	// unlessWord is the set operator, and setOperator any that ends the
	// operand after it.
	unlessWord  = regexp.MustCompile(`(?i)\bunless\b`)
	setOperator = regexp.MustCompile(`(?i)\b(?:or|and|unless)\b`)
	// overTimeCall is a call to one of the *_over_time functions.
	overTimeCall = regexp.MustCompile(`(?i)\b([a-z_]+_over_time)\s*\(`)
	// firstSampleWindow is "x unless max_over_time(y[W] offset O)"; it
	// captures the selectors x and y, W and O.
	firstSampleWindow = regexp.MustCompile(`(?i)(` + promSelector + `)\s*(?:>\s*0\s*)?unless\s+max_over_time\(\s*(` + promSelector + `)\s*\[([0-9]+[smhd])\]\s*offset\s+([0-9]+[smhd])\s*\)`)
)

// firstSampleProblems lists what in a rule expression can page again after
// a failed scrape, and counts its first-event windows. It holds every rule,
// not only the ones with a first-event clause today, so a new alert cannot
// bring the instant form back in another shape:
//   - an offset that does not follow a range "[...]" reads one instant,
//     wherever it is (inside count by, in capitals, or on its own);
//   - after unless, only max_over_time may look back over a window: any
//     other *_over_time either ends on the stale marker (last_over_time) or
//     says nothing about whether a sample was there;
//   - a window reads the series that fires: the same selector, or the same
//     metric with no matchers (which matches the same series), over as long
//     as its offset.
func firstSampleProblems(expr string) (problems []string, windows int) {
	expr = strings.Join(strings.Fields(expr), " ")
	blank := promQuoted.ReplaceAllStringFunc(expr, func(s string) string { return strings.Repeat("_", len(s)) })
	for _, at := range offsetWord.FindAllStringIndex(blank, -1) {
		if before := strings.TrimRight(blank[:at[0]], " "); !strings.HasSuffix(before, "]") {
			problems = append(problems, fmt.Sprintf("an offset at an instant (%q): use a range, max_over_time(x[W] offset W)", strings.TrimSpace(expr[max(0, at[0]-40):at[1]])))
		}
	}
	for _, at := range unlessWord.FindAllStringIndex(blank, -1) {
		operand := blank[at[1]:]
		if end := setOperator.FindStringIndex(operand); end != nil {
			operand = operand[:end[0]]
		}
		for _, m := range overTimeCall.FindAllStringSubmatch(operand, -1) {
			if strings.ToLower(m[1]) != "max_over_time" {
				problems = append(problems, fmt.Sprintf("%s after unless: a first-event window is max_over_time", m[1]))
			}
		}
	}
	for _, m := range firstSampleWindow.FindAllStringSubmatch(expr, -1) {
		windows++
		fires, reads := strings.ReplaceAll(m[1], " ", ""), strings.ReplaceAll(m[2], " ", "")
		metric, _, _ := strings.Cut(fires, "{")
		if reads != fires && reads != metric {
			problems = append(problems, fmt.Sprintf("pages on %s, but its window reads %s", m[1], m[2]))
		}
		if m[3] != m[4] {
			problems = append(problems, fmt.Sprintf("looks back over [%s] at offset %s; want the same, as every first-event clause", m[3], m[4]))
		}
	}
	return problems, windows
}

// TestFirstSampleClausesLookBackOverAWindow holds every alert of
// setup/prometheus/sandboxd-alerts.yml and of the chart's rules to the
// window form (#2447), with firstSampleProblems. It also counts the windows,
// so a rewrite the expressions no longer match fails here rather than
// passing quietly. promtool proves the form per alert: each one's testdata
// has a failed scrape that must not page.
func TestFirstSampleClausesLookBackOverAWindow(t *testing.T) {
	root := repoRoot(t)
	for _, f := range []struct {
		name, path string
		// The windows the file has: 19 alerts (#2447), the two WASM
		// spill alerts (#2446), SandboxdGatewayRootChanged (#2004),
		// SandboxdAuditMoveHandoffUnpinned (#2610),
		// SandboxdAuditMoveImportUnwitnessed (#2705's follow-up), the two
		// node-forward alerts (#2406) and SandboxdActionLogGap,
		// SandboxdActionLogFork, SandboxdActionLogChainBreak,
		// SandboxdActionLogExportRewound,
		// SandboxdActionLogExportCursorLost and
		// SandboxdActionLogCommandUnlogged (BYOC Phase 4g) in setup, 13,
		// 2, 1, 1, 1, 2 and 6 in the chart. Then the four of #2671's review:
		// SandboxdActionLogCommandUnverified, the two of
		// SandboxdActionLogCommandNotRecorded and
		// SandboxdActionLogIndexRestarted, in both, and
		// SandboxdActionLogCellVersionsDown (#2691), in both.
		windows int
	}{
		{"setup/prometheus/sandboxd-alerts.yml", filepath.Join(root, "setup", "prometheus", "sandboxd-alerts.yml"), 37},
		{"charts/aerolvm/monitoring/rules.yaml", chartRulesPath(root), 31},
	} {
		windows := 0
		for name, r := range alertsByName(t, f.path) {
			problems, n := firstSampleProblems(r.Expr)
			windows += n
			for _, p := range problems {
				t.Errorf("%s: %s: %s", f.name, name, p)
			}
		}
		if windows != f.windows {
			t.Errorf("%s: %d first-event windows, want %d. A new one: raise the count, and give its testdata a failed scrape that must not page", f.name, windows, f.windows)
		}
	}
}

// TestFirstSampleLintCatchesTheInstantForm runs firstSampleProblems on the
// shapes it must tell apart, so a change to it that stops catching one
// fails here. The review of #2448 found the last six instant shapes.
func TestFirstSampleLintCatchesTheInstantForm(t *testing.T) {
	for _, tc := range []struct {
		expr    string
		problem bool
		windows int
	}{
		// The instant form, in every shape found so far.
		{`count by (instance, key) (a_total unless a_total offset 15m)`, true, 0},
		{`count by (instance) (a_total{key=~"x|y"} unless a_total{key=~"x|y"} offset 5m)`, true, 0},
		{`count by (instance, key) (a_total{key!~"r"} unless a_total offset 15m)`, true, 0},
		{`count (a_total unless on (instance) a_total offset 5m)`, true, 0},
		{`count (a_total unless (a_total offset 5m))`, true, 0},
		{`count (a_total{key="DELETE /v1/sandboxes/{id}"} unless a_total{key="DELETE /v1/sandboxes/{id}"} offset 5m)`, true, 0},
		{`count by (instance) (a_total unless on (instance) count by (instance) (a_total offset 5m))`, true, 0},
		{`count by (instance) (a_total UNLESS a_total offset 5m)`, true, 0},
		{`count by (instance) (a_total unless a_total OFFSET 5m)`, true, 0},
		{`count by (instance) (a_total unless last_over_time(a_total[1m] offset 5m))`, true, 0},
		{`count by (instance) (a_total unless min_over_time(a_total[5m] offset 5m))`, true, 0},
		// A window that reads another series, or another span.
		{`count by (instance, key2) (a_total{key="o"} unless max_over_time(a_total{key="n"}[5m] offset 5m))`, true, 1},
		{`count by (instance) (a_total unless max_over_time(b_total[5m] offset 5m))`, true, 1},
		{`count by (instance) (a_total unless max_over_time(a_total[1m] offset 5m))`, true, 1},
		// The window form, and what the lint must leave alone.
		{`count by (instance) (a_total > 0 unless max_over_time(a_total[15m] offset 15m))`, false, 1},
		{`count by (instance, key) (a_total{key!~"r"} unless max_over_time(a_total[15m] offset 15m))`, false, 1},
		{`count by (instance) (a_total{key=~"x|y"} unless max_over_time(a_total{key=~"x|y"}[15m] offset 15m))`, false, 1},
		{`count by (instance, key) (a_total{key="DELETE /v1/sandboxes/{id}"} unless max_over_time(a_total{key="DELETE /v1/sandboxes/{id}"}[5m] offset 5m))`, false, 1},
		{`sum by (instance) (increase(a_total[15m])) > 0 or count by (instance) (a_total unless max_over_time(a_total[15m] offset 15m))`, false, 1},
		{`sum(rate(a_total[1d] offset 15m)) > 0`, false, 0},
		{`node_timex_offset_seconds > 0.05`, false, 0},
		{`a_total{key="x offset y"} > 0`, false, 0},
		{`sum(min_over_time(a[1h])) > 0 unless on (n) sum(increase(b[1h])) > 0`, false, 0},
		{`(a > 0) unless on (n) (min by (n) (max_over_time(b[15m]) - time()) > 1)`, false, 0},
	} {
		problems, windows := firstSampleProblems(tc.expr)
		if got := len(problems) > 0; got != tc.problem {
			t.Errorf("%s: problems %q, want any: %v", tc.expr, problems, tc.problem)
		}
		if windows != tc.windows {
			t.Errorf("%s: %d windows, want %d", tc.expr, windows, tc.windows)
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
