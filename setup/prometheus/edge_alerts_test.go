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

// edgeSetupAlerts are the sandboxd.edge group's alerts and the one metric
// each reads (plans/managed-sandbox-plane.md ER15, Phase 7 item 8; review
// of #1940, P2-1 and P3-4; the edge lab's Caddy wedge).
var edgeSetupAlerts = map[string]string{
	"SandboxdEdgeCertExpiring":      "aerolvm_edge_cert_not_after_unix",
	"SandboxdEdgeCertReloadFailing": "aerolvm_edge_cert_reload_failures_total",
	"SandboxdEdgeCertWrongNames":    "aerolvm_edge_cert_names_missing",
	"SandboxdEdgeTLSDown":           "aerolvm_edge_tls_ok",
	"SandboxdEdgeCertReadFailing":   "aerolvm_edge_cert_read_failures_total",
}

// edgeSetupSeverity is critical for an edge that serves no TLS at all
// (every client fails now) and warning for the rest.
func edgeSetupSeverity(alert string) string {
	if alert == "SandboxdEdgeTLSDown" {
		return "critical"
	}
	return "warning"
}

// TestEdgeCertAlertRule lints the edge certificate alerts: they are the
// only rules of their group, each is complete, reads only its metric
// (which the Go tree registers) and has its runbook_url on a heading of
// setup/runbooks/kubernetes.md. The expiry alert ignores a sandboxd that
// has read no certificate yet and keeps firing once the certificate has
// expired. promtool proves the expressions in TestEdgeCertAlertFires.
func TestEdgeCertAlertRule(t *testing.T) {
	root := repoRoot(t)
	raw, err := os.ReadFile(filepath.Join(root, "setup", "prometheus", "sandboxd-alerts.yml"))
	if err != nil {
		t.Fatal(err)
	}
	var rules ruleFile
	if err := yaml.Unmarshal(raw, &rules); err != nil {
		t.Fatalf("sandboxd-alerts.yml does not parse: %v", err)
	}
	runbook, err := os.ReadFile(filepath.Join(root, "setup", "runbooks", "kubernetes.md"))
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
	const runbookURL = "https://github.com/aerol-ai/microvm/blob/main/setup/runbooks/kubernetes.md#"

	var found []string
	for _, g := range rules.Groups {
		if g.Name != "sandboxd.edge" {
			continue
		}
		for _, r := range g.Rules {
			metric, ok := edgeSetupAlerts[r.Alert]
			if !ok {
				t.Errorf("unexpected alert %q in the edge group", r.Alert)
				continue
			}
			found = append(found, r.Alert)
			if r.For == "" || r.Labels["severity"] != edgeSetupSeverity(r.Alert) || r.Labels["component"] != "edge" ||
				r.Annotations["summary"] == "" || r.Annotations["description"] == "" {
				t.Errorf("incomplete rule %+v", r)
			}
			anchor, ok := strings.CutPrefix(r.Annotations["runbook_url"], runbookURL)
			if !ok || anchor != strings.ToLower(r.Alert) || !anchors[anchor] {
				t.Errorf("%s: runbook_url %q is not its own heading of kubernetes.md", r.Alert, r.Annotations["runbook_url"])
			}
			for _, name := range metricRE.FindAllString(r.Expr, -1) {
				if name != metric || !registered[name] {
					t.Errorf("%s queries %s; want %s, registered in the Go tree", r.Alert, name, metric)
				}
			}
			if r.Alert == "SandboxdEdgeTLSDown" && r.For != "10m" {
				// One failed handshake is not an outage; 10 in a row is.
				t.Errorf("SandboxdEdgeTLSDown waits %q, want 10m of failed handshakes", r.For)
			}
			if r.Alert != "SandboxdEdgeCertExpiring" {
				continue
			}
			// 0 is "no certificate read yet", not an expiry in 1970.
			if !strings.Contains(r.Expr, "aerolvm_edge_cert_not_after_unix > 0") {
				t.Errorf("the expression lost its not-read-yet guard: %s", r.Expr)
			}
			// SandboxdClusterCertExpiring's "> time()" clause stops it at
			// expiry; an expired edge certificate must still page.
			if strings.Contains(r.Expr, "> time()") {
				t.Errorf("the expression stops firing once the certificate expires: %s", r.Expr)
			}
		}
	}
	sort.Strings(found)
	if got := strings.Join(found, ","); got != "SandboxdEdgeCertExpiring,SandboxdEdgeCertReadFailing,SandboxdEdgeCertReloadFailing,SandboxdEdgeCertWrongNames,SandboxdEdgeTLSDown" {
		t.Fatalf("group sandboxd.edge has %s", got)
	}
}

// Review of #1940, P2-R2-1: in cluster mode each worker runs an edge
// too, and deleting a worker's pod ends its sandboxes. So the TLSDown
// alerts and the runbook's fix for the Caddy wedge send a pod with
// sandboxes to an in-place restart of its edge, then its sandboxd (a new
// Caddy has no sandbox routes until sandboxd starts). The runbook's two
// steps are checked by TestWedgeStepsSignalOneProcess: when the pod's
// containers share one process list, it also holds process 1 (the pause
// process: a signal to it ends every sandbox) and every process of the
// pod's container sandboxes (P2-R3-1).
func TestEdgeTLSDownKeepsSandboxes(t *testing.T) {
	root := repoRoot(t)
	descriptions := map[string]string{}
	for _, g := range loadChartRules(t, root).Groups {
		for _, r := range g.Rules {
			if r.Alert == "AerolVMEdgeTLSDown" {
				descriptions[r.Alert] = r.Annotations["description"]
			}
		}
	}
	raw, err := os.ReadFile(filepath.Join(root, "setup", "prometheus", "sandboxd-alerts.yml"))
	if err != nil {
		t.Fatal(err)
	}
	var vm ruleFile
	if err := yaml.Unmarshal(raw, &vm); err != nil {
		t.Fatal(err)
	}
	for _, g := range vm.Groups {
		for _, r := range g.Rules {
			if r.Alert == "SandboxdEdgeTLSDown" {
				descriptions[r.Alert] = r.Annotations["description"]
			}
		}
	}
	for _, alert := range []string{"AerolVMEdgeTLSDown", "SandboxdEdgeTLSDown"} {
		d := descriptions[alert]
		if d == "" {
			t.Errorf("%s: no description", alert)
			continue
		}
		if strings.Contains(d, "restart the pod") || strings.Contains(d, "delete the pod") {
			t.Errorf("%s tells people to end the pod, and with it its sandboxes: %s", alert, d)
		}
		if !strings.Contains(d, "then sandboxd") && !strings.Contains(d, "then its sandboxd") {
			t.Errorf("%s does not say to restart sandboxd after the edge, so sandbox links stay down: %s", alert, d)
		}
	}
	if d := descriptions["AerolVMEdgeTLSDown"]; !strings.Contains(d, "worker") || !strings.Contains(d, "gateway") {
		t.Errorf("AerolVMEdgeTLSDown does not tell a gateway from a worker: %s", d)
	}

	section := wedgeSection(t, root)
	for _, line := range strings.Split(section, "\n") {
		if strings.Contains(line, "delete pod") && !strings.Contains(line, "app.kubernetes.io/component=gateway") {
			t.Errorf("the wedge fix deletes a pod that is not a gateway: %s", line)
		}
	}
}

// wedgeSection is the runbook's entry for the Caddy wedge, up to the
// next alert.
func wedgeSection(t *testing.T, root string) string {
	t.Helper()
	runbook, err := os.ReadFile(filepath.Join(root, "setup", "runbooks", "kubernetes.md"))
	if err != nil {
		t.Fatal(err)
	}
	_, section, ok := strings.Cut(string(runbook), "\n### The edge stops serving TLS about an hour after a refused certificate\n")
	if !ok {
		t.Fatal("the runbook lost the wedge section")
	}
	section, _, _ = strings.Cut(section, "\n## ")
	return section
}

// wedgeStep is one of the runbook's two worker steps: the kubectl line
// that runs it, and the script it hands to sh -c in the pod.
type wedgeStep struct {
	line, script string
}

// wedgeSteps finds the two steps in the wedge section: the debug
// container's (step 1, Caddy) and the agent's (step 2, sandboxd).
func wedgeSteps(t *testing.T, section string) (caddy, sandboxd wedgeStep) {
	t.Helper()
	for _, line := range strings.Split(section, "\n") {
		_, rest, ok := strings.Cut(line, " -- sh -c '")
		if !ok {
			continue
		}
		end := strings.LastIndex(rest, "'")
		if end < 0 {
			t.Fatalf("unterminated script: %s", line)
		}
		step := wedgeStep{line: line, script: rest[:end]}
		switch {
		case strings.Contains(line, " debug ") && strings.Contains(line, "--target=edge"):
			caddy = step
		case strings.Contains(line, " exec ") && strings.Contains(line, " -c agent "):
			sandboxd = step
		}
	}
	if caddy.script == "" || sandboxd.script == "" {
		t.Fatalf("the wedge fix lacks a step: edge %q, agent %q", caddy.line, sandboxd.line)
	}
	return caddy, sandboxd
}

// Review of #1940, P2-R3-1: in a pod whose containers share one process
// list, the list holds every process of the pod's container sandboxes,
// and a customer's program can be named caddy or sandboxd. pkill by name
// quit them too. So each step picks only a container's first process
// (-P 0: its parent is outside the pod), lists what matched, and signals
// only when exactly one process matched. TestWedgeStepsRun runs the two
// scripts.
func TestWedgeStepsSignalOneProcess(t *testing.T) {
	section := wedgeSection(t, repoRoot(t))
	if strings.Contains(section, "pkill") {
		t.Error("the wedge fix uses pkill, which signals every match")
	}
	if m := regexp.MustCompile(`kill\s+(-[A-Z]+\s+)?[0-9]`).FindString(section); m != "" {
		t.Errorf("the wedge fix signals a process number typed in (%q): in a pod with one process list, 1 is the pause process", m)
	}
	caddy, sandboxd := wedgeSteps(t, section)
	pgrep := regexp.MustCompile(`pgrep [^;)]*`)
	for _, s := range []struct {
		name   string
		step   wedgeStep
		match  string
		signal string
	}{
		{"step 1", caddy, "-x caddy", "kill -QUIT $1"},
		{"step 2", sandboxd, "-x -f sandboxd", "kill -TERM $1"},
	} {
		calls := pgrep.FindAllString(s.step.script, -1)
		if len(calls) < 2 {
			t.Errorf("%s does not both list and count its matches: %s", s.name, s.step.script)
		}
		for _, c := range calls {
			if !strings.Contains(c, "-P 0") || !strings.HasSuffix(strings.TrimSpace(c), s.match) {
				t.Errorf("%s: %q does not take only a container's first process named by %q", s.name, c, s.match)
			}
		}
		for _, want := range []string{"set -- $(pgrep ", "pgrep -a ", "[ $# = 1 ] || {", "exit 1; }", s.signal} {
			if !strings.Contains(s.step.script, want) {
				t.Errorf("%s lacks %q: %s", s.name, want, s.step.script)
			}
		}
		if strings.Contains(s.step.script, "'") {
			t.Errorf("%s has a quote inside its single-quoted script: %s", s.name, s.step.script)
		}
		// $1 is the one match pgrep counted, and nothing else sets it: an
		// edit such as "set -- -1" before the kill would signal every
		// process the user may signal (review of #1940, P3-R4-1).
		if n := strings.Count(s.step.script, "set --"); n != 1 {
			t.Errorf("%s sets its arguments %d times, want once, from pgrep: %s", s.name, n, s.step.script)
		}
	}
	// kubectl debug -i attaches after a short script has already printed
	// (seen on the lab), so its output is read from the log instead.
	if !strings.Contains(section, "logs -f $pod -c $dbg") || !strings.Contains(caddy.line, "--container=$dbg") {
		t.Error("step 1 does not show the debug container's output: an operator cannot see what matched or whether it stopped")
	}
}

// TestEdgeCertAlertFires runs promtool's unit tests for the alerts
// (testdata/sandboxd-edge-cert.test.yaml). The chart's per-cluster
// versions are in testdata/k8s-chart-rules.test.yaml. It needs promtool
// on PATH (or PROMTOOL), and skips without it unless
// AEROLVM_CHART_TOOLS=require.
func TestEdgeCertAlertFires(t *testing.T) {
	root := repoRoot(t)
	promtool := chartTool(t, "PROMTOOL", "promtool")
	tests := filepath.Join(root, "setup", "prometheus", "testdata", "sandboxd-edge-cert.test.yaml")
	if _, err := runTool(t, root, promtool, "test", "rules", tests); err != nil {
		t.Fatal(err)
	}
}
