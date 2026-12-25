package prometheus_test

import (
	"strings"
	"testing"
)

// A trial cell (cluster.orchestrator.controlOnly.trial): one server with
// caps on sandboxes and workers. The chart refuses what the operator
// refuses, when it renders: a trial that is not control-only, has no cap,
// runs more than one server or has a log disk, and one server with no
// trial. Without a trial the control-only cell renders no trial key.
func TestKubernetesChartTrialCell(t *testing.T) {
	root := repoRoot(t)
	helm := chartTool(t, "HELM", "helm")
	if v, _ := runTool(t, root, helm, "version", "--short"); !helmAtLeast(v, 3, 8) {
		t.Skipf("helm %s is older than 3.8, the chart's minimum", strings.TrimSpace(v))
	}
	control := []string{"mode=cluster", "cluster.zones={a,b,c}", "cluster.orchestrator.controlOnly.enabled=true", "identity.enabled=true"}
	caps := []string{"cluster.orchestrator.controlOnly.trial.maxSandboxes=50", "cluster.orchestrator.controlOnly.trial.maxWorkers=2"}
	with := func(base []string, sets ...string) []string { return append(append([]string{}, base...), sets...) }
	trial := with(with(control, caps...), "cluster.servers.count=1")

	for _, tc := range []struct {
		name string
		sets []string
		want string
	}{
		{"three servers", with(control, caps...), "trial runs one server: set cluster.servers.count to 1"},
		{"no worker cap", with(control, "cluster.servers.count=1", caps[0]), "a trial is never left without a cap"},
		{"a zero sandbox cap", with(trial, "cluster.orchestrator.controlOnly.trial.maxSandboxes=0"), "a trial is never left without a cap"},
		{"a log disk", with(trial, "cluster.servers.logStorage.size=10Gi"), "takes no cluster.servers.logStorage"},
		{"not control-only", with([]string{"mode=cluster", "cluster.zones={a,b,c}", "cluster.servers.count=1", "cluster.workerPools[0].name=g",
			"cluster.workerPools[0].machine.cpu=8", "cluster.workerPools[0].machine.memoryGiB=32"}, caps...), "trial is for a control-only cell"},
		{"one server, no trial", with(control, "cluster.servers.count=1"), "cluster.servers.count 1 is only for cluster.orchestrator.controlOnly.trial"},
	} {
		if _, err := renderChart(t, root, helm, tc.sets...); err == nil || !strings.Contains(err.Error(), tc.want) {
			t.Errorf("%s: rendered, or refused for another reason: %v", tc.name, err)
		}
	}

	docs, err := renderChart(t, root, helm, trial...)
	if err != nil {
		t.Fatalf("a trial: %v", err)
	}
	cells := docsOfKind(docs, "AerolCluster")
	if len(cells) != 1 {
		t.Fatalf("a trial rendered %d AerolClusters", len(cells))
	}
	spec := cells[0]["spec"]
	if got := dig(spec, "servers", "count"); got != 1 {
		t.Errorf("a trial's servers.count = %v, want 1", got)
	}
	if s, w := dig(spec, "orchestrator", "controlOnly", "trial", "maxSandboxes"), dig(spec, "orchestrator", "controlOnly", "trial", "maxWorkers"); s != 50 || w != 2 {
		t.Errorf("a trial's caps = %v sandboxes, %v workers; want 50 and 2", s, w)
	}

	docs, err = renderChart(t, root, helm, control...)
	if err != nil {
		t.Fatalf("a paid control-only cell: %v", err)
	}
	if got := dig(docsOfKind(docs, "AerolCluster")[0], "spec", "orchestrator", "controlOnly", "trial"); got != nil {
		t.Errorf("a paid control-only cell rendered trial %v", got)
	}
}
