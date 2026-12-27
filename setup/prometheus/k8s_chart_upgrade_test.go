package prometheus_test

import (
	"strings"
	"testing"
)

// cluster.upgrade.retryFailed (#2385) reaches the AerolCluster's
// spec.upgrade.retryFailed: true by default, false when set, and true
// when the key is missing, as in values kept from an older release with
// --reuse-values (the CRD's default is true too).
func TestKubernetesChartUpgradeRetryFailed(t *testing.T) {
	root := repoRoot(t)
	helm := chartTool(t, "HELM", "helm")
	if v, _ := runTool(t, root, helm, "version", "--short"); !helmAtLeast(v, 3, 8) {
		t.Skipf("helm %s is older than 3.8, the chart's minimum", strings.TrimSpace(v))
	}
	base := []string{"mode=cluster", "cluster.zones={a,b,c}", "cluster.workerPools[0].name=g",
		"cluster.workerPools[0].machine.cpu=8", "cluster.workerPools[0].machine.memoryGiB=32"}
	for _, tc := range []struct {
		name string
		set  []string
		want bool
	}{
		{"the default", nil, true},
		{"false", []string{"cluster.upgrade.retryFailed=false"}, false},
		{"true", []string{"cluster.upgrade.retryFailed=true"}, true},
		{"values from an older release", []string{"cluster.upgrade=null"}, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			docs, err := renderChart(t, root, helm, append(append([]string{}, base...), tc.set...)...)
			if err != nil {
				t.Fatal(err)
			}
			cells := docsOfKind(docs, "AerolCluster")
			if len(cells) != 1 {
				t.Fatalf("%d AerolClusters", len(cells))
			}
			if got := dig(cells[0]["spec"], "upgrade", "retryFailed"); got != tc.want {
				t.Fatalf("spec.upgrade.retryFailed = %#v, want %v", got, tc.want)
			}
		})
	}
}
