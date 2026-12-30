package daemon

import (
	"slices"
	"strings"
	"testing"
)

// A remote cell's gateways serve the API in plain HTTP until the cell has
// an edge, so their Service is ClusterIP unless the values ask for more.
// A cell that runs its own orchestrator keeps LoadBalancer, and a type
// that is set always wins. The notes say why, and on an upgrade, that
// the default was LoadBalancer up to chart 0.8.1.
func TestChartGatewayServiceTypeDefault(t *testing.T) {
	helm := chartHelm(t)
	for _, tc := range []struct {
		name  string
		flags []string
		want  string
	}{
		{"own orchestrator", chartClusterFlags, "LoadBalancer"},
		{"own orchestrator, ClusterIP asked", slices.Concat(chartClusterFlags, []string{"--set", "cluster.gateways.service.type=ClusterIP"}), "ClusterIP"},
		{"remote cell", remoteCellFlags, "ClusterIP"},
		{"remote cell, LoadBalancer asked", slices.Concat(remoteCellFlags, []string{"--set", "cluster.gateways.service.type=LoadBalancer"}), "LoadBalancer"},
		{"remote cell, NodePort asked", slices.Concat(remoteCellFlags, []string{"--set", "cluster.gateways.service.type=NodePort"}), "NodePort"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			out, err := renderChart(helm, tc.flags...)
			if err != nil {
				t.Fatal(err)
			}
			got := ""
			for _, d := range chartDocs(t, out) {
				if d["kind"] == "AerolCluster" {
					got, _ = dig(d, "spec", "gateways", "service")["type"].(string)
				}
			}
			if got != tc.want {
				t.Fatalf("gateways.service.type = %q, want %q", got, tc.want)
			}
		})
	}

	const line = "A remote cell's gateways get a ClusterIP Service by default"
	if n := renderNotes(t, helm, remoteCellFlags...); !strings.Contains(n, line) || strings.Contains(n, "Up to chart 0.8.1") {
		t.Errorf("remote cell notes:\n%s", n)
	}
	if n := renderNotes(t, helm, append(slices.Clone(remoteCellFlags), "--is-upgrade")...); !strings.Contains(n, "Up to chart 0.8.1 this default was LoadBalancer") {
		t.Errorf("remote cell upgrade notes:\n%s", n)
	}
	for _, flags := range [][]string{chartClusterFlags, slices.Concat(remoteCellFlags, []string{"--set", "cluster.gateways.service.type=LoadBalancer"})} {
		if n := renderNotes(t, helm, flags...); strings.Contains(n, line) {
			t.Errorf("notes with no default to explain:\n%s", n)
		}
	}
}
