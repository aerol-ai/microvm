package daemon

import (
	"os"
	"path/filepath"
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
	if n := renderNotes(t, helm, append(slices.Clone(remoteCellFlags), "--is-upgrade")...); !strings.Contains(n, "Up to chart 0.8.1 this default was LoadBalancer. A gateway Service that is a") {
		t.Errorf("remote cell upgrade notes:\n%s", n)
	}
	for _, flags := range [][]string{chartClusterFlags, slices.Concat(remoteCellFlags, []string{"--set", "cluster.gateways.service.type=LoadBalancer"})} {
		if n := renderNotes(t, helm, flags...); strings.Contains(n, line) {
			t.Errorf("notes with no default to explain:\n%s", n)
		}
	}
}

// On an upgrade, a remote cell whose gateway Service is a LoadBalancer
// already (the default up to chart 0.8.1) keeps it, so its address is
// not lost: the chart looks the Service up by the name the operator
// gives it. helm template has no cluster, so only the lookup itself can
// be checked here, against the operator's name for the Service.
func TestChartGatewayServiceKeepsAnExistingLoadBalancer(t *testing.T) {
	tmpl, err := os.ReadFile(filepath.Join("..", "..", "charts", "aerolvm", "templates", "cluster.yaml"))
	if err != nil {
		t.Fatal(err)
	}
	for _, w := range []string{`lookup "v1" "Service" .Release.Namespace (printf "%s-gateway" .Values.cluster.name)`,
		`if and $isRemote (eq (dig "spec" "type" "" $existing) "LoadBalancer")`} {
		if !strings.Contains(string(tmpl), w) {
			t.Errorf("cluster.yaml lacks %s", w)
		}
	}
	op, err := os.ReadFile(filepath.Join("..", "..", "operator", "internal", "controller", "podspec.go"))
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(op), `func GatewayService(cluster string) string { return cluster + "-gateway" }`) {
		t.Error("the operator no longer names the gateways' Service <cluster>-gateway: change the chart's lookup with it")
	}
}
