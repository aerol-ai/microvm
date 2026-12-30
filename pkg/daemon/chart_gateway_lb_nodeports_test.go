package daemon

import (
	"slices"
	"strings"
	"testing"
)

// Issue #2684. cluster.gateways.service.allocateLoadBalancerNodePorts
// reaches the AerolCluster's gateways.service, which the operator copies
// to the gateways' LoadBalancer Service. Unset, the render carries no such
// key, so the Service keeps the Kubernetes default. A value that is not a
// bool fails the render, rather than reach the API server as a string.
func TestChartGatewayLoadBalancerNodePorts(t *testing.T) {
	helm := chartHelm(t)
	for _, tc := range []struct {
		name  string
		flags []string
		want  any // nil: no key
		fails string
	}{
		{name: "unset"},
		{name: "off", flags: []string{"--set", "cluster.gateways.service.allocateLoadBalancerNodePorts=false"}, want: false},
		{name: "on", flags: []string{"--set", "cluster.gateways.service.allocateLoadBalancerNodePorts=true"}, want: true},
		{name: "not a bool", flags: []string{"--set-string", "cluster.gateways.service.allocateLoadBalancerNodePorts=no"}, fails: "allocateLoadBalancerNodePorts must be true or false"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			out, err := renderChart(helm, slices.Concat(chartClusterFlags, tc.flags)...)
			if tc.fails != "" {
				if err == nil || !strings.Contains(err.Error(), tc.fails) {
					t.Fatalf("render err = %v, want %q", err, tc.fails)
				}
				return
			}
			if err != nil {
				t.Fatal(err)
			}
			var svc map[string]any
			for _, d := range chartDocs(t, out) {
				if d["kind"] == "AerolCluster" {
					svc = dig(d, "spec", "gateways", "service")
				}
			}
			if svc == nil {
				t.Fatal("the render has no AerolCluster gateways.service")
			}
			got, ok := svc["allocateLoadBalancerNodePorts"]
			if (tc.want == nil) == ok || (ok && got != tc.want) {
				t.Fatalf("gateways.service.allocateLoadBalancerNodePorts = %v (present %v), want %v", got, ok, tc.want)
			}
		})
	}
}

// A control-only cell's link Service takes the same setting
// (cluster.orchestrator.controlOnly.linkService), which the operator
// applies the same way: rendered only when set, and only as a bool.
func TestChartLinkServiceLoadBalancerNodePorts(t *testing.T) {
	helm := chartHelm(t)
	controlOnly := []string{"--set", "cluster.orchestrator.controlOnly.enabled=true", "--set", "identity.enabled=true"}
	const key = "cluster.orchestrator.controlOnly.linkService.allocateLoadBalancerNodePorts"
	for _, tc := range []struct {
		name  string
		flags []string
		want  any // nil: no key
		fails string
	}{
		{name: "unset"},
		{name: "off", flags: []string{"--set", key + "=false"}, want: false},
		{name: "not a bool", flags: []string{"--set-string", key + "=no"}, fails: key + " must be true or false"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			out, err := renderChart(helm, slices.Concat(chartClusterFlags, controlOnly, tc.flags)...)
			if tc.fails != "" {
				if err == nil || !strings.Contains(err.Error(), tc.fails) {
					t.Fatalf("render err = %v, want %q", err, tc.fails)
				}
				return
			}
			if err != nil {
				t.Fatal(err)
			}
			var link map[string]any
			for _, d := range chartDocs(t, out) {
				if d["kind"] == "AerolCluster" {
					link = dig(d, "spec", "orchestrator", "controlOnly", "linkService")
				}
			}
			if link == nil {
				t.Fatal("the render has no AerolCluster controlOnly.linkService")
			}
			got, ok := link["allocateLoadBalancerNodePorts"]
			if (tc.want == nil) == ok || (ok && got != tc.want) {
				t.Fatalf("linkService.allocateLoadBalancerNodePorts = %v (present %v), want %v", got, ok, tc.want)
			}
		})
	}
}
