package daemon

import (
	"slices"
	"strings"
	"testing"
)

// A control-only cell takes the edge state report of the data plane it
// serves only for the Aerol name the values give it (Phase 6 item 2,
// errata E-3): cluster.orchestrator.controlOnly.edgeDomain, edgeDeny,
// edgeHostZones and allowSharedCloudZone (#2207) reach the AerolCluster,
// which sets them on the servers.
// With none set, the AerolCluster renders as before.
func TestChartControlOnlyEdgeState(t *testing.T) {
	helm := chartHelm(t)
	controlOnly := []string{"--set", "cluster.orchestrator.controlOnly.enabled=true", "--set", "identity.enabled=true"}
	render := func(t *testing.T, flags ...string) string {
		t.Helper()
		out, err := renderChart(helm, append(slices.Concat(chartClusterFlags, controlOnly, flags), "--show-only", "templates/cluster.yaml")...)
		if err != nil {
			t.Fatal(err)
		}
		return out
	}

	if out := render(t); strings.Contains(out, "edgeDomain") || strings.Contains(out, "edgeDeny") || strings.Contains(out, "edgeHostZones") || strings.Contains(out, "allowSharedCloudZone") {
		t.Fatalf("a control-only cell with no Aerol name renders the edge settings:\n%s", out)
	}
	out := render(t,
		"--set", "cluster.orchestrator.controlOnly.edgeDomain=acme.aerol.cloud",
		"--set", "cluster.orchestrator.controlOnly.edgeDeny={44.200.0.0/16,aerol-edge-1.elb.us-east-1.amazonaws.com}",
		"--set", "cluster.orchestrator.controlOnly.edgeHostZones={elb.us-east-1.amazonaws.com,lb.bank.example.com}",
		"--set", "cluster.orchestrator.controlOnly.allowSharedCloudZone=true")
	for _, want := range []string{
		`      edgeDomain: "acme.aerol.cloud"`,
		"      edgeDeny:\n        - \"44.200.0.0/16\"\n        - \"aerol-edge-1.elb.us-east-1.amazonaws.com\"",
		"      edgeHostZones:\n        - \"elb.us-east-1.amazonaws.com\"\n        - \"lb.bank.example.com\"\n      allowSharedCloudZone: true",
	} {
		if !strings.Contains(out, want) {
			t.Fatalf("missing %q in:\n%s", want, out)
		}
	}
}

// edge.records reaches the AerolCluster when it is not manual, so the
// operator of a remote cell with an Aerol name (aerol) writes its edge
// state report for its gateways to send to the orchestrator. manual, the
// default, renders as before.
func TestChartEdgeRecordsReachTheCluster(t *testing.T) {
	helm := chartHelm(t)
	for _, tc := range []struct {
		records string // "" keeps the default
		want    string // "" for no records line
	}{
		{},
		{records: "manual"},
		{records: "externalDNS", want: `    records: "externalDNS"`},
		{records: "aerol", want: `    records: "aerol"`},
	} {
		t.Run("records="+tc.records, func(t *testing.T) {
			flags := slices.Concat(chartClusterFlags, chartEdgeFlags)
			if tc.records != "" {
				flags = append(flags, "--set", "edge.records="+tc.records)
			}
			out, err := renderChart(helm, append(flags, "--show-only", "templates/cluster.yaml")...)
			if err != nil {
				t.Fatal(err)
			}
			if !strings.Contains(out, "  edge:\n") {
				t.Fatalf("no edge in:\n%s", out)
			}
			if got := strings.Contains(out, "records:"); got != (tc.want != "") || !strings.Contains(out, tc.want) {
				t.Fatalf("records line: want %q in:\n%s", tc.want, out)
			}
		})
	}
}
