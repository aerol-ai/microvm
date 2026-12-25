package daemon

import (
	"slices"
	"strings"
	"testing"
)

// A control-only cell's fleet ticket settings
// (cluster.orchestrator.controlOnly.fleet) reach the AerolCluster, which
// sets them on the servers. With none set the AerolCluster renders as
// before, and a value every server would refuse at start fails the install.
func TestChartControlOnlyFleet(t *testing.T) {
	helm := chartHelm(t)
	controlOnly := []string{"--set", "cluster.orchestrator.controlOnly.enabled=true", "--set", "identity.enabled=true"}
	// The chart passes a key through; the operator checks it
	// (fleetticket.ParseKey).
	const key = "MCowBQYDK2VwAyEA6mDy0Xjv1YEgtT54MxaLtSSCXhGzLRfYdoZ0wWGBQxA="
	render := func(t *testing.T, flags ...string) (string, error) {
		t.Helper()
		return renderChart(helm, append(slices.Concat(chartClusterFlags, flags), "--show-only", "templates/cluster.yaml")...)
	}

	out, err := render(t, controlOnly...)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(out, "fleet:") {
		t.Fatalf("a control-only cell with no fleet settings renders them:\n%s", out)
	}
	out, err = render(t, append(slices.Clone(controlOnly),
		"--set", "cluster.orchestrator.controlOnly.fleet.cellID=use1-acme-7",
		"--set", "cluster.orchestrator.controlOnly.fleet.ticketKey="+key)...)
	if err != nil {
		t.Fatal(err)
	}
	if want := "      fleet:\n        cellID: \"use1-acme-7\"\n        ticketKey: \"" + key + "\"\n"; !strings.Contains(out, want) {
		t.Fatalf("missing %q in:\n%s", want, out)
	}
	if strings.Contains(out, "ticketKeyNext") {
		t.Fatalf("ticketKeyNext rendered with none given:\n%s", out)
	}
	out, err = render(t, append(slices.Clone(controlOnly),
		"--set", "cluster.orchestrator.controlOnly.fleet.cellID=use1-acme-7",
		"--set", "cluster.orchestrator.controlOnly.fleet.ticketKeyNext="+key)...)
	if err != nil {
		t.Fatal(err)
	}
	if want := "      fleet:\n        cellID: \"use1-acme-7\"\n        ticketKeyNext: \"" + key + "\"\n"; !strings.Contains(out, want) {
		t.Fatalf("missing %q in:\n%s", want, out)
	}

	for _, tc := range []struct {
		name  string
		flags []string
		want  string
	}{
		{"fleet without controlOnly", []string{"--set", "cluster.orchestrator.controlOnly.fleet.cellID=use1-acme-7", "--set", "cluster.orchestrator.controlOnly.fleet.ticketKey=" + key},
			"cluster.orchestrator.controlOnly.fleet is for a control-only cell"},
		{"a key alone without controlOnly", []string{"--set", "cluster.orchestrator.controlOnly.fleet.ticketKey=" + key},
			"cluster.orchestrator.controlOnly.fleet is for a control-only cell"},
		{"no cell", append(slices.Clone(controlOnly), "--set", "cluster.orchestrator.controlOnly.fleet.ticketKey="+key),
			`fleet.cellID must be 1 to 63 of a-z, 0-9 and '-' (the cell's name in the fleet), got ""`},
		{"a cell in capitals", append(slices.Clone(controlOnly), "--set", "cluster.orchestrator.controlOnly.fleet.cellID=USE1", "--set", "cluster.orchestrator.controlOnly.fleet.ticketKey="+key),
			`fleet.cellID must be 1 to 63 of a-z, 0-9 and '-' (the cell's name in the fleet), got "USE1"`},
		{"a cell too long", append(slices.Clone(controlOnly), "--set", "cluster.orchestrator.controlOnly.fleet.cellID="+strings.Repeat("c", 64), "--set", "cluster.orchestrator.controlOnly.fleet.ticketKey="+key),
			"fleet.cellID must be 1 to 63"},
		{"no key", append(slices.Clone(controlOnly), "--set", "cluster.orchestrator.controlOnly.fleet.cellID=use1-acme-7"),
			"cluster.orchestrator.controlOnly.fleet needs ticketKey"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if _, err := render(t, tc.flags...); err == nil || !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("err = %v, want %q", err, tc.want)
			}
		})
	}
}
