package daemon

import (
	"slices"
	"testing"
)

// Raw TCP ports are served on a host port of the pod, which no Service
// publishes, so the chart refuses them unless edge.exposeTCP opens them
// for clients inside the cluster. Without the edge nothing serves them, so
// the value alone opens nothing. Opened, their answer has no public
// address (SB_TCP_PUBLIC_URL=false, #2072).
func TestChartExposeTCP(t *testing.T) {
	helm := chartHelm(t)
	on := []string{"--set", "edge.exposeTCP=true"}
	for _, tc := range []struct {
		name    string
		flags   []string
		cluster bool
		want    string
	}{
		{name: "single mode", want: "false"},
		{name: "single mode with the edge", flags: chartEdgeFlags, want: "false"},
		{name: "single mode with the edge and exposeTCP", flags: slices.Concat(chartEdgeFlags, on), want: "true"},
		{name: "exposeTCP without the edge", flags: on, want: "false"},
		{name: "cluster mode with the edge", flags: slices.Concat(chartClusterFlags, chartEdgeFlags), cluster: true, want: "false"},
		{name: "cluster mode with the edge and exposeTCP", flags: slices.Concat(chartClusterFlags, chartEdgeFlags, on), cluster: true, want: "true"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			out, err := renderChart(helm, tc.flags...)
			if err != nil {
				t.Fatal(err)
			}
			envs := map[string]map[string]string{"the worker": workerEnv(t, out, "agent")}
			if tc.cluster {
				envs["the gateway"] = controlEnv(t, out, "gateway")
				envs["the server"] = controlEnv(t, out, "server")
			}
			for who, env := range envs {
				if got, ok := env["SB_EXPOSE_TCP"]; !ok || got != tc.want {
					t.Errorf("%s has SB_EXPOSE_TCP=%q (set %v), want %q", who, got, ok, tc.want)
				}
				// Opened, the answer leaves out tcp://<domain>, which no
				// Service publishes (#2072). Off, nothing is answered, so
				// the setting is not written.
				got, ok := env["SB_TCP_PUBLIC_URL"]
				if wantSet := tc.want == "true"; ok != wantSet || (ok && got != "false") {
					t.Errorf("%s has SB_TCP_PUBLIC_URL=%q (set %v), want it set to false only with exposeTCP", who, got, ok)
				}
			}
		})
	}
}
