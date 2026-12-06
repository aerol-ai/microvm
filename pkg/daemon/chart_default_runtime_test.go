package daemon

import (
	"cmp"
	"slices"
	"testing"

	"github.com/aerol-ai/microvm/pkg/models"
)

// A gateway or server places a create that names no runtime with its own
// default as the floor: only a worker whose own default is never weaker
// takes it (internal/cluster runtimeFor). So the chart gives server and
// gateway pods the SB_CONTAINER_RUNTIME the workers get, and sandboxd starts
// with it; with no default set, none of them carries one (docker on every
// node, the render unchanged).
func TestChartControlPodsCarryTheInstallDefaultRuntime(t *testing.T) {
	helm := chartHelm(t)
	for _, tc := range []struct {
		name  string
		flags []string
		want  string
	}{
		{"no default", nil, ""},
		{"worker.defaultRuntime", []string{"--set", "worker.defaultRuntime=gvisor"}, models.RuntimeGvisor},
		{"worker.extraEnv", []string{"--set", "worker.extraEnv.SB_CONTAINER_RUNTIME=gvisor"}, models.RuntimeGvisor},
		{"pod mode", []string{"--set", "install.mode=pod", "--set", "podMode.networkPolicyEnforced=true"}, models.RuntimeGvisor},
	} {
		t.Run(tc.name, func(t *testing.T) {
			out, err := renderChart(helm, append(slices.Clone(chartClusterFlags), tc.flags...)...)
			if err != nil {
				t.Fatal(err)
			}
			if got := controlEnv(t, out, "worker")["SB_CONTAINER_RUNTIME"]; got != tc.want {
				t.Fatalf("worker SB_CONTAINER_RUNTIME = %q, want %q", got, tc.want)
			}
			for _, role := range []string{"server", "gateway"} {
				if got := controlEnv(t, out, role)["SB_CONTAINER_RUNTIME"]; got != tc.want {
					t.Fatalf("%s SB_CONTAINER_RUNTIME = %q, want %q (the workers')", role, got, tc.want)
				}
				cfg, err := controlEnvLoad(t, out, role)
				if err != nil {
					t.Fatalf("sandboxd refuses the chart's %s: %v", role, err)
				}
				if want := cmp.Or(tc.want, models.RuntimeDocker); cfg.Runtime != want {
					t.Fatalf("%s starts with default %q, want %q", role, cfg.Runtime, want)
				}
			}
		})
	}
}
