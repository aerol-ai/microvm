package daemon

import (
	"strings"
	"testing"

	"github.com/aerol-ai/microvm/internal/config"
)

// worker.firecracker.snapshotIOCgroup sets SB_FIRECRACKER_SNAPSHOT_IO_CGROUP
// on a KVM worker's agent, and nothing when it is off, so a chart that
// leaves it alone renders as before (TestChartDefaultRendersUnchanged holds
// that for every other value). Set without Firecracker, or on a Nitro pool,
// which pauses no VM, the render fails instead of doing nothing.

const snapshotIOEnv = "SB_FIRECRACKER_SNAPSHOT_IO_CGROUP"

func TestChartSnapshotIOCgroup(t *testing.T) {
	helm := chartHelm(t)
	const (
		on     = "worker.firecracker.snapshotIOCgroup=true"
		fcOn   = "worker.firecracker.enabled=true"
		refuse = "worker.firecracker.snapshotIOCgroup needs worker.firecracker.enabled: true and backend: kvm"
	)
	for _, tc := range []struct {
		name  string
		flags []string
		want  bool
		err   string
	}{
		{name: "defaults"},
		{name: "Firecracker on, the value off", flags: []string{"--set", fcOn}},
		{name: "on", flags: []string{"--set", fcOn, "--set", on}, want: true},
		{name: "on, cluster mode", flags: append([]string{"--set", fcOn, "--set", on}, chartClusterFlags...), want: true},
		{name: "without Firecracker", flags: []string{"--set", on}, err: refuse},
		{name: "a Nitro pool", flags: []string{"--set", fcOn, "--set", "worker.firecracker.backend=nitro", "--set", on}, err: refuse},
	} {
		t.Run(tc.name, func(t *testing.T) {
			out, err := renderChart(helm, tc.flags...)
			if tc.err != "" {
				if err == nil || !strings.Contains(err.Error(), tc.err) {
					t.Fatalf("render = %v, want an error naming %q", err, tc.err)
				}
				return
			}
			if err != nil {
				t.Fatal(err)
			}
			got, has := workerEnv(t, out, "agent")[snapshotIOEnv]
			if !tc.want {
				if has || strings.Contains(out, snapshotIOEnv) {
					t.Fatalf("rendered %s=%q with the value off", snapshotIOEnv, got)
				}
				return
			}
			if got != "true" {
				t.Fatalf("%s=%q, want true", snapshotIOEnv, got)
			}
			// What the chart renders is what sandboxd reads.
			t.Setenv("SB_PAT_TOKEN", "operator-pat")
			t.Setenv(snapshotIOEnv, got)
			cfg, err := config.Load()
			if err != nil {
				t.Fatalf("Load: %v", err)
			}
			if !cfg.FirecrackerSnapshotIOCgroup {
				t.Fatal("sandboxd reads the setting as off")
			}
		})
	}
}
