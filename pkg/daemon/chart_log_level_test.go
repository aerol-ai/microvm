package daemon

import (
	"log/slog"
	"slices"
	"testing"
)

// worker.extraEnv.SB_LOG_LEVEL reaches every node of a cluster. Servers
// and gateways get only a few of worker.extraEnv's settings, and this is
// one of them, so a runbook's debug step works on a gateway pod: its 421
// lines (setup/runbooks/byoc-route-wall.md). sandboxd on each node reads
// the level. With no value, no node gets one, and all log at info.
func TestChartLogLevelReachesEveryNode(t *testing.T) {
	helm := chartHelm(t)
	set, err := renderChart(helm, append(slices.Clone(chartClusterFlags), "--set", "worker.extraEnv.SB_LOG_LEVEL=debug")...)
	if err != nil {
		t.Fatal(err)
	}
	unset, err := renderChart(helm, chartClusterFlags...)
	if err != nil {
		t.Fatal(err)
	}

	for _, role := range []string{"server", "gateway"} {
		t.Run(role, func(t *testing.T) {
			if v, ok := controlEnv(t, unset, role)["SB_LOG_LEVEL"]; ok {
				t.Fatalf("with no value the %s gets SB_LOG_LEVEL=%q; want none", role, v)
			}
			cfg, err := controlEnvLoad(t, set, role)
			if err != nil {
				t.Fatalf("sandboxd refuses the %s the operator makes from the chart: %v", role, err)
			}
			if level, ok := parseLogLevel(cfg.LogLevel); !ok || level != slog.LevelDebug {
				t.Fatalf("the %s starts with SB_LOG_LEVEL %q (level %v, known %v); want debug", role, cfg.LogLevel, level, ok)
			}
		})
	}
	t.Run("worker", func(t *testing.T) {
		if v, ok := workerEnv(t, unset, "agent")["SB_LOG_LEVEL"]; ok {
			t.Fatalf("with no value the worker gets SB_LOG_LEVEL=%q; want none", v)
		}
		if v := workerEnv(t, set, "agent")["SB_LOG_LEVEL"]; v != "debug" {
			t.Fatalf("the worker gets SB_LOG_LEVEL=%q; want debug", v)
		}
	})
}

// Only SB_LOG_LEVEL was added to what control pods take from
// worker.extraEnv: a worker-only setting still reaches workers alone, and
// a platform-volume setting still reaches servers and workers, never a
// gateway. A wider pass-through (every SB_ setting, say) fails here.
func TestChartLogLevelPassThroughIsNarrow(t *testing.T) {
	helm := chartHelm(t)
	const (
		level   = "SB_LOG_LEVEL"
		worker  = "SB_TOOLBOX_WAIT_TIMEOUT"
		volumes = "SB_PLATFORM_VOLUMES_NFS_OPTIONS"
	)
	out, err := renderChart(helm, append(slices.Clone(chartClusterFlags),
		"--set", "worker.extraEnv."+level+"=debug",
		"--set", "worker.extraEnv."+worker+"=45s",
		"--set", "worker.extraEnv."+volumes+"=nfsvers=4.1")...)
	if err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		role string
		want map[string]bool // setting -> it must be in the pod's env
	}{
		{"server", map[string]bool{level: true, worker: false, volumes: true}},
		{"gateway", map[string]bool{level: true, worker: false, volumes: false}},
		{"worker", map[string]bool{level: true, worker: true, volumes: true}},
	} {
		t.Run(tc.role, func(t *testing.T) {
			var env map[string]string
			if tc.role == "worker" {
				env = workerEnv(t, out, "agent")
			} else {
				env = controlEnv(t, out, tc.role)
			}
			for k, want := range tc.want {
				if _, got := env[k]; got != want {
					t.Errorf("the %s pod has %s: %v; want %v", tc.role, k, got, want)
				}
			}
		})
	}
}
