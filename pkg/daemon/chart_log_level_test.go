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
