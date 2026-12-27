package daemon

import (
	"bytes"
	"expvar"
	"log/slog"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/aerol-ai/microvm/internal/config"
	"github.com/aerol-ai/microvm/pkg/api/apihttp"
)

// SB_NODE_SELF_CALLS at boot (#2015): enforce sets the gauge to 0 and says
// nothing; observe sets it to 1 and warns, naming the runbook. A nil
// logger is no panic.
func TestApplyNodeSelfCalls(t *testing.T) {
	t.Cleanup(func() { apihttp.SetNodeSelfCalls(false, nil) })
	gauge := func() string { return expvar.Get("aerolvm_api_node_self_calls_observe").String() }
	for _, tc := range []struct {
		mode, gauge string
		warns       bool
	}{
		{config.NodeSelfCallsObserve, "1", true},
		{config.NodeSelfCallsEnforce, "0", false},
	} {
		var logs bytes.Buffer
		applyNodeSelfCalls(config.Config{NodeSelfCalls: tc.mode}, slog.New(slog.NewTextHandler(&logs, nil)))
		if gauge() != tc.gauge {
			t.Fatalf("%s: gauge %s, want %s", tc.mode, gauge(), tc.gauge)
		}
		warned := strings.Contains(logs.String(), "SB_NODE_SELF_CALLS=observe") && strings.Contains(logs.String(), "node-self-calls.md")
		if warned != tc.warns {
			t.Fatalf("%s: boot log %q", tc.mode, logs.String())
		}
	}
	applyNodeSelfCalls(config.Config{NodeSelfCalls: config.NodeSelfCallsObserve}, nil)
	if gauge() != "1" {
		t.Fatalf("a nil logger: gauge %s", gauge())
	}
}

// worker.extraEnv.SB_NODE_SELF_CALLS reaches every node of a chart
// cluster, as SB_LOG_LEVEL does: a node's own call can land on a server, a
// gateway or a worker, so observe as a fix-forward must reach all three.
// sandboxd on each node reads the mode; with no value no node gets one,
// and all enforce.
func TestChartNodeSelfCallsReachEveryNode(t *testing.T) {
	helm := chartHelm(t)
	set, err := renderChart(helm, append(slices.Clone(chartClusterFlags), "--set", "worker.extraEnv.SB_NODE_SELF_CALLS=observe")...)
	if err != nil {
		t.Fatal(err)
	}
	unset, err := renderChart(helm, chartClusterFlags...)
	if err != nil {
		t.Fatal(err)
	}
	for _, role := range []string{"server", "gateway"} {
		t.Run(role, func(t *testing.T) {
			if v, ok := controlEnv(t, unset, role)["SB_NODE_SELF_CALLS"]; ok {
				t.Fatalf("with no value the %s gets SB_NODE_SELF_CALLS=%q; want none", role, v)
			}
			cfg, err := controlEnvLoad(t, set, role)
			if err != nil {
				t.Fatalf("sandboxd refuses the %s the operator makes from the chart: %v", role, err)
			}
			if cfg.NodeSelfCalls != config.NodeSelfCallsObserve {
				t.Fatalf("the %s starts with SB_NODE_SELF_CALLS %q; want observe", role, cfg.NodeSelfCalls)
			}
		})
	}
	t.Run("worker", func(t *testing.T) {
		if v, ok := workerEnv(t, unset, "agent")["SB_NODE_SELF_CALLS"]; ok {
			t.Fatalf("with no value the worker gets SB_NODE_SELF_CALLS=%q; want none", v)
		}
		if v := workerEnv(t, set, "agent")["SB_NODE_SELF_CALLS"]; v != config.NodeSelfCallsObserve {
			t.Fatalf("the worker gets SB_NODE_SELF_CALLS=%q; want observe", v)
		}
	})
}

// Run applies SB_NODE_SELF_CALLS before the API serves: a node started
// with observe reports it on the gauge from its first request on. This
// node is a single node (setBaseRunEnv has no cluster), and the gauge
// still reads 1: observe there changes nothing, but it was set, so
// SandboxdNodeSelfCallsObserveOn fires on it too, as its group comment in
// setup/prometheus/sandboxd-alerts.yml says.
func TestRunAppliesNodeSelfCalls(t *testing.T) {
	t.Cleanup(func() { apihttp.SetNodeSelfCalls(false, nil) })
	setBaseRunEnv(t)
	t.Setenv("SB_ENABLE_CLUSTER", "false")
	t.Setenv("SB_NODE_SELF_CALLS", "observe")
	gauge := ""
	served, err := runUntilServing(t, 120*time.Millisecond, nil, func() error {
		gauge = expvar.Get("aerolvm_api_node_self_calls_observe").String()
		return nil
	})
	if err != nil || !served {
		t.Fatalf("Run: served %v, %v", served, err)
	}
	if gauge != "1" {
		t.Fatalf("serving with SB_NODE_SELF_CALLS=observe, the gauge reads %s; want 1", gauge)
	}
}
