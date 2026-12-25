package daemon

import (
	"context"
	"io"
	"log/slog"
	"slices"
	"strings"
	"testing"
)

// Issue #1997. A gateway's ingress proxy routing had two blockers in a pod:
// its SNI route looked up *.rt.internal through the pod's DNS, which never
// reaches sandboxd's route responder, and the commit wrote iptables rules a
// pod without root cannot write. #2007 turned the routing off on gateways.
// The edge's aerolvm_route layer4 handler (#2052) asks the responder
// itself, and SB_HOSTPORT_FORWARDING=false engages with no kernel rules,
// so the chart turns routing back on for gateways, with both settings, and
// only there.

const (
	ingressRoutingEnv = "SB_INGRESS_PROXY_ROUTING"
	ingressDialEnv    = "SB_INGRESS_DIAL"
	hostPortFwdEnv    = "SB_HOSTPORT_FORWARDING"
)

var chartEdgeFlags = []string{"--set", "edge.enabled=true", "--set", "edge.domain=aerolvm.test", "--set", "edge.certManager.issuerRef.name=ci"}

func TestChartGatewayIngressRouting(t *testing.T) {
	helm := chartHelm(t)
	gatewayEnv := map[string]string{ingressRoutingEnv: "true", ingressDialEnv: "aerolvm_route", hostPortFwdEnv: "false"}
	for _, tc := range []struct {
		name    string
		flags   []string
		cluster bool
	}{
		{name: "single mode"},
		{name: "single mode with the edge", flags: chartEdgeFlags},
		{name: "cluster mode", flags: chartClusterFlags, cluster: true},
		{name: "cluster mode with the edge", flags: slices.Concat(chartClusterFlags, chartEdgeFlags), cluster: true},
		{name: "cluster mode, pod-mode workers", flags: podClusterFlags, cluster: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			out, err := renderChart(helm, tc.flags...)
			if err != nil {
				t.Fatal(err)
			}
			for k := range gatewayEnv {
				// Workers keep sandboxd's defaults: routing on where Caddy
				// and a domain are, and kernel host-port rules, which a
				// node that runs sandboxes needs (config refuses it off).
				if v, ok := workerEnv(t, out, "agent")[k]; ok {
					t.Errorf("the worker has %s=%q; workers keep the default", k, v)
				}
				if !tc.cluster {
					if strings.Contains(out, k) {
						t.Fatalf("single mode renders %s", k)
					}
					continue
				}
				if v, ok := controlEnv(t, out, "server")[k]; ok {
					t.Errorf("the server has %s=%q; a server routes no sandbox traffic", k, v)
				}
				if got, ok := controlEnv(t, out, "gateway")[k]; !ok || got != gatewayEnv[k] {
					t.Errorf("the gateway has %s=%q (set %v), want %q", k, got, ok, gatewayEnv[k])
				}
			}
		})
	}
}

// What the chart renders is what the gateway does at boot: its config
// loads (SB_HOSTPORT_FORWARDING=false is allowed only on a node that runs
// no sandboxes), routing is on with the handler-only dial, no kernel
// forwarder is built, and the engage starts with none. The same gateway
// with #2007's env never starts it, so the chart value is what changed it.
func TestChartGatewayBootEngagesWithoutAForwarder(t *testing.T) {
	helm := chartHelm(t)
	out, err := renderChart(helm, slices.Concat(chartClusterFlags, chartEdgeFlags)...)
	if err != nil {
		t.Fatal(err)
	}
	logger := slog.New(slog.NewTextHandler(io.Discard, nil))
	ctx := context.Background()

	cfg, err := controlEnvLoad(t, out, "gateway")
	if err != nil {
		t.Fatalf("the gateway's config does not load: %v", err)
	}
	if !cfg.IsIngress() || cfg.OwnsSandboxes() || !cfg.IngressProxyRoutingApplies() || !cfg.IngressProxyRouting ||
		!cfg.IngressDialL4RouteOnly() || !cfg.HostPortForwardingOff {
		t.Fatalf("gateway config: ingress %v, owns sandboxes %v, applies %v, routing %v, dial %q, forwarding off %v",
			cfg.IsIngress(), cfg.OwnsSandboxes(), cfg.IngressProxyRoutingApplies(), cfg.IngressProxyRouting, cfg.IngressDial, cfg.HostPortForwardingOff)
	}
	fwd := hostPortForwarderFor(ctx, cfg, nil, logger)
	if fwd != nil {
		t.Fatalf("the gateway built a kernel forwarder %T", fwd)
	}
	var svc fakeRoutingService
	b := startIngressRouting(ctx, cfg, &svc, fwd, logger)
	if len(svc.calls) != 1 || svc.calls[0] != "start" || !b.engaged() {
		t.Fatalf("calls %v, engaged %v: the gateway must engage ingress proxy routing", svc.calls, b.engaged())
	}
	if svc.gotOpts.Forwarder != nil {
		t.Fatalf("the engage got forwarder %T, want none", svc.gotOpts.Forwarder)
	}

	wasOut := strings.Replace(out, `{ name: SB_INGRESS_PROXY_ROUTING, value: "true" }`, `{ name: SB_INGRESS_PROXY_ROUTING, value: "false" }`, 1)
	if wasOut == out {
		t.Fatal("the gateway template has no SB_INGRESS_PROXY_ROUTING line to turn off")
	}
	before, err := controlEnvLoad(t, wasOut, "gateway")
	if err != nil {
		t.Fatal(err)
	}
	var was fakeRoutingService
	startIngressRouting(ctx, before, &was, nil, logger)
	if len(was.calls) != 0 {
		t.Fatalf("the gateway with routing off started the engage: calls %v", was.calls)
	}
}
