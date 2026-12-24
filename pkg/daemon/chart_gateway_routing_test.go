package daemon

import (
	"context"
	"io"
	"log/slog"
	"slices"
	"strings"
	"testing"
)

// Issue #1997. A gateway's ingress proxy routing has Caddy look up
// *.rt.internal through the pod's DNS. Nothing in a pod sends that name to
// sandboxd's route responder, so the boot probe failed on every Kubernetes
// after 60 seconds, before the API listener started. The gateway then went
// on with per-sandbox Caddy routes. The chart now turns the routing off on
// gateways, and only there: the same routes, without the wait.

const ingressRoutingEnv = "SB_INGRESS_PROXY_ROUTING"

var chartEdgeFlags = []string{"--set", "edge.enabled=true", "--set", "edge.domain=aerolvm.test", "--set", "edge.certManager.issuerRef.name=ci"}

func TestChartGatewayIngressRoutingOff(t *testing.T) {
	helm := chartHelm(t)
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
			// Workers keep sandboxd's default: on where Caddy and a domain
			// are, which is where it works (the owner route asks the
			// responder directly).
			if v, ok := workerEnv(t, out, "agent")[ingressRoutingEnv]; ok {
				t.Errorf("the worker has %s=%q; workers keep the default", ingressRoutingEnv, v)
			}
			if !tc.cluster {
				if strings.Contains(out, ingressRoutingEnv) {
					t.Fatalf("single mode renders %s", ingressRoutingEnv)
				}
				return
			}
			if got, ok := controlEnv(t, out, "gateway")[ingressRoutingEnv]; !ok || got != "false" {
				t.Errorf("the gateway has %s=%q (set %v), want false", ingressRoutingEnv, got, ok)
			}
			if v, ok := controlEnv(t, out, "server")[ingressRoutingEnv]; ok {
				t.Errorf("the server has %s=%q; a server routes no sandbox traffic", ingressRoutingEnv, v)
			}
		})
	}
}

// What the chart renders is what the gateway does at boot: routing off with
// Caddy and a domain set, so startIngressRouting never starts the engage
// (no route responder, no 60-second probe) and mounts no router. The node
// stays on per-sandbox Caddy routes, the path a refused engage took. The
// same gateway with the env as it was engages, so the chart value is what
// changed it.
func TestChartGatewayBootSkipsTheRoutingProbe(t *testing.T) {
	helm := chartHelm(t)
	out, err := renderChart(helm, slices.Concat(chartClusterFlags, chartEdgeFlags)...)
	if err != nil {
		t.Fatal(err)
	}
	logger := slog.New(slog.NewTextHandler(io.Discard, nil))

	cfg, err := controlEnvLoad(t, out, "gateway")
	if err != nil {
		t.Fatalf("the gateway's config does not load: %v", err)
	}
	// An ingress with Caddy and a domain is also what keeps the placement
	// feed on with routing off (internal/cluster placementFeedWanted,
	// TestPlacementFeedWanted), so its per-sandbox routes follow each
	// placement change at once.
	if !cfg.IsIngress() || !cfg.IngressProxyRoutingApplies() || cfg.IngressProxyRouting {
		t.Fatalf("gateway config: ingress %v, caddy %v, domain %q, routing %v; want an ingress node with Caddy and a domain, routing off",
			cfg.IsIngress(), cfg.EnableCaddy, cfg.Domain, cfg.IngressProxyRouting)
	}
	var svc fakeRoutingService
	b := startIngressRouting(context.Background(), cfg, &svc, nopForwarder{}, logger)
	b.commit(context.Background(), &svc, true)
	if len(svc.calls) != 0 || b.engaged() || b.hostRoutes() != nil {
		t.Fatalf("calls %v, engaged %v: a gateway must not engage (or probe for) ingress proxy routing", svc.calls, b.engaged())
	}

	wasOut := strings.Replace(out, `{ name: SB_INGRESS_PROXY_ROUTING, value: "false" }`, `{ name: SB_INGRESS_PROXY_ROUTING, value: "true" }`, 1)
	if wasOut == out {
		t.Fatal("the gateway template has no SB_INGRESS_PROXY_ROUTING line to turn back on")
	}
	before, err := controlEnvLoad(t, wasOut, "gateway")
	if err != nil {
		t.Fatal(err)
	}
	if !before.IngressProxyRouting {
		t.Fatal("the gateway with routing on in its env does not turn it on; the test above proves nothing")
	}
	var was fakeRoutingService
	startIngressRouting(context.Background(), before, &was, nopForwarder{}, logger)
	if len(was.calls) == 0 || was.calls[0] != "start" {
		t.Fatalf("the gateway with routing on did not start the engage: calls %v", was.calls)
	}
}
