package service

import (
	"context"
	"errors"
	"strings"
	"testing"
)

// probedHostPorts is a forwarder with the start-up probe
// (hostport.Forwarder.Ready).
type probedHostPorts struct {
	*recordingHostPorts
	readyErr error
	readies  int
}

func (p *probedHostPorts) Ready() error {
	p.readies++
	return p.readyErr
}

// The forwarder's start-up probe fails closed (#1997). On a Kubernetes
// gateway pod (no root, no NET_ADMIN) routing used to engage, then fail at
// the commit's host-port prune and roll back. Now a node whose forwarder
// cannot write its rules refuses before it engages, and the refusal names
// the setting for a node that writes none. Without a forwarder, routing
// still refuses unless SB_HOSTPORT_FORWARDING=false says so.
func TestIngressProxyRoutingForwarderProbe(t *testing.T) {
	cases := []struct {
		name        string
		readyErr    error
		noFwd       bool
		fwdOff      bool
		wantEngaged bool
		wantErr     string
	}{
		{name: "a forwarder that can write its rules", wantEngaged: true},
		{name: "a node without iptables rights", readyErr: errors.New("iptables: Permission denied (you must be root)"), wantErr: "SB_HOSTPORT_FORWARDING=false"},
		{name: "no forwarder, forwarding not turned off", noFwd: true, wantErr: "unavailable on this host"},
		{name: "no forwarder, forwarding turned off", noFwd: true, fwdOff: true, wantEngaged: true},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			svc, _, fwd, opts := newRoutingHarness(t)
			ctx := context.Background()
			probed := &probedHostPorts{recordingHostPorts: fwd, readyErr: tc.readyErr}
			opts.Forwarder = probed
			if tc.noFwd {
				opts.Forwarder = nil
			}
			svc.cfg.HostPortForwardingOff = tc.fwdOff
			opts.SystemResolver = directResolver(svc.cfg.RouteDNSAddr)
			r, err := svc.StartIngressProxyRouting(ctx, opts)
			if !tc.wantEngaged {
				if err == nil {
					r.Stop()
					t.Fatal("engaged, want a refusal")
				}
				if !strings.Contains(err.Error(), tc.wantErr) {
					t.Fatalf("refusal %q, want it to say %q", err, tc.wantErr)
				}
				if tc.readyErr != nil && !errors.Is(err, tc.readyErr) {
					t.Fatalf("refusal %q does not carry the probe's error", err)
				}
				if !svc.routesWrittenToCaddy() {
					t.Fatal("a refused engage left the index writer in place")
				}
				return
			}
			if err != nil {
				t.Fatalf("refused: %v", err)
			}
			defer r.Stop()
			if want := map[bool]int{false: 1, true: 0}[tc.noFwd]; probed.readies != want {
				t.Fatalf("probe ran %d times, want %d", probed.readies, want)
			}
			if err := svc.CommitIngressProxyRouting(ctx, r, true); err != nil {
				t.Fatal(err)
			}
			fwd.mu.Lock()
			prunes := fwd.prunes
			fwd.mu.Unlock()
			if want := map[bool]int{false: 1, true: 0}[tc.noFwd]; prunes != want {
				t.Fatalf("prunes = %d, want %d", prunes, want)
			}
		})
	}
}

// With no forwarder the index writer's raw-TCP intents are no-ops, and a
// rollback has no kernel step, so it succeeds (the daemon then clears the
// marker instead of failing on every boot).
func TestIngressProxyRoutingWithoutForwarderRollsBack(t *testing.T) {
	svc, _, _, opts := newRoutingHarness(t)
	ctx := context.Background()
	svc.cfg.HostPortForwardingOff = true
	opts.Forwarder = nil
	opts.SystemResolver = directResolver(svc.cfg.RouteDNSAddr)
	r, err := svc.StartIngressProxyRouting(ctx, opts)
	if err != nil {
		t.Fatal(err)
	}
	w, ok := svc.publicRoutes().(*indexRouteWriter)
	if !ok || w.tcp != nil {
		t.Fatalf("route writer = %T, want the index writer with no forwarder", svc.publicRoutes())
	}
	if err := w.UpsertTCPProxyRoute(ctx, "sb-1", 5432, 22001, "10.0.0.7", 22001); err != nil {
		t.Fatalf("tcp intent with no forwarder = %v, want a no-op", err)
	}
	if err := svc.CommitIngressProxyRouting(ctx, r, true); err != nil {
		t.Fatal(err)
	}
	r.Stop()
	if err := svc.RollbackIngressProxyRouting(ctx, nil); err != nil {
		t.Fatalf("rollback with no forwarder = %v", err)
	}
}
