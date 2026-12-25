package daemon

import (
	"context"
	"fmt"
	"log/slog"
	"path/filepath"
	"time"

	"github.com/aerol-ai/microvm/internal/config"
	"github.com/aerol-ai/microvm/internal/network/hostport"
	"github.com/aerol-ai/microvm/internal/rootclient"
	"github.com/aerol-ai/microvm/internal/rootd/rootdpb"
	"github.com/aerol-ai/microvm/internal/service"
	"github.com/aerol-ai/microvm/pkg/api/ingressproxy"
	"github.com/aerol-ai/microvm/pkg/caddy"
)

// routingService is the part of *service.Service the routing-mode boot
// drives, as an interface so the rollout matrix can be tested without a
// daemon.
type routingService interface {
	StartIngressProxyRouting(ctx context.Context, opts service.IngressRoutingOptions) (*service.IngressRouting, error)
	CommitIngressProxyRouting(ctx context.Context, r *service.IngressRouting, ownerReasserted bool) error
	RollbackIngressProxyRouting(ctx context.Context, fwd service.HostPortForwarder) error
}

// ingressRoutingBoot carries SB_INGRESS_PROXY_ROUTING through boot
// (plans/ingress-proxy-routing.md §5).
//
// The marker file records whether the last boot engaged the mode. It is
// written true BEFORE the commit's Caddy load, so a crash after the load
// still triggers the rollback on a later flag-off boot. It is written false
// only after a rollback fully succeeds, so a failed rollback is retried on
// the next boot. The same pattern is used for bypass_last_enabled.
type ingressRoutingBoot struct {
	routing *service.IngressRouting
	fwd     service.HostPortForwarder
	marker  string
	logger  *slog.Logger
}

func ingressRoutingMarkerPath(cfg config.Config) string {
	return filepath.Join(filepath.Dir(cfg.DBPath), "ingress_proxy_routing_last_enabled")
}

// startIngressRouting runs before the boot reconciles:
//   - Flag on: engage (the reconciles then fill the in-memory tables).
//   - Flag off after a flag-on boot: roll back in one Caddy load.
//
// A refused engage (resolver path not proven, no iptables, ...) leaves the
// node on per-sandbox Caddy routes. The node then keeps serving, just
// without the new routing.
func startIngressRouting(ctx context.Context, cfg config.Config, svc routingService, fwd service.HostPortForwarder, logger *slog.Logger) *ingressRoutingBoot {
	b := &ingressRoutingBoot{fwd: fwd, marker: ingressRoutingMarkerPath(cfg), logger: logger}
	if !cfg.IngressProxyRouting {
		if readBypassMarker(b.marker) {
			logger.Info("ingress proxy routing turned off since the last boot; rolling back to per-sandbox Caddy routes")
			if err := svc.RollbackIngressProxyRouting(ctx, fwd); err != nil {
				logger.Error("ingress proxy routing rollback failed; will retry next boot", "error", err)
				return b
			}
			b.writeMarker(false)
		}
		if !cfg.IngressProxyRoutingApplies() {
			// config.Load cleared the default-on flag: there is nothing to
			// route here. Debug only, so local and IP-mode installs stay quiet.
			logger.Debug("ingress proxy routing not applicable on this node (it needs SB_ENABLE_CADDY and SB_DOMAIN)")
		}
		return b
	}
	if !cfg.IsWorker() && !cfg.IsIngress() {
		return b // a pure server node serves no sandbox traffic
	}
	engageFwd := fwd
	if _, unserved := fwd.(unservedForwarder); unserved {
		// No forwarder to engage with; the refusal below still rolls back
		// an earlier boot's routing, which fails while the helper cannot
		// remove its rules, and is retried next boot.
		engageFwd = nil
	}
	routing, err := svc.StartIngressProxyRouting(ctx, service.IngressRoutingOptions{
		Static: caddy.StaticRouteSpec{
			RouteDNSAddr: cfg.RouteDNSAddr,
			RouterAddr:   cfg.InternalIngressAddr,
			ToolboxPort:  cfg.ToolboxPort,
			LocalIP:      "127.0.0.1",
		},
		Forwarder:    engageFwd,
		RedirectAddr: fmt.Sprintf(":%d", cfg.HostPortRedirectPort),
	})
	if err != nil {
		logger.Error("ingress proxy routing refused; keeping per-sandbox Caddy routes", "error", err)
		// A previous boot engaged, so Caddy still holds the static routes and
		// no per-sandbox ones. Without the responder and router those
		// static routes fall back to nothing. Put the per-sandbox routes back
		// now, exactly as a flag-off boot would.
		// A refusal because this process is shutting down (bootstrap restarts
		// sandboxd back to back) is not a verdict on the node: leave Caddy
		// alone, and the next process engages.
		if ctx.Err() != nil {
			return b
		}
		if readBypassMarker(b.marker) {
			if rerr := svc.RollbackIngressProxyRouting(ctx, fwd); rerr != nil {
				logger.Error("ingress proxy routing rollback after a refused engage failed; will retry next boot", "error", rerr)
				return b
			}
			b.writeMarker(false)
		}
		return b
	}
	b.routing = routing
	b.writeMarker(true)
	return b
}

// hostRoutes is the router the ingress mux mounts at "/" (nil: not engaged).
func (b *ingressRoutingBoot) hostRoutes() *ingressproxy.HostRoutes {
	if b == nil || b.routing == nil {
		return nil
	}
	return &ingressproxy.HostRoutes{
		Owner:       b.routing.Owner,
		Ingress:     b.routing.Ingress,
		SelfNodeID:  b.routing.SelfNodeID,
		ClusterMode: b.routing.ClusterMode,
	}
}

func (b *ingressRoutingBoot) engaged() bool { return b != nil && b.routing != nil }

// commit runs once the router is serving (it is the static routes'
// fallback). If it fails, the node rolls back to per-sandbox Caddy routes
// rather than sit half-switched. Half-switched means the index writer is
// live while Caddy still holds stale dynamic routes and no static ones.
func (b *ingressRoutingBoot) commit(ctx context.Context, svc routingService, ownerReasserted bool) {
	if !b.engaged() {
		return
	}
	err := svc.CommitIngressProxyRouting(ctx, b.routing, ownerReasserted)
	if err == nil {
		return
	}
	b.logger.Error("ingress proxy routing commit failed; rolling back to per-sandbox Caddy routes", "error", err)
	b.routing.Stop()
	b.routing = nil
	if rerr := svc.RollbackIngressProxyRouting(ctx, b.fwd); rerr != nil {
		b.logger.Error("ingress proxy routing rollback after a failed commit failed; will retry next boot", "error", rerr)
		return
	}
	b.writeMarker(false)
}

func (b *ingressRoutingBoot) writeMarker(v bool) {
	if err := writeBypassMarker(b.marker, v); err != nil {
		b.logger.Warn("write ingress proxy routing marker failed; rollback detection may misfire next boot",
			"marker_path", b.marker, "error", err)
	}
}

// hostPortForwarderFor returns the kernel forwarder when this boot can need
// it: the flag is on, or the previous boot engaged and the rollback must
// remove its rules. Otherwise nil without probing iptables, so a node the
// flag does not apply to (macOS local mode has no iptables) logs no warning
// about a feature it is not using. In privilege mode split (helper set)
// the root helper writes the rules (splitHostPortForwarder).
func hostPortForwarderFor(ctx context.Context, cfg config.Config, helper *rootclient.Client, logger *slog.Logger) service.HostPortForwarder {
	if cfg.HostPortForwardingOff {
		// SB_HOSTPORT_FORWARDING=false (a Kubernetes gateway, no root):
		// this node never writes kernel rules, so it gets no forwarder.
		// Routing engages without one, and an earlier boot's marker rolls
		// back with no kernel step, so it is cleared instead of failing on
		// every boot.
		return nil
	}
	if !cfg.IngressProxyRouting && !readBypassMarker(ingressRoutingMarkerPath(cfg)) {
		return nil
	}
	if helper != nil {
		return splitHostPortForwarder(ctx, cfg, helper, logger)
	}
	return newHostPortForwarder(logger)
}

// hostPortRequireTimeout bounds the boot's one check that the helper
// forwards host ports (the helper was already waited for at boot).
const hostPortRequireTimeout = 10 * time.Second

// splitHostPortForwarder is the forwarder through the root helper (M1 PR
// 5b). When the helper does not forward host ports (one release back, or
// not answering in time), the routing engage is refused and the node keeps
// per-sandbox Caddy routes, which sandboxd writes without root. If a
// previous boot engaged routing, its rules may be in the kernel: the
// forwarder is then unservedForwarder, whose every call fails, so the
// rollback fails, the marker stays, and the next boot retries it. A
// rollback is never recorded as done while rules may remain.
func splitHostPortForwarder(ctx context.Context, cfg config.Config, helper *rootclient.Client, logger *slog.Logger) service.HostPortForwarder {
	rctx, cancel := context.WithTimeout(ctx, hostPortRequireTimeout)
	defer cancel()
	if err := helper.Require(rctx, rootdpb.FeatureHostPort); err != nil {
		logger.Warn("the root helper does not forward host ports; ingress proxy routing stays off on this node", "error", err)
		if readBypassMarker(ingressRoutingMarkerPath(cfg)) {
			return unservedForwarder{fmt.Errorf("the root helper does not forward host ports, so the kernel rules an earlier boot wrote cannot be removed yet: %w", err)}
		}
		return nil
	}
	return rootclient.NewHostPortForwarder(helper, func(ports []int) {
		logger.Warn("host ports left unforwarded: their sandboxes went while the set was made", "host_ports", ports)
	})
}

// unservedForwarder stands in for a forwarder the helper does not serve
// while an earlier boot's rules may be in the kernel: every call fails
// with why. startIngressRouting never engages routing with it.
type unservedForwarder struct{ err error }

func (u unservedForwarder) Ensure(int, hostport.Target) error       { return u.err }
func (u unservedForwarder) Remove(int) error                        { return u.err }
func (u unservedForwarder) PruneUnasserted() error                  { return u.err }
func (u unservedForwarder) Reconcile(map[int]hostport.Target) error { return u.err }

// newHostPortForwarder returns the kernel forwarder, or nil where iptables
// is unavailable. It returns an interface, never a typed nil, so the
// service's nil check works.
func newHostPortForwarder(logger *slog.Logger) service.HostPortForwarder {
	backend, err := hostport.NewIPTablesBackend()
	if err != nil {
		logger.Warn("iptables unavailable; raw-TCP host-port forwarding (ingress proxy routing) disabled", "error", err)
		return nil
	}
	return hostport.New(backend, hostport.FlushConntrack)
}
