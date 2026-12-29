package daemon

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"os"
	"path/filepath"
	"strconv"
	"strings"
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
	switch f := fwd.(type) {
	case unservedForwarder:
		// No forwarder to engage with; the refusal below still rolls back
		// an earlier boot's routing, which fails while the helper cannot
		// remove its rules, and is retried next boot.
		engageFwd = nil
	case staleRulesForwarder:
		// SB_HOSTPORT_FORWARDING=false after a boot that may have written
		// rules: they go before routing engages without a forwarder, or
		// routing does not engage, and the marker stays for the next boot.
		engageFwd = nil
		if err := f.clear(); err != nil {
			return b.refused(ctx, svc, fmt.Errorf("SB_HOSTPORT_FORWARDING=false, and the host-port rules an earlier boot wrote could not be removed: %w", err))
		}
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
		return b.refused(ctx, svc, err)
	}
	b.routing = routing
	b.writeMarker(true)
	return b
}

// refused keeps the node on per-sandbox Caddy routes after a refused
// engage. If a previous boot engaged, Caddy still holds the static routes
// and no per-sandbox ones. Without the responder and router those static
// routes fall back to nothing. So the per-sandbox routes go back now,
// exactly as a flag-off boot would put them.
func (b *ingressRoutingBoot) refused(ctx context.Context, svc routingService, err error) *ingressRoutingBoot {
	b.logger.Error("ingress proxy routing refused; keeping per-sandbox Caddy routes", "error", err)
	// A refusal because this process is shutting down (bootstrap restarts
	// sandboxd back to back) is not a verdict on the node: leave Caddy
	// alone, and the next process engages.
	if ctx.Err() != nil {
		return b
	}
	if readBypassMarker(b.marker) {
		if rerr := svc.RollbackIngressProxyRouting(ctx, b.fwd); rerr != nil {
			b.logger.Error("ingress proxy routing rollback after a refused engage failed; will retry next boot", "error", rerr)
			return b
		}
		b.writeMarker(false)
	}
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
		OwnerHost:   b.routing.OwnerHost,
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
// the root helper writes the rules (splitHostPortForwarder). Under
// SB_HOSTPORT_FORWARDING=false it only removes old rules
// (staleHostPortRules).
func hostPortForwarderFor(ctx context.Context, cfg config.Config, helper *rootclient.Client, logger *slog.Logger) service.HostPortForwarder {
	if cfg.HostPortForwardingOff {
		return staleHostPortRules(ctx, cfg, helper, logger)
	}
	if !cfg.IngressProxyRouting && !readBypassMarker(ingressRoutingMarkerPath(cfg)) {
		return nil
	}
	if helper != nil {
		return splitHostPortForwarder(ctx, cfg, helper, logger)
	}
	return newHostPortForwarder(ctx, cfg, logger)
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

// staleHostPortRules is the forwarder under SB_HOSTPORT_FORWARDING=false.
// This node writes no host-port rules, and routing engages without a
// forwarder. But an earlier boot with forwarding on may have written some
// (a machine ingress that turned the flag off), and nothing else removes
// them: they would keep sending each host port to the owner it had then,
// and host ports are reused. So when they can exist, the forwarder is a
// staleRulesForwarder, which removes them before routing engages and on a
// rollback. It is nil when they cannot exist:
//   - no marker: rules are written only while routing is engaged, and a
//     rollback that removed them cleared the marker;
//   - no CAP_NET_ADMIN (a Kubernetes gateway): this process could never
//     write them, and its boot never touches iptables.
//
// In privilege mode split the root helper wrote them and removes them.
func staleHostPortRules(ctx context.Context, cfg config.Config, helper *rootclient.Client, logger *slog.Logger) service.HostPortForwarder {
	if !readBypassMarker(ingressRoutingMarkerPath(cfg)) {
		return nil
	}
	if helper != nil {
		fwd := splitHostPortForwarder(ctx, cfg, helper, logger)
		if fwd == nil {
			return nil
		}
		return staleRulesForwarder{clear: func() error { return fwd.Reconcile(nil) }}
	}
	if !processHasNetAdmin() {
		return nil
	}
	backend, err := newIPTablesBackend()
	if err != nil {
		return staleRulesForwarder{clear: func() error {
			return fmt.Errorf("iptables is unavailable: %w", err)
		}}
	}
	return staleRulesForwarder{clear: kernelForwarder(ctx, cfg, backend, logger).Clear}
}

// hostPortOwedPath keeps the host ports whose conntrack flush failed for
// the next boot (hostport.PersistOwed, #2116). It exists only while a
// flush is owed.
func hostPortOwedPath(cfg config.Config) string {
	return filepath.Join(filepath.Dir(cfg.DBPath), "hostport_owed_flushes")
}

// kernelForwarder is this process's kernel forwarder, with the flushes an
// earlier boot could not finish. A bad owed file is logged and its bad
// lines dropped: it never stops the boot. Owed flushes are retried in the
// background until ctx ends (#2129), so the boot does not wait for them.
func kernelForwarder(ctx context.Context, cfg config.Config, backend hostport.Backend, logger *slog.Logger) *hostport.Forwarder {
	f := hostport.New(backend, flushConntrack)
	f.SetStaleFlowFlusher(flushConntrackStale)
	f.SetLogger(logger)
	if err := f.PersistOwed(hostPortOwedPath(cfg)); err != nil {
		logger.Warn("owed conntrack flushes from an earlier boot could not all be read", "error", err)
	}
	if owed := f.Owed(); len(owed) > 0 {
		logger.Warn("an earlier boot could not flush these host ports' tracked connections; flushing them again", "host_ports", owed)
	}
	startOwedRetries(ctx, f)
	return f
}

// startOwedRetries runs the forwarder's owed-flush retries until the daemon
// stops. It is a seam so tests can see the loop start.
var startOwedRetries = func(ctx context.Context, f *hostport.Forwarder) { go f.RetryOwedFlushes(ctx) }

// staleRulesForwarder removes the host-port rules an earlier boot wrote,
// and writes none: Reconcile(nil), the rollback's call, runs clear, and
// every other call fails. startIngressRouting runs clear before routing
// engages and engages without a forwarder. While clear fails, routing does
// not engage and the marker stays, so a later boot tries again.
type staleRulesForwarder struct{ clear func() error }

var errHostPortForwardingOff = errors.New("this node writes no host-port rules (SB_HOSTPORT_FORWARDING=false)")

func (staleRulesForwarder) Ensure(int, hostport.Target) error { return errHostPortForwardingOff }
func (staleRulesForwarder) Remove(int) error                  { return errHostPortForwardingOff }
func (staleRulesForwarder) PruneUnasserted() error            { return errHostPortForwardingOff }
func (s staleRulesForwarder) Reconcile(desired map[int]hostport.Target) error {
	if len(desired) != 0 {
		return errHostPortForwardingOff
	}
	return s.clear()
}

// newIPTablesBackend is a seam over hostport.NewIPTablesBackend (tests
// replace it with an in-memory table).
var newIPTablesBackend = hostport.NewIPTablesBackend

// flushConntrack is a seam over hostport.FlushConntrack. On Linux it is a
// real netlink call that needs CAP_NET_ADMIN, so tests replace it along
// with the iptables backend.
var flushConntrack = hostport.FlushConntrack

// flushConntrackStale is the same seam over hostport.FlushConntrackStale,
// the owed flush of a host port that has a target again (#2137).
var flushConntrackStale = hostport.FlushConntrackStale

// processHasNetAdmin says whether this process holds CAP_NET_ADMIN, which
// writing iptables rules needs. False where /proc cannot say (not Linux).
// A seam: tests set it.
var processHasNetAdmin = func() bool {
	status, err := os.ReadFile("/proc/self/status")
	return err == nil && capEffHas(string(status), capNetAdmin)
}

// capNetAdmin is CAP_NET_ADMIN's bit (linux/capability.h).
const capNetAdmin = 12

// capEffHas reads the effective capability set from a /proc/<pid>/status
// text and says whether it holds bit.
func capEffHas(status string, bit uint) bool {
	for _, line := range strings.Split(status, "\n") {
		if v, ok := strings.CutPrefix(line, "CapEff:"); ok {
			set, err := strconv.ParseUint(strings.TrimSpace(v), 16, 64)
			return err == nil && set&(1<<bit) != 0
		}
	}
	return false
}

// newHostPortForwarder returns the kernel forwarder, or nil where iptables
// is unavailable. It returns an interface, never a typed nil, so the
// service's nil check works.
func newHostPortForwarder(ctx context.Context, cfg config.Config, logger *slog.Logger) service.HostPortForwarder {
	backend, err := newIPTablesBackend()
	if err != nil {
		logger.Warn("iptables unavailable; raw-TCP host-port forwarding (ingress proxy routing) disabled", "error", err)
		return nil
	}
	return kernelForwarder(ctx, cfg, backend, logger)
}
