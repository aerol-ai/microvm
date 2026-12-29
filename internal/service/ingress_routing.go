package service

import (
	"context"
	"errors"
	"fmt"
	"net"
	"sync"
	"time"

	"github.com/aerol-ai/microvm/internal/network/hostport"
	"github.com/aerol-ai/microvm/internal/routedns"
	"github.com/aerol-ai/microvm/pkg/caddy"
)

// Routing-mode lifecycle for SB_INGRESS_PROXY_ROUTING
// (plans/ingress-proxy-routing.md §5, task T9). The daemon drives it in
// three steps, each tied to a point in boot:
//
//	StartIngressProxyRouting   before the boot reconciles. Starts the route
//	                           responder, proves the resolver path, and swaps
//	                           in the index writer, so the boot reconciles
//	                           fill the in-memory tables instead of writing
//	                           Caddy.
//	CommitIngressProxyRouting  after the router is serving. Makes ONE Caddy
//	                           load (static routes plus pruning every
//	                           per-sandbox route), then prunes kernel
//	                           host-port rules nobody re-asserted.
//	RollbackIngressProxyRouting  on the first boot with the flag off after
//	                           it was on. Makes ONE Caddy load (removes the
//	                           static routes, re-asserts every per-sandbox
//	                           route) and removes the kernel rules.
//
// The flag is refused, and the node keeps writing Caddy routes, when the
// resolver path isn't proven. Engaging without it would drop every
// connection on this node.

// HostPortForwarder is the kernel forwarding the index writer drives for raw
// TCP host ports (*hostport.Forwarder on Linux).
type HostPortForwarder interface {
	Ensure(hostPort int, t hostport.Target) error
	Remove(hostPort int) error
	PruneUnasserted() error
	Reconcile(desired map[int]hostport.Target) error
}

var _ HostPortForwarder = (*hostport.Forwarder)(nil)

// forwarderProbe is a forwarder that can check, before routing engages,
// that this node can write its kernel rules (hostport.Forwarder.Ready).
// The root helper's forwarder has none: the helper was asked at boot.
type forwarderProbe interface{ Ready() error }

var _ forwarderProbe = (*hostport.Forwarder)(nil)

// errCaddyLacksL4Route ends the ingress probe at once under
// SB_INGRESS_DIAL=aerolvm_route: Caddy answered without the handler, and no
// wait changes the binary.
var errCaddyLacksL4Route = errors.New("Caddy answers without the aerolvm_route layer4 handler, and SB_INGRESS_DIAL=aerolvm_route allows no other dial")

// IngressRoutingOptions wires the routing mode.
type IngressRoutingOptions struct {
	Static caddy.StaticRouteSpec
	// Forwarder is required unless SB_HOSTPORT_FORWARDING=false: under the
	// flag no Caddy tcp-port servers remain, so without kernel forwarding
	// raw TCP exposures through this node go dark. A node with the setting
	// false (a Kubernetes gateway, which publishes no host ports) takes that.
	Forwarder HostPortForwarder
	// RedirectAddr is the listener that REDIRECTed host ports land on (wake
	// and WASM/isolate mediator targets), on workers. It must listen on
	// every address: REDIRECT rewrites the destination to the receiving
	// interface's address.
	RedirectAddr string
	// ProbeTimeout bounds the responder bind, each resolver probe, and the
	// wait for the first ingress index snapshot. Zero means 60s. Boot is
	// noisy: bootstrap restarts sandboxd back to back, so the previous
	// process may still hold the port, and install.sh restarts
	// systemd-resolved. A 5s budget refused the flag on every node of a
	// live cluster.
	ProbeTimeout time.Duration
	// SystemResolver is the resolver caddy-l4 dials through (nil: the
	// system resolver). Tests inject one.
	SystemResolver *net.Resolver
}

// IngressRouting is an engaged routing mode: the tables the host router
// reads, plus what Commit needs.
type IngressRouting struct {
	Owner       *routedns.OwnerTable
	Ingress     *routedns.IngressIndex // nil unless this node is a cluster ingress
	SelfNodeID  string
	ClusterMode bool
	// OwnerHost is set on a remote-mode node: the owner's host in this
	// node's own gossip. The route responder and the host router read this
	// one func, so they agree on which owners are in flux.
	OwnerHost func(nodeID string) (string, bool)

	opts        IngressRoutingOptions
	indexSynced chan struct{}
	stop        context.CancelFunc
	// l4Route: Caddy has the plugin's layer4 handler, so the SNI route asks
	// the responder itself. Decided once, at the probe, so Commit writes the
	// route shape the probe proved.
	l4Route bool
}

// Stop ends the responder, the index watcher and the redirect listener.
func (r *IngressRouting) Stop() {
	if r != nil && r.stop != nil {
		r.stop()
	}
}

// StartIngressProxyRouting engages the routing mode's in-memory half. It
// returns (nil, nil) when the flag is off. On error nothing is left running
// and the Caddy writer stays in place.
func (s *Service) StartIngressProxyRouting(ctx context.Context, opts IngressRoutingOptions) (*IngressRouting, error) {
	if !s.cfg.IngressProxyRouting {
		return nil, nil
	}
	if s.caddy == nil || !s.caddy.Enabled() || s.cfg.Domain == "" {
		return nil, errors.New("ingress proxy routing needs Caddy in domain mode (SB_ENABLE_CADDY + SB_DOMAIN)")
	}
	if s.cfg.IsWorker() && !s.cfg.AutoReconcile {
		// The owner table is in memory. Caddy used to hold routes across
		// restarts; now the boot reconcile is what rebuilds them.
		return nil, errors.New("ingress proxy routing needs SB_AUTO_RECONCILE on worker nodes (the boot reconcile rebuilds the in-memory route table)")
	}
	if opts.Forwarder == nil && !s.cfg.HostPortForwardingOff {
		return nil, errors.New("ingress proxy routing needs kernel host-port forwarding (iptables), unavailable on this host")
	}
	// The forwarder's start-up probe: the chains the commit's prune needs,
	// set up before anything engages. A node that cannot write iptables (a
	// pod without root) refuses here, at once, instead of failing at the
	// commit and rolling back. A node that writes no kernel rules says so
	// with SB_HOSTPORT_FORWARDING=false and has no forwarder to probe.
	if p, ok := opts.Forwarder.(forwarderProbe); ok {
		if err := p.Ready(); err != nil {
			return nil, fmt.Errorf("ingress proxy routing needs kernel host-port forwarding, and this node cannot write it (on a node that writes no host-port rules, such as a Kubernetes gateway, set SB_HOSTPORT_FORWARDING=false): %w", err)
		}
	}
	if opts.ProbeTimeout <= 0 {
		opts.ProbeTimeout = 60 * time.Second
	}
	// Before the responder answers anything: a Caddy that kept running
	// across this restart may hold the owner route an older sandboxd wrote,
	// which asks names this responder answers for another route. Commit
	// would rewrite it only after the probes and the boot reconcile.
	if _, err := s.caddy.RefreshStaticSandboxRoute(ctx, opts.Static); err != nil {
		return nil, fmt.Errorf("bring the owner's static route up to date before the route responder starts: %w", err)
	}
	// The same for the tls-mux routes, on a node that commit gives them
	// (#2080). Before, they kept the older form until commit.
	if s.cfg.EnableCluster && s.servesClusterIngress() {
		if _, err := s.caddy.RefreshStaticIngressRoutes(ctx, opts.Static); err != nil {
			return nil, fmt.Errorf("bring the tls-mux static routes up to date before the route responder starts: %w", err)
		}
	}

	rctx, cancel := context.WithCancel(ctx)
	r := &IngressRouting{
		Owner:       routedns.NewOwnerTable(),
		ClusterMode: s.cfg.EnableCluster,
		opts:        opts,
		indexSynced: make(chan struct{}),
		stop:        cancel,
	}
	if c := s.Cluster(); c != nil {
		r.SelfNodeID = c.SelfNodeID()
	}
	if s.cfg.EnableCluster && s.servesClusterIngress() {
		r.Ingress = routedns.NewIngressIndex()
	} else {
		close(r.indexSynced)
	}
	if s.cfg.OrchestratorRemote() {
		// The cell writes the placements; the owner's host comes from this
		// node's own gossip (ingress_remote.go).
		r.OwnerHost = s.localWorkerHost
	}
	responder := &routedns.Responder{
		Domain:      s.cfg.Domain,
		SelfNodeID:  r.SelfNodeID,
		LocalIP:     net.ParseIP(opts.Static.LocalIP),
		ToolboxPort: s.cfg.ToolboxPort,
		Owner:       r.Owner,
		Ingress:     r.Ingress,
		OwnerHost:   r.OwnerHost,
	}
	if r.Ingress != nil {
		responder.Miss = s.ingressMissLookup()
	}
	served := serveRouteResponder(rctx, responder, s.cfg.RouteDNSAddr, opts.ProbeTimeout)
	// The system resolver reaches the responder on the link address when
	// one is configured (see config.RouteDNSLinkAddr for why loopback is
	// not enough), so that is the listener its probe depends on.
	systemServed := served
	if s.cfg.RouteDNSLinkAddr != "" {
		systemServed = serveRouteResponder(rctx, responder, s.cfg.RouteDNSLinkAddr, opts.ProbeTimeout)
	}

	fail := func(err error) (*IngressRouting, error) {
		cancel()
		return nil, err
	}
	// The owner's static route asks the responder directly.
	direct := directResolver(s.cfg.RouteDNSAddr)
	if err := waitRouteProbe(rctx, func(ctx context.Context) error { return checkRouteResolver(ctx, direct) }, opts.ProbeTimeout, served); err != nil {
		return fail(fmt.Errorf("route responder on %s: %w", s.cfg.RouteDNSAddr, err))
	}
	if r.Ingress != nil {
		// The SNI route's dial. With the plugin's layer4 handler Caddy asks
		// the responder itself (#1997), as the owner route does. Without
		// it, the system resolver must route the zone here, which only
		// install.sh sets up: a Kubernetes pod never has it. Caddy is asked
		// on every try, so one that comes up late still counts.
		ingressDial := func(ctx context.Context) error {
			has, answered := s.caddy.L4RouteAnswer(ctx)
			if has {
				r.l4Route = true
				return nil
			}
			if s.cfg.IngressDialL4RouteOnly() {
				// SB_INGRESS_DIAL=aerolvm_route: no resolver route to try.
				// Wait only for Caddy to answer.
				if answered {
					return errCaddyLacksL4Route
				}
				return errors.New("Caddy's admin API does not answer yet")
			}
			return checkRouteResolver(ctx, opts.SystemResolver)
		}
		if err := waitRouteProbe(rctx, ingressDial, opts.ProbeTimeout, systemServed); err != nil {
			return fail(fmt.Errorf("%w; or run the release Caddy, whose %s plugin asks the responder itself", err, caddyRouteLookup))
		}
		if !r.l4Route && s.cfg.RouteDNSLinkAddr == "" {
			s.logger.Warn("ingress proxy routing: no SB_ROUTE_DNS_LINK_ADDR; if systemd-resolved routes *.rt.internal to the loopback responder, its link-pinned UDP queries are dropped and lookups stall for about 20s every few minutes (new connections then fail). Re-run install.sh --ingress-proxy-routing",
				"route_dns_addr", s.cfg.RouteDNSAddr)
		}
		var once sync.Once
		if !s.watchIngressRouteIndex(rctx, r.Ingress, func() { once.Do(func() { close(r.indexSynced) }) }) {
			// No change feed: the responder's on-miss read still answers
			// every host, one control-plane read per new name.
			s.logger.Warn("ingress proxy routing: no placement change feed; ingress index is on-miss only")
			once.Do(func() { close(r.indexSynced) })
		}
	}

	w := newIndexRouteWriter(r.Owner, s.cfg.Domain)
	w.tcp = opts.Forwarder
	if s.cfg.IsWorker() {
		ln, err := s.StartL4RedirectListener(rctx, opts.RedirectAddr)
		if err != nil {
			return fail(fmt.Errorf("host-port redirect listener %s: %w", opts.RedirectAddr, err))
		}
		w.redirectPort = ln.Addr().(*net.TCPAddr).Port
	}
	s.setRouteWriter(w)
	s.logger.Info("ingress proxy routing engaged",
		"route_dns_addr", s.cfg.RouteDNSAddr, "route_dns_link_addr", s.cfg.RouteDNSLinkAddr,
		"ingress_index", r.Ingress != nil, "ingress_dial", r.ingressDial(), "redirect_port", w.redirectPort)
	return r, nil
}

// caddyRouteLookup names the plugin in logs.
const caddyRouteLookup = "aerolvm_route"

// ingressDial names how the SNI route finds the owner, for the logs.
func (r *IngressRouting) ingressDial() string {
	switch {
	case r.Ingress == nil:
		return "none"
	case r.l4Route:
		return caddyRouteLookup
	default:
		return "system_resolver"
	}
}

// CommitIngressProxyRouting removes what the static routes replace, in one
// Caddy load. ownerReasserted says whether the boot reconcile re-asserted
// every local exposure. Only then is it safe to prune kernel rules nobody
// asserted: a failed pass would otherwise cut live sessions.
func (s *Service) CommitIngressProxyRouting(ctx context.Context, r *IngressRouting, ownerReasserted bool) error {
	if r == nil {
		return nil
	}
	ingressReasserted := true
	if r.Ingress != nil {
		select {
		case <-r.indexSynced:
		case <-time.After(r.opts.ProbeTimeout):
			s.logger.Warn("ingress proxy routing: first index snapshot not in yet; on-miss reads cover new hosts meanwhile")
		case <-ctx.Done():
			return ctx.Err()
		}
		// Re-asserts every ingress TCP proxy rule (the index writer's only
		// non-memory write) before the prune below.
		if err := s.ReconcileClusterIngress(ctx); err != nil {
			ingressReasserted = false
			s.logger.Warn("ingress proxy routing: ingress reconcile failed; skipping the host-port prune", "error", err)
		}
	}
	// Which lookup the owner route uses depends on the Caddy binary, so it
	// is asked here, at the one place the route is written, and not in the
	// batch: a route naming a module this Caddy lacks would fail the load.
	static := r.opts.Static
	static.RouteUpstream = s.caddy.HasRouteUpstream(ctx)
	// Not asked again: Start proved the system resolver path only when
	// Caddy lacked the handler. A Caddy that lost it since fails the load,
	// and the node rolls back to per-sandbox routes.
	static.L4Route = r.l4Route
	removed := 0
	err := s.caddy.Batch(ctx, func() error {
		if err := s.caddy.EnsureStaticSandboxRoute(ctx, static); err != nil {
			return err
		}
		if r.Ingress != nil && s.caddy.L4TLSListen() != "" {
			if err := s.caddy.EnsureStaticIngressRoutes(ctx, static); err != nil {
				return err
			}
		}
		n, err := s.caddy.PruneDynamicRoutes(ctx)
		removed = n
		return err
	})
	if err != nil {
		return fmt.Errorf("ingress proxy routing: static install + prune: %w", err)
	}
	// The edge keeps these routes only in memory: the edge audit puts them
	// back if it restarts alone (#1967).
	s.setEdgeStatic(&edgeStaticRoutes{spec: static, ingress: r.Ingress != nil && s.caddy.L4TLSListen() != ""})
	if r.opts.Forwarder == nil {
		// SB_HOSTPORT_FORWARDING=false: this node writes no kernel rules,
		// so there is nothing to prune.
	} else if ownerReasserted && ingressReasserted {
		if err := r.opts.Forwarder.PruneUnasserted(); err != nil {
			return fmt.Errorf("ingress proxy routing: prune host-port rules: %w", err)
		}
	} else {
		s.logger.Warn("ingress proxy routing: boot re-assert incomplete; kernel host-port rules left for the next boot",
			"owner_reasserted", ownerReasserted, "ingress_reasserted", ingressReasserted)
	}
	if static.RouteUpstream {
		s.logger.Info("ingress proxy routing committed", "caddy_entries_removed", removed, "route_lookup", caddyRouteLookup, "ingress_dial", r.ingressDial())
	} else {
		// A Caddy without the plugin (from Caddy's build service, which
		// install.sh uses only with --allow-unpatched-caddy):
		// routing works, but past 100 active hosts every request queues
		// on Caddy's one lookup lock.
		s.logger.Warn("ingress proxy routing committed with Caddy's stock lookup; install the release Caddy for the aerolvm_route plugin",
			"caddy_entries_removed", removed, "route_lookup", "a", "ingress_dial", r.ingressDial())
	}
	return nil
}

// RollbackIngressProxyRouting undoes a previous boot's routing mode in one
// Caddy load. It removes the static routes and re-asserts every per-sandbox
// route through the Caddy writer, then removes the kernel host-port rules
// (Caddy's tcp-port servers own the ports again). It runs the full boot
// reconcile inside the batch: that is the one complete re-assert of every
// route shape.
func (s *Service) RollbackIngressProxyRouting(ctx context.Context, fwd HostPortForwarder) error {
	// Back to Caddy route writes first, so the re-assert below (and any
	// concurrent lifecycle write) lands in the batch.
	s.setRouteWriter(nil)
	// Before the removal below, so the edge audit never puts a static route
	// back after it.
	s.setEdgeStatic(nil)
	if s.caddy == nil || !s.caddy.Enabled() {
		return nil
	}
	err := s.caddy.Batch(ctx, func() error {
		if err := s.caddy.RemoveStaticRoutes(ctx); err != nil {
			return err
		}
		if s.cfg.IsWorker() {
			if err := s.Reconcile(ctx); err != nil {
				return err
			}
		}
		if s.cfg.EnableCluster && s.servesClusterIngress() {
			s.ingressLastHash.Store(0) // force the full pass
			if err := s.ReconcileClusterIngress(ctx); err != nil {
				return err
			}
		}
		return nil
	})
	if err != nil {
		return fmt.Errorf("ingress proxy routing rollback: %w", err)
	}
	if fwd != nil {
		if err := fwd.Reconcile(nil); err != nil {
			return fmt.Errorf("ingress proxy routing rollback: remove host-port rules: %w", err)
		}
	}
	s.logger.Info("ingress proxy routing rolled back to per-sandbox Caddy routes")
	return nil
}

// serveRouteResponder serves responder on addr until ctx ends. It retries
// the bind until timeout: on a back-to-back restart the previous process can
// still hold the port, and at boot the link address can appear after
// sandboxd starts. The channel gets the listener's final error (nil when ctx
// ended it).
func serveRouteResponder(ctx context.Context, responder *routedns.Responder, addr string, timeout time.Duration) <-chan error {
	served := make(chan error, 1)
	go func() {
		deadline := time.Now().Add(timeout)
		for {
			err := responder.ListenAndServe(ctx, addr)
			if err == nil || ctx.Err() != nil || time.Now().After(deadline) {
				served <- err
				return
			}
			time.Sleep(200 * time.Millisecond)
		}
	}()
	return served
}

// directResolver asks addr only (the responder), never the system resolver.
func directResolver(addr string) *net.Resolver {
	return &net.Resolver{
		PreferGo: true,
		Dial: func(ctx context.Context, network, _ string) (net.Conn, error) {
			var d net.Dialer
			return d.DialContext(ctx, network, addr)
		},
	}
}

// waitRouteProbe retries probe until it passes, the timeout ends, or the
// responder stops serving.
func waitRouteProbe(ctx context.Context, probe func(context.Context) error, timeout time.Duration, served <-chan error) error {
	deadline := time.Now().Add(timeout)
	for {
		// Each probe gets what is left of the timeout, at most 2s; once
		// the timeout has passed, none (it then fails at once and the wait
		// ends), so a probe never runs past ProbeTimeout.
		attempt := min(2*time.Second, max(time.Until(deadline), 0))
		pctx, cancel := context.WithTimeout(ctx, attempt)
		err := probe(pctx)
		cancel()
		if err == nil {
			return nil
		}
		if errors.Is(err, errCaddyLacksL4Route) {
			return err // no retry changes the Caddy binary
		}
		select {
		case serr := <-served:
			if serr == nil {
				serr = errors.New("responder stopped")
			}
			return serr
		default:
		}
		if time.Now().After(deadline) || ctx.Err() != nil {
			return err
		}
		time.Sleep(50 * time.Millisecond)
	}
}
