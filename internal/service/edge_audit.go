package service

import (
	"context"
	"errors"
	"expvar"
	"fmt"
	"time"

	"github.com/aerol-ai/microvm/pkg/caddy"
)

// The edge audit (issue #1967).
//
// sandboxd puts two things into its edge's Caddy at boot that Caddy keeps
// only in memory: the layer4 app with its tls-mux listener on :443
// (EnsureLayer4Ready), and, under ingress proxy routing, the static routes
// (CommitIngressProxyRouting). A restart of the edge alone (a crash, an OOM
// kill, the fix for the wedge in #1958, systemctl restart caddy on a
// machine) starts Caddy from its base Caddyfile, which has neither. Before
// the audit nothing put them back until sandboxd itself restarted: the
// admin ping still answered, the l4Ready latch stayed set, and under
// routing the reconcile writes per-sandbox routes to memory, not Caddy.
// Every sandbox link through that node failed, with no alert.
//
// Once a minute the audit asks Caddy whether those parts are there (a few
// GETs, no write) and, when one is missing, puts them back with the calls
// boot makes: RepairLayer4Ready, the forced EnsureLayer4 the gateways'
// ingress pass already runs each minute, then the static routes. It never
// adds what boot did not install: layer4 only once the latch is set, the
// static routes only once committed. Per-sandbox Caddy routes (routing off)
// stay with the reconcile, which writes them to Caddy on each pass.
//
// One exception, for :443: when boot's own EnsureLayer4Ready failed (Caddy
// still starting, say) and the node has a TLS listen address, the latch
// stays unset and nothing else puts tls-mux in until the first TCP or TLS
// expose, so the edge serves no HTTPS. The audit then runs that same
// bootstrap, unforced: it is what boot meant to install (#2014 item 2).

// edgeAuditInterval paces the audit: the same minute as the gateways' live
// audit (clusterIngressFullGCInterval).
var edgeAuditInterval = time.Minute

// edgeConfigRepairs counts audits that found the edge without part of what
// sandboxd installs and put it back.
var edgeConfigRepairs = expvar.NewInt("aerolvm_edge_config_repairs_total")

// edgeStaticRoutes is what CommitIngressProxyRouting installed.
type edgeStaticRoutes struct {
	spec caddy.StaticRouteSpec
	// ingress: the three tls-mux routes too (an ingress node with the
	// tls-mux listener), after the owner route.
	ingress bool
}

// ids are the @ids of the routes it installed.
func (r *edgeStaticRoutes) ids(c *caddy.Client) []string {
	ids := []string{caddy.StaticSandboxRouteID}
	if r.ingress {
		for _, route := range c.StaticIngressRoutes(r.spec) {
			ids = append(ids, route["@id"].(string))
		}
	}
	return ids
}

// setEdgeStatic records the static routes a commit installed (nil: none,
// after a rollback).
func (s *Service) setEdgeStatic(r *edgeStaticRoutes) {
	s.edgeStaticMu.Lock()
	s.edgeStatic = r
	s.edgeStaticMu.Unlock()
}

// StartEdgeAudit runs AuditEdge once a minute on a node that installs
// routes in its edge: a worker (the single pod and a machine install are
// workers too) or an ingress node, the nodes boot runs EnsureLayer4Ready on.
func (s *Service) StartEdgeAudit(ctx context.Context) {
	if s.caddy == nil || !s.caddy.Enabled() || (!s.cfg.IsWorker() && !s.cfg.IsIngress()) {
		return
	}
	s.startPeriodic(ctx, edgeAuditInterval, 30*time.Second, func(c context.Context) {
		err := s.AuditEdge(c)
		switch {
		case err == nil:
			if s.edgeAuditFailing.Swap(false) {
				s.logger.Info("edge audit: the edge holds what sandboxd installs again")
			}
		case !s.edgeAuditFailing.Swap(true):
			s.logger.Warn("edge audit failed; trying again every minute", "error", err)
		default:
			s.logger.Debug("edge audit failed", "error", err)
		}
	})
}

// AuditEdge puts back the layer4 app, its tls-mux listener and the static
// routes when the edge's Caddy no longer has one of them. It writes nothing
// while all are there.
func (s *Service) AuditEdge(ctx context.Context) error {
	if s.caddy == nil || !s.caddy.Enabled() {
		return nil
	}
	// Held across the check and the writes: a rollback that removes the
	// static routes waits, so the audit never puts back a route it just
	// removed.
	s.edgeStaticMu.Lock()
	defer s.edgeStaticMu.Unlock()
	static := s.edgeStatic
	var ids []string
	if static != nil {
		ids = static.ids(s.caddy)
	}
	// Only what boot installed: before the latch is set, the expose path's
	// lazy EnsureLayer4Ready owns layer4 (a Caddy without the layer4 module
	// would otherwise be "repaired" every minute) ...
	layer4 := s.l4Ready.Load()
	// ... except :443 after boot's bootstrap failed. Not forced, so an
	// expose that set the latch meanwhile makes this one atomic load, and
	// concurrent callers share one bootstrap under l4Mu. A Caddy without
	// the layer4 module fails here on every pass; StartEdgeAudit logs a run
	// of failures once. The static routes are still checked below: the
	// owner route does not need layer4.
	var bootErr error
	if !layer4 && s.caddy.L4TLSListen() != "" {
		if err := s.EnsureLayer4Ready(ctx); err != nil {
			bootErr = fmt.Errorf("edge audit: boot's layer4 bootstrap failed and still fails: %w", err)
		} else {
			s.logger.Info("edge audit: installed the layer4 app and its tls-mux listener, which boot could not; the edge serves :443 now")
		}
	}
	missing, err := s.caddy.MissingEdgeConfig(ctx, layer4, ids)
	if err != nil || len(missing) == 0 {
		return errors.Join(bootErr, err)
	}
	s.logger.Warn("edge audit: the edge's Caddy lost what sandboxd installed (most often the edge restarted); putting it back",
		"missing", missing)
	edgeConfigRepairs.Add(1)
	if layer4 {
		if err := s.RepairLayer4Ready(ctx); err != nil {
			return err
		}
	}
	if static != nil {
		// Which lookup the owner route uses is asked again, not taken from
		// the commit: an edge that came back as a Caddy without the
		// aerolvm_route plugin would otherwise get, every minute, a route
		// that names a module it lacks, and refuse it until sandboxd
		// restarts (#2014 item 3). No answer keeps what the commit (or the
		// last repair) found: an admin error says nothing about the
		// plugin, and reading it as "no" would put the owner route on the
		// slower stock lookup until sandboxd restarts.
		if has, answered := s.caddy.RouteUpstreamAnswer(ctx); answered && has != static.spec.RouteUpstream {
			s.logger.Warn("edge audit: the edge's Caddy changed; the owner route's lookup follows it",
				"route_upstream_plugin", has)
			static.spec.RouteUpstream = has
		}
		spec := static.spec
		if err := s.caddy.EnsureStaticSandboxRoute(ctx, spec); err != nil {
			return errors.Join(bootErr, fmt.Errorf("edge audit: owner route: %w", err))
		}
		// After layer4: these routes live in tls-mux.
		if static.ingress {
			if err := s.caddy.EnsureStaticIngressRoutes(ctx, spec); err != nil {
				return errors.Join(bootErr, fmt.Errorf("edge audit: ingress routes: %w", err))
			}
		}
	}
	return bootErr
}
