package service

import (
	"context"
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
	// would otherwise be "repaired" every minute).
	layer4 := s.l4Ready.Load()
	missing, err := s.caddy.MissingEdgeConfig(ctx, layer4, ids)
	if err != nil || len(missing) == 0 {
		return err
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
		if err := s.caddy.EnsureStaticSandboxRoute(ctx, static.spec); err != nil {
			return fmt.Errorf("edge audit: owner route: %w", err)
		}
		// After layer4: these routes live in tls-mux.
		if static.ingress {
			if err := s.caddy.EnsureStaticIngressRoutes(ctx, static.spec); err != nil {
				return fmt.Errorf("edge audit: ingress routes: %w", err)
			}
		}
	}
	return nil
}
