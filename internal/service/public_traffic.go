package service

import (
	"context"
	"errors"
	"fmt"

	"github.com/aerol-ai/microvm/internal/cluster"
	"github.com/aerol-ai/microvm/internal/store"
	"github.com/aerol-ai/microvm/pkg/models"
)

func allowPublicTrafficEnabled(v *bool) bool {
	return v != nil && *v
}

func sandboxAllowsPublicTraffic(sandbox *models.Sandbox) bool {
	return sandbox != nil && allowPublicTrafficEnabled(sandbox.AllowPublicTraffic)
}

// placementAllowsPublicTraffic reads the hot-row flag first: an ingress-only
// node only ever sees redacted placements with no Spec (see
// cluster.Placement.PublicTraffic). Spec still decides when present, which
// keeps rows written by older builds behaving as they did.
func placementAllowsPublicTraffic(p cluster.Placement) bool {
	if p.PublicTraffic {
		return true
	}
	if p.Spec == nil {
		return false
	}
	return allowPublicTrafficEnabled(p.Spec.AllowPublicTraffic)
}

func (s *Service) sandboxPublicURL(id string, allowPublicTraffic *bool) string {
	if !allowPublicTrafficEnabled(allowPublicTraffic) || s == nil || s.caddy == nil {
		return ""
	}
	return s.caddy.SandboxPublicURL(id)
}

// syncSandboxPublicRoute writes the sandbox's root route and its custom-domain
// routes, or deletes them for a private sandbox. A custom domain that dials an
// app port is a way into that port around its token gate, so when sandbox has
// one, the domains written are the ones stored now, read under
// customDomainRouteLocks (route_gate.go): reconcile or a start may hold a
// copy with a domain that was removed before the port became gated. Domains
// that all dial the toolbox (every create-time domain) skip the read and the
// lock.
func (s *Service) syncSandboxPublicRoute(ctx context.Context, sandbox *models.Sandbox) error {
	if sandbox == nil || sandbox.ID == "" || s == nil || s.caddy == nil {
		return nil
	}
	if !sandboxAllowsPublicTraffic(sandbox) {
		return s.deleteSandboxPublicRoutes(ctx, sandbox)
	}
	if !hasPortCustomDomain(sandbox) {
		return s.writeSandboxPublicRoute(ctx, sandbox)
	}
	unlock := s.customDomainRouteLocks.lock(sandbox.ID)
	defer unlock()
	return s.syncSandboxPublicRouteHeld(ctx, sandbox)
}

// syncSandboxPublicRouteHeld is syncSandboxPublicRoute for a caller that
// holds customDomainRouteLocks for the sandbox (AddCustomDomain,
// RemoveCustomDomain). It always writes the stored domains.
func (s *Service) syncSandboxPublicRouteHeld(ctx context.Context, sandbox *models.Sandbox) error {
	if sandbox == nil || sandbox.ID == "" || s == nil || s.caddy == nil {
		return nil
	}
	if !sandboxAllowsPublicTraffic(sandbox) {
		return s.deleteSandboxPublicRoutes(ctx, sandbox)
	}
	current, err := s.withCurrentCustomDomains(ctx, sandbox)
	if err != nil {
		return err
	}
	return s.writeSandboxPublicRoute(ctx, current)
}

// ErrPodLinksUnsupported is an expose_port on a pod-mode sandbox (501
// sandbox_links_unavailable). Its ports answer only its own worker's pinned
// mTLS link, which no HTTPS edge can use, and pod mode runs no edge (the
// chart refuses edge.enabled). Before this refusal the call flipped the
// sandbox public, stored the port and returned a link that served nothing.
// It comes before any change, so a retry or a concurrent duplicate gets the
// same answer and the sandbox stays as it was.
var ErrPodLinksUnsupported = fmt.Errorf("expose_port refused: a pod-mode sandbox takes calls only from its own worker, and pod mode runs no HTTPS edge, so no link would reach it; use the toolbox API (/v1/sandboxes/{id}/toolbox) instead: %w", models.ErrRuntimeNotImplemented)

// ErrTCPExposeUnavailable is an expose_port with protocol=tcp on a node set
// up with SB_EXPOSE_TCP=false (501 tcp_expose_unavailable). A raw-TCP
// exposure answers with a host port on the ingress, and no ingress of this
// install publishes that range: the Helm chart's gateway Service publishes
// 443 and SSH only. Before this refusal the call reserved a host port and
// answered with a URL that reached nothing. It comes before any change
// (no public flip, no host-port reservation, no route), so a retry or a
// concurrent duplicate gets the same answer and reserves nothing.
var ErrTCPExposeUnavailable = fmt.Errorf("expose_port refused: protocol=tcp answers with a host port on the ingress, and this install publishes no host-port range (on Kubernetes the gateways publish only 443 and SSH), so the link would reach nothing; use protocol=http or protocol=tls, which go through 443: %w", models.ErrRuntimeNotImplemented)

// hideUnservedTCPLinks blanks the public URL of each stored protocol=tcp
// exposure on a node set up with SB_EXPOSE_TCP=false or
// SB_TCP_PUBLIC_URL=false. The exposure stays listed with its host port
// (it is still stored, and an unexpose still removes it), but its URL is
// not offered as a live link: nothing publishes its host port to the
// outside.
func (s *Service) hideUnservedTCPLinks(sb *models.Sandbox) {
	if sb == nil || (!s.cfg.TCPExposeOff && !s.cfg.TCPPublicURLOff) {
		return
	}
	for i := range sb.ExposedPorts {
		if sb.ExposedPorts[i].Protocol == models.ExposedPortProtocolTCP {
			sb.ExposedPorts[i].PublicURL = ""
		}
	}
}

// writeSandboxPublicRoute writes the root route and the custom-domain routes
// in the shape the ownership fence asks for: while this node cannot confirm
// it still owns the sandbox (it is paused), every one of those URLs answers
// 503 instead of proxying to a process that will not answer. The fence is
// read under rootRouteLocks, which the fence's own swap also takes (via
// syncSandboxPublicRoute), so a reconcile or start that read the fence just
// before it went up cannot land its live route after the 503.
//
// A pod-mode sandbox gets that 503 shape always: its toolbox is served only
// on its worker's pinned mTLS link, which Caddy cannot use, and its pod's
// plain port answers /health alone. Routing there would send each caller's
// toolbox token across the cluster network in clear. Its toolbox is reached
// through the API (/v1/sandboxes/{id}/toolbox), as the SDKs reach it.
func (s *Service) writeSandboxPublicRoute(ctx context.Context, sandbox *models.Sandbox) error {
	unlock := s.rootRouteLocks.lock(sandbox.ID)
	defer unlock()
	if s.OwnershipFenced(sandbox.ID) || models.SandboxEngine(sandbox) == models.ContainerEngineKubepod {
		return s.publicRoutes().UpsertFencedSandboxRoute(ctx, sandbox.ID, sandboxCustomHostnamesList(sandbox))
	}
	return s.publicRoutes().UpsertSandboxRoute(ctx, sandbox.ID, sandbox.ContainerIP, s.cfg.ToolboxPort, sandboxCustomHostnames(sandbox))
}

// enableSandboxPublicTraffic flips a private sandbox to public in place:
// installs the root <id>.<domain> route, persists flag + public_url in one
// store write, and mirrors the flip into the FSM-replicated spec so a
// failover recreate keeps the sandbox public even if every port is later
// unexposed. expose_port is the only caller — asking for a public port IS
// the opt-in (there is no standalone flag-update endpoint).
//
// Caddy-first on purpose: a crash between the route install and the store
// write leaves a route for a still-private row, which the reconcile sweep
// (cleanupPublicTrafficDisabledIngressState) removes; the reverse order
// would leave a stored-public sandbox with a dead public_url and no repair
// pass. On a store failure the route is rolled back so caddy and the store
// never disagree past this function. Safe under concurrent duplicates: the
// route install is an upsert and the store write is an absolute SET.
func (s *Service) enableSandboxPublicTraffic(ctx context.Context, sandbox *models.Sandbox) error {
	if sandbox == nil || sandbox.ID == "" || sandboxAllowsPublicTraffic(sandbox) {
		return nil
	}
	public := true
	sandbox.AllowPublicTraffic = &public
	if err := s.syncSandboxPublicRoute(ctx, sandbox); err != nil {
		private := false
		sandbox.AllowPublicTraffic = &private
		return err
	}
	publicURL := s.sandboxPublicURL(sandbox.ID, sandbox.AllowPublicTraffic)
	if s.store != nil {
		if err := s.store.SetAllowPublicTraffic(ctx, sandbox.ID, true, publicURL); err != nil {
			_ = s.deleteSandboxPublicRoutes(ctx, sandbox)
			private := false
			sandbox.AllowPublicTraffic = &private
			return err
		}
	}
	sandbox.PublicURL = publicURL
	s.replicateSpecPatch(ctx, sandbox.ID, func(spec *models.CreateSandboxRequest) {
		spec.AllowPublicTraffic = &public
	})
	return nil
}

func (s *Service) deleteSandboxPublicRoutes(ctx context.Context, sandbox *models.Sandbox) error {
	if sandbox == nil || sandbox.ID == "" || s == nil || s.caddy == nil {
		return nil
	}
	var firstErr error
	if err := s.publicRoutes().DeleteSandboxRoute(ctx, sandbox.ID); err != nil {
		firstErr = err
	}
	for _, cd := range sandbox.CustomDomains {
		if cd.Hostname == "" {
			continue
		}
		if err := s.publicRoutes().DeleteCustomDomainHTTPRoute(ctx, sandbox.ID, cd.Hostname); err != nil && firstErr == nil {
			firstErr = err
		}
	}
	return firstErr
}

func (s *Service) syncExposedPortRoute(ctx context.Context, sandbox *models.Sandbox, port models.ExposedPort) error {
	if !sandboxAllowsPublicTraffic(sandbox) {
		return s.deleteExposedPortRoute(ctx, sandbox, port)
	}
	return s.upsertExposedPortRoute(ctx, sandbox, port)
}

func (s *Service) cleanupPublicTrafficDisabledIngressState(ctx context.Context, sandbox *models.Sandbox) error {
	if sandbox == nil || sandbox.ID == "" || sandboxAllowsPublicTraffic(sandbox) {
		return nil
	}
	var firstErr error
	if err := s.deleteSandboxPublicRoutes(ctx, sandbox); err != nil {
		firstErr = err
	}
	for _, port := range sandbox.ExposedPorts {
		if s.caddy != nil {
			if err := s.deleteExposedPortRoute(ctx, sandbox, port); err != nil && firstErr == nil {
				firstErr = err
			}
		}
		if s.store != nil {
			if err := s.store.DeletePort(ctx, sandbox.ID, port.Port); err != nil && firstErr == nil {
				firstErr = err
			}
		}
		if err := s.removeClusterExposedPort(ctx, sandbox.ID, port.Port); err != nil && firstErr == nil {
			firstErr = err
		}
	}
	for _, cd := range sandbox.CustomDomains {
		if cd.Hostname == "" {
			continue
		}
		if s.store != nil {
			if err := s.store.RemoveCustomDomain(ctx, sandbox.ID, cd.Hostname); err != nil && !errors.Is(err, store.ErrNotFound) && firstErr == nil {
				firstErr = err
			}
		}
		if err := s.removeClusterCustomDomain(ctx, sandbox.ID, cd.Hostname); err != nil && firstErr == nil {
			firstErr = err
		}
	}
	if firstErr == nil {
		sandbox.ExposedPorts = nil
		sandbox.CustomDomains = nil
	}
	return firstErr
}

// tcpExposeAnswer is a raw-TCP expose's answer. On a node set up with
// SB_TCP_PUBLIC_URL=false (the Helm chart with edge.exposeTCP, #2072) no
// Service publishes the host-port range, so tcp://<domain>:<host_port>
// reached nothing from outside: public_url and host are left empty, and
// host_port alone says where the port is, on the pod's address, for
// clients inside the cluster. The stored row keeps its URL; only what the
// API shows changes, as hideUnservedTCPLinks does for GET and list.
func (s *Service) tcpExposeAnswer(publicURL string, hostPort int) models.ExposePortResponse {
	resp := models.ExposePortResponse{Protocol: models.ExposedPortProtocolTCP, PublicURL: publicURL, Host: s.caddy.PublicHost(), HostPort: hostPort}
	if s.cfg.TCPPublicURLOff {
		resp.PublicURL, resp.Host = "", ""
	}
	return resp
}
