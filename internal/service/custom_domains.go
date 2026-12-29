package service

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"sync"
	"time"

	"github.com/aerol-ai/microvm/internal/cluster"
	"github.com/aerol-ai/microvm/internal/store"
	"github.com/aerol-ai/microvm/pkg/caddy"
	"github.com/aerol-ai/microvm/pkg/models"
)

// CustomDomainCacheEvicter is the narrow surface the service needs from the
// ingressproxy TLS-ask handler so that AddCustomDomain can punch a hole in
// the negative cache immediately when a new hostname is attached. Kept as an
// interface (rather than importing pkg/api/ingressproxy directly) because
// ingressproxy already depends on internal/service — pulling the dependency
// the other way would create an import cycle. cmd/sandboxd wires the real
// handler in via AttachCustomDomainCacheEvicter once both packages are built.
type CustomDomainCacheEvicter interface {
	EvictNegativeCache(hostname string)
}

// customDomainState is the optional dependency block holding the negative
// cache evicter. Held behind a mutex so AttachCustomDomainCacheEvicter is
// safe to call after service.New (it is — main.go wires it after building
// both the handler and the service).
type customDomainState struct {
	mu      sync.RWMutex
	evicter CustomDomainCacheEvicter
}

var customDomainsState customDomainState

// AttachCustomDomainCacheEvicter is the wire-up hook called from cmd/sandboxd
// once the TLSAskHandler is built. Passing nil is allowed (and the default) —
// negative-cache eviction is best-effort; the cache entry expires on its own
// TTL and the worst case is a 60s delay before the first ACME ask sees the
// freshly-added hostname.
func (s *Service) AttachCustomDomainCacheEvicter(e CustomDomainCacheEvicter) {
	customDomainsState.mu.Lock()
	customDomainsState.evicter = e
	customDomainsState.mu.Unlock()
}

func evictCustomDomainNegativeCache(hostname string) {
	customDomainsState.mu.RLock()
	e := customDomainsState.evicter
	customDomainsState.mu.RUnlock()
	if e != nil {
		e.EvictNegativeCache(hostname)
	}
}

// routableCustomHostnames is p's custom hostnames a gateway routes to the
// owner: every one but a name of the cluster's own, its base domain, a name
// under it or the API host (models.ReservedCustomDomain). Custom hostnames
// go ahead of every other TLS route, so such a name, whatever wrote it into
// the placement, would take the API host's or another sandbox's traffic.
// The leader refuses them from workers and gateways (peer_proposals.go);
// this is the gateway's own check.
func (s *Service) routableCustomHostnames(p cluster.Placement) []string {
	if len(p.CustomHostnames) == 0 {
		return nil
	}
	out := make([]string, 0, len(p.CustomHostnames))
	for _, h := range p.CustomHostnames {
		if models.ReservedCustomDomain(h, s.cfg.Domain, s.cfg.PublicHost, s.cfg.IngressAdvertiseHost) {
			// Debug, not Warn: every ingress tick builds the set again.
			if s.logger != nil {
				s.logger.Debug("cluster ingress: not routing a custom hostname that is one of the cluster's own names",
					"sandbox_id", p.SandboxID, "hostname", h)
			}
			continue
		}
		out = append(out, h)
	}
	return out
}

// sandboxCustomHostnamesList returns just the operator-attached hostnames
// (without per-domain ports) for cluster-FSM replay and similar consumers
// that only care about the ownership binding, not the routing dial target.
func sandboxCustomHostnamesList(sandbox *models.Sandbox) []string {
	if sandbox == nil || len(sandbox.CustomDomains) == 0 {
		return nil
	}
	out := make([]string, 0, len(sandbox.CustomDomains))
	for _, cd := range sandbox.CustomDomains {
		if cd.Hostname != "" {
			out = append(out, cd.Hostname)
		}
	}
	if len(out) == 0 {
		return nil
	}
	return out
}

// sandboxCustomHostnames extracts the operator-attached public hostnames
// plus their per-domain target ports from a sandbox snapshot, in the shape
// expected by pkg/caddy.UpsertSandboxRoute. Returns nil when the field is
// empty so the route shape stays byte-identical to pre-custom-domains for
// sandboxes that never attached one.
//
// TargetPort=0 propagates as-is — pkg/caddy resolves that to the toolbox
// port at install time, preserving the pre-target-port default behavior for
// rows persisted before the feature shipped.
func sandboxCustomHostnames(sandbox *models.Sandbox) []caddy.CustomHostnameRoute {
	if sandbox == nil || len(sandbox.CustomDomains) == 0 {
		return nil
	}
	out := make([]caddy.CustomHostnameRoute, 0, len(sandbox.CustomDomains))
	for _, cd := range sandbox.CustomDomains {
		// Defense in depth: only the validated, normalized hostname goes
		// into the Caddy matcher. Status (pending_dns / issuing / ready /
		// failed) does not gate routing — Caddy's on-demand TLS handles
		// the cert lifecycle independently. A domain whose DNS hasn't
		// propagated yet simply won't get traffic; once it does, the
		// route is already in place.
		if cd.Hostname == "" {
			continue
		}
		route := caddy.CustomHostnameRoute{Hostname: cd.Hostname, TargetPort: cd.TargetPort}
		if cd.TargetPort > 0 {
			route.MaskRequestHost = strings.TrimSpace(sandbox.MaskRequestHost)
		}
		out = append(out, route)
	}
	if len(out) == 0 {
		return nil
	}
	return out
}

// validateCreateCustomDomains runs before any expensive create work (admission,
// mounts, docker.Create) so an invalid or unsupported custom-domains payload
// rejects without burning resources. Mutates req.CustomDomains in place with
// the normalized slice so the rest of createSandbox sees canonical hostnames.
//
// Returns ErrCustomDomainNotSupported when custom domains were requested on a
// deployment that can't serve them (feature flag off, or IP mode). That maps
// to 412 at the HTTP layer — distinct from a 400 "your input is malformed",
// because the caller's input may be perfectly valid; the cluster just can't
// honor it. Empty CustomDomains is always fine.
func (s *Service) validateCreateCustomDomains(req *models.CreateSandboxRequest) error {
	if req == nil || len(req.CustomDomains) == 0 {
		return nil
	}
	if !allowPublicTrafficEnabled(req.AllowPublicTraffic) {
		return ErrPublicTrafficDisabled
	}
	if !s.cfg.EnableCustomDomains {
		return ErrCustomDomainNotSupported
	}
	base := strings.TrimSpace(s.cfg.Domain)
	if base == "" {
		// IP-mode deployment: no SB_DOMAIN means no on-demand TLS, and the
		// public URL is path-based instead of vhost-based. A custom hostname
		// has nowhere to live.
		return ErrCustomDomainNotSupported
	}
	normalized, err := models.ValidateCustomDomainList(req.CustomDomains, base)
	if err != nil {
		return err
	}
	req.CustomDomains = normalized
	return nil
}

// ErrCustomDomainNotSupported is re-exported from pkg/models so callers that
// already import internal/service (every handler) don't need a second import
// just to errors.Is against the sentinel. Same pattern other service-layer
// sentinels (ErrSandboxManuallyStopped) follow.
var ErrCustomDomainNotSupported = models.ErrCustomDomainNotSupported

// ErrCustomDomainProtocolConflict — see pkg/models comment.
var ErrCustomDomainProtocolConflict = models.ErrCustomDomainProtocolConflict

// ErrCustomDomainPerSandboxCap — see pkg/models comment.
var ErrCustomDomainPerSandboxCap = models.ErrCustomDomainPerSandboxCap

// ErrCustomDomainPortMismatch surfaces the store-layer port-mismatch sentinel
// under the service-layer sentinel that the API handler already maps to 409.
// See store.ErrCustomDomainPortMismatch for the underlying rule.
var ErrCustomDomainPortMismatch = store.ErrCustomDomainPortMismatch

// recordClusterCustomDomain replicates the (sandbox, hostname) binding into
// the placement FSM so cluster-wide uniqueness, ingress-node TLS-ask lookup,
// and failover replay all see it. Mirrors recordClusterExposedPort.
// cluster.ErrCustomHostnameConflict is mapped to store.ErrCustomDomainConflict
// so the API layer's existing 409 mapping covers both the local PK race and
// the cluster-wide Raft tiebreaker without a second sentinel.
func (s *Service) recordClusterCustomDomain(ctx context.Context, sandboxID, hostname string) error {
	c := s.Cluster()
	if c == nil {
		return nil
	}
	commitCtx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	if err := c.AddCustomDomain(commitCtx, sandboxID, hostname); err != nil {
		if errors.Is(err, cluster.ErrCustomHostnameConflict) {
			return store.ErrCustomDomainConflict
		}
		if errors.Is(err, cluster.ErrPeerProposalRefused) {
			// A worker or gateway re-adds only a name the sandbox holds;
			// a new one is bound by the server that checks the caller's
			// proof, which this call did not pass through.
			return fmt.Errorf("%w: the cluster has not bound %q to this sandbox: add the domain through a server, which checks the DNS proof and binds it", models.ErrCustomDomainVerificationFailed, hostname)
		}
		return fmt.Errorf("cluster: record custom domain: %w", err)
	}
	return nil
}

func (s *Service) removeClusterCustomDomain(ctx context.Context, sandboxID, hostname string) error {
	c := s.Cluster()
	if c == nil {
		return nil
	}
	commitCtx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	if err := c.RemoveCustomDomain(commitCtx, sandboxID, hostname); err != nil {
		return fmt.Errorf("cluster: remove custom domain: %w", err)
	}
	return nil
}

// AddCustomDomain attaches a new public hostname to an existing sandbox. The
// caller is responsible for sandbox-scoped authorization (the API layer); this
// helper validates the hostname against the deployment's base domain, enforces
// the IRON RULE (no coexistence with protocol=tcp/tls exposures), persists the
// row, re-PATCHes the Caddy route to include the new hostname, and rolls back
// the store insert on Caddy failure. On success, the negative cache entry for
// the hostname is punched so the next ACME ask hits the resolver instead of
// being refused for the cached 60s.
//
// targetPort selects the in-container port the hostname routes to. Zero is
// the sentinel meaning "use the toolbox port" (the pre-target-port default,
// preserving existing behavior). Set once at attach time; changing the port
// requires detach + re-add so in-flight traffic can't silently redirect.
//
// Returns:
//   - ErrCustomDomainNotSupported (412) when the deployment doesn't support custom domains.
//   - ErrCustomDomainInvalid (400) when the hostname fails validation.
//   - ErrCustomDomainInvalidTargetPort (400) when targetPort is outside [0, 65535].
//   - ErrCustomDomainProtocolConflict (409) when the sandbox already exposes tcp/tls ports.
//   - ErrCustomDomainPerSandboxCap (409) when the sandbox already holds the cap.
//   - ErrCustomDomainPortMismatch (409) when re-adding an existing hostname with a different port.
//   - store.ErrCustomDomainConflict (409) when the hostname is owned by a different sandbox.
//   - store.ErrNotFound (404) when the sandbox does not exist.
func (s *Service) AddCustomDomain(ctx context.Context, sandboxID, hostname string, targetPort int) error {
	if !s.cfg.EnableCustomDomains || strings.TrimSpace(s.cfg.Domain) == "" {
		return ErrCustomDomainNotSupported
	}
	if err := models.ValidateCustomDomainTargetPort(targetPort); err != nil {
		return err
	}
	canonical, err := models.NormalizeCustomDomain(hostname, s.cfg.Domain)
	if err != nil {
		return err
	}
	sandbox, err := s.scopedGet(ctx, sandboxID)
	if err != nil {
		return err
	}
	// Checked here so a request that cannot succeed fails before the DNS
	// lookup, and checked again after it, under the locks.
	if err := s.checkCustomDomainTarget(sandbox, canonical, targetPort); err != nil {
		return err
	}

	// Verify DNS ownership (TXT record). The TXT proves zone control and is
	// keyed to the hostname, not the sandbox ID, so users can provision it
	// once and attach the hostname to any sandbox (including a recreated
	// one with a new ID). No lock is held across this lookup: it can take
	// as long as the resolver's timeout. In a cluster the server that took
	// the call checked the same proof and bound the name before sending
	// the call here (custom_domain_bind.go), so it is not looked up again.
	if !customDomainBoundForCall(ctx, sandboxID, canonical) {
		if err := verifyCustomDomainOwnership(ctx, s.dnsResolver, canonical, s.cfg.CustomDomainVerifyPrefix, s.cfg.CustomDomainVerifyValuePrefix, customDomainProofToken(ctx, sandbox.OwnerRef)); err != nil {
			return err
		}
	}

	// The custom-domain route dials the port directly, around the ingress
	// proxy's token check (A2), so a domain and a gate on one port exclude
	// each other. expose holds lockExposedPort from its row read to its
	// last write, so under it the check and the insert below cannot
	// interleave with a change to "token": one of the two calls sees the
	// other's row and is refused. A domain on the toolbox (port 0) dials
	// what the root route already dials and takes no port lock.
	if targetPort > 0 {
		unlockPort := s.lockExposedPort(sandboxID, targetPort)
		defer unlockPort()
	}
	// From the insert to the last route write (or the rollback): a
	// concurrent route writer either reads the domain and writes before a
	// rollback deletes its route, or reads after the rollback.
	unlockRoutes := s.customDomainRouteLocks.lock(sandboxID)
	defer unlockRoutes()
	if sandbox, err = s.scopedGet(ctx, sandboxID); err != nil {
		return err
	}
	if err := s.checkCustomDomainTarget(sandbox, canonical, targetPort); err != nil {
		return err
	}
	s.afterRouteGateRead(gateReadDomainAttach)
	// Read under the route lock, which RemoveCustomDomain also takes, so
	// it stays true until this call returns.
	existed := false
	for _, cd := range sandbox.CustomDomains {
		if cd.Hostname == canonical {
			existed = true
			break
		}
	}

	if err := s.store.AddCustomDomain(ctx, sandboxID, canonical, targetPort); err != nil {
		return err
	}
	// rollback undoes this call's insert. The per-hostname route goes too:
	// UpsertSandboxRoute writes the leaves one by one and can fail after
	// writing this one, and a leaf left behind would keep dialing the port
	// after the row is gone, even once the port is gated. A failed retry of
	// a domain that was already attached leaves it attached.
	rollback := func() {
		if existed {
			return
		}
		_ = s.removeClusterCustomDomain(ctx, sandboxID, canonical)
		_ = s.store.RemoveCustomDomain(ctx, sandboxID, canonical)
		_ = s.publicRoutes().DeleteCustomDomainHTTPRoute(ctx, sandboxID, canonical)
	}

	// Cluster-wide uniqueness gate. Without this two owners on different
	// nodes can each accept the same hostname (local SQLite PK is per-node);
	// the FSM is the cross-node tiebreaker. Run BEFORE the Caddy PATCH so a
	// conflict rolls back cheaply — the local row goes away and Caddy was
	// never told about the hostname. Noop returns nil so single-node mode
	// short-circuits.
	if err := s.recordClusterCustomDomain(ctx, sandboxID, canonical); err != nil {
		if !existed {
			_ = s.store.RemoveCustomDomain(ctx, sandboxID, canonical)
		}
		return err
	}

	// Re-read so the caddy PATCH sees the full union (existing + new). The
	// store inserts with pending_dns status; Caddy's on-demand TLS does not
	// look at status, only hostname presence, so the new hostname is route-
	// matchable immediately.
	refreshed, err := s.store.Get(ctx, sandboxID)
	if err != nil {
		rollback()
		return fmt.Errorf("reload sandbox after custom-domain insert: %w", err)
	}
	if err := s.syncSandboxPublicRouteHeld(ctx, refreshed); err != nil {
		// Store first / caddy second with rollback on caddy failure. Same
		// shape as the create path. We deliberately keep the row OUT of the
		// store on a partial failure rather than leaving an orphan row that
		// the reconciler would have to clean up — the caller can simply
		// retry the request.
		rollback()
		return fmt.Errorf("install caddy route for custom domain %q: %w", canonical, err)
	}
	if err := s.syncWasmCustomDomainRoutes(ctx, refreshed); err != nil {
		rollback()
		return err
	}
	evictCustomDomainNegativeCache(canonical)
	return nil
}

// checkCustomDomainTarget refuses a custom domain sandbox cannot take: a
// private sandbox, one with tcp/tls exposures (the IRON RULE), a WASM port
// the module does not serve, a token-gated target port, or one more domain
// than the per-sandbox cap.
func (s *Service) checkCustomDomainTarget(sandbox *models.Sandbox, canonical string, targetPort int) error {
	if !sandboxAllowsPublicTraffic(sandbox) {
		return ErrPublicTrafficDisabled
	}
	if hasL4Exposure(sandbox) {
		return ErrCustomDomainProtocolConflict
	}
	if s.isWasmSandbox(sandbox) {
		if err := s.validateWasmCustomDomainTargetPort(sandbox, targetPort); err != nil {
			return err
		}
	}
	if targetPort > 0 && portTokenGated(sandbox, targetPort) {
		// The custom-domain route dials the port directly, around the
		// ingress proxy's token check (A2).
		return fmt.Errorf("%w: port %d needs a sandbox token; a custom domain would open it to anyone", ErrTokenVisibilityConflict, targetPort)
	}
	// Per-sandbox cap is enforced here rather than in the store so the error
	// surfaces with the canonical sentinel; the store would otherwise just
	// insert and the count check would race with concurrent adds. Reads
	// the operator-tunable cap from config (SB_CUSTOM_DOMAINS_MAX_PER_SANDBOX)
	// with the compile-time default as a safety floor when the config wasn't
	// validated (tests, embedded callers).
	maxDomains := s.cfg.CustomDomainsMaxPerSandbox
	if maxDomains <= 0 {
		maxDomains = models.MaxCustomDomainsPerSandbox
	}
	if len(sandbox.CustomDomains) >= maxDomains {
		// Idempotent re-add of an existing hostname must NOT trip the cap —
		// the same row already counts in the slice.
		for _, cd := range sandbox.CustomDomains {
			if cd.Hostname == canonical {
				return nil
			}
		}
		return ErrCustomDomainPerSandboxCap
	}
	return nil
}

// RemoveCustomDomain detaches a hostname. Order is store-first then Caddy.
// If the store delete succeeds but the Caddy patch fails, the hostname is
// gone from the store while Caddy may still serve it until the next
// reconcile pass converges routing. Cross-sandbox removal returns
// store.ErrNotFound (the store layer scopes the DELETE to (sandbox,
// hostname)), so a tenant cannot rip a domain out of someone else's route
// by guessing the hostname.
func (s *Service) RemoveCustomDomain(ctx context.Context, sandboxID, hostname string) error {
	// Mirror AddCustomDomain's deployment-capability gate. routes.go documents
	// that disabled-feature / IP-mode deployments surface 412 here too — the
	// route is mounted unconditionally so callers can tell "this cluster does
	// not do custom domains" apart from "the route does not exist".
	if !s.cfg.EnableCustomDomains || strings.TrimSpace(s.cfg.Domain) == "" {
		return ErrCustomDomainNotSupported
	}
	canonical, err := models.NormalizeCustomDomain(hostname, s.cfg.Domain)
	if err != nil {
		return err
	}
	sandbox, err := s.scopedGet(ctx, sandboxID)
	if err != nil {
		return err
	}
	owned := false
	for _, cd := range sandbox.CustomDomains {
		if cd.Hostname == canonical {
			owned = true
			break
		}
	}
	if !owned {
		// A name the cluster binds to this sandbox with no row here: a
		// server bound it for an attach whose outcome it never learned
		// (custom_domain_bind.go). Detaching it releases it.
		if c := s.Cluster(); c != nil {
			if p, ok := c.PlacementOf(sandbox.ID); ok && placementHoldsHostname(p, canonical) {
				if err := s.removeClusterCustomDomain(ctx, sandbox.ID, canonical); err != nil {
					return err
				}
				// The ask allows a name the cluster binds, so the edge
				// may hold a certificate for it (#127).
				s.queueCustomDomainCertDelete(canonical)
				return nil
			}
		}
		return store.ErrNotFound
	}
	// From the row delete to the route delete: a route writer that read
	// this domain before the delete finishes its write first, and the
	// route delete below then removes it. Without the lock it could write
	// the route back after, a leaf that dials the port with no row behind
	// it, which nothing stops once the port becomes token-gated.
	unlock := s.customDomainRouteLocks.lock(sandboxID)
	defer unlock()
	if err := s.store.RemoveCustomDomain(ctx, sandboxID, canonical); err != nil {
		return err
	}
	// The certificate goes from the edge's storage on the sweep's next
	// pass, not here: a slow or failed storage delete must not fail or
	// slow the detach, and the pass first checks the name is not attached
	// again (#127).
	s.queueCustomDomainCertDelete(canonical)
	// Release the FSM claim so a future AddCustomDomain on a different
	// sandbox is not blocked by a stale hostname binding the local store no
	// longer backs. Idempotent in the cluster command, so a redundant remove
	// from a reconcile pass is safe. Noop is a nil return in single-node.
	if err := s.removeClusterCustomDomain(ctx, sandboxID, canonical); err != nil {
		// Best-effort: log and proceed. The local row is already gone, and a
		// stale FSM binding will be cleaned by the placement-teardown sweep
		// on sandbox destroy or by an operator-initiated reconcile. Surfacing
		// the error here would leave the caller unable to retry cleanly.
		s.logger.Warn("custom-domain cluster release failed; reconcile will retry",
			"sandbox_id", sandboxID, "hostname", canonical, "error", err)
	}
	// UpsertSandboxRoute only writes; it does not GC the per-hostname route
	// for the detached domain. Drop it explicitly so the dial target stops
	// answering immediately rather than waiting on a reconcile sweep. It is
	// tried first, so a failure in the steps below cannot skip it: a leaf
	// with no row would dial the port around its gate if the port is later
	// exposed with visibility "token", which checks only stored domains.
	// Its error is reported last, after any from those steps.
	leafErr := s.publicRoutes().DeleteCustomDomainHTTPRoute(ctx, sandboxID, canonical)
	refreshed, err := s.store.Get(ctx, sandboxID)
	if err != nil {
		return fmt.Errorf("reload sandbox after custom-domain delete: %w", err)
	}
	if err := s.syncSandboxPublicRouteHeld(ctx, refreshed); err != nil {
		// Caddy is the source of truth for routing; if we couldn't refresh the
		// route set, the row is gone from the store but Caddy may still serve
		// the hostname. The next ingress reconcile (or AddCustomDomain
		// re-attaching the same hostname elsewhere) will converge it.
		return fmt.Errorf("update caddy route after custom-domain delete %q: %w", canonical, err)
	}
	if err := s.syncWasmCustomDomainRoutes(ctx, refreshed); err != nil {
		return err
	}
	if leafErr != nil {
		return fmt.Errorf("delete caddy per-hostname route for %q: %w", canonical, leafErr)
	}
	return nil
}

// ListCustomDomains returns the canonical rows for one sandbox. Empty slice
// (nil) when none are attached. Same deployment-capability gate as
// Add/Remove: disabled-feature or IP-mode returns ErrCustomDomainNotSupported
// (412) rather than an empty list, so callers can distinguish "this sandbox
// has no domains" from "this cluster does not do custom domains".
func (s *Service) ListCustomDomains(ctx context.Context, sandboxID string) ([]models.CustomDomain, error) {
	if !s.cfg.EnableCustomDomains || strings.TrimSpace(s.cfg.Domain) == "" {
		return nil, ErrCustomDomainNotSupported
	}
	if _, err := s.scopedGet(ctx, sandboxID); err != nil {
		return nil, err
	}
	return s.store.ListCustomDomains(ctx, sandboxID)
}

// hasL4Exposure reports whether sandbox has any protocol=tcp/tls exposed port.
// Used by AddCustomDomain to enforce the IRON RULE and (in the future) by the
// expose-port path to reject tcp/tls when a custom domain already exists.
func hasL4Exposure(sandbox *models.Sandbox) bool {
	if sandbox == nil {
		return false
	}
	for _, ep := range sandbox.ExposedPorts {
		switch ep.Protocol {
		case models.ExposedPortProtocolTCP, models.ExposedPortProtocolTLS:
			return true
		}
	}
	return false
}

// hasCustomDomains reports whether sandbox holds any custom-domain row. The
// expose-port path (ExposePort with protocol=tcp/tls) uses this to enforce
// the IRON RULE from the other side.
func hasCustomDomains(sandbox *models.Sandbox) bool {
	return sandbox != nil && len(sandbox.CustomDomains) > 0
}

// persistCustomDomainsOnCreate writes each validated hostname row after the
// caddy route is installed and the sandbox row is persisted. Called from
// createSandbox right after store.Create. On any single failure, every row
// inserted so far in this call is rolled back so the caller's create path
// can unwind cleanly without leaving partial rows.
//
// We deliberately do NOT re-PATCH caddy per hostname here — the initial
// UpsertSandboxRoute already included sandboxCustomHostnames(sandbox) with
// the full set, so the route matcher is in place before this runs.
//
// CreateSandbox does not (yet) accept per-domain target ports — the bulk
// CustomDomains field on the request is still []string and every row is
// persisted with target_port=0 (the toolbox-default sentinel). Callers that
// need a per-domain port use AddCustomDomain post-create.
func (s *Service) persistCustomDomainsOnCreate(ctx context.Context, sandboxID string, hostnames []string) error {
	if len(hostnames) == 0 {
		return nil
	}
	// Prove zone control (TXT record) for each hostname BEFORE inserting any
	// row — the same gate AddCustomDomain applies. Without this, a create with
	// custom_domains claimed a hostname the caller does not own: once the real
	// owner pointed DNS at the ingress, the squatter's sandbox served their
	// domain (and on-demand TLS issued a cert for it). Verify every hostname
	// first so a create either takes all of its domains or none.
	//
	// Every caller but a host-capable one must prove control: a tenant could
	// squat another tenant's hostname, and so could a runner bound to every
	// team. Operator/PAT and admin callers are trusted to control DNS
	// (pr-review.md §5), and a stored-spec replay (failover recreate) carries
	// no Access — its hostname was proven at the original create and the
	// recreate has no caller who could provision DNS. hostCapable covers all
	// three (eng review D3). Verify every hostname first, so a create takes
	// all of its domains or none.
	// A rebuild without host powers keeps only the hostnames the cluster
	// already binds to this sandbox (rebuildSpecWithoutHostPowers), so it
	// claims nothing new and proves nothing again.
	// In a cluster the server that took the create checked the same proofs
	// and bound the names to the create's reservation before sending it
	// here (custom_domain_bind.go), so they are not looked up again.
	if !hostCapable(ctx) && !isRebuiltSpec(ctx) {
		ownerToken := customDomainProofToken(ctx, ownerRefForCreate(ctx))
		for _, h := range hostnames {
			if customDomainBoundForCall(ctx, sandboxID, h) {
				continue
			}
			if err := verifyCustomDomainOwnership(ctx, s.dnsResolver, h, s.cfg.CustomDomainVerifyPrefix, s.cfg.CustomDomainVerifyValuePrefix, ownerToken); err != nil {
				return err
			}
		}
	}
	added := make([]string, 0, len(hostnames))
	rollback := func() {
		for _, prev := range added {
			_ = s.removeClusterCustomDomain(ctx, sandboxID, prev)
			_ = s.store.RemoveCustomDomain(ctx, sandboxID, prev)
		}
	}
	for _, h := range hostnames {
		if err := s.store.AddCustomDomain(ctx, sandboxID, h, 0); err != nil {
			rollback()
			if errors.Is(err, store.ErrCustomDomainConflict) {
				return err
			}
			return fmt.Errorf("persist custom domain %q: %w", h, err)
		}
		// Replicate into the FSM before we consider this row added — a
		// cross-node hostname conflict surfaces here, not later on a
		// failover that's too late to roll back the caller's create call.
		if err := s.recordClusterCustomDomain(ctx, sandboxID, h); err != nil {
			_ = s.store.RemoveCustomDomain(ctx, sandboxID, h)
			rollback()
			return err
		}
		added = append(added, h)
	}
	for _, h := range added {
		evictCustomDomainNegativeCache(h)
	}
	return nil
}
