package v1

import (
	"context"
	"errors"
	"log/slog"
	"net/http"
	"strings"

	"github.com/aerol-ai/microvm/internal/cluster"
	"github.com/aerol-ai/microvm/internal/service"
	"github.com/aerol-ai/microvm/pkg/api/apihttp"
	"github.com/aerol-ai/microvm/pkg/auditlog"
	"github.com/aerol-ai/microvm/pkg/backupwire"
	"github.com/aerol-ai/microvm/pkg/controlplane"
	"github.com/aerol-ai/microvm/pkg/edgedns"
	"github.com/aerol-ai/microvm/pkg/identitywire"
	"github.com/aerol-ai/microvm/pkg/linkwire"
	"github.com/aerol-ai/microvm/pkg/subcawire"
	"github.com/aerol-ai/microvm/pkg/upgradewire"
)

// Deps holds the shared dependencies a version package needs from the
// top-level pkg/api router. Keeping these explicit (rather than reaching into
// pkg/api globals) lets future version packages coexist without coupling.
type Deps struct {
	Service *service.Service
	Logger  *slog.Logger
	// Auth authenticates a request: it attaches the caller's Access or
	// refuses with 401. The middleware lives in pkg/api so all versions share
	// one auth contract. Routes never call it directly: Route composes it
	// with the permission check.
	Auth func(http.Handler) http.Handler
	// Audit is the seam task T5 fills with kind "api" records
	// (apihttp.AuditHook). nil records nothing.
	Audit apihttp.AuditHook
	// AuditLimiter rate-limits GET /v1/sandboxes/{id}/audit only (E1b
	// amplification bound). Nil disables limiting (tests).
	AuditLimiter *AuditRateLimiter
	// ContainerEngine is the host engine (docker|containerd). Used for
	// Server-Timing engine tags and BuildKit-absent clear errors.
	ContainerEngine string
	// ListGate bounds the cluster-wide lists this node runs at once
	// (clusterlist.Admit); nil admits every list. One gate is shared by v1
	// and every facade: they cost the same fan-out.
	ListGate *apihttp.Gate

	// enroll is what routes built from this Deps grant the enrollment
	// credential. Only the routes enrollment.go lists set it (enrolled).
	enroll apihttp.EnrollmentGrant
}

// enrolled is d for a route the enrollment credential may call, as grant
// says (enrollment.go lists them). Every other route refuses it.
func (d Deps) enrolled(grant apihttp.EnrollmentGrant) Deps {
	d.enroll = grant
	return d
}

// Route returns h behind authenticate → authorize(perm) → audit seam
// (plans/identity-and-access.md §5.3). Every v1 route is registered through
// it; the registry test fails on one that is not.
func (d Deps) Route(perm controlplane.Permission, h http.Handler) http.Handler {
	return d.router().Route(perm, h)
}

// RouteBy is Route for a route whose permission depends on the request.
func (d Deps) RouteBy(tag string, classify func(*http.Request) controlplane.Permission, h http.Handler) http.Handler {
	return d.router().RouteBy(tag, classify, h)
}

// RouteByForNodes is RouteBy with a grant to some node roles (RouteForNodes).
func (d Deps) RouteByForNodes(tag string, classify func(*http.Request) controlplane.Permission, grant apihttp.NodeGrant, h http.Handler) http.Handler {
	return d.router().RouteByForNodes(tag, classify, grant, h)
}

// RouteForNodes is Route for a route some node roles call as themselves
// (apihttp.Router.RouteForNodes): node certificates get only what their
// role needs, and grant names what a worker's or gateway's needs here.
func (d Deps) RouteForNodes(perm controlplane.Permission, grant apihttp.NodeGrant, h http.Handler) http.Handler {
	return d.router().RouteForNodes(perm, grant, h)
}

// What a worker's or gateway's certificate may call on the public API, as
// itself (node certificates get only what their role needs; everything
// not granted here is 403 for it, and cluster.internal is open to every
// role). Each grant names the call that needs it.

// nodeGrantAny: any worker or gateway, for a read every node makes in the
// background (membership, the leader, a node's capacity).
func nodeGrantAny(*http.Request, controlplane.Access) bool { return true }

// nodeGrantSelf: only when the route's {id} is the calling node: a node
// leaving the cluster, or reading itself (sandboxd-node-lifecycle.sh with
// the node's own token).
func nodeGrantSelf(r *http.Request, a controlplane.Access) bool {
	id := strings.TrimSpace(r.PathValue("id"))
	return id != "" && id == a.NodeID()
}

// nodeGrantSandboxRow: one sandbox's row without its env, which the SSH
// gateway reads through its own node to check a key (the read reaches the
// owner as that node).
func nodeGrantSandboxRow(r *http.Request, _ controlplane.Access) bool {
	return !apihttp.IncludeEnvRequested(r)
}

// nodeGrantSSHBridge: the sessions routes, only for a call the SSH gateway
// bridged for that sandbox's key holder (the edge's X-Cluster-Ssh-Gateway,
// which pkg/api accepted for this sandbox and put on the context).
func nodeGrantSSHBridge(r *http.Request, _ controlplane.Access) bool {
	call, ok := auditlog.SSHGatewayCallFromContext(r.Context())
	id := strings.TrimSpace(r.PathValue("id"))
	return ok && id != "" && call.SandboxID == id
}

func (d Deps) router() apihttp.Router {
	return apihttp.Router{Authenticate: d.Auth, Deny: writeForbidden, Audit: d.Audit, Enrollment: d.enroll}
}

// writeForbidden is the v1 403. A PAT request on a cluster-internal route
// without a peer certificate keeps the exact answer withInternalMTLS gave
// before T2 (L8): the operator holds every permission but cluster.internal,
// and what it lacks is the node's mTLS proof.
func writeForbidden(w http.ResponseWriter, r *http.Request, d apihttp.Denial) {
	if d.Permission == controlplane.PermClusterInternal && d.Access.Principal.Kind == controlplane.PrincipalOperator {
		if _, err := cluster.AuthenticatedPeerNodeID(r); err != nil {
			http.Error(w, err.Error(), http.StatusForbidden)
			return
		}
	}
	apihttp.WriteForbidden(w, r, d)
}

// Shorthands for the permission table below.
const (
	permRead     = controlplane.PermSandboxRead
	permWrite    = controlplane.PermSandboxWrite
	permExec     = controlplane.PermSandboxExec
	permFleet    = controlplane.PermFleetAdmin
	permInternal = controlplane.PermClusterInternal
)

// RegisterRoutes mounts every v1 route onto mux. Paths are written with the
// PathPrefix already baked in so this file is the single grep target for
// "what does v1 expose, and which permission does each route need?".
func RegisterRoutes(mux apihttp.Mux, d Deps) {
	h := &handlers{deps: d}
	// readOrSecrets: a sandbox read needs sandbox.secrets when it asks for
	// the env (include_env), sandbox.read otherwise.
	readOrSecrets := func(next http.Handler) http.Handler {
		return d.RouteBy(apihttp.ReadOrSecretsTag, apihttp.ReadOrSecrets, next)
	}

	// Who the caller is (identity-and-access §5.2): needs only a valid
	// principal, describes only the caller, never forwarded.
	mux.Handle("GET "+PathPrefix+"/whoami", d.enrolled(enrollAny).Route(controlplane.PermAuthenticated, http.HandlerFunc(h.whoami)))
	// Scoped API tokens (identity-and-access §5.4): admin mints and
	// revokes, auditor and admin list. Not sandbox-scoped, never forwarded;
	// in a cluster the service writes them through Raft.
	mux.Handle("POST "+PathPrefix+"/tokens", d.Route(controlplane.PermTokenWrite, http.HandlerFunc(h.createToken)))
	mux.Handle("GET "+PathPrefix+"/tokens", d.Route(controlplane.PermTokenRead, http.HandlerFunc(h.listTokens)))
	mux.Handle("GET "+PathPrefix+"/tokens/{id}", d.Route(controlplane.PermTokenRead, http.HandlerFunc(h.getToken)))
	mux.Handle("DELETE "+PathPrefix+"/tokens/{id}", d.Route(controlplane.PermTokenWrite, http.HandlerFunc(h.revokeToken)))
	// The enrollment credential renews itself (#2300): the grant lets it
	// through token.write, which it does not hold, and the handler refuses
	// every other caller, an admin included.
	mux.Handle("POST "+identitywire.RenewPath, d.enrolled(enrollAny).Route(controlplane.PermTokenWrite, http.HandlerFunc(h.renewToken)))
	// A server reads each owner's capacity as itself (capacity leases).
	mux.Handle("GET "+PathPrefix+"/capacity", d.RouteForNodes(permRead, nodeGrantAny, http.HandlerFunc(h.capacity)))
	// Which runtimes this deployment offers (plans/security-gaps-m1-m4.md
	// §11). Answered from capacity this node already holds; never forwarded.
	mux.Handle("GET "+PathPrefix+"/runtimes", d.Route(permRead, http.HandlerFunc(h.listRuntimes)))
	// Whether a confidential create can be placed now (the create's
	// confidential field; plans/security-gaps-m1-m4.md §5). The same
	// capacity data as /runtimes; never forwarded, never names a node.
	mux.Handle("GET "+PathPrefix+"/confidential", d.Route(permRead, http.HandlerFunc(h.confidentialInfo)))
	mux.Handle("POST "+PathPrefix+"/admin/reconcile", d.Route(permFleet, http.HandlerFunc(h.reconcile)))
	mux.Handle("POST "+PathPrefix+"/images/build", d.Route(permWrite, http.HandlerFunc(h.clusterBuildImageWrap)))

	// POST /sandboxes is special: placement happens in the wrapper before any
	// local handler runs. The wrapper falls through to createSandbox when this
	// node is the chosen owner.
	mux.Handle("POST "+PathPrefix+"/sandboxes", d.Route(permWrite, http.HandlerFunc(h.clusterCreateWrap)))
	// GET /sandboxes is cluster-wide: clusterListWrap fans out to peers and
	// merges with the local list so the "any node accepts any request"
	// invariant covers list, not just per-sandbox routes. Single-node and
	// already-forwarded requests fall through to listSandboxes unchanged.
	mux.Handle("GET "+PathPrefix+"/sandboxes", readOrSecrets(http.HandlerFunc(h.clusterListWrap)))

	// Per-sandbox routes are wrapped with clusterForwardWrap so that requests
	// addressing a sandbox owned by another node are transparently forwarded
	// to that node. In single-node mode (Noop cluster) the wrapper is a
	// pass-through. The permission is checked on the edge before forwarding,
	// and again on the owner, which mounts the same handler.
	wrap := h.clusterForwardWrap
	mux.Handle("GET "+PathPrefix+"/sandboxes/{id}", d.RouteByForNodes(apihttp.ReadOrSecretsTag, apihttp.ReadOrSecrets, nodeGrantSandboxRow, wrap(http.HandlerFunc(h.getSandbox))))
	mux.Handle("POST "+PathPrefix+"/sandboxes/{id}/start", d.Route(permWrite, wrap(http.HandlerFunc(h.startSandbox))))
	mux.Handle("POST "+PathPrefix+"/sandboxes/{id}/stop", d.Route(permWrite, wrap(http.HandlerFunc(h.stopSandbox))))
	// DELETE goes through clusterDestroyForwardWrap (forward to owner if not
	// us, or to a server when the owner was deleted) then through
	// clusterDestroyWrap (local destroy + DeletePlacement).
	mux.Handle("DELETE "+PathPrefix+"/sandboxes/{id}", d.Route(permWrite, h.clusterDestroyForwardWrap(http.HandlerFunc(h.clusterDestroyWrap))))
	mux.Handle("POST "+PathPrefix+"/sandboxes/{id}/resize", d.Route(permWrite, wrap(http.HandlerFunc(h.resizeSandbox))))
	mux.Handle("POST "+PathPrefix+"/sandboxes/{id}/snapshot", d.Route(permWrite, wrap(http.HandlerFunc(h.createSnapshot))))
	// destroy_at is checked against the cluster's builds before the forward
	// (an older owner would drop it and clear every timer).
	mux.Handle("PUT "+PathPrefix+"/sandboxes/{id}/lifecycle", d.Route(permWrite, h.destroyAtUpgradeGate(wrap(http.HandlerFunc(h.updateLifecycle)))))
	mux.Handle("POST "+PathPrefix+"/sandboxes/{id}/ports/{port}", d.Route(permWrite, wrap(http.HandlerFunc(h.exposePort))))
	mux.Handle("DELETE "+PathPrefix+"/sandboxes/{id}/ports/{port}", d.Route(permWrite, wrap(http.HandlerFunc(h.unexposePort))))
	// Signed per-sandbox tokens (A1, pkg/sandboxtoken): sandbox.exec, the
	// most a token can grant. Forwarded to the owner, which reads the row;
	// not idempotent by nature (each call mints a new token).
	mux.Handle("POST "+PathPrefix+"/sandboxes/{id}/tokens", d.Route(permExec, wrap(http.HandlerFunc(h.createSandboxToken))))
	// Revoking every token issued so far: the same permission and the same
	// owner forward (the owner's row holds the not-before every check
	// reads). Idempotent in effect.
	mux.Handle("POST "+PathPrefix+"/sandboxes/{id}/tokens/revoke", d.Route(permExec, wrap(http.HandlerFunc(h.revokeSandboxTokens))))
	// Custom domains (plans/custom-domains.md). Gated server-side by
	// SB_ENABLE_CUSTOM_DOMAINS — routes are always mounted (so a request
	// hits a 412 rather than a 404 when the cluster has the feature off)
	// and the service layer returns ErrCustomDomainNotSupported. Wrapped
	// with clusterForwardWrap so a request addressing a remote-owned
	// sandbox follows the same forward path as every other per-sandbox
	// route — the owner is the only node with the row to mutate.
	// A server binds a new custom hostname, after the caller's DNS proof: a
	// worker or gateway sends the attach to one (custom_domains_servers.go).
	// A server's 5xx is the answer (a TXT lookup with no answer is 503 with
	// Retry-After), not a reason to ask the next server.
	mux.Handle("POST "+PathPrefix+"/sandboxes/{id}/custom-domains", d.Route(permWrite, h.viaServersWith(h.attachGoesToServer, true, h.bindCustomDomainFirst(wrap(http.HandlerFunc(h.addCustomDomain))))))
	mux.Handle("GET "+PathPrefix+"/sandboxes/{id}/custom-domains", d.Route(permRead, wrap(http.HandlerFunc(h.listCustomDomains))))
	mux.Handle("DELETE "+PathPrefix+"/sandboxes/{id}/custom-domains/{hostname}", d.Route(permWrite, wrap(http.HandlerFunc(h.removeCustomDomain))))
	mux.Handle("GET "+PathPrefix+"/sandboxes/{id}/custom-domains/dns", d.Route(permRead, wrap(http.HandlerFunc(h.customDomainDNS))))
	// Ingress DNS target — not sandbox-scoped. Fleet-admin only: reveals
	// cluster ingress topology to managed tenants otherwise.
	mux.Handle("GET "+PathPrefix+"/ingress/dns", d.Route(permFleet, http.HandlerFunc(h.ingressDNS)))
	mux.Handle("GET "+PathPrefix+"/sandboxes/{id}/mounts", d.Route(permRead, wrap(http.HandlerFunc(h.listMounts))))
	mux.Handle("GET "+PathPrefix+"/sandboxes/{id}/network/usage", d.Route(permRead, wrap(http.HandlerFunc(h.getNetworkUsage))))
	mux.Handle("PATCH "+PathPrefix+"/sandboxes/{id}/network/limits", d.Route(permWrite, wrap(http.HandlerFunc(h.updateNetworkLimits))))
	// Live egress policy (plans/egress-domain-filtering.md §5.8): forwarded
	// to the owner, the only node that can apply it to the running sandbox.
	mux.Handle("PUT "+PathPrefix+"/sandboxes/{id}/network/policy", d.Route(permWrite, wrap(http.HandlerFunc(h.updateNetworkPolicy))))
	// Learn-mode recording (P2-7): the owner holds it, so it is forwarded.
	mux.Handle("GET "+PathPrefix+"/sandboxes/{id}/network/learned", d.Route(permRead, wrap(http.HandlerFunc(h.getNetworkLearned))))
	// Named egress profiles (D21). Not sandbox-scoped, so no owner
	// forwarding; in a cluster the service writes them through Raft.
	mux.Handle("PUT "+PathPrefix+"/egress-profiles/{name}", d.Route(permWrite, h.viaServers(nil, http.HandlerFunc(h.putEgressProfile))))
	mux.Handle("GET "+PathPrefix+"/egress-profiles/{name}", d.Route(permRead, http.HandlerFunc(h.getEgressProfile)))
	mux.Handle("DELETE "+PathPrefix+"/egress-profiles/{name}", d.Route(permWrite, h.viaServers(nil, http.HandlerFunc(h.deleteEgressProfile))))
	mux.Handle("GET "+PathPrefix+"/egress-profiles", d.Route(permRead, http.HandlerFunc(h.listEgressProfiles)))
	// Team quotas (plan item P2): an admin caps what a team may hold. Not
	// sandbox-scoped; in a cluster the service writes them through Raft.
	mux.Handle("PUT "+PathPrefix+"/teams/{team}/quota", d.Route(permFleet, h.viaServers(nil, http.HandlerFunc(h.putTeamQuota))))
	mux.Handle("GET "+PathPrefix+"/teams/{team}/quota", d.Route(permFleet, http.HandlerFunc(h.getTeamQuota)))
	mux.Handle("DELETE "+PathPrefix+"/teams/{team}/quota", d.Route(permFleet, h.viaServers(nil, http.HandlerFunc(h.deleteTeamQuota))))
	// Cloud identity (plans/sandbox-cloud-identity.md): each team's
	// role-tag allow list is admin only (D1.5), key rotation is the
	// operator's. Not sandbox-scoped, so no owner forwarding; in a cluster
	// the service writes them through Raft. No route returns a token. In a
	// remote cell the gateways keep the keys, so a rotation is served
	// where it lands: a gateway rotates, any other node refuses (403).
	mux.Handle("PUT "+PathPrefix+"/identity/roles/{tag}", d.Route(permFleet, h.viaServers(nil, http.HandlerFunc(h.putIdentityRole))))
	mux.Handle("DELETE "+PathPrefix+"/identity/roles/{tag}", d.Route(permFleet, h.viaServers(nil, http.HandlerFunc(h.deleteIdentityRole))))
	mux.Handle("GET "+PathPrefix+"/identity/roles", d.Route(permFleet, http.HandlerFunc(h.listIdentityRoles)))
	mux.Handle("POST "+PathPrefix+"/identity/keys/rotate", d.Route(permFleet, h.viaServers(h.identityKeysOnServers, http.HandlerFunc(h.rotateIdentityKey))))
	// The customer's approval of a remote cell's identity file
	// (signin_approvals.go): served on the signer gateway it lands on,
	// never sent on to a server, since the gateway keeps the approval key.
	mux.Handle("GET "+PathPrefix+"/identity/signin/proposals", d.Route(permFleet, http.HandlerFunc(h.listSignInProposals)))
	mux.Handle("GET "+PathPrefix+"/identity/signin/proposals/{id}", d.Route(permFleet, http.HandlerFunc(h.getSignInProposal)))
	mux.Handle("POST "+PathPrefix+"/identity/signin/proposals/{id}/approve", d.Route(permFleet, http.HandlerFunc(h.approveSignInProposal)))
	mux.Handle("GET "+PathPrefix+"/identity/signin/file", d.Route(permFleet, http.HandlerFunc(h.signInFile)))
	mux.Handle("GET "+PathPrefix+"/identity/signin/helm", d.Route(permFleet, http.HandlerFunc(h.signInHelm)))
	mux.Handle("POST "+PathPrefix+"/identity/signin/helm/approve", d.Route(permFleet, http.HandlerFunc(h.approveSignInHelm)))
	// Pure policy evaluation: no sandbox, no state change, so a read.
	mux.Handle("POST "+PathPrefix+"/network/policy/check", d.Route(permRead, http.HandlerFunc(h.checkNetworkPolicy)))
	// Warm pools (plans/agent-sandbox-feature-parity.md W1): fleet-wide
	// operator config, so fleet.admin even to read (an entry names the
	// images an operator runs). Not sandbox-scoped, so no owner forwarding;
	// in a cluster the service writes them through Raft. {image...} takes
	// the rest of the path, so an image's slashes need no escaping.
	mux.Handle("GET "+PathPrefix+"/warm-pools", d.Route(permFleet, http.HandlerFunc(h.listWarmPools)))
	mux.Handle("GET "+PathPrefix+"/warm-pools/{image...}", d.Route(permFleet, http.HandlerFunc(h.getWarmPool)))
	mux.Handle("PUT "+PathPrefix+"/warm-pools/{image...}", d.Route(permFleet, h.viaServers(nil, http.HandlerFunc(h.putWarmPool))))
	mux.Handle("DELETE "+PathPrefix+"/warm-pools/{image...}", d.Route(permFleet, h.viaServers(nil, http.HandlerFunc(h.deleteWarmPool))))
	// Secret audit history: local JSONL + live fan-out. NOT clusterForwardWrap —
	// owner-forward would drop pre-failover history (plans/secrets-hardening §E1b).
	mux.Handle("GET "+PathPrefix+"/sandboxes/{id}/audit", d.Route(controlplane.PermAuditRead, withAuditLimit(d, http.HandlerFunc(h.getSandboxAudit))))
	// On-demand full-chain verification of this node's audit log. O(file),
	// one at a time per node: page reads verify only the records they
	// return, this is where the whole chain is proven.
	mux.Handle("POST "+PathPrefix+"/audit/verify", d.Route(controlplane.PermAuditVerify, http.HandlerFunc(h.verifySandboxAudit)))
	mux.Handle("POST "+PathPrefix+"/snapshots", d.Route(permWrite, http.HandlerFunc(h.registerSnapshot)))
	// Snapshot catalogue read/delete (I group). The list is node-local and
	// store-paged; get/delete-by-id are wrapped so a cluster request reaches
	// the node holding the image (B6). A v1 snapshot id is its name.
	mux.Handle("GET "+PathPrefix+"/snapshots", d.Route(permRead, http.HandlerFunc(h.listSnapshots)))
	mux.Handle("GET "+PathPrefix+"/snapshots/{id}", d.Route(permRead, h.snapshotForwardWrap(http.HandlerFunc(h.getSnapshot))))
	mux.Handle("DELETE "+PathPrefix+"/snapshots/{id}", d.Route(permWrite, h.snapshotForwardWrap(http.HandlerFunc(h.deleteSnapshot))))

	// Firecracker template lifecycle (plans/snapshot-clone-fast-boot.md
	// Phase 2). Templates are global operator-managed, per-worker artifacts; no
	// tenant owner model exists, so every template route is fleet.admin. The
	// wrapper routes creates to one Firecracker worker, item operations
	// through the leader's all-status worker catalogue, and cluster-wide
	// lists through a coalescing leader aggregate.
	mux.Handle("POST "+PathPrefix+"/templates", d.Route(permFleet, http.HandlerFunc(h.clusterCreateTemplateWrap)))
	mux.Handle("GET "+PathPrefix+"/templates", d.Route(permFleet, http.HandlerFunc(h.clusterListTemplatesWrap)))
	mux.Handle("GET "+PathPrefix+"/templates/{id}", d.Route(permFleet, h.clusterTemplateItemWrap(http.HandlerFunc(h.getTemplate))))
	mux.Handle("DELETE "+PathPrefix+"/templates/{id}", d.Route(permFleet, h.clusterTemplateItemWrap(http.HandlerFunc(h.deleteTemplate))))
	// Operator-triggered snapshot rebuild (Phase 6 follow-up). Idempotent
	// under concurrent retry — see RequestTemplateRebuild for the CAS gate.
	mux.Handle("POST "+PathPrefix+"/templates/{id}/rebuild", d.Route(permFleet, h.clusterTemplateItemWrap(http.HandlerFunc(h.rebuildTemplate))))

	// WASM module catalogue (plans/wasm-runtime.md). Per-host like templates.
	mux.Handle("POST "+PathPrefix+"/wasm-modules", d.Route(permWrite, http.HandlerFunc(h.createWasmModule)))
	mux.Handle("POST "+PathPrefix+"/wasm-modules/push", d.Route(permWrite, http.HandlerFunc(h.pushWasmModule)))
	mux.Handle("GET "+PathPrefix+"/wasm-modules", d.Route(permRead, http.HandlerFunc(h.listWasmModules)))
	mux.Handle("GET "+PathPrefix+"/wasm-modules/{id}", d.Route(permRead, http.HandlerFunc(h.getWasmModule)))
	mux.Handle("DELETE "+PathPrefix+"/wasm-modules/{id}", d.Route(permWrite, http.HandlerFunc(h.deleteWasmModule)))

	// JS/TS bundle catalogue (plans/isolate-runtime.md §8) — the isolate
	// runtime's "no image, no registry" upload path. Owner-scoped; per-host.
	// EXPERIMENTAL until the §10.1 demand checkpoint.
	mux.Handle("POST "+PathPrefix+"/js-bundles", d.Route(permWrite, http.HandlerFunc(h.createJSBundle)))
	mux.Handle("GET "+PathPrefix+"/js-bundles", d.Route(permRead, http.HandlerFunc(h.clusterListJSBundlesWrap)))
	mux.Handle("GET "+PathPrefix+"/js-bundles/{id}", d.Route(permRead, http.HandlerFunc(h.getJSBundle)))
	mux.Handle("DELETE "+PathPrefix+"/js-bundles/{id}", d.Route(permWrite, http.HandlerFunc(h.deleteJSBundle)))

	// Explicit session routes are syntactic sugar for the toolbox proxy:
	// /v1/sandboxes/{id}/sessions/... → toolbox /sessions/...
	// The whole toolbox proxy is one permission, sandbox.exec, whatever the
	// sub-path: file reads included, since files can hold secrets.
	mux.Handle(PathPrefix+"/sandboxes/{id}/sessions", d.RouteForNodes(permExec, nodeGrantSSHBridge, wrap(http.HandlerFunc(h.sessionsProxy))))
	mux.Handle(PathPrefix+"/sandboxes/{id}/sessions/{path...}", d.RouteForNodes(permExec, nodeGrantSSHBridge, wrap(http.HandlerFunc(h.sessionsProxy))))
	mux.Handle(PathPrefix+"/sandboxes/{id}/toolbox", d.Route(permExec, wrap(http.HandlerFunc(h.toolboxProxy))))
	mux.Handle(PathPrefix+"/sandboxes/{id}/toolbox/{path...}", d.Route(permExec, wrap(http.HandlerFunc(h.toolboxProxy))))

	// Cluster observability + admission controls: fleet.admin. Managed
	// tenant tokens must not drain nodes or read fleet topology (P0).
	// Peer internals are cluster.internal, which only a node: principal
	// holds (a peer's SB_PAT_TOKEN over mTLS, on its own behalf), and
	// withInternalMTLS still requires that peer to be a live member.
	op := func(next http.Handler) http.Handler { return d.Route(permFleet, next) }
	// enrollOp is op for a route the enrollment credential may call too,
	// as grant says (enrollment.go lists them).
	enrollOp := func(grant apihttp.EnrollmentGrant, next http.Handler) http.Handler {
		return d.enrolled(grant).Route(permFleet, next)
	}
	internalOp := func(next http.Handler) http.Handler {
		return d.Route(permInternal, withInternalMTLS(d, next))
	}
	// Workers and gateways read membership and the leader as themselves,
	// and a node may remove or read itself; nothing else here.
	mux.Handle("GET "+PathPrefix+"/cluster/members", d.enrolled(enrollAny).RouteForNodes(permFleet, nodeGrantAny, http.HandlerFunc(h.clusterMembers)))
	mux.Handle("DELETE "+PathPrefix+"/cluster/members/{id}", d.RouteForNodes(permFleet, nodeGrantSelf, h.viaServers(h.otherNode, http.HandlerFunc(h.clusterRemoveMember))))
	mux.Handle("GET "+PathPrefix+"/cluster/leader", d.RouteForNodes(permFleet, nodeGrantAny, http.HandlerFunc(h.clusterLeader)))
	mux.Handle("GET "+PathPrefix+"/cluster/placements/{id}", op(http.HandlerFunc(h.clusterPlacement)))
	// Fleet-admin only, like every other /cluster route: the recipient set
	// names which nodes hold a tenant's sealed secret, which is fleet
	// topology a tenant token must not read.
	// clusterForwardWrap, not bare op(): SecretHoldersForSandbox reads the
	// LOCAL store, and on a cluster the sandbox row lives on the owner. Served
	// by any other node the read answered 404 "sandbox not found" for a
	// sandbox that plainly existed — which is what the live S2 run hit, on
	// every HA case at once, because they all wait on this endpoint. The
	// wrapper is a pass-through under a Noop cluster, so single-node is
	// unaffected.
	mux.Handle("GET "+PathPrefix+"/cluster/sandboxes/{id}/secret-holders", op(wrap(http.HandlerFunc(h.clusterSecretHolders))))
	mux.Handle("GET "+PathPrefix+"/cluster/sandbox-index", op(http.HandlerFunc(h.clusterSandboxIndex)))
	mux.Handle("GET "+PathPrefix+"/cluster/ingress-route/{id}", op(http.HandlerFunc(h.clusterIngressRoute)))
	mux.Handle("POST "+PathPrefix+"/cluster/nodes/{id}/drain", op(h.viaServers(h.otherNode, http.HandlerFunc(h.clusterDrainNode))))
	// cordon is drain's clear name (`aerolvm cordon`): the same admission-
	// only mark. /drain stays for older clients and the lifecycle script.
	mux.Handle("POST "+PathPrefix+"/cluster/nodes/{id}/cordon", enrollOp(h.enrollOwnNodeWrite, h.viaServers(h.otherNode, http.HandlerFunc(h.clusterDrainNode))))
	mux.Handle("GET "+PathPrefix+"/cluster/nodes/{id}", d.enrolled(h.enrollOwnNode).RouteForNodes(permFleet, nodeGrantSelf, h.viaServers(h.otherNode, http.HandlerFunc(h.clusterGetNode))))
	// Any role. DELETE /cluster/members/{id} keeps its servers-only answers.
	mux.Handle("DELETE "+PathPrefix+"/cluster/nodes/{id}", enrollOp(h.enrollOwnNodeWrite, h.viaServers(nil, http.HandlerFunc(h.clusterDeleteNode))))
	mux.Handle("POST "+PathPrefix+"/cluster/nodes/{id}/uncordon", op(h.viaServers(h.otherNode, http.HandlerFunc(h.clusterUncordonNode))))
	// How far a node's audit export trails its disk: the operator waits for
	// it before it deletes a decommissioned worker's pod. A server asks the
	// node (the internal route below); a worker sends it to a server.
	mux.Handle("GET "+PathPrefix+"/cluster/nodes/{id}/audit-export", enrollOp(h.enrollOwnNode, h.viaServers(h.otherNode, http.HandlerFunc(h.clusterNodeAuditExport))))
	mux.Handle("GET "+cluster.PublicInternalAuditExportPath, internalOp(http.HandlerFunc(h.clusterInternalAuditExport)))
	// The operator's "this node's machine is gone" (C19): the leader may
	// fail it over at its ownership lease limit instead of after the grace.
	mux.Handle("POST "+PathPrefix+"/cluster/nodes/{id}/gone", enrollOp(h.enrollOwnNodeWrite, http.HandlerFunc(h.clusterNodeGone)))
	// The mass-death brake (cluster_brake.go): its state, and the manual
	// release, which needs a reason. Never a node's to call.
	mux.Handle("GET "+PathPrefix+"/cluster/brake", op(http.HandlerFunc(h.clusterBrake)))
	// The token uncarry after a restore (plans/cell-generation-id.md 2.4);
	// a worker or gateway sends it on to a server, as any token write.
	mux.Handle("POST "+PathPrefix+"/cluster/tokens/uncarry", op(http.HandlerFunc(h.clusterUncarryTokens)))
	mux.Handle("POST "+PathPrefix+"/cluster/brake/release", op(http.HandlerFunc(h.clusterBrakeRelease)))
	// The sandboxes a restore left for the admin: each node's holds and the
	// cell's frozen rows (cluster_unplaced.go, plans/cell-generation-id.md
	// 11.4). A read of the cell's state, so a worker sends it to a server.
	mux.Handle("GET "+PathPrefix+"/cluster/unplaced", op(h.viaServers(nil, http.HandlerFunc(h.clusterUnplaced))))
	// The admin's keep and delete of those rows (11.5): the leader acts,
	// so a worker sends the call to a server, and a server to the leader.
	mux.Handle("POST "+PathPrefix+"/cluster/unplaced/keep", op(h.viaServers(nil, http.HandlerFunc(h.clusterUnplacedKeep))))
	mux.Handle("POST "+PathPrefix+"/cluster/unplaced/delete", op(h.viaServers(nil, http.HandlerFunc(h.clusterUnplacedDelete))))
	// The deleted nodes the cluster refuses (cluster_nodes.go), for the
	// admin's check after a restore. The set lives in the servers' FSM, so
	// a worker or gateway sends the read to a server.
	mux.Handle("GET "+PathPrefix+"/cluster/denied-nodes", op(h.viaServers(nil, http.HandlerFunc(h.clusterDeniedNodes))))
	// The create control (cluster_create_control.go): the pause of every
	// new create and the cut-off grant. A change needs a named person.
	mux.Handle("GET "+PathPrefix+"/cluster/create-control", op(http.HandlerFunc(h.clusterCreateControl)))
	mux.Handle("PUT "+PathPrefix+"/cluster/create-control", op(http.HandlerFunc(h.clusterPutCreateControl)))
	// The console's sign-in proposals on a split cell (signin_console.go):
	// Aerol's on a remote cell; the customer approves at a gateway.
	mux.Handle("GET "+PathPrefix+"/cluster/signin/proposals", op(http.HandlerFunc(h.clusterSignInProposals)))
	mux.Handle("POST "+PathPrefix+"/cluster/signin/proposals", op(http.HandlerFunc(h.clusterSignInPropose)))
	mux.Handle("DELETE "+PathPrefix+"/cluster/signin/proposals/{id}", op(http.HandlerFunc(h.clusterSignInWithdraw)))
	mux.Handle("GET "+PathPrefix+"/cluster/signin/file", op(http.HandlerFunc(h.clusterSignInFile)))
	// One decommission pass over a cordoned node (C9): moves its
	// recreate-policy sandboxes, tells the owners of the rest, and at the
	// deadline stops them. The operator calls it until done.
	mux.Handle("POST "+PathPrefix+"/cluster/nodes/{id}/evacuate", enrollOp(h.enrollOwnNodeWrite, http.HandlerFunc(h.clusterEvacuateNode)))
	mux.Handle("POST "+PathPrefix+"/cluster/nodes/{id}/storage-retired", op(h.viaServers(nil, http.HandlerFunc(h.clusterRetireNodeStorage))))
	mux.Handle("DELETE "+PathPrefix+"/cluster/nodes/{id}/storage-retired", op(h.viaServers(nil, http.HandlerFunc(h.clusterRevokeNodeStorageRetirement))))
	// An online backup (cluster_backup.go): the named server answers it,
	// and no node sends it on.
	mux.Handle("POST "+PathPrefix+"/cluster/nodes/{id}"+backupwire.PathSuffix, op(http.HandlerFunc(h.clusterNodeBackup)))
	mux.Handle("GET "+PathPrefix+"/cluster/storage-retirements", op(http.HandlerFunc(h.clusterListNodeStorageRetirements)))
	// A remote cell's approval key (gateway_approval_key.go): only the
	// node's own operator, on a signer gateway, which keeps the key.
	mux.Handle("GET "+PathPrefix+"/cluster/gateway-signer/approval-key", op(http.HandlerFunc(h.gatewayApprovalKey)))
	mux.Handle("POST "+PathPrefix+"/cluster/gateway-signer/approval-key/rotate", op(http.HandlerFunc(h.rotateGatewayApprovalKey)))
	mux.Handle("POST "+PathPrefix+"/cluster/gateway-signer/reset/ack", op(http.HandlerFunc(h.ackGatewaySignerReset)))
	// A remote cell node's identity floor (gateway_approval_key.go):
	// only the node's own operator, on the node that keeps it.
	mux.Handle("GET "+PathPrefix+"/identity/floor", op(http.HandlerFunc(h.identityFloor)))
	mux.Handle("POST "+PathPrefix+"/identity/floor/reset", op(http.HandlerFunc(h.resetIdentityFloor)))
	mux.Handle("GET "+PathPrefix+"/action-log/command-gates", op(http.HandlerFunc(h.actionLogCommandGates)))
	mux.Handle("POST "+PathPrefix+"/action-log/command-gates/lower", op(http.HandlerFunc(h.lowerActionLogCommandGate)))
	// Single-node upgrade (plans/kubectl-style-cluster-ops.md §6.1): upload
	// release files, start `sandboxd upgrade node`, read its progress. 409
	// cluster_mode on a cluster; the rollout routes own upgrades there.
	mux.Handle("POST "+upgradewire.NodeUpgradePath, op(http.HandlerFunc(h.nodeUpgradeStart)))
	mux.Handle("GET "+upgradewire.NodeUpgradePath, op(http.HandlerFunc(h.nodeUpgradeStatus)))
	mux.Handle("PUT "+upgradewire.NodeUpgradeFilesPath+"/{sha256}", op(http.HandlerFunc(h.nodeUpgradePutFile)))
	mux.Handle("HEAD "+upgradewire.NodeUpgradeFilesPath+"/{sha256}", op(http.HandlerFunc(h.nodeUpgradeHeadFile)))
	// The upgrade pre-step (plans/firecracker-v1.18-kvm.md §4.3): start and
	// stop this node's stopped, unflushed KVM sandboxes before a swap. It
	// answers in cluster mode too: `sandboxd upgrade node` calls it at the
	// node's local admin URL. The cluster route sends the call to node
	// {id}, which acts on its own sandboxes only; the internal route is
	// that node's half, for a server's certificate only. No SDK method (D5).
	mux.Handle("POST "+upgradewire.NodeUpgradePreparePath, op(http.HandlerFunc(h.nodeUpgradePrepareStart)))
	mux.Handle("GET "+upgradewire.NodeUpgradePreparePath, op(http.HandlerFunc(h.nodeUpgradePrepareStatus)))
	mux.Handle("POST "+PathPrefix+"/cluster/nodes/{id}"+upgradewire.ClusterNodeUpgradePrepareSuffix, enrollOp(h.enrollOwnNodeWrite, h.viaServers(h.otherNode, http.HandlerFunc(h.clusterNodeUpgradePrepare))))
	mux.Handle("GET "+PathPrefix+"/cluster/nodes/{id}"+upgradewire.ClusterNodeUpgradePrepareSuffix, enrollOp(h.enrollOwnNode, h.viaServers(h.otherNode, http.HandlerFunc(h.clusterNodeUpgradePrepare))))
	mux.Handle("POST "+cluster.PublicInternalUpgradePreparePath, internalOp(http.HandlerFunc(h.clusterInternalUpgradePrepare)))
	mux.Handle("GET "+cluster.PublicInternalUpgradePreparePath, internalOp(http.HandlerFunc(h.clusterInternalUpgradePrepare)))
	// Join service (plans/kubectl-style-cluster-ops.md §4): tokens and
	// adopt for operators; renewal, the CA key and join writes for peers.
	// The new machine's own calls never reach this mux: they go to the join
	// listener (:7003) on servers.
	mux.Handle("POST "+cluster.PublicJoinTokensPath, enrollOp(enrollJoinToken, h.viaServers(nil, http.HandlerFunc(h.clusterCreateJoinToken))))
	mux.Handle("GET "+cluster.PublicJoinTokensPath, op(h.viaServers(nil, http.HandlerFunc(h.clusterListJoinTokens))))
	mux.Handle("DELETE "+cluster.PublicJoinTokensPath+"/{id}", op(h.viaServers(nil, http.HandlerFunc(h.clusterRevokeJoinToken))))
	mux.Handle("POST "+cluster.PublicAdoptPath, op(http.HandlerFunc(h.clusterAdopt)))
	// Cluster upgrades (plans/kubectl-style-cluster-ops.md §6,
	// cluster_upgrade.go): the rollout for operators; the node step, the
	// fence and release-file copies for peers.
	mux.Handle("GET "+upgradewire.ClusterUpgradePath, enrollOp(enrollAny, http.HandlerFunc(h.clusterGetUpgrade)))
	mux.Handle("POST "+upgradewire.ClusterUpgradePath, op(http.HandlerFunc(h.clusterApplyUpgrade)))
	mux.Handle("POST "+upgradewire.ClusterUpgradeOperatorPath, enrollOp(enrollAny, http.HandlerFunc(h.clusterReportOperatorVersion)))
	// The edge state report (edge_state.go): the cell's admins and the
	// fleet manager, with a ticket, read it. The post takes no report since
	// #2268 (the gateways send it over the link); the enrollment credential
	// may still call it so an operator from before hears why.
	mux.Handle("POST "+edgedns.ReportPath, enrollOp(enrollAny, http.HandlerFunc(h.postEdgeState)))
	mux.Handle("GET "+edgedns.ReportPath, op(http.HandlerFunc(h.getEdgeState)))
	mux.Handle("GET "+linkwire.StatusPath, op(http.HandlerFunc(h.getLinkStatus)))
	// A new acme-dns login for the data plane (next_login.go): the fleet
	// manager offers it, withdraws it and reads the ack with a ticket; the
	// data plane's operator, with its enrollment credential and nothing
	// else, reads it and acks it.
	mux.Handle("PUT "+edgedns.NextLoginPath, op(http.HandlerFunc(h.putNextLogin)))
	mux.Handle("DELETE "+edgedns.NextLoginPath, op(http.HandlerFunc(h.deleteNextLogin)))
	mux.Handle("GET "+edgedns.NextLoginStatusPath, op(http.HandlerFunc(h.getNextLoginStatus)))
	mux.Handle("GET "+edgedns.NextLoginPath, enrollOp(enrollAny, http.HandlerFunc(h.getNextLogin)))
	mux.Handle("POST "+edgedns.NextLoginAckPath, enrollOp(enrollAny, http.HandlerFunc(h.postNextLoginAck)))
	// The orchestrator sub-CA's renewal (subca_renewal.go): the cell's own
	// operator opens and closes it; the customer's operator reads it and
	// hands in the certificate its root signed.
	mux.Handle("GET "+subcawire.SubCARenewalPath, enrollOp(enrollAny, http.HandlerFunc(h.clusterGetSubCARenewal)))
	mux.Handle("POST "+subcawire.SubCARenewalPath, op(h.clusterRequestSubCARenewal()))
	mux.Handle("POST "+subcawire.SubCARenewalCertificatePath, enrollOp(enrollAny, h.clusterSignSubCARenewal()))
	mux.Handle("POST "+subcawire.SubCARenewalInstalledPath, op(h.clusterSubCARenewalInstalled()))
	mux.Handle("POST "+upgradewire.ClusterUpgradeStopPath, op(h.clusterUpgradeCommand(cluster.RolloutStop)))
	mux.Handle("POST "+upgradewire.ClusterUpgradeResumePath, op(h.clusterUpgradeCommand(cluster.RolloutResume)))
	mux.Handle("POST "+upgradewire.ClusterUpgradeFinalizePath, op(h.clusterUpgradeCommand(cluster.RolloutFinalize)))
	mux.Handle("POST "+upgradewire.ClusterUpgradeRollbackPath, op(h.clusterUpgradeCommand(cluster.RolloutRollback)))
	mux.Handle("PUT "+upgradewire.ClusterUpgradeFilesPath+"/{sha256}", op(http.HandlerFunc(h.clusterUpgradeFile)))
	mux.Handle("HEAD "+upgradewire.ClusterUpgradeFilesPath+"/{sha256}", op(http.HandlerFunc(h.clusterUpgradeFile)))
	mux.Handle("POST "+upgradewire.ClusterLeaderTransferPath, op(http.HandlerFunc(h.clusterLeaderTransfer)))
	mux.Handle("GET "+upgradewire.ClusterUpgradeSigningPath, op(http.HandlerFunc(h.clusterServerSigning)))
	mux.Handle("POST "+upgradewire.ClusterUpgradeSigningStartPath, op(http.HandlerFunc(h.clusterServerSigning)))
	mux.Handle("POST "+upgradewire.ClusterUpgradeSigningEndOldTokensPath, op(http.HandlerFunc(h.clusterServerSigning)))
	mux.Handle("POST "+PathPrefix+"/cluster/nodes/{id}"+cluster.NodeUpgradeStepSuffix, internalOp(http.HandlerFunc(h.clusterNodeUpgradeStep)))
	mux.Handle("POST "+PathPrefix+"/cluster/nodes/{id}"+cluster.MoveSuffix, internalOp(http.HandlerFunc(h.clusterNodeMove)))
	mux.Handle("POST "+PathPrefix+"/cluster/nodes/{id}"+cluster.RestoreHoldActionSuffix, internalOp(http.HandlerFunc(h.clusterNodeRestoreHolds)))
	mux.Handle("GET "+cluster.PublicInternalMovePath+"{id}/bundle", internalOp(http.HandlerFunc(h.clusterInternalMoveBundle)))
	mux.Handle("GET "+PathPrefix+"/cluster/nodes/{id}"+cluster.NodeUpgradeStepSuffix, internalOp(http.HandlerFunc(h.clusterNodeUpgradeStatus)))
	mux.Handle("GET "+cluster.PublicInternalUpgradeFencePath, internalOp(http.HandlerFunc(h.clusterInternalUpgradeFence)))
	mux.Handle("GET "+cluster.PublicInternalUpgradeFilesPath+"{sha256}", internalOp(http.HandlerFunc(h.clusterInternalUpgradeFile)))
	mux.Handle("POST "+cluster.PublicInternalJoinWritePath, internalOp(http.HandlerFunc(h.clusterInternalJoinWrite)))
	mux.Handle("POST "+cluster.PublicInternalRenewCertPath, internalOp(http.HandlerFunc(h.clusterInternalRenewCert)))
	mux.Handle("POST "+cluster.PublicInternalCAKeyPath, internalOp(http.HandlerFunc(h.clusterInternalCAKey)))
	mux.Handle("POST "+cluster.PublicWasmMigratePath, op(h.viaServers(nil, http.HandlerFunc(h.clusterWasmMigrate))))
	mux.Handle("GET "+cluster.PublicInternalWasmMigratePath+"{id}/export", internalOp(http.HandlerFunc(h.clusterInternalWasmMigrateExport)))
	mux.Handle("PUT "+cluster.PublicInternalWasmMigratePath+"{id}/import", internalOp(http.HandlerFunc(h.clusterInternalWasmMigrateImport)))
	mux.Handle("POST "+PathPrefix+"/cluster/orphans/{id}/reclaim-local", op(http.HandlerFunc(h.clusterReclaimOrphanLocal)))
	mux.Handle("DELETE "+PathPrefix+"/cluster/orphans/{id}", op(h.viaServers(nil, http.HandlerFunc(h.clusterDeleteOrphan))))
	mux.Handle("POST "+cluster.PublicInternalApplyPath, internalOp(http.HandlerFunc(h.clusterInternalApply)))
	mux.Handle("GET "+cluster.PublicInternalPlacementPath+"{id}", internalOp(http.HandlerFunc(h.clusterInternalPlacement)))
	mux.Handle("GET "+cluster.PublicInternalPlacementByNamePath+"{name}", internalOp(http.HandlerFunc(h.clusterInternalPlacementByName)))
	mux.Handle("GET "+cluster.PublicInternalPlacementsPath, internalOp(http.HandlerFunc(h.clusterInternalPlacements)))
	mux.Handle("POST "+cluster.PublicInternalPlacementsQueryPath, internalOp(http.HandlerFunc(h.clusterInternalPlacementsQuery)))
	mux.Handle("POST "+cluster.PublicInternalPlacementsPagePath, internalOp(http.HandlerFunc(h.clusterInternalPlacementsPage)))
	mux.Handle("GET "+cluster.PublicInternalPlacementChangesPath, internalOp(http.HandlerFunc(h.clusterInternalPlacementChanges)))
	mux.Handle("POST "+cluster.PublicInternalPlacementsByIDsPath, internalOp(http.HandlerFunc(h.clusterInternalPlacementsByIDs)))
	mux.Handle("POST "+cluster.PublicInternalOwnedRecoveryPath, internalOp(http.HandlerFunc(h.clusterInternalOwnedRecovery)))
	mux.Handle("POST "+cluster.PublicInternalReassignStuckPath, internalOp(http.HandlerFunc(h.clusterInternalReassignStuck)))
	mux.Handle("GET "+cluster.PublicInternalNodeStorageRetirementsPath, internalOp(http.HandlerFunc(h.clusterInternalNodeStorageRetirements)))
	mux.Handle("POST "+cluster.PublicInternalArtifactCatalogPath, internalOp(http.HandlerFunc(h.clusterInternalArtifactCatalog)))
	mux.Handle("POST "+cluster.PublicInternalArtifactCatalogEpochPath, internalOp(http.HandlerFunc(h.clusterInternalArtifactCatalogEpoch)))
	mux.Handle("POST "+cluster.PublicInternalEgressProfileWritePath, internalOp(http.HandlerFunc(h.clusterInternalEgressProfileWrite)))
	mux.Handle("POST "+cluster.PublicInternalEgressProfileReadPath, internalOp(http.HandlerFunc(h.clusterInternalEgressProfileRead)))
	mux.Handle("POST "+cluster.PublicInternalTeamQuotaWritePath, internalOp(http.HandlerFunc(h.clusterInternalTeamQuotaWrite)))
	mux.Handle("POST "+cluster.PublicInternalTeamQuotaReadPath, internalOp(http.HandlerFunc(h.clusterInternalTeamQuotaRead)))
	mux.Handle("POST "+cluster.PublicInternalIdentityWritePath, internalOp(http.HandlerFunc(h.clusterInternalIdentityWrite)))
	mux.Handle("POST "+cluster.PublicInternalIdentityReadPath, internalOp(http.HandlerFunc(h.clusterInternalIdentityRead)))
	mux.Handle("GET "+cluster.PublicInternalSigningKeysPath, internalOp(http.HandlerFunc(h.clusterInternalSigningKeys)))
	mux.Handle("POST "+cluster.PublicInternalSandboxTokenSignPath, internalOp(http.HandlerFunc(h.clusterInternalSandboxTokenSign)))
	mux.Handle("GET "+cluster.PublicInternalGatewayKeysPath, internalOp(http.HandlerFunc(h.clusterInternalGatewayKeys)))
	mux.Handle("POST "+cluster.PublicInternalGatewayKeysPath, internalOp(http.HandlerFunc(h.clusterInternalGatewayKeysWrite)))
	mux.Handle("GET "+cluster.PublicInternalActionLogPath, internalOp(http.HandlerFunc(h.clusterInternalActionLog)))
	mux.Handle("POST "+cluster.PublicInternalActionLogConfirmPath, internalOp(http.HandlerFunc(h.clusterInternalActionLogConfirm)))
	mux.Handle("POST "+cluster.PublicInternalActionLogMatchPath, internalOp(http.HandlerFunc(h.clusterInternalActionLogMatch)))
	mux.Handle("GET "+cluster.PublicInternalSignInPath, internalOp(http.HandlerFunc(h.clusterInternalSignIn)))
	mux.Handle("POST "+cluster.PublicInternalSignInApprovePath, internalOp(http.HandlerFunc(h.clusterInternalSignInApprove)))
	mux.Handle("POST "+cluster.PublicInternalIdentityTokenSignPath, internalOp(http.HandlerFunc(h.clusterInternalIdentityTokenSign)))
	mux.Handle("POST "+cluster.PublicInternalGuestReleaseNoncePath, internalOp(http.HandlerFunc(h.clusterInternalGuestReleaseNonce)))
	mux.Handle("POST "+cluster.PublicInternalGuestReleasePath, internalOp(http.HandlerFunc(h.clusterInternalGuestRelease)))
	mux.Handle("POST "+cluster.PublicInternalAPITokenWritePath, internalOp(http.HandlerFunc(h.clusterInternalAPITokenWrite)))
	mux.Handle("POST "+cluster.PublicInternalWarmPoolWritePath, internalOp(http.HandlerFunc(h.clusterInternalWarmPoolWrite)))
	mux.Handle("POST "+cluster.PublicInternalWarmPoolReadPath, internalOp(http.HandlerFunc(h.clusterInternalWarmPoolRead)))
	mux.Handle("POST "+cluster.PublicInternalRunStatesPath, internalOp(http.HandlerFunc(h.clusterInternalRunStates)))
	mux.Handle("POST "+cluster.PublicInternalSpecSummariesPath, internalOp(http.HandlerFunc(h.clusterInternalSpecSummaries)))
	mux.Handle("GET "+cluster.PublicInternalAPITokenChangesPath, internalOp(http.HandlerFunc(h.clusterInternalAPITokenChanges)))
	mux.Handle("GET "+cluster.PublicInternalAPITokenPagePath, internalOp(http.HandlerFunc(h.clusterInternalAPITokenPage)))
	mux.Handle("GET "+cluster.PublicInternalAuditACLPath+"{id}", internalOp(http.HandlerFunc(h.clusterInternalAuditACL)))
	mux.Handle("GET "+cluster.PublicInternalDeleteProofsPath, internalOp(http.HandlerFunc(h.clusterInternalDeleteProofs)))
	mux.Handle("GET "+cluster.PublicInternalRecoveryPath+"{ref}", internalOp(http.HandlerFunc(h.clusterInternalRecoveryGet)))
	mux.Handle("POST "+cluster.PublicInternalSelectPlacementPath, internalOp(http.HandlerFunc(h.clusterInternalSelectPlacement)))
	mux.Handle("GET "+cluster.PublicInternalVolumePath, internalOp(http.HandlerFunc(h.clusterInternalVolume)))
	mux.Handle("GET "+cluster.PublicInternalSnapshotNodePath, internalOp(http.HandlerFunc(h.clusterInternalSnapshotNode)))
	mux.Handle("GET "+cluster.PublicInternalSnapshotIndexPath, internalOp(http.HandlerFunc(h.clusterInternalSnapshotIndex)))
	mux.Handle("GET "+cluster.PublicInternalDrainStatePath+"{id}", internalOp(http.HandlerFunc(h.clusterInternalDrainState)))
	mux.Handle("GET "+cluster.PublicInternalEnrollmentNodePath+"{id}", internalOp(http.HandlerFunc(h.clusterInternalEnrollmentNode)))
	mux.Handle("GET "+cluster.PublicInternalNodeDetailPath+"{id}", internalOp(http.HandlerFunc(h.clusterInternalNodeDetail)))
	mux.Handle("GET "+cluster.PublicInternalDrainedNodesPath, internalOp(http.HandlerFunc(h.clusterInternalDrainedNodes)))
	mux.Handle("GET "+cluster.PublicInternalActiveVersionPath, internalOp(http.HandlerFunc(h.clusterInternalActiveVersion)))
	mux.Handle("GET "+cluster.PublicInternalDeniedNodesPath, internalOp(http.HandlerFunc(h.clusterInternalDeniedNodes)))
	mux.Handle("GET "+cluster.PublicInternalStorageObligationsPath, internalOp(http.HandlerFunc(h.clusterInternalStorageObligations)))
	mux.Handle("POST "+cluster.PublicInternalSecretPath, internalOp(http.HandlerFunc(h.clusterInternalSecretPut)))
	mux.Handle("HEAD "+cluster.PublicInternalSecretPath+"/{sandboxID}", internalOp(http.HandlerFunc(h.clusterInternalSecretHead)))
	mux.Handle("DELETE "+cluster.PublicInternalSecretPath+"/{sandboxID}", internalOp(http.HandlerFunc(h.clusterInternalSecretDelete)))
	mux.Handle("GET "+cluster.PublicInternalSandboxAuditPath+"{id}/audit", internalOp(withAuditPeerLimit(d, http.HandlerFunc(h.clusterInternalSandboxAudit))))
}

const clusterPeerNodeIDHeader = cluster.PeerNodeIDHeader

func withInternalMTLS(d Deps, next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		peerID, err := cluster.AuthenticatedPeerNodeID(r)
		if err != nil {
			http.Error(w, err.Error(), http.StatusForbidden)
			return
		}
		if peerDenied(d, peerID) {
			cluster.WritePeerDeleted(w, peerDeleteCovered(d, r, peerID))
			return
		}
		if err := peerKeyRefused(d, r, peerID); err != nil {
			// A fresh join of the ID ended an old process's lifetime: it is
			// refused for its cert, marked like a deleted node (#2403).
			cluster.WritePeerKeyRefused(w, err, errors.Is(err, cluster.ErrPeerKeyRevoked) && peerDeleteCovered(d, r, peerID))
			return
		}
		if !peerMemberAlive(d, peerID) {
			cluster.RecordMTLSUnknownPeer()
			http.Error(w, cluster.PeerNotInMembershipMessage, http.StatusForbidden)
			return
		}
		r = r.WithContext(context.WithValue(r.Context(), clusterPeerNodeIDContextKey{}, peerID))
		next.ServeHTTP(w, r)
	})
}

// peerMemberAlive reports whether peerID is an Alive gossip member. A valid
// CA-signed certificate is not sufficient after a node has been removed from
// membership, and an unavailable membership source must fail closed.
func peerMemberAlive(d Deps, peerID string) bool {
	if d.Service == nil || peerID == "" {
		return false
	}
	c := d.Service.Cluster()
	if c == nil {
		return false
	}
	return cluster.IsLivePeer(c, peerID)
}

type clusterPeerNodeIDContextKey struct{}

func withAuditLimit(d Deps, next http.Handler) http.Handler {
	if d.AuditLimiter == nil {
		return next
	}
	return d.AuditLimiter.Middleware(next)
}

func withAuditPeerLimit(d Deps, next http.Handler) http.Handler {
	if d.AuditLimiter == nil {
		return next
	}
	return d.AuditLimiter.PeerMiddleware(next)
}
