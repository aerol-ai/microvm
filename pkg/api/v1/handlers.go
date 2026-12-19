package v1

import (
	"context"
	"errors"
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/aerol-ai/microvm/internal/service"
	"github.com/aerol-ai/microvm/pkg/api/apihttp"
	"github.com/aerol-ai/microvm/pkg/auditlog"
	"github.com/aerol-ai/microvm/pkg/controlplane"
	"github.com/aerol-ai/microvm/pkg/createtiming"
	"github.com/aerol-ai/microvm/pkg/docker"
	"github.com/aerol-ai/microvm/pkg/models"
)

// handlers carries Deps so each handler method has access to the service,
// logger, and shared response helpers without threading them through every
// signature. Handlers are intentionally thin — wire decode → service call →
// wire encode — so the version boundary stays at this layer.
type handlers struct {
	deps          Deps
	templateLists clusterListCache[*models.Template]
	jsBundleLists clusterListCache[*models.JSBundle]
}

func (h *handlers) reconcile(w http.ResponseWriter, r *http.Request) {
	if err := h.deps.Service.Reconcile(r.Context()); err != nil {
		h.deps.Logger.Warn("reconcile failed", "error", err)
		apihttp.WriteError(w, http.StatusInternalServerError, err.Error())
		return
	}
	apihttp.WriteJSON(w, http.StatusOK, map[string]any{"status": "ok"})
}

func (h *handlers) capacity(w http.ResponseWriter, r *http.Request) {
	snapshot := h.deps.Service.Capacity()
	access, ok := controlplane.AccessFromContext(r.Context())
	if !ok || !access.Can(controlplane.PermFleetAdmin) {
		// Template administration is fleet.admin. Capacity remains useful to
		// every reader, but template identifiers can encode internal workload
		// names and must not leak through this otherwise tenant-visible endpoint.
		// Fleet scope alone is not enough: a viewer or auditor bound to every
		// team reads capacity without administering templates.
		snapshot.LocalTemplateInventoryKnown = false
		snapshot.LocalTemplateIDs = nil
		snapshot.LocalTemplateCatalogInventoryKnown = false
		snapshot.LocalTemplateCatalogIDs = nil
		// WASM module refs encode tenant registry paths (e.g. a private
		// registry host + repo) across every tenant on the node, so they must
		// not leak through this tenant-visible endpoint either.
		snapshot.LocalWasmModuleInventoryKnown = false
		snapshot.LocalWasmModuleIDs = nil
		// Warm-pool entries name the images an operator runs; like the
		// warm-pool API itself they are for fleet admins only.
		snapshot.WarmPools = nil
		// The creates this node admitted lately, by sandbox ID, of every
		// tenant on it. Only servers count a node's load (cluster.New runs
		// the capacity pull; an agent asks a server to place), and a
		// server's node principal is a fleet admin, as is the operator's
		// PAT: no one who gets this far needs it.
		snapshot.Admitting = nil
		// The privilege mode says whether this node's agent runs as root:
		// how the operator hardened the node, not something a tenant needs.
		// Every node keeps it, workers and gateways too, which hold no
		// fleet-admin role: each pulls its peers' capacity for its own
		// leases, and `aerolvm get nodes` reads it from a server's.
		if access.Principal.Kind != controlplane.PrincipalNode {
			snapshot.PrivilegeMode = ""
		}
	}
	apihttp.WriteJSON(w, http.StatusOK, snapshot)
}

// listRuntimes answers GET /v1/runtimes: every runtime name a create accepts,
// what it can do (models.RuntimeTable), and whether this deployment offers it
// now. It reads only capacity this node already holds (Service.RuntimeOffers)
// and writes nothing, so a retry is free. Everyone sees names, features and
// availability; only fleet admins see how many nodes offer each runtime and
// their free room per node pool, under the same rule capacity applies to
// pool details above. Node names never appear. firecracker-nitro says
// confidential while some node runs confidential guests, and a runtime
// only pod-mode nodes offer shows no snapshots, pause or moves.
func (h *handlers) listRuntimes(w http.ResponseWriter, r *http.Request) {
	access, ok := controlplane.AccessFromContext(r.Context())
	withNodes := ok && access.Can(controlplane.PermFleetAdmin)
	apihttp.WriteJSON(w, http.StatusOK, h.deps.Service.ListRuntimes(withNodes))
}

// confidentialInfo answers GET /v1/confidential: whether a create with the
// confidential field can be placed now, and which profiles it can ask for
// (models.ConfidentialInfo). Like GET /v1/runtimes it reads only capacity
// this node already holds and writes nothing, so a retry is free, and it
// never names a node. A server too old to know the field answers 404 here,
// which is how a client tells it would drop the field.
func (h *handlers) confidentialInfo(w http.ResponseWriter, r *http.Request) {
	apihttp.WriteJSON(w, http.StatusOK, h.deps.Service.ConfidentialInfo(r.Context()))
}

func setCreateServerTiming(w http.ResponseWriter, start time.Time, timing *docker.CreateTiming, containerEngine string) {
	parts := []string{
		"create;dur=" + strconv.FormatFloat(float64(time.Since(start).Microseconds())/1000, 'f', 1, 64),
	}
	if engine := strings.TrimSpace(containerEngine); engine != "" {
		parts = append(parts, "engine;desc="+engine)
	}
	if timing != nil {
		if timing.RuntimeWaitMS > 0 || timing.Source != "" {
			parts = append(parts, "runtime_wait;dur="+strconv.FormatFloat(timing.RuntimeWaitMS, 'f', 1, 64))
		}
		if timing.ToolboxWaitMS > 0 || timing.Source != "" {
			parts = append(parts, "toolbox_wait;dur="+strconv.FormatFloat(timing.ToolboxWaitMS, 'f', 1, 64))
		}
		if timing.Source != "" {
			parts = append(parts, "readiness;desc="+timing.Source)
		}
		// Firecracker per-stage boot attribution (Phase 0,
		// plans/firecracker-create-latency.md). Absent stages are simply
		// not rendered — a docker create carries no fc_* entries.
		for _, st := range timing.Stages() {
			parts = append(parts, createtiming.FormatStage(st))
		}
	}
	w.Header().Set("Server-Timing", strings.Join(parts, ", "))
}

func (h *handlers) createSandbox(w http.ResponseWriter, r *http.Request) {
	var req models.CreateSandboxRequest
	if err := apihttp.DecodeJSON(w, r, &req); err != nil {
		apihttp.WriteError(w, http.StatusBadRequest, "invalid JSON body")
		return
	}
	r = withIdempotencyKey(r)
	if err := h.stampCreateRequestDigests(r, &req); err != nil {
		apihttp.WriteStoreAwareError(h.deps.Logger, w, err)
		return
	}
	// Time the create server-side and report it as a Server-Timing metric so a
	// client (e.g. the create benchmark) can separate the real create cost from
	// the client<->cluster network round-trip. Set the header before
	// WriteJSON/WriteError — response headers must land before the status line.
	createStart := time.Now()
	ctx, createTiming := docker.WithCreateTiming(r.Context())
	// An Idempotency-Key header makes the create retry-stable: the derived id
	// is reused and CreateSandboxWithID replays the existing owner's sandbox
	// instead of minting a second one. Without the header the id is empty and
	// the create keeps its default, mint-fresh-every-call behaviour.
	var response *models.CreateSandboxResponse
	var err error
	if preferredID := h.idempotentCreateID(r); preferredID != "" {
		response, err = h.deps.Service.CreateSandboxWithID(ctx, req, preferredID)
	} else {
		response, err = h.deps.Service.CreateSandbox(ctx, req)
	}
	setCreateServerTiming(w, createStart, createTiming, h.deps.ContainerEngine)
	if err != nil {
		// A guest agent that did not answer in its node's handshake time is
		// a deadline too, but it gets its own answer, a 500 that names the
		// setting to raise (apihttp.Classify), not this 504 and its fixed
		// words.
		if errors.Is(err, context.DeadlineExceeded) && !errors.Is(err, models.ErrGuestAgentTimeout) {
			apihttp.WriteError(w, http.StatusGatewayTimeout, "sandbox create exceeded timeout")
			return
		}
		if errors.Is(err, context.Canceled) {
			// Client disconnected mid-create; 503 avoids confusing client-disconnect
			// events with validation errors in monitoring dashboards.
			apihttp.WriteError(w, http.StatusServiceUnavailable, "sandbox create cancelled")
			return
		}
		apihttp.WriteStoreAwareError(h.deps.Logger, w, err)
		return
	}
	apihttp.WriteJSON(w, http.StatusCreated, response)
}

func (h *handlers) listSandboxes(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	opts := service.GetSandboxOptions{IncludeEnv: parseIncludeEnv(r), CorrelationID: correlationIDFromRequest(r)}
	if name, ok := parseNameFilter(r); ok {
		sandboxes, err := h.deps.Service.ListSandboxesByName(ctx, name, parseTagFilter(r), opts)
		if err != nil {
			h.deps.Logger.Warn("list sandboxes by name failed", "error", err)
			apihttp.WriteError(w, http.StatusInternalServerError, "internal error")
			return
		}
		apihttp.WriteJSON(w, http.StatusOK, sandboxes)
		return
	}
	sandboxes, err := h.deps.Service.ListSandboxesWithOptions(ctx, parseTagFilter(r), opts)
	if err != nil {
		h.deps.Logger.Warn("list sandboxes failed", "error", err)
		apihttp.WriteError(w, http.StatusInternalServerError, "internal error")
		return
	}
	if want := parseSandboxIDsFilter(r); len(want) > 0 {
		filtered := make([]*models.Sandbox, 0, len(want))
		for _, sb := range sandboxes {
			if sb == nil {
				continue
			}
			if _, ok := want[sb.ID]; ok {
				filtered = append(filtered, sb)
			}
		}
		sandboxes = filtered
	}
	apihttp.WriteJSON(w, http.StatusOK, sandboxes)
}

// parseSandboxIDsFilter reads ids=a,b,c from forwarded cluster list peers so
// owners return only the placement-page subset (smaller JSON).
func parseSandboxIDsFilter(r *http.Request) map[string]struct{} {
	if r == nil || r.Header.Get("X-Cluster-Forwarded") != "1" {
		return nil
	}
	raw := strings.TrimSpace(r.URL.Query().Get("ids"))
	if raw == "" {
		return nil
	}
	want := make(map[string]struct{})
	for _, part := range strings.Split(raw, ",") {
		id := strings.TrimSpace(part)
		if id != "" {
			want[id] = struct{}{}
		}
	}
	if len(want) == 0 {
		return nil
	}
	return want
}

// parseTagFilter pulls every query parameter of the form `tag.<key>=<value>`
// into a flat map. Multiple tag.* params AND together at the service layer.
// Anything else in the query string is ignored. This is the read-path twin of
// CreateSandboxRequest.Tags — an external control plane stamps tags at create
// time and uses the same keys here to scope its list calls. See
// plans/multi-tenancy-via-control-plane.md.
// parseNameFilter reads ?name=<name>. A present-but-blank value is treated as
// absent: no sandbox can be looked up by an empty name.
func parseNameFilter(r *http.Request) (string, bool) {
	name := strings.TrimSpace(r.URL.Query().Get("name"))
	return name, name != ""
}

func parseTagFilter(r *http.Request) map[string]string {
	const prefix = "tag."
	q := r.URL.Query()
	var filter map[string]string
	for key, values := range q {
		if !strings.HasPrefix(key, prefix) || len(values) == 0 {
			continue
		}
		name := key[len(prefix):]
		if name == "" {
			continue
		}
		if filter == nil {
			filter = make(map[string]string, 2)
		}
		filter[name] = values[0]
	}
	return filter
}

func (h *handlers) getSandbox(w http.ResponseWriter, r *http.Request) {
	opts := service.GetSandboxOptions{IncludeEnv: parseIncludeEnv(r), CorrelationID: correlationIDFromRequest(r)}
	sandbox, err := h.deps.Service.GetSandboxWithOptions(r.Context(), r.PathValue("id"), opts)
	if err != nil {
		apihttp.WriteStoreAwareError(h.deps.Logger, w, err)
		return
	}
	// The SSH gateway's key check (service/ssh_bridge_key.go): the answer
	// for the key it offers, and to a node no key.
	offered := strings.TrimSpace(r.Header.Get(auditlog.SSHOfferedKeyHeader))
	if offered != "" {
		ok, _ := h.deps.Service.SSHKeyMatches(r.Context(), sandbox.ID, offered)
		w.Header().Set(auditlog.SSHKeyMatchHeader, strconv.FormatBool(ok))
	}
	if access, ok := controlplane.AccessFromContext(r.Context()); ok && access.NodeLimited() && !h.deps.Service.KeepsSSHKeyFrom(offered != "") {
		sandbox.SSHPublicKey = ""
	}
	apihttp.WriteJSON(w, http.StatusOK, sandbox)
}

// parseIncludeEnv accepts include_env=true|1|yes (case-insensitive). It is
// the same parse the route's permission classifier uses
// (apihttp.ReadOrSecrets), so any spelling that returns env needed
// sandbox.secrets to get here.
func parseIncludeEnv(r *http.Request) bool {
	return apihttp.IncludeEnvRequested(r)
}

func (h *handlers) startSandbox(w http.ResponseWriter, r *http.Request) {
	sandbox, err := h.deps.Service.StartSandbox(r.Context(), r.PathValue("id"))
	if err != nil {
		apihttp.WriteStoreAwareError(h.deps.Logger, w, err)
		return
	}
	apihttp.WriteJSON(w, http.StatusOK, sandbox)
}

func (h *handlers) stopSandbox(w http.ResponseWriter, r *http.Request) {
	sandbox, err := h.deps.Service.StopSandbox(r.Context(), r.PathValue("id"))
	if err != nil {
		apihttp.WriteStoreAwareError(h.deps.Logger, w, err)
		return
	}
	apihttp.WriteJSON(w, http.StatusOK, sandbox)
}

func (h *handlers) createSnapshot(w http.ResponseWriter, r *http.Request) {
	var req models.CreateSandboxSnapshotRequest
	if err := apihttp.DecodeJSON(w, r, &req); err != nil {
		apihttp.WriteError(w, http.StatusBadRequest, "invalid JSON body")
		return
	}
	response, err := h.deps.Service.CreateSnapshot(r.Context(), r.PathValue("id"), req)
	if err != nil {
		apihttp.WriteStoreAwareError(h.deps.Logger, w, err)
		return
	}
	apihttp.WriteJSON(w, http.StatusCreated, response)
}

func (h *handlers) resizeSandbox(w http.ResponseWriter, r *http.Request) {
	var req models.ResizeSandboxRequest
	if err := apihttp.DecodeJSON(w, r, &req); err != nil {
		apihttp.WriteError(w, http.StatusBadRequest, "invalid JSON body")
		return
	}
	id := r.PathValue("id")
	sandbox, err := h.deps.Service.ResizeSandbox(r.Context(), id, req)
	if err != nil {
		apihttp.WriteStoreAwareError(h.deps.Logger, w, err)
		return
	}
	// FSM spec write-through now lives in Service.ResizeSandbox so Daytona and
	// E2B inherit the same contract.
	apihttp.WriteJSON(w, http.StatusOK, sandbox)
}

func (h *handlers) updateLifecycle(w http.ResponseWriter, r *http.Request) {
	var req models.UpdateLifecycleRequest
	if err := apihttp.DecodeJSON(w, r, &req); err != nil {
		apihttp.WriteError(w, http.StatusBadRequest, "invalid JSON body")
		return
	}
	id := r.PathValue("id")
	sandbox, err := h.deps.Service.UpdateLifecycle(r.Context(), id, req.Lifecycle)
	if err != nil {
		apihttp.WriteStoreAwareError(h.deps.Logger, w, err)
		return
	}
	// FSM spec write-through now lives in Service.UpdateLifecycle.
	apihttp.WriteJSON(w, http.StatusOK, sandbox)
}

func (h *handlers) exposePort(w http.ResponseWriter, r *http.Request) {
	port, err := strconv.Atoi(r.PathValue("port"))
	if err != nil {
		apihttp.WriteError(w, http.StatusBadRequest, "invalid port")
		return
	}
	// Body is optional — legacy callers POST with no body and get HTTP routing.
	// New callers send {"protocol":"tcp"} or {"protocol":"tls"} to choose a
	// caddy-l4 path. ContentLength == 0 is the unambiguous "no body" signal;
	// we intentionally don't strict-decode an empty stream so old SDKs keep
	// working unchanged.
	var req models.ExposePortRequest
	if r.ContentLength > 0 {
		if err := apihttp.DecodeJSON(w, r, &req); err != nil {
			apihttp.WriteError(w, http.StatusBadRequest, "invalid JSON body")
			return
		}
	}
	id := r.PathValue("id")
	// The service records the port in the cluster placement itself, under
	// the port's lock (exposePort): a second write here, after that lock,
	// could land after a concurrent unexpose and bring the port back.
	resp, err := h.deps.Service.ExposePortWithVisibility(r.Context(), id, port, req.Protocol, req.Visibility)
	if err != nil {
		apihttp.WriteStoreAwareError(h.deps.Logger, w, err)
		return
	}
	apihttp.WriteJSON(w, http.StatusOK, resp)
}

func (h *handlers) unexposePort(w http.ResponseWriter, r *http.Request) {
	port, err := strconv.Atoi(r.PathValue("port"))
	if err != nil {
		apihttp.WriteError(w, http.StatusBadRequest, "invalid port")
		return
	}
	id := r.PathValue("id")
	// The service removes the port from the cluster placement itself, under
	// the port's lock, and fails if it cannot (UnexposePort): a 204 means
	// no recreate or move brings the port back.
	if err := h.deps.Service.UnexposePort(r.Context(), id, port); err != nil {
		apihttp.WriteStoreAwareError(h.deps.Logger, w, err)
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

// addCustomDomain attaches a new operator-provided public hostname to a
// sandbox. Body shape: {"hostname":"api.acme.com","target_port":3333}.
// target_port is optional; omitting it (or sending 0) routes the hostname to
// the toolbox agent, preserving pre-v2 behavior. Status codes follow the
// custom-domain sentinels in pkg/api/apihttp.WriteStoreAwareError:
// 412 = feature disabled / IP mode; 409 = hostname owned by another sandbox,
// IRON RULE violation (tcp/tls coexistence), or target_port mismatch on
// idempotent re-add; 400 = malformed hostname / invalid target_port;
// 404 = sandbox not found.
func (h *handlers) addCustomDomain(w http.ResponseWriter, r *http.Request) {
	var req models.AddCustomDomainRequest
	if err := apihttp.DecodeJSON(w, r, &req); err != nil {
		apihttp.WriteError(w, http.StatusBadRequest, "invalid JSON body")
		return
	}
	id := r.PathValue("id")
	if err := h.deps.Service.AddCustomDomain(r.Context(), id, req.Hostname, req.TargetPort); err != nil {
		apihttp.WriteStoreAwareError(h.deps.Logger, w, err)
		return
	}
	// Return the full list back so callers don't need a follow-up GET to
	// learn the canonical (lowercased, dot-trimmed) hostname or its initial
	// status. Mirrors the createSandbox response shape.
	domains, err := h.deps.Service.ListCustomDomains(r.Context(), id)
	if err != nil {
		apihttp.WriteStoreAwareError(h.deps.Logger, w, err)
		return
	}
	apihttp.WriteJSON(w, http.StatusCreated, map[string]any{"custom_domains": domains})
}

// removeCustomDomain detaches a hostname from a sandbox. {hostname} in the
// path may be passed in any case — the service layer normalizes before
// comparing. Cross-sandbox removal is rejected with 404 (the store scopes
// the DELETE to (sandbox, hostname)).
func (h *handlers) removeCustomDomain(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	hostname := r.PathValue("hostname")
	if err := h.deps.Service.RemoveCustomDomain(r.Context(), id, hostname); err != nil {
		apihttp.WriteStoreAwareError(h.deps.Logger, w, err)
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

// listCustomDomains returns the per-hostname rows attached to a sandbox.
// Same shape the create response embeds in Sandbox.CustomDomains, so an SDK
// can use one decoder for both surfaces.
func (h *handlers) listCustomDomains(w http.ResponseWriter, r *http.Request) {
	domains, err := h.deps.Service.ListCustomDomains(r.Context(), r.PathValue("id"))
	if err != nil {
		apihttp.WriteStoreAwareError(h.deps.Logger, w, err)
		return
	}
	apihttp.WriteJSON(w, http.StatusOK, map[string]any{"custom_domains": domains})
}

// customDomainDNS returns the ready-to-paste DNS records for a sandbox's
// attached custom domains plus the resolved ingress target. SDK consumers
// surface this directly to end users so they don't have to read the
// custom-domains docs to figure out what record to add at their DNS
// provider. Same cluster-forwarding wrap as the other per-sandbox routes:
// owner is the only node that holds the sandbox row.
func (h *handlers) customDomainDNS(w http.ResponseWriter, r *http.Request) {
	resp, err := h.deps.Service.CustomDomainDNS(r.Context(), r.PathValue("id"))
	if err != nil {
		apihttp.WriteStoreAwareError(h.deps.Logger, w, err)
		return
	}
	apihttp.WriteJSON(w, http.StatusOK, resp)
}

// ingressDNS returns the cluster's public ingress address(es) — the value
// users must point custom-domain DNS records at. Read-only and not
// sandbox-scoped; the same target serves every custom domain on the
// cluster. No EnableCustomDomains gate: the underlying data is the
// gossiped public host every node already advertises, and an SDK consumer
// rendering "point your DNS here first" is useful even before they decide
// whether to attach a domain.
func (h *handlers) ingressDNS(w http.ResponseWriter, r *http.Request) {
	apihttp.WriteJSON(w, http.StatusOK, h.deps.Service.IngressDNSTarget())
}

func (h *handlers) listMounts(w http.ResponseWriter, r *http.Request) {
	mounts, err := h.deps.Service.ListMounts(r.Context(), r.PathValue("id"))
	if err != nil {
		apihttp.WriteStoreAwareError(h.deps.Logger, w, err)
		return
	}
	apihttp.WriteJSON(w, http.StatusOK, map[string]any{"mounts": mounts})
}

func (h *handlers) getNetworkUsage(w http.ResponseWriter, r *http.Request) {
	usage, err := h.deps.Service.GetNetworkUsage(r.Context(), r.PathValue("id"))
	if err != nil {
		apihttp.WriteStoreAwareError(h.deps.Logger, w, err)
		return
	}
	apihttp.WriteJSON(w, http.StatusOK, usage)
}

// checkNetworkPolicy answers whether a policy would let a sandbox reach a
// destination, without a sandbox (plans/egress-domain-filtering.md P2-9).
func (h *handlers) checkNetworkPolicy(w http.ResponseWriter, r *http.Request) {
	var req models.NetworkPolicyCheckRequest
	if err := apihttp.DecodeJSON(w, r, &req); err != nil {
		apihttp.WriteError(w, http.StatusBadRequest, "invalid JSON body")
		return
	}
	resp, err := h.deps.Service.CheckNetworkPolicy(r.Context(), req)
	if err != nil {
		apihttp.WriteStoreAwareError(h.deps.Logger, w, err)
		return
	}
	apihttp.WriteJSON(w, http.StatusOK, resp)
}

// putEgressProfile creates or replaces a named egress profile (D21): a full
// replace, so the same body twice is a no-op.
func (h *handlers) putEgressProfile(w http.ResponseWriter, r *http.Request) {
	var req models.EgressProfileRequest
	if err := apihttp.DecodeJSON(w, r, &req); err != nil {
		apihttp.WriteError(w, http.StatusBadRequest, "invalid JSON body")
		return
	}
	p, err := h.deps.Service.PutEgressProfile(r.Context(), r.PathValue("name"), req)
	if err != nil {
		apihttp.WriteStoreAwareError(h.deps.Logger, w, err)
		return
	}
	apihttp.WriteJSON(w, http.StatusOK, p)
}

func (h *handlers) getEgressProfile(w http.ResponseWriter, r *http.Request) {
	p, err := h.deps.Service.GetEgressProfile(r.Context(), r.PathValue("name"))
	if err != nil {
		apihttp.WriteStoreAwareError(h.deps.Logger, w, err)
		return
	}
	apihttp.WriteJSON(w, http.StatusOK, p)
}

func (h *handlers) listEgressProfiles(w http.ResponseWriter, r *http.Request) {
	limit := 0
	if raw := r.URL.Query().Get("limit"); raw != "" {
		n, err := strconv.Atoi(raw)
		if err != nil || n < 0 {
			apihttp.WriteError(w, http.StatusBadRequest, "limit must be a non-negative integer")
			return
		}
		limit = n
	}
	page, err := h.deps.Service.ListEgressProfiles(r.Context(), r.URL.Query().Get("cursor"), limit)
	if err != nil {
		apihttp.WriteStoreAwareError(h.deps.Logger, w, err)
		return
	}
	apihttp.WriteJSON(w, http.StatusOK, page)
}

// deleteEgressProfile removes a profile; one sandboxes still reference is a
// 409, and one that is already gone counts as deleted.
func (h *handlers) deleteEgressProfile(w http.ResponseWriter, r *http.Request) {
	if err := h.deps.Service.DeleteEgressProfile(r.Context(), r.PathValue("name")); err != nil {
		apihttp.WriteStoreAwareError(h.deps.Logger, w, err)
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

// getNetworkLearned returns a learn-mode sandbox's recording and the allow
// list it suggests (P2-7).
func (h *handlers) getNetworkLearned(w http.ResponseWriter, r *http.Request) {
	learned, err := h.deps.Service.GetNetworkLearned(r.Context(), r.PathValue("id"))
	if err != nil {
		apihttp.WriteStoreAwareError(h.deps.Logger, w, err)
		return
	}
	apihttp.WriteJSON(w, http.StatusOK, learned)
}

// updateNetworkPolicy replaces a sandbox's egress policy live (§5.8). The
// body is a full replace, so the same body twice is a no-op.
func (h *handlers) updateNetworkPolicy(w http.ResponseWriter, r *http.Request) {
	var req models.NetworkPolicyRequest
	if err := apihttp.DecodeJSON(w, r, &req); err != nil {
		apihttp.WriteError(w, http.StatusBadRequest, "invalid JSON body")
		return
	}
	resp, err := h.deps.Service.UpdateNetworkPolicy(r.Context(), r.PathValue("id"), req)
	if err != nil {
		apihttp.WriteStoreAwareError(h.deps.Logger, w, err)
		return
	}
	apihttp.WriteJSON(w, http.StatusOK, resp)
}

func (h *handlers) updateNetworkLimits(w http.ResponseWriter, r *http.Request) {
	var req models.UpdateNetworkLimitsRequest
	if err := apihttp.DecodeJSON(w, r, &req); err != nil {
		apihttp.WriteError(w, http.StatusBadRequest, "invalid JSON body")
		return
	}
	id := r.PathValue("id")
	// Pointer-nil ⇒ "leave alone"; pointer-to-zero ⇒ "set to unlimited".
	// Read the existing limits when only one direction is supplied so the
	// other direction round-trips unchanged.
	current, err := h.deps.Service.GetNetworkUsage(r.Context(), id)
	if err != nil {
		apihttp.WriteStoreAwareError(h.deps.Logger, w, err)
		return
	}
	in := current.BytesInLimit
	if req.NetworkBytesInLimit != nil {
		in = *req.NetworkBytesInLimit
	}
	out := current.BytesOutLimit
	if req.NetworkBytesOutLimit != nil {
		out = *req.NetworkBytesOutLimit
	}
	usage, err := h.deps.Service.SetNetworkLimits(r.Context(), id, in, out)
	if err != nil {
		apihttp.WriteStoreAwareError(h.deps.Logger, w, err)
		return
	}
	apihttp.WriteJSON(w, http.StatusOK, usage)
}
