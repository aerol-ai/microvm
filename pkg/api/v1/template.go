package v1

import (
	"bytes"
	"context"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"

	"github.com/aerol-ai/microvm/internal/cluster"
	"github.com/aerol-ai/microvm/pkg/api/apihttp"
	"github.com/aerol-ai/microvm/pkg/capacity"
	"github.com/aerol-ai/microvm/pkg/controlplane"
	"github.com/aerol-ai/microvm/pkg/models"
)

const (
	clusterTemplateForwardedHeader  = "X-Cluster-Template-Forwarded"
	clusterTemplateAggregateHeader  = "X-Cluster-Template-Aggregate"
	clusterTemplateItemLeaderHeader = "X-Cluster-Template-Item-Leader"
)

const clusterTemplatePeerTimeout = clusterListPeerTimeout

// Template handlers — POST/GET/LIST/DELETE for the Firecracker template
// pipeline (plans/snapshot-clone-fast-boot.md Phase 2). Template artifacts
// are global operator-managed infrastructure and live on the worker that built
// them. Cluster mode routes creates to a Firecracker-capable worker, routes
// item operations from advertised inventory, and coalesces cluster-wide lists
// on the Raft leader.

func (h *handlers) clusterCreateTemplateWrap(w http.ResponseWriter, r *http.Request) {
	if r.Header.Get(clusterTemplateForwardedHeader) == "1" {
		h.createTemplate(w, r)
		return
	}
	if h.deps.Service == nil {
		h.createTemplate(w, r)
		return
	}
	c := h.deps.Service.Cluster()
	if c == nil {
		h.createTemplate(w, r)
		return
	}
	raw, err := apihttp.ReadJSONBody(w, r)
	_ = r.Body.Close()
	if err != nil {
		apihttp.WriteError(w, http.StatusBadRequest, "read body: "+err.Error())
		return
	}
	r.Body = io.NopCloser(bytes.NewReader(raw))
	r.ContentLength = int64(len(raw))

	target, err := c.SelectPlacement(capacity.Request{
		CPU:      models.DefaultCPU,
		MemoryMB: models.DefaultMemoryMB,
		DiskGB:   models.DefaultDiskGB,
		Runtime:  models.RuntimeFirecracker,
	})
	if err != nil {
		if errors.Is(err, cluster.ErrNoPlacementTarget) || errors.Is(err, cluster.ErrInvalidTopology) {
			apihttp.WriteError(w, http.StatusServiceUnavailable, err.Error())
			return
		}
		apihttp.WriteError(w, http.StatusInternalServerError, "placement: "+err.Error())
		return
	}
	if target.IsSelf {
		h.createTemplate(w, r)
		return
	}
	r.Header.Set(clusterTemplateForwardedHeader, "1")
	c.ForwardHTTP(cluster.Endpoint{NodeID: target.NodeID, InternalURL: target.InternalURL, APIURL: target.APIURL}, w, r)
}

func (h *handlers) clusterListTemplatesWrap(w http.ResponseWriter, r *http.Request) {
	if r.Header.Get(clusterTemplateForwardedHeader) == "1" {
		h.listTemplates(w, r)
		return
	}
	if h.deps.Service == nil {
		h.listTemplates(w, r)
		return
	}
	c := h.deps.Service.Cluster()
	if c == nil {
		h.listTemplates(w, r)
		return
	}
	if r.Header.Get(clusterTemplateAggregateHeader) != "1" && h.forwardListToLeader(w, r, c, clusterTemplateAggregateHeader) {
		return
	}

	aggregate, err := h.templateLists.cached(r, func(req *http.Request) (clusterListAggregate[*models.Template], error) {
		local, localErr := h.localTemplates(req.Context())
		return clusterListSweep(req, c, models.RuntimeFirecracker, clusterTemplateForwardedHeader,
			local, localErr, templateListKey, h.deps.Logger, "templates", clusterTemplateLocationIndex,
			h.templateCatalogReader())
	})
	if err != nil {
		writeClusterListError(h.deps.Logger, w, err)
		return
	}
	writeClusterListCoverage(w, aggregate.failedPeers, "X-Aerol-Missing-Template-Peers")
	apihttp.WriteJSON(w, http.StatusOK, aggregate.rows)
}

// templateCatalogReader reads the replicated template metadata. Templates are
// not tenant-scoped, so the catalogue key carries the empty tenant.
func (h *handlers) templateCatalogReader() clusterArtifactCatalog[*models.Template] {
	return func(req *http.Request) ([]*models.Template, []string, bool) {
		return readClusterArtifactCatalog[*models.Template](req, h.deps.Service, cluster.ArtifactKindTemplate, "")
	}
}

func templateListKey(tpl *models.Template) string {
	if tpl == nil {
		return ""
	}
	return tpl.ID
}

func (h *handlers) forwardTemplateToLeader(w http.ResponseWriter, r *http.Request, c cluster.Client, routedHeader string) bool {
	if refuseLeaderCall(w, r, c) {
		return true
	}
	leaderID := strings.TrimSpace(c.Leader())
	if leaderID == "" {
		apihttp.WriteError(w, http.StatusServiceUnavailable, "cluster leader unavailable")
		return true
	}
	if leaderID == c.SelfNodeID() {
		return false
	}
	member, found := templateMemberByID(c, leaderID)
	if !found {
		apihttp.WriteError(w, http.StatusServiceUnavailable, "cluster leader not present in membership")
		return true
	}
	if !member.Alive || strings.TrimSpace(member.InternalURL) == "" {
		apihttp.WriteError(w, http.StatusServiceUnavailable, "cluster leader internal endpoint unavailable")
		return true
	}
	r.Header.Set(routedHeader, "1")
	c.ForwardHTTP(cluster.Endpoint{
		NodeID: member.NodeID, InternalURL: member.InternalURL, APIURL: member.APIURL,
	}, w, r)
	return true
}

// templateMemberByID uses the O(1) gossip index exposed by production cluster
// clients. The Members fallback supports small test/custom clients only; both
// Cluster and Agent implement LookupMember.
func templateMemberByID(c cluster.Client, nodeID string) (cluster.Member, bool) {
	if lookup, ok := c.(interface {
		LookupMember(string) (cluster.Member, bool)
	}); ok {
		if member, found := lookup.LookupMember(nodeID); found {
			return member, true
		}
	}
	for _, member := range c.Members() {
		if member.NodeID == nodeID {
			return member, true
		}
	}
	return cluster.Member{}, false
}

func (h *handlers) clusterTemplateItemWrap(local http.Handler) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get(clusterTemplateForwardedHeader) == "1" {
			local.ServeHTTP(w, r)
			return
		}
		if h.deps.Service == nil {
			local.ServeHTTP(w, r)
			return
		}
		c := h.deps.Service.Cluster()
		if c == nil {
			local.ServeHTTP(w, r)
			return
		}
		if r.Header.Get(clusterTemplateItemLeaderHeader) != "1" && !clusterRemoteMode(c) && h.forwardTemplateToLeader(w, r, c, clusterTemplateItemLeaderHeader) {
			return
		}
		raw, err := apihttp.ReadJSONBody(w, r)
		_ = r.Body.Close()
		if err != nil {
			apihttp.WriteError(w, http.StatusBadRequest, "read body: "+err.Error())
			return
		}
		// Check local state first. The common owner-worker path remains O(1).
		r.Body = io.NopCloser(bytes.NewReader(raw))
		r.ContentLength = int64(len(raw))
		localReq := r.Clone(r.Context())
		localReq.Body = io.NopCloser(bytes.NewReader(raw))
		localReq.ContentLength = int64(len(raw))
		localRR := httptest.NewRecorder()
		local.ServeHTTP(localRR, localReq)
		if localRR.Code != http.StatusNotFound {
			copyHeaderValues(w.Header(), localRR.Header())
			w.WriteHeader(localRR.Code)
			_, _ = w.Write(localRR.Body.Bytes())
			return
		}

		peer, inventoryUnknown, ok := templateOwnerFromInventory(c, r.PathValue("id"))
		if !ok {
			peer, ok = templateOwnerFromCatalog(c, r.PathValue("id"))
		}
		if !ok && clusterRemoteMode(c) && h.templateInCatalog(r, r.PathValue("id")) {
			if h.templateFromOwnWorkers(w, r, c, raw) {
				return
			}
			// Every own template worker was asked and said 404, so the
			// answer is 404 even while a heartbeat's inventory trails.
			inventoryUnknown = false
		}
		if !ok {
			if inventoryUnknown {
				apihttp.WriteError(w, http.StatusServiceUnavailable, "template inventory has not converged")
				return
			}
			copyHeaderValues(w.Header(), localRR.Header())
			w.WriteHeader(http.StatusNotFound)
			_, _ = w.Write(localRR.Body.Bytes())
			return
		}
		if !peer.Alive || strings.TrimSpace(peer.InternalURL) == "" {
			apihttp.WriteError(w, http.StatusServiceUnavailable, "template owner is unavailable")
			return
		}
		status, header, body, err := templatePeerRequest(c, r, raw, peer)
		if err != nil {
			if h.deps.Logger != nil {
				h.deps.Logger.Warn("cluster templates: owner request failed", "peer", peer.NodeID, "err", err)
			}
			apihttp.WriteError(w, http.StatusBadGateway, "template owner unavailable")
			return
		}
		copyHeaderValues(w.Header(), header)
		w.WriteHeader(status)
		_, _ = w.Write(body)
	}
}

func templateOwnerFromInventory(c cluster.Client, templateID string) (cluster.Member, bool, bool) {
	var owner cluster.Member
	unknown := false
	if c == nil {
		return owner, false, false
	}
	for _, member := range clusterSweepMembers(c) {
		if !clusterTemplateMemberEligible(c, member) {
			continue
		}
		if !member.Capacity.LocalTemplateCatalogInventoryKnown {
			unknown = true
			continue
		}
		for _, id := range member.Capacity.LocalTemplateCatalogIDs {
			if id == templateID && (owner.NodeID == "" || member.NodeID < owner.NodeID) {
				owner = member
			}
		}
	}
	return owner, unknown, owner.NodeID != ""
}

// artifactCatalogHolderReader is the point lookup a control-plane node can
// answer from the replicated artifact catalogue. Asserted rather than added
// to cluster.Client: only nodes holding the FSM implement it, and this route
// already runs on the leader.
type artifactCatalogHolderReader interface {
	ArtifactCatalogHolders(kind, tenant, id string) []string
}

// templateOwnerFromCatalog routes a template the gossip inventory does not
// list yet. Capacity heartbeats trail a create, but CreateTemplate publishes
// to the catalogue before it answers, so without this a read straight after
// create 404'd ("sandbox not found": UC-47..50, UC-80, UC-93 on T19).
func templateOwnerFromCatalog(c cluster.Client, templateID string) (cluster.Member, bool) {
	reader, ok := c.(artifactCatalogHolderReader)
	if !ok {
		return cluster.Member{}, false
	}
	holders := reader.ArtifactCatalogHolders(cluster.ArtifactKindTemplate, "", templateID)
	if len(holders) == 0 {
		return cluster.Member{}, false
	}
	byID := make(map[string]cluster.Member)
	for _, member := range clusterSweepMembers(c) {
		if clusterTemplateMemberEligible(c, member) {
			byID[member.NodeID] = member
		}
	}
	// Holders are sorted, so the first live one matches the inventory
	// path's lowest-node-id choice.
	for _, nodeID := range holders {
		if member, found := byID[nodeID]; found && member.Alive {
			return member, true
		}
	}
	return cluster.Member{}, false
}

// clusterTemplateMemberEligible identifies workers whose template inventory
// belongs in the cluster control-plane view (cluster_list.go for the rule).
func clusterTemplateMemberEligible(c cluster.Client, member cluster.Member) bool {
	return clusterRuntimeMemberEligible(c, member, models.RuntimeFirecracker)
}

func templatePeerRequest(c cluster.Client, parent *http.Request, raw []byte, peer cluster.Member) (int, http.Header, []byte, error) {
	client, base, err := dialClusterPeer(c, peer)
	if err != nil {
		return 0, nil, nil, err
	}
	ctx, cancel := context.WithTimeout(parent.Context(), clusterTemplatePeerTimeout)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, parent.Method,
		base+parent.URL.RequestURI(), bytes.NewReader(raw))
	if err != nil {
		return 0, nil, nil, err
	}
	req.Header.Set(clusterTemplateForwardedHeader, "1")
	// The caller's own credential follows; StampForward then adds the
	// forwarded marker, the selected team and the correlation id, and
	// drops a credential only this node accepts (a local tool's token).
	cluster.SetPeerNodeIDHeader(req, c.SelfNodeID())
	if auth := parent.Header.Get("Authorization"); auth != "" {
		req.Header.Set("Authorization", auth)
	}
	access, _ := controlplane.AccessFromContext(parent.Context())
	cluster.StampForward(req, access)
	if ct := parent.Header.Get("Content-Type"); ct != "" {
		req.Header.Set("Content-Type", ct)
	}
	resp, err := cluster.DoPeer(client, req)
	if err != nil {
		return 0, nil, nil, err
	}
	defer resp.Body.Close()
	body, err := io.ReadAll(io.LimitReader(resp.Body, 64*1024))
	if err != nil {
		return 0, nil, nil, err
	}
	return resp.StatusCode, resp.Header.Clone(), body, nil
}

// createTemplate accepts an OCI image reference and persists a PENDING
// row, returning 202. The actual skopeo+umoci+mkfs.ext4 pipeline runs
// in a background goroutine inside the service layer; callers poll GET
// /v1/templates/{id} to observe READY (or FAILED with last_error).
func (h *handlers) createTemplate(w http.ResponseWriter, r *http.Request) {
	var req models.CreateTemplateRequest
	if err := apihttp.DecodeJSON(w, r, &req); err != nil {
		apihttp.WriteError(w, http.StatusBadRequest, "invalid JSON body")
		return
	}
	template, err := h.deps.Service.CreateTemplate(r.Context(), req)
	if err != nil {
		apihttp.WriteStoreAwareError(h.deps.Logger, w, err)
		return
	}
	apihttp.WriteJSON(w, http.StatusAccepted, template)
}

// localTemplates is this node's templates, for GET /v1/templates. Listing
// them also counts, and warns once about, the templates an operator must
// create again (Service.ListTemplatesCountingRecreate). Here and not in
// Service.ListTemplates, which the warm pool's refill calls too. The list
// comes from the count, so the gauge is never set from a list read before
// another count.
func (h *handlers) localTemplates(ctx context.Context) ([]*models.Template, error) {
	return h.deps.Service.ListTemplatesCountingRecreate(ctx)
}

func (h *handlers) listTemplates(w http.ResponseWriter, r *http.Request) {
	templates, err := h.localTemplates(r.Context())
	if err != nil {
		apihttp.WriteStoreAwareError(h.deps.Logger, w, err)
		return
	}
	apihttp.WriteJSON(w, http.StatusOK, templates)
}

func (h *handlers) getTemplate(w http.ResponseWriter, r *http.Request) {
	template, err := h.deps.Service.GetTemplate(r.Context(), r.PathValue("id"))
	if err != nil {
		apihttp.WriteStoreAwareError(h.deps.Logger, w, err)
		return
	}
	apihttp.WriteJSON(w, http.StatusOK, template)
}

func (h *handlers) deleteTemplate(w http.ResponseWriter, r *http.Request) {
	if err := h.deps.Service.DeleteTemplate(r.Context(), r.PathValue("id")); err != nil {
		apihttp.WriteStoreAwareError(h.deps.Logger, w, err)
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

// rebuildTemplate is the operator-triggered snapshot rebuild
// (plans/snapshot-clone-fast-boot.md Phase 6 follow-up). Idempotent under
// concurrent retry: the CAS in MarkSnapshotCorrupt (ready) or
// MarkNoSnapshotTemplateUnhealthy (ready_no_snapshot, #145) ensures N
// parallel callers against the same template collapse to one rebuild kick.
// 202 mirrors the create-template shape so SDK callers reuse their
// existing "poll status until ready" code path.
func (h *handlers) rebuildTemplate(w http.ResponseWriter, r *http.Request) {
	tpl, err := h.deps.Service.RequestTemplateRebuild(r.Context(), r.PathValue("id"))
	if err != nil {
		apihttp.WriteStoreAwareError(h.deps.Logger, w, err)
		return
	}
	apihttp.WriteJSON(w, http.StatusAccepted, tpl)
}
