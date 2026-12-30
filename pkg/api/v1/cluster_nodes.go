package v1

import (
	"context"
	"errors"
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/aerol-ai/microvm/internal/cluster"
	"github.com/aerol-ai/microvm/pkg/api/apihttp"
	"github.com/aerol-ai/microvm/pkg/api/clusterroute"
	"github.com/aerol-ai/microvm/pkg/controlplane"
	"github.com/aerol-ai/microvm/pkg/models"
)

// Per-node operator routes for `aerolvm get/describe/cordon/drain/delete
// node` (plans/kubectl-style-cluster-ops.md §3.2, §5). All are new paths:
// /v1 is soft-frozen, so DELETE /v1/cluster/members/{id} keeps answering
// 404 for a worker and the any-role delete lives here.

// nodeDeleteTimeout bounds one delete: a deny record, a drain mark, one
// reassign per failover-recreate sandbox and an orphan, each a Raft apply.
const nodeDeleteTimeout = 30 * time.Second

// clusterGetNode returns one node: its member record, drain mark and the
// sandbox counts `aerolvm drain` waits on, so the CLI never pages the whole
// sandbox index. ?sandboxes=N also lists up to N owned sandbox IDs.
func (h *handlers) clusterGetNode(w http.ResponseWriter, r *http.Request) {
	id, detailer, ok := clusterNodeTarget[cluster.NodeDetailer](h, w, r)
	if !ok {
		return
	}
	limit := parsePositiveIntQuery(r, "sandboxes")
	if access, _ := controlplane.AccessFromContext(r.Context()); access.Enrollment() {
		// The enrollment credential reads a node's state, never the IDs of
		// the sandboxes on it: the remote operator does not ask for them.
		limit = 0
	}
	detail, err := detailer.NodeDetail(r.Context(), id, limit)
	if err != nil {
		writeNodeError(w, err)
		return
	}
	// As in clusterMembers: the recent creates are the placing server's,
	// and no reader of this answer counts load.
	detail.Capacity.Admitting = nil
	apihttp.WriteJSON(w, http.StatusOK, detail)
}

// clusterDeleteNode removes a node of any role (cluster.Cluster.DeleteNode).
// Idempotent: a retry finishes what an earlier call left, and a node that is
// already gone answers 404, which the CLI reads as done.
func (h *handlers) clusterDeleteNode(w http.ResponseWriter, r *http.Request) {
	id, deleter, ok := clusterNodeTarget[cluster.NodeDeleter](h, w, r)
	if !ok {
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), nodeDeleteTimeout)
	defer cancel()
	res, err := deleter.DeleteNode(ctx, id, parseBoolQuery(r, "force"))
	if err != nil {
		writeNodeError(w, err)
		return
	}
	apihttp.WriteJSON(w, http.StatusOK, res)
}

// clusterNodeAuditExport answers GET /v1/cluster/nodes/{id}/audit-export:
// whether the node's audit export is set up, and how far behind it is now.
// The operator reads it before it deletes a decommissioned worker's pod,
// whose disk is the only other copy of what has not shipped. A server asks
// the node itself over mTLS; a node that is not running, or a build from
// before this route, is a 404, which the operator reads as nothing to wait
// for. Single-node mode answers 503 like the other node routes.
func (h *handlers) clusterNodeAuditExport(w http.ResponseWriter, r *http.Request) {
	var c cluster.Client
	if h.deps.Service != nil {
		c = h.deps.Service.Cluster()
	}
	if _, single := c.(*cluster.Noop); c == nil || single {
		apihttp.WriteError(w, http.StatusServiceUnavailable, "cluster: not enabled on this node")
		return
	}
	id := strings.TrimSpace(r.PathValue("id"))
	switch {
	case id == "":
		apihttp.WriteError(w, http.StatusBadRequest, "node id required")
		return
	case id == c.SelfNodeID():
		h.writeLocalAuditExport(w)
		return
	}
	fetcher, ok := c.(cluster.AuditExportStatusFetcher)
	if !ok {
		apihttp.WriteError(w, http.StatusServiceUnavailable, "cluster: only a server asks another node; send this to a server")
		return
	}
	st, err := fetcher.FetchAuditExportStatusFromPeer(r.Context(), id)
	switch {
	case errors.Is(err, cluster.ErrUnknownMember) && nodeMissNeedsRetry(r, c, id):
		// The operator waits on a 503, within its audit wait; a 404 would
		// delete the pod with what has not shipped.
		setNodeReadRetryAfter(w)
		apihttp.WriteError(w, http.StatusServiceUnavailable, nodeReadRetryText)
	case errors.Is(err, cluster.ErrUnknownMember), errors.Is(err, cluster.ErrAuditExportStatusUnsupported):
		apihttp.WriteError(w, http.StatusNotFound, err.Error())
	case err != nil:
		apihttp.WriteError(w, http.StatusBadGateway, err.Error())
	default:
		apihttp.WriteJSON(w, http.StatusOK, st)
	}
}

// clusterInternalAuditExport is a peer's half of clusterNodeAuditExport:
// this node's own status. Only a server asks (it answers the operator), so
// only a server's certificate gets it: a worker or gateway has no use for
// another node's lag or backend name.
func (h *handlers) clusterInternalAuditExport(w http.ResponseWriter, r *http.Request) {
	peerID, leaf := internalPeer(r)
	if cluster.PeerRole(h.deps.Service.Cluster(), peerID, leaf) != cluster.JoinRoleServer {
		apihttp.WriteError(w, http.StatusForbidden, "cluster: only a server reads a node's audit export status")
		return
	}
	h.writeLocalAuditExport(w)
}

func (h *handlers) writeLocalAuditExport(w http.ResponseWriter) {
	st, err := h.deps.Service.AuditExportStatus()
	if err != nil {
		apihttp.WriteError(w, http.StatusInternalServerError, "audit export status: "+err.Error())
		return
	}
	apihttp.WriteJSON(w, http.StatusOK, st)
}

// clusterNodeTarget reads {id} and the cluster capability a node route
// needs. Single-node mode (Noop) has neither, so it answers 503 like the
// other cluster routes.
func clusterNodeTarget[T any](h *handlers, w http.ResponseWriter, r *http.Request) (string, T, bool) {
	var zero T
	var c cluster.Client
	if h.deps.Service != nil {
		c = h.deps.Service.Cluster()
	}
	capable, ok := c.(T)
	if !ok {
		apihttp.WriteError(w, http.StatusServiceUnavailable, "cluster: not enabled on this node")
		return "", zero, false
	}
	id := strings.TrimSpace(r.PathValue("id"))
	if id == "" {
		apihttp.WriteError(w, http.StatusBadRequest, "node id required")
		return "", zero, false
	}
	return id, capable, true
}

func writeNodeError(w http.ResponseWriter, err error) {
	switch {
	case errors.Is(err, cluster.ErrNodeLeaderUnasked):
		// Not "unknown": a follower that does not know the node could not
		// ask the leader (#1990), and a 404 would read as "owns nothing".
		setNodeReadRetryAfter(w)
		apihttp.WriteError(w, http.StatusServiceUnavailable, nodeReadRetryText)
	case errors.Is(err, cluster.ErrNotCaughtUp):
		clusterroute.WriteNotCaughtUp(w, apihttp.WriteError)
	case errors.Is(err, cluster.ErrNotLeader):
		apihttp.WriteError(w, http.StatusServiceUnavailable, "cluster: not leader")
	case errors.Is(err, cluster.ErrNodeDeleted):
		// Before ErrUnknownNode, which it wraps. Still a 404: the operator's
		// observe pass and every older reader take that as "not a member".
		// The code tells what a 404 cannot: the deny record stands, so the
		// node will not come back under its old key, and the delete already
		// handed over what it owned. The operator ends that worker's
		// decommission on it, instead of waiting for its deadline as for a
		// dead node that may return (live, EKS, run fu2).
		apihttp.WriteErrorCode(w, http.StatusNotFound, models.ErrorCodeNodeDeleted, err.Error())
	case errors.Is(err, cluster.ErrUnknownNode), errors.Is(err, cluster.ErrUnknownMember):
		apihttp.WriteError(w, http.StatusNotFound, err.Error())
	case errors.Is(err, cluster.ErrNodeStillServing), errors.Is(err, cluster.ErrMemberStillAlive),
		errors.Is(err, cluster.ErrLastVoter), errors.Is(err, cluster.ErrClusterVersion):
		apihttp.WriteError(w, http.StatusConflict, err.Error())
	default:
		apihttp.WriteError(w, http.StatusInternalServerError, err.Error())
	}
}

// clusterInternalDeniedNodes serves the deny set to a worker's mirror: 304
// while its cursor is current. Only a server holds the set; a worker asked
// answers 404, which the mirror reads as "none here".
func (h *handlers) clusterInternalDeniedNodes(w http.ResponseWriter, r *http.Request) {
	var c cluster.Client
	if h.deps.Service != nil {
		c = h.deps.Service.Cluster()
	}
	src, ok := c.(cluster.DeniedNodesSource)
	if !ok {
		apihttp.WriteError(w, http.StatusNotFound, "cluster: this node holds no deny set")
		return
	}
	since, _ := strconv.ParseUint(strings.TrimSpace(r.URL.Query().Get("since")), 10, 64)
	resp, changed := src.DeniedNodes(since)
	if !changed {
		w.WriteHeader(http.StatusNotModified)
		return
	}
	apihttp.WriteJSON(w, http.StatusOK, resp)
}

// deniedNodeView is one deleted node in GET /v1/cluster/denied-nodes.
// ExpiresAt is when every certificate the node could hold has ended; a
// record written before the field has none.
type deniedNodeView struct {
	NodeID    string     `json:"node_id"`
	Role      string     `json:"role,omitempty"`
	DeniedAt  time.Time  `json:"denied_at"`
	ExpiresAt *time.Time `json:"expires_at,omitempty"`
}

// clusterDeniedNodes lists the deleted nodes the cluster refuses, for
// `aerolvm get deniednodes`: the admin's check after a restore that the
// nodes deleted since the backup are denied again
// (setup/runbooks/backup-restore.md). The peer route above serves the
// same set to mirrors; this one is fleet.admin and reads the whole set.
// A node with no deny set (single-node) has none to list.
func (h *handlers) clusterDeniedNodes(w http.ResponseWriter, r *http.Request) {
	var c cluster.Client
	if h.deps.Service != nil {
		c = h.deps.Service.Cluster()
	}
	out := struct {
		Nodes   []deniedNodeView `json:"nodes"`
		Version uint64           `json:"version"`
	}{Nodes: []deniedNodeView{}}
	if src, ok := c.(cluster.DeniedNodesSource); ok {
		// since 0: the whole set. No news means a set never written.
		if resp, changed := src.DeniedNodes(0); changed {
			out.Version = resp.Version
			for _, rec := range resp.Nodes {
				v := deniedNodeView{NodeID: rec.NodeID, Role: rec.Role, DeniedAt: time.Unix(0, rec.DeniedUnixNano).UTC()}
				if rec.ExpiresUnixNano != 0 {
					at := time.Unix(0, rec.ExpiresUnixNano).UTC()
					v.ExpiresAt = &at
				}
				out.Nodes = append(out.Nodes, v)
			}
		}
	}
	apihttp.WriteJSON(w, http.StatusOK, out)
}

// peerDenied reports a deleted peer on the public API's internal routes.
func peerDenied(d Deps, peerID string) bool {
	if d.Service == nil {
		return false
	}
	return cluster.IsDeniedPeer(d.Service.Cluster(), peerID)
}

// peerDeleteCovered says whether a deleted peer's refusal, or a revoked
// key's, is marked: a delete this server holds covers the cert the call
// presented, so the node may act on it (internal/cluster/self_deleted.go).
func peerDeleteCovered(d Deps, r *http.Request, peerID string) bool {
	if d.Service == nil {
		return false
	}
	return cluster.PeerDeleteCovered(d.Service.Cluster(), peerID, r)
}
