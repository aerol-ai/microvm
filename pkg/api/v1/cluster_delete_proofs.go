package v1

import (
	"net/http"
	"strconv"
	"strings"

	"github.com/aerol-ai/microvm/internal/cluster"
	"github.com/aerol-ai/microvm/pkg/api/apihttp"
)

// clusterInternalDeleteProofs serves a node one page of the delete
// records that wait for it (internal/cluster/delete_proof_await.go). The
// node is the caller's mTLS identity, never a parameter, so a node learns
// nothing about another node's deleted sandboxes. Only a server holds the
// records; a worker or gateway asked answers 404.
func (h *handlers) clusterInternalDeleteProofs(w http.ResponseWriter, r *http.Request) {
	var c cluster.Client
	if h.deps.Service != nil {
		c = h.deps.Service.Cluster()
	}
	src, ok := c.(cluster.DeleteProofsSource)
	if !ok {
		apihttp.WriteError(w, http.StatusNotFound, "cluster: this node holds no delete records")
		return
	}
	peerID, _ := r.Context().Value(clusterPeerNodeIDContextKey{}).(string)
	if strings.TrimSpace(peerID) == "" {
		apihttp.WriteError(w, http.StatusForbidden, "cluster: the delete records are served to a node, as itself")
		return
	}
	q := r.URL.Query()
	limit := cluster.MaxDestroyedConfirmRows
	if raw := strings.TrimSpace(q.Get("limit")); raw != "" {
		n, err := strconv.Atoi(raw)
		if err != nil || n < 1 || n > cluster.MaxDestroyedConfirmRows {
			apihttp.WriteError(w, http.StatusBadRequest, "limit must be 1 to "+strconv.Itoa(cluster.MaxDestroyedConfirmRows))
			return
		}
		limit = n
	}
	after := cluster.DestroyedRow{SandboxID: strings.TrimSpace(q.Get("after_sandbox_id")),
		IncarnationID: strings.TrimSpace(q.Get("after_incarnation_id"))}
	apihttp.WriteJSON(w, http.StatusOK, src.DeleteProofsAwaitingFor(peerID, after, limit))
}
