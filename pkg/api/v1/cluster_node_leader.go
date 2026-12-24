package v1

import (
	"errors"
	"net/http"
	"strconv"
	"strings"

	"github.com/aerol-ai/microvm/internal/cluster"
	"github.com/aerol-ai/microvm/pkg/api/apihttp"
	"github.com/aerol-ai/microvm/pkg/api/clusterroute"
)

// Node reads on a follower ask the leader before they answer 404 (#1990):
// cluster.Cluster.NodeDetail for GET /v1/cluster/nodes/{id}, and
// nodeMissNeedsRetry for the audit-export and upgrade-prepare reads.

// clusterInternalNodeDetail is the leader's half of a follower's node read
// (cluster.Cluster.NodeDetail): this server's own copy, only while it is the
// leader, and only to another server. It never answers 404: the asker reads
// a 404 as a leader from before the read and keeps its own answer.
func (h *handlers) clusterInternalNodeDetail(w http.ResponseWriter, r *http.Request) {
	var c cluster.Client
	if h.deps.Service != nil {
		c = h.deps.Service.Cluster()
	}
	reader, ok := c.(cluster.NodeDetailLeaderReader)
	if !ok {
		apihttp.WriteError(w, http.StatusServiceUnavailable, "cluster: not a cluster server")
		return
	}
	// A node read lists sandbox IDs and members' internal addresses: only
	// a server, which answers node reads itself, asks for one.
	if peerID, leaf := internalPeer(r); cluster.PeerRole(c, peerID, leaf) != cluster.JoinRoleServer {
		apihttp.WriteError(w, http.StatusForbidden, "cluster: only a server reads the leader's copy of a node")
		return
	}
	if leader := c.Leader(); leader == "" || leader != c.SelfNodeID() {
		apihttp.WriteError(w, http.StatusServiceUnavailable, "cluster: not leader")
		return
	}
	if refuseUnreadyLeaderRead(w, r, c) {
		return
	}
	id := strings.TrimSpace(r.PathValue("id"))
	if id == "" || len(id) > enrollNodeIDMaxBytes {
		apihttp.WriteError(w, http.StatusBadRequest, "invalid node id")
		return
	}
	d, err := reader.LocalNodeDetail(r.Context(), id, parsePositiveIntQuery(r, "sandboxes"))
	switch {
	case errors.Is(err, cluster.ErrNodeDeleted):
		apihttp.WriteJSON(w, http.StatusOK, cluster.LeaderNodeDetailAnswer{Deleted: true})
	case errors.Is(err, cluster.ErrUnknownNode):
		apihttp.WriteJSON(w, http.StatusOK, cluster.LeaderNodeDetailAnswer{})
	case errors.Is(err, cluster.ErrNotCaughtUp):
		clusterroute.WriteNotCaughtUp(w, apihttp.WriteError)
	case err != nil:
		apihttp.WriteError(w, http.StatusInternalServerError, "cluster: node read failed")
	default:
		apihttp.WriteJSON(w, http.StatusOK, cluster.LeaderNodeDetailAnswer{Known: true, Detail: d})
	}
}

// nodeMissNeedsRetry decides a node read this server answered "not a live
// member" (the audit-export and upgrade-prepare reads ask the node itself,
// at the address this server's gossip has for it). A follower's gossip may
// not have brought it the node yet, so it asks the leader's copy: a node
// the leader sees alive, or a leader that cannot be asked, is a 503 the
// caller asks again, never a 404 the operator takes as "nothing to wait
// for". On the leader, on a server with no raft, and with an older leader,
// the 404 stands, as before.
func nodeMissNeedsRetry(r *http.Request, c cluster.Client, id string) bool {
	reader, ok := c.(cluster.NodeDetailLeaderReader)
	if !ok {
		return false
	}
	d, err := reader.LeaderNodeDetail(r.Context(), id, 0)
	switch {
	case errors.Is(err, cluster.ErrUnknownNode), errors.Is(err, cluster.ErrLeaderLacksNodeDetailRead):
		return false
	case err != nil:
		return true
	}
	return d.Alive
}

// nodeReadRetryText is the 503 a node read answers while the leader's copy
// knows a node this server does not.
const nodeReadRetryText = "this server does not see the node yet, or could not check it with the cluster leader; retry shortly"

// setNodeReadRetryAfter is the Retry-After of every such 503: the time a
// leader change takes, after which the next try finds a leader to ask.
func setNodeReadRetryAfter(w http.ResponseWriter) {
	w.Header().Set("Retry-After", strconv.Itoa(cluster.LeaderChangeRetryAfterSeconds))
}
