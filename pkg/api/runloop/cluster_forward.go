package runloop

import (
	"net/http"

	"github.com/aerol-ai/microvm/internal/cluster"
	"github.com/aerol-ai/microvm/internal/service"
	"github.com/aerol-ai/microvm/pkg/api/apihttp"
	"github.com/aerol-ai/microvm/pkg/api/clusterroute"
)

// snapshotUnavailableLog and snapshotLeftLog space out forwardToNode's two
// log lines, one limiter per line: a caller can repeat a refused call as
// fast as it likes (apihttp.LogLimiter), and a burst of one never hides
// the other.
var (
	snapshotUnavailableLog apihttp.LogLimiter
	snapshotLeftLog        apihttp.LogLimiter
)

// clusterForwardWrap sends a devbox-scoped request to the node that owns the
// devbox. Exec, file, and snapshot calls all dial the sandbox's toolbox or
// runtime, which only exist on the owner, so serving them locally on a
// non-owner would 404 or hit the wrong host.
func (h *handlers) clusterForwardWrap(local http.Handler) http.Handler {
	return clusterroute.Wrap(h.deps.Service, clusterroute.Options{WriteError: WriteError, Logger: h.deps.Logger}, local)
}

// clusterShutdownForwardWrap is clusterForwardWrap for the devbox shutdown,
// the Runloop delete, as v1 and E2B have for theirs: a devbox left on a node
// an operator deleted is deleted by a server instead of forwarded
// (clusterroute abandoned.go). The server holds no row for it, so
// shutdownDevbox builds its answer from the placement
// (shutdownAbandonedDevbox).
func (h *handlers) clusterShutdownForwardWrap(local http.Handler) http.Handler {
	return clusterroute.Wrap(h.deps.Service, clusterroute.Options{WriteError: WriteError, Destroy: true, Logger: h.deps.Logger}, local)
}

// isShutdown reports whether a devbox call, segs below /v1/devboxes/{id}/,
// is the shutdown.
func isShutdown(r *http.Request, segs []string) bool {
	return r.Method == http.MethodPost && len(segs) == 1 && segs[0] == "shutdown"
}

// forwardToNode serves r on nodeID: locally when that is this node (or
// there is no cluster), otherwise by forwarding. It is for state bound to
// a node rather than to a devbox's current owner — a snapshot stays where
// it was taken. A node that is not a member any more took that state with
// it, which is a permanent 503 the SDK should not retry; an unreachable
// member is a transient one. The answers name no node (tenants never see
// node names); the log does, with snapshotID (the snapshot asked for),
// spaced out per line.
func (h *handlers) forwardToNode(w http.ResponseWriter, r *http.Request, snapshotID, nodeID string, local http.HandlerFunc) {
	c := h.clusterClient()
	if c == nil || nodeID == c.SelfNodeID() {
		local(w, r)
		return
	}
	if r.Header.Get("X-Cluster-Forwarded") == "1" {
		cluster.RecordOwnerForwardStale()
		WriteError(w, http.StatusMisdirectedRequest, "cluster: forwarding loop detected")
		return
	}
	for _, m := range c.Members() {
		if m.NodeID != nodeID {
			continue
		}
		if !m.Alive || (m.APIURL == "" && m.InternalURL == "") {
			service.RecordRouteMiss()
			snapshotUnavailableLog.Warn(h.deps.Logger, nodeID, "runloop: the node holding a snapshot is unavailable", "snapshot", snapshotID, "node", nodeID)
			WriteError(w, http.StatusServiceUnavailable, "cluster: the node holding this snapshot is unavailable")
			return
		}
		c.ForwardHTTP(cluster.Endpoint{NodeID: m.NodeID, InternalURL: m.InternalURL, APIURL: m.APIURL}, w, r)
		return
	}
	snapshotLeftLog.Warn(h.deps.Logger, nodeID, "runloop: the node holding a snapshot left the cluster", "snapshot", snapshotID, "node", nodeID)
	w.Header().Set("x-should-retry", "false")
	WriteError(w, http.StatusServiceUnavailable, "the node holding this snapshot has left the cluster; the snapshot went with it")
}
