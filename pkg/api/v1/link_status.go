package v1

import (
	"errors"
	"net/http"

	"github.com/aerol-ai/microvm/internal/cluster"
	"github.com/aerol-ai/microvm/pkg/api/apihttp"
	"github.com/aerol-ai/microvm/pkg/linkwire"
)

// GET /v1/cluster/link-status (pkg/linkwire): the cell's own view of its
// link, for the cell's admins (fleet.admin) and for Aerol's enrollment
// service with a fleet ticket for cluster.link-status. It runs on the
// leader, which counts the gateways linked to it (internal/cluster
// link_gateway_status.go); any other server forwards there once. A node
// that takes no link answers 409 no_link.

// linkStatusLeaderHeader marks a call this route already forwarded to the
// leader, so a server that lost the lead since answers 503 instead of
// forwarding again.
const linkStatusLeaderHeader = "X-Link-Status-Leader"

func (h *handlers) getLinkStatus(w http.ResponseWriter, r *http.Request) {
	c := h.deps.Service.Cluster()
	ls, ok := c.(cluster.LinkStatuses)
	if !ok {
		apihttp.WriteErrorCode(w, http.StatusConflict, linkwire.ErrCodeNoLink, "this node takes no link")
		return
	}
	if c.Leader() != c.SelfNodeID() {
		if r.Header.Get(linkStatusLeaderHeader) == "1" {
			w.Header().Set("Retry-After", "1")
			apihttp.WriteErrorCode(w, http.StatusServiceUnavailable, linkwire.ErrCodeNotLeader, "the leader changed while this call was forwarded; retry")
			return
		}
		h.forwardTemplateToLeader(w, r, c, linkStatusLeaderHeader)
		return
	}
	st, err := ls.LinkStatus()
	switch {
	case errors.Is(err, cluster.ErrNotLeader):
		w.Header().Set("Retry-After", "1")
		apihttp.WriteErrorCode(w, http.StatusServiceUnavailable, linkwire.ErrCodeNotLeader, "the leader changed; retry")
	case errors.Is(err, cluster.ErrNoLink):
		apihttp.WriteErrorCode(w, http.StatusConflict, linkwire.ErrCodeNoLink, err.Error())
	case err != nil:
		apihttp.WriteError(w, http.StatusInternalServerError, err.Error())
	default:
		apihttp.WriteJSON(w, http.StatusOK, st)
	}
}
