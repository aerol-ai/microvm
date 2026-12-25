package v1

import (
	"context"
	"errors"
	"net/http"
	"strconv"
	"strings"

	"github.com/aerol-ai/microvm/internal/cluster"
	"github.com/aerol-ai/microvm/pkg/api/apihttp"
)

// unplacedLister is a server's FSM view of the sandboxes a restore left
// for the admin (cluster.UnplacedRows). A worker sends the call to a
// server (viaServers); a single node has nothing to list.
type unplacedLister interface {
	UnplacedRows(ctx context.Context, filter cluster.UnplacedFilter) (cluster.UnplacedList, error)
}

// clusterUnplaced serves GET /v1/cluster/unplaced: the held and frozen
// sandboxes after a restore (plans/cell-generation-id.md, 11.4), for
// `aerolvm unplaced list`. Query: node, reason, after (the last page's
// next), limit.
func (h *handlers) clusterUnplaced(w http.ResponseWriter, r *http.Request) {
	q := r.URL.Query()
	filter := cluster.UnplacedFilter{
		NodeID: strings.TrimSpace(q.Get("node")),
		Reason: strings.TrimSpace(q.Get("reason")),
		After:  strings.TrimSpace(q.Get("after")),
	}
	if raw := strings.TrimSpace(q.Get("limit")); raw != "" {
		n, err := strconv.Atoi(raw)
		if err != nil || n < 1 {
			apihttp.WriteError(w, http.StatusBadRequest, "limit must be a positive number")
			return
		}
		filter.Limit = n
	}
	c, ok := h.deps.Service.Cluster().(unplacedLister)
	if !ok {
		apihttp.WriteJSON(w, http.StatusOK, cluster.UnplacedList{Rows: []cluster.UnplacedRow{}})
		return
	}
	list, err := c.UnplacedRows(r.Context(), filter)
	if errors.Is(err, cluster.ErrUnplacedCursor) {
		apihttp.WriteError(w, http.StatusBadRequest, "after is not a cursor this list made: list again from the start")
		return
	}
	if err != nil {
		apihttp.WriteError(w, http.StatusInternalServerError, err.Error())
		return
	}
	apihttp.WriteJSON(w, http.StatusOK, list)
}
