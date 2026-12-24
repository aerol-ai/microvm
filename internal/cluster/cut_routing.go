package cluster

// Routing in a cut (plans/managed-sandbox-plane.md Phase 3 item 4, "serve
// what can be served"). A remote-mode gateway that cannot reach its control
// cell cannot look an owner up. For a sandbox whose placement can be
// trusted without the cell, it routes by its placement feed's row instead,
// and the owner answers from its own store (pkg/api/clusterroute).
//
// Which rows: only a placed sandbox with an active owner and without
// failover.policy=recreate. Such a sandbox never moves, so its owner in
// the feed is its owner now, however old the row. A recreate sandbox may be
// moved by the cell during the cut, and a reserved, deleting or orphaned
// row names no owner to trust; those keep the 503.
//
// What can be stale: a row the cell deleted just before the cut, which the
// feed had not applied yet. The call then reaches the old owner, whose own
// store no longer holds the sandbox, and it answers 404 (never runs the
// call on another sandbox). An id cannot be deleted and reused during the
// cut: deletes and creates need the cell and answer 503.

// CutOwnerReader is the Cluster side of routing in a cut. ok is false on any
// node that is not a remote-mode gateway with a loaded feed, and for any
// row the cell must answer for (see above).
type CutOwnerReader interface {
	CutOwnerOf(sandboxID string) (p Placement, owner OwnerInfo, ok bool)
}

// CutOwnerOf is the owner of sandboxID by this gateway's placement feed,
// for a call made while the cell cannot be reached. The owner must be a live
// worker in this node's own gossip, at its gossiped address. The caller
// checks the tenant against p.OwnerRef.
func (a *Agent) CutOwnerOf(sandboxID string) (Placement, OwnerInfo, bool) {
	if a == nil || a.link == nil || a.link.client == nil || a.feed == nil {
		return Placement{}, OwnerInfo{}, false
	}
	f := a.feed
	f.mu.RLock()
	p, ok := f.rows[sandboxID]
	loaded := f.loadedOnce
	f.mu.RUnlock()
	if !loaded || !ok || !servableInACut(p) {
		return Placement{}, OwnerInfo{}, false
	}
	m, ok := a.DataPlaneWorker(p.OwnerNodeID)
	if !ok {
		return Placement{}, OwnerInfo{}, false
	}
	return p, OwnerInfo{
		NodeID:      p.OwnerNodeID,
		APIURL:      p.OwnerAPIURL,
		InternalURL: m.InternalURL,
		IsSelf:      p.OwnerNodeID == a.nodeID,
		Epoch:       p.OwnerEpoch,
	}, true
}

// servableInACut reports whether a feed row can route a call with no word
// from the cell: placed, owned, and never moved by the cell.
func servableInACut(p Placement) bool {
	return !p.FailoverRecreate && !p.IsReserved() && !p.IsDeleting() && !p.IsOrphaned()
}
