package cluster

// Routing in a cut (plans/managed-sandbox-plane.md Phase 3 item 4, "serve
// what can be served"). A remote-mode gateway that cannot reach its control
// cell cannot look an owner up. For a sandbox whose placement can be
// trusted without the cell, it routes by its placement feed's row instead,
// and the owner answers from its own store (pkg/api/clusterroute).
//
// Which rows: only a placed sandbox with an active owner and without
// failover.policy=recreate. The cell never recreates such a sandbox on its
// own; it moves only by an operator move (a drain), which needs the cell.
// A recreate sandbox may be moved by the cell during the cut, and a
// reserved, deleting or orphaned row names no owner to trust; those keep
// the 503.
//
// What can be stale, and why it runs nothing on the wrong sandbox (the
// owner decides, in pkg/api/clusterroute):
//   - A delete the feed had not applied when the cut began: the old owner's
//     store no longer holds the row, and it answers 404.
//   - A move the feed had not applied: the old owner's row is the one it
//     released for the move, and that row keeps the 503. Only a feed that
//     was already far behind before the cut, past the old owner's sweep of
//     that row, gets a 404 there.
//
// Both hold while the workers are cut off too: then nothing can delete,
// create or move a sandbox, or sweep a moved row, since all of it needs
// the cell. When this gateway alone lost its link, the cell goes on with
// all of that through the other gateways while this feed is frozen. Then
// the old owner is not cut off: its own lookup (the route's ownerOf in
// pkg/api/clusterroute) reaches the cell and names the current owner, so a
// moved or re-created sandbox gets "not here" (421) and a deleted one a
// true 404. The owner's store check runs only when that lookup fails with
// the cut too.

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
	// After a Resnapshot answer the rows have missed changes, how many is
	// unknown, until the page walk reloads them. The feed's own views
	// refuse them for that time too (feedView); so does this.
	usable := f.loadedOnce && f.synced
	f.mu.RUnlock()
	if !usable || !ok || !servableInACut(p) {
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
// from the cell: placed, owned, and never recreated elsewhere by the cell.
func servableInACut(p Placement) bool {
	return !p.FailoverRecreate && !p.IsReserved() && !p.IsDeleting() && !p.IsOrphaned()
}
