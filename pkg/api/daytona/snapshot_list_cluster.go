package daytona

import (
	"net/http"
	"sort"

	"github.com/aerol-ai/microvm/pkg/api/clusterlist"
	"github.com/aerol-ai/microvm/pkg/models"
)

// snapshotClusterPage is how many snapshots one step of the cluster walk
// reads: v1's largest page. A var so tests can walk several steps.
var snapshotClusterPage = clusterlist.MaxPageLimit

// maxSnapshotListPages bounds the cluster walk, so a cursor bug can never
// spin forever. At 500 snapshots a step that is 500,000 snapshots, far more
// than one owner holds. Past it the list is marked partial.
var maxSnapshotListPages = maxUnpaginatedListPages

// allSnapshots returns every snapshot the caller may see. Daytona's name
// filter, sort and page numbers run over the whole list, so it needs all of
// it. On one node, or on a peer hop, that is the local store. In a cluster
// a snapshot lives in the store of the node that made it, so the list walks
// v1's cluster page (clusterlist.CallerSnapshotPage) from the first name to
// the last, as a v1 client paging with starting_after would (#1856). Before,
// it read only this node's store, so a snapshot made through another node
// was missing. inCluster says the walk ran and cov describes it.
func (h *handlers) allSnapshots(r *http.Request) (snapshots []*models.SandboxSnapshot, cov clusterlist.Coverage, inCluster bool, err error) {
	ctx := r.Context()
	c := h.deps.Service.Cluster()
	if !clusterlist.ListMode(c, r) {
		rows, err := h.deps.Service.ListOwnedSnapshots(ctx, "", "")
		if err != nil {
			return nil, cov, false, err
		}
		snapshots = make([]*models.SandboxSnapshot, 0, len(rows))
		for _, row := range rows {
			snapshots = append(snapshots, row.Snapshot)
		}
		return snapshots, cov, false, nil
	}
	cov.PlacementViewReady = true
	answered, missing := map[string]bool{}, map[string]bool{}
	after := ""
	for step := 0; ; step++ {
		if step == maxSnapshotListPages {
			cov.Partial = true
			break
		}
		// One extra row says whether this node has more past the page.
		rows, err := h.deps.Service.ListSnapshotPage(ctx, "", "", after, snapshotClusterPage+1)
		if err != nil {
			return nil, cov, true, err
		}
		localHasMore := len(rows) > snapshotClusterPage
		if localHasMore {
			rows = rows[:snapshotClusterPage]
		}
		local := make([]*models.SandboxSnapshot, 0, len(rows))
		for _, row := range rows {
			local = append(local, row.Snapshot)
		}
		page := clusterlist.CallerSnapshotPage(ctx, c, local, clusterlist.SnapshotPageOptions{
			After:        after,
			Limit:        snapshotClusterPage,
			LocalHasMore: localHasMore,
			// Daytona's key is the bearer token, which v1 reads too.
			AuthHeader: r.Header.Get("Authorization"),
			Warn: func(msg, peer string, peerErr error) {
				h.deps.Logger.Warn(msg, "peer", peer, "error", peerErr)
			},
		})
		cov.Partial = cov.Partial || page.Coverage.Partial
		cov.PlacementViewReady = cov.PlacementViewReady && page.Coverage.PlacementViewReady
		for _, id := range page.Coverage.Answered {
			answered[id] = true
		}
		for _, id := range page.Coverage.Missing {
			missing[id] = true
		}
		snapshots = append(snapshots, page.Snapshots...)
		if !page.HasMore || len(page.Snapshots) == 0 {
			// A page with more to come and no row would never move the
			// cursor: stop, and say the list is short.
			cov.Partial = cov.Partial || page.HasMore
			break
		}
		after = page.Snapshots[len(page.Snapshots)-1].Name
	}
	cov.Answered, cov.Missing = sortedKeys(answered), sortedKeys(missing)
	return snapshots, cov, true, nil
}

func sortedKeys(set map[string]bool) []string {
	if len(set) == 0 {
		return nil
	}
	out := make([]string, 0, len(set))
	for k := range set {
		out = append(out, k)
	}
	sort.Strings(out)
	return out
}
