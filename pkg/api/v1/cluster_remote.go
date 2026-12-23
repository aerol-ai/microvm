package v1

import (
	"net/http"
	"sort"

	"github.com/aerol-ai/microvm/internal/cluster"
	"github.com/aerol-ai/microvm/pkg/api/apihttp"
	"github.com/aerol-ai/microvm/pkg/models"
)

// Catalogue reads on a node in remote mode (SB_CLUSTER_ORCHESTRATOR=remote:
// a BYOC gateway, whose leader is a node of the vendor's cell).
//
// The template list and item reads and the JS bundle list are coalesced on
// the Raft leader. In remote mode that hop went to the cell, which a node
// there never sends a user's call to (internal/cluster/remote_forward.go):
// the reads got 503 + Retry-After, then 501 remote_mode_unsupported, so a
// template could be created through the gateway but never polled. They run
// on the gateway instead, from what it reads as itself (the replicated
// catalogue, through the agent's own control-plane read) and its own
// workers as its gossip has them, dialed through PeerDialMember, which
// refuses anything else. The cell's member list, whose roles and addresses
// the cell writes, is never the sweep's source.
//
// With remote mode off none of this runs.

// remoteDataPlane is a remote-mode agent's own view (cluster.Agent).
type remoteDataPlane interface {
	OrchestratorRemote() bool
	DataPlaneWorkers() []cluster.Member
}

// clusterRemoteMode reports whether c is a node in remote mode.
func clusterRemoteMode(c cluster.Client) bool {
	dp, ok := c.(remoteDataPlane)
	return ok && dp.OrchestratorRemote()
}

// serverCallRefuser is cluster.Agent's remote-mode refusal of a call that
// only the cell serves.
type serverCallRefuser interface {
	RefuseServerCall(w http.ResponseWriter, r *http.Request) bool
}

// refuseLeaderCall answers, in remote mode, a call this node would route
// to the Raft leader, which is the cell's: one 501 counted as cell. A
// user's call to evacuate or a rollout is ordinary, so it must not reach
// ForwardHTTP, whose refusal of a cell node pages (round 3 N3).
func refuseLeaderCall(w http.ResponseWriter, r *http.Request, c cluster.Client) bool {
	rf, ok := c.(serverCallRefuser)
	return ok && rf.RefuseServerCall(w, r)
}

// clusterSweepMembers is who a catalogue sweep or an item lookup may ask:
// the cluster's members, or in remote mode the node's own live workers.
func clusterSweepMembers(c cluster.Client) []cluster.Member {
	if dp, ok := c.(remoteDataPlane); ok && dp.OrchestratorRemote() {
		return dp.DataPlaneWorkers()
	}
	return c.Members()
}

// templateInCatalog reports whether the replicated catalogue lists id. It
// gates templateFromOwnWorkers, so an id nobody published costs one
// catalogue read, never a fan-out. That read is a point lookup of id
// (round 3 N4), not the whole catalogue: every miss of every caller pays
// it. Templates have no tenant (models.Template has no owner), so their
// catalogue's rows all sit under tenant "", and so does the lookup.
func (h *handlers) templateInCatalog(r *http.Request, id string) bool {
	page, ok := h.deps.Service.ClusterArtifactCatalog(r.Context(), cluster.ArtifactCatalogRequest{
		Kind: cluster.ArtifactKindTemplate,
		ID:   id,
	})
	if !ok {
		return false
	}
	for _, row := range page.Rows {
		if row.ID == id {
			return true
		}
	}
	if page.NextPageToken == "" {
		return false
	}
	// Only a cell older than the point read answers with a cursor: it read
	// no id and sent the walk's first page. Walk the rest, as before.
	rows, _, ok := readClusterArtifactCatalog[*models.Template](r, h.deps.Service, cluster.ArtifactKindTemplate, "")
	if !ok {
		return false
	}
	for _, row := range rows {
		if row != nil && row.ID == id {
			return true
		}
	}
	return false
}

// templateFromOwnWorkers serves an item call for a template the catalogue
// lists but no worker's gossiped inventory shows yet: a create publishes to
// the catalogue before it answers, and heartbeats trail it, so a poll right
// after create would 404. The server tier answers this from the FSM
// (templateOwnerFromCatalog); a remote-mode node has no FSM, so it asks its
// own template workers in turn, lowest node id first. A worker that does
// not hold the template answers 404 and changes nothing, so asking in turn
// is safe for DELETE and rebuild too; the first other answer is the reply.
//
// It reports whether it answered. When every worker says 404 it writes
// nothing: the caller answers with the node's own 404, the one a node with
// remote mode off gives, rather than this replaying a recorded body.
func (h *handlers) templateFromOwnWorkers(w http.ResponseWriter, r *http.Request, c cluster.Client, raw []byte) bool {
	var workers []cluster.Member
	for _, m := range clusterSweepMembers(c) {
		if clusterTemplateMemberEligible(c, m) {
			workers = append(workers, m)
		}
	}
	sort.Slice(workers, func(i, j int) bool { return workers[i].NodeID < workers[j].NodeID })
	failed := false
	for _, m := range workers {
		status, header, body, err := templatePeerRequest(c, r, raw, m)
		if err != nil {
			if h.deps.Logger != nil {
				h.deps.Logger.Warn("cluster templates: worker request failed", "peer", m.NodeID, "err", err)
			}
			failed = true
			continue
		}
		if status == http.StatusNotFound {
			continue
		}
		copyHeaderValues(w.Header(), header)
		w.WriteHeader(status)
		_, _ = w.Write(body)
		return true
	}
	if failed {
		apihttp.WriteError(w, http.StatusBadGateway, "template owner unavailable")
		return true
	}
	return false
}
