package cluster

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"

	"github.com/aerol-ai/microvm/pkg/models"
	"github.com/hashicorp/raft"
)

// Node lifecycle for `aerolvm get/describe/delete node`
// (plans/kubectl-style-cluster-ops.md §5).
//
//	DELETE /v1/cluster/nodes/{id} ─► any node ─► leader ─┬─ Raft server: RemoveMember (unchanged)
//	                                                    └─ worker/ingress: deny ─► drain ─► reassign/orphan
//	GET    /v1/cluster/nodes/{id} ─► server: member + FSM owner count + heartbeat running count
//
// The old DELETE /v1/cluster/members/{id} keeps its answers, 404 for a
// worker included: /v1 is soft-frozen, so the any-role delete is a new path.
//
// Order on a worker: the deny record is written FIRST. From that commit the
// node's internal calls are refused, so it cannot claim back the orphans the
// next steps create (AssertOwnership reclaims "orphaned from self") or apply
// anything else; only then are its placements moved. Every step is
// idempotent, so a delete that fails part way is finished by the retry, and
// the dead-owner loop also evicts a denied node that still owns placements.

// PublicNodesPath prefixes the per-node operator routes.
const PublicNodesPath = "/v1/cluster/nodes/"

// maxNodeDetailSandboxIDs caps the sandbox IDs one node read returns.
const maxNodeDetailSandboxIDs = 1000

var (
	// ErrUnknownNode is a delete without force, or a read, of a node this
	// cluster has no trace of: not in gossip, not denied, owning nothing,
	// never drained; for a delete also never admitted and not in the
	// rollout (recordedNode). A forced delete denies such a node instead.
	ErrUnknownNode = errors.New("cluster: unknown node")
	// ErrNodeStillServing refuses to delete a live node that still owns
	// sandboxes unless the caller forces it: drain it first.
	ErrNodeStillServing = errors.New("cluster: node is alive and still owns sandboxes; drain it first or force the delete")
	// ErrNodeDeleted is a read of a node an operator deleted. The machine
	// may still be running and gossiping (the deny record refuses it at
	// join, not on every alive message), so a read must not report it as
	// a member: to an operator, `delete node` means gone.
	ErrNodeDeleted = fmt.Errorf("%w: it was deleted", ErrUnknownNode)
)

// NodeDeleteResult is the answer to a node delete.
type NodeDeleteResult struct {
	NodeID string `json:"node_id"`
	Role   string `json:"role,omitempty"`
	// RaftRemoved: the node was a Raft server and left the configuration
	// (RemoveMember). Denied: a deny record now refuses the ID.
	RaftRemoved bool `json:"raft_removed,omitempty"`
	Denied      bool `json:"denied,omitempty"`
	// AlreadyDeleted: a deny record already existed, so this call only
	// finished whatever an earlier one left undone.
	AlreadyDeleted bool `json:"already_deleted,omitempty"`
	// NoRecord: the cluster had no trace of the node, so this delete wrote
	// only its deny (#2650). The CLI says so: a typo in a forced delete
	// denies an ID no node uses, and a person should see that.
	NoRecord   bool `json:"no_record,omitempty"`
	Reassigned int  `json:"reassigned"`
	Orphaned   int  `json:"orphaned"`
}

// NodeDetail answers GET /v1/cluster/nodes/{id}: the member record plus the
// counts `aerolvm drain` waits on, so it never pages the sandbox index.
type NodeDetail struct {
	Member
	Drained bool              `json:"drained,omitempty"`
	Zone    string            `json:"zone,omitempty"`
	Labels  map[string]string `json:"labels,omitempty"`
	// SandboxesOwned is the FSM's count of placements the node owns.
	SandboxesOwned int `json:"sandboxes_owned"`
	// SandboxesRunning is the node's last capacity heartbeat: admitted
	// sandboxes, not counting warm-pool slots. Without a fresh heartbeat
	// RunningKnown is false and it falls back to SandboxesOwned, the most
	// that could be running.
	SandboxesRunning int  `json:"sandboxes_running"`
	RunningKnown     bool `json:"running_known"`
	// SandboxIDs lists owned sandboxes, in ID order, up to the read's limit.
	SandboxIDs []string `json:"sandbox_ids,omitempty"`
	// CreatesInFlight is how many creates are on their way to the node in
	// this server's copy of the FSM: live reservations there, not yet
	// placed or released. The operator keeps a worker's drain window while
	// one is left, as for a sandbox it owns: the create becomes one. The
	// leader's evacuate pass makes the final count (createsInFlight).
	CreatesInFlight int `json:"creates_in_flight"`
	// ExternalCA says the answering server's cluster takes its certificates
	// from an external CA (SB_CLUSTER_EXTERNAL_CA). A cluster's mode never
	// changes and every node shares it, so this is the cluster's answer: no
	// node holds a CA key, by design, and describe says so rather than
	// "unknown" (#2473).
	ExternalCA bool `json:"external_ca,omitempty"`
}

// NodeDeleter and NodeDetailer are implemented by Cluster and Agent. Like
// DrainedNodesReader they are deliberately NOT part of Client: Noop has no
// other nodes, and no test double should grow methods it never exercises.
type NodeDeleter interface {
	DeleteNode(ctx context.Context, nodeID string, force bool) (NodeDeleteResult, error)
}

type NodeDetailer interface {
	NodeDetail(ctx context.Context, nodeID string, sandboxIDLimit int) (NodeDetail, error)
}

// DeniedNodeChecker reports deleted node IDs from local state.
type DeniedNodeChecker interface {
	IsNodeDenied(nodeID string) bool
}

// IsDeniedPeer reports whether nodeID was deleted, counting the refusal. The
// public API's internal routes ask it before the membership check.
func IsDeniedPeer(c Client, nodeID string) bool {
	checker, ok := c.(DeniedNodeChecker)
	if !ok || !checker.IsNodeDenied(strings.TrimSpace(nodeID)) {
		return false
	}
	denyHits.Add(denyHitPeer, 1)
	return true
}

// DeleteNode removes nodeID from the cluster, whatever its role. A follower
// forwards one hop to the leader.
func (c *Cluster) DeleteNode(ctx context.Context, nodeID string, force bool) (NodeDeleteResult, error) {
	nodeID = strings.TrimSpace(nodeID)
	if nodeID == "" {
		return NodeDeleteResult{}, fmt.Errorf("cluster: DeleteNode requires a node id")
	}
	if c.raft == nil || c.raft.raft == nil {
		return NodeDeleteResult{}, fmt.Errorf("cluster: node holds no placement state")
	}
	if c.raft.raft.State() != raft.Leader {
		return c.forwardDeleteNodeToLeader(ctx, nodeID, force)
	}
	return c.deleteNodeLocal(ctx, nodeID, force)
}

func (c *Cluster) deleteNodeLocal(ctx context.Context, nodeID string, force bool) (NodeDeleteResult, error) {
	if srv, ok := c.configuredServer(nodeID); ok {
		return c.deleteServerLocal(ctx, nodeID, srv, force)
	}
	member, known := c.gossip.memberlistMember(nodeID)
	denied := c.fsm.isNodeDenied(nodeID)
	owned := c.fsm.ownedCount(nodeID)
	recordRole, recorded := c.recordedNode(nodeID)
	noRecord := false
	if !known && !denied && owned == 0 && !c.fsm.isNodeDrained(nodeID) && !recorded {
		if !c.PlacementViewCaughtUp() {
			// A server that just started and has not applied the log yet
			// may not hold the records, and the operator takes a 404 as
			// done: a 503 it retries. (The gate is armed once per process,
			// not on each election.)
			return NodeDeleteResult{}, ErrNotCaughtUp
		}
		if !force {
			return NodeDeleteResult{}, ErrUnknownNode
		}
		if err := c.raftServersSupport(nodeDenyFSMOpsVersion, "node delete"); err != nil {
			// A cell with a server too old for the deny op answers as
			// before: a 404 the operator takes as done, not an error that
			// would hold its decommission.
			c.logger.Warn("cluster: forced delete of an unknown node wrote no deny record", "node_id", nodeID, "err", err)
			return NodeDeleteResult{}, ErrUnknownNode
		}
		// A forced delete denies a node the cluster has no trace of (#2650).
		// After a restore of the servers, a node that joined and was
		// deleted after the backup is such a node: with no admitted record,
		// checkPeerKey takes its certificate, so without a deny the
		// restored servers would trust it again until that certificate
		// ends. The deny refuses the ID on every internal call, in gossip
		// and on the link, as for any deleted node. It lasts a full
		// certificate life (certsGoneAt with no admitted record), and a
		// fresh join of the ID later replaces it and keeps the older
		// certificates refused (admitKeyLocked). Every caller of a forced
		// delete reads this 200 as it read the 404: done (the operator's
		// DeleteNode, `sandboxd reset`, `aerolvm delete node --force`).
		noRecord = true
	}
	if !denied && !force && member.Alive {
		// An empty live node may still have creates on their way to it:
		// deleted under them, each gets a 502 once its forward times out.
		// aerolvm drain reads them from any server, whose FSM copy can miss
		// one the leader admitted just before the cordon and never shows
		// the leader's holds; on a cordoned node the leader's own count
		// here misses none (createsInFlight).
		// Only for a live node: a dead one's creates fail anyway, and the
		// operator deletes dead workers without force, which must not wait
		// out a reservation's TTL before their deny record is written.
		inFlight := 0
		if owned == 0 {
			var err error
			if inFlight, err = c.createsInFlight(nodeID); err != nil {
				return NodeDeleteResult{}, err
			}
		}
		if owned > 0 || inFlight > 0 {
			return NodeDeleteResult{}, fmt.Errorf("%w: %s", ErrNodeStillServing, stillServing(nodeID, owned, inFlight))
		}
	}
	role := member.Role
	if role == "" {
		// Gossip dropped it: the role it joined with.
		role = recordRole
	}
	deny, err := c.writeNodeDeny(ctx, nodeID, role)
	if err != nil {
		return NodeDeleteResult{}, err
	}
	if !c.fsm.isNodeDrained(nodeID) {
		if err := c.SetNodeDrainState(ctx, nodeID, true); err != nil {
			return NodeDeleteResult{}, err
		}
	}
	reassigned, orphaned, err := c.evictOwnerPlacements(ctx, nodeID)
	if err != nil {
		return NodeDeleteResult{}, err
	}
	if c.deadOwners != nil {
		c.deadOwners.clear(nodeID)
	}
	// Its failover is done, as at the end of a dead owner's: its gone mark
	// and its facts (zone, lease) would only fill their bounded maps, and a
	// deleted node's lease must set no other node's wait (deadOwnerGraces,
	// which also leaves deleted nodes out on the servers that keep a copy).
	c.gone.forget(nodeID)
	c.capacityLeases.forgetNode(nodeID)
	// Its decommission, if any, is over.
	c.keepDecommission(nodeID, nil)
	c.invalidatePeerClient(nodeID)
	c.dropLinkPeer(nodeID)
	c.gossip.applyDenySet()
	c.logger.Info("cluster: deleted node", "node_id", nodeID, "role", deny.Record.Role,
		"already_deleted", !deny.Changed, "reassigned", reassigned, "orphaned", orphaned, "force", force)
	return NodeDeleteResult{
		NodeID: nodeID, Role: deny.Record.Role, Denied: true, AlreadyDeleted: !deny.Changed,
		NoRecord: noRecord && deny.Changed, Reassigned: reassigned, Orphaned: orphaned,
	}, nil
}

// stillServing says what keeps a live node from a delete without force:
// the sandboxes it owns (the words callers already match), else the
// creates on their way to it.
func stillServing(nodeID string, owned, inFlight int) string {
	if owned > 0 {
		return fmt.Sprintf("%s owns %d", nodeID, owned)
	}
	return fmt.Sprintf("%s has %s", nodeID, createsOnTheirWay(inFlight))
}

// createsOnTheirWay is n creates on their way to a node, in words.
func createsOnTheirWay(n int) string {
	if n == 1 {
		return "1 create on its way to it"
	}
	return fmt.Sprintf("%d creates on their way to it", n)
}

// recordedNode reports a node the FSM keeps a record of beyond gossip,
// placements and drain marks: its admitted join record, or its place in
// the rollout record. The role is the admitted one, else the rollout's.
//
// deleteNodeLocal answers "unknown node" only when the cluster keeps no
// record of the node at all. Gossip drops a dead node within about 5 s and
// the failover moves what it owned, so a node that joined can look unknown
// by gossip, placements and drain marks alone. Live, EKS, run fu1
// (2026-12-18): the operator deleted a lost worker 30 s after its machine
// died; the delete answered 404, which the operator takes as done, and no
// deny record was written. The deny record is what takes a deleted node
// out of the rollout (dropDeletedFromRolloutLocked) and tombstones its key,
// so the rollout waited for that worker for good ("does not report its FSM
// op version") and its key stayed admitted.
//
// NodeDetail does not count these records (departedMember): the operator's
// observe pass reads its 404 as "not joined yet" (StateJoining). A node is
// admitted before it gossips, so counting the admitted record there would
// show a node that is still starting as not alive (StateSuspect) and stamp
// its counters as if it had served.
func (c *Cluster) recordedNode(nodeID string) (string, bool) {
	admitted, joined := c.fsm.admittedNode(nodeID)
	role, listed := c.fsm.rolloutListed(nodeID)
	if admitted.Role != "" {
		role = admitted.Role
	}
	return role, joined || listed
}

// deleteServerLocal deletes a Raft server: a deny record, then today's
// RemoveMember. The refusals RemoveMember can give (the last voter; alive
// without force) are checked first, so a delete that would be refused
// writes nothing. The deny goes first for the same reason as a worker's:
// from its commit the server's cert key is a tombstone and gossip refuses
// its ID, so voter auto-join can't add it back between the remove and a
// deny written after it. If the remove then fails, the server is denied
// but still in the Raft configuration; Raft (7000) does not read the deny,
// so quorum is untouched, and the retry finds the record and removes it.
// The old DELETE /v1/cluster/members/{id} keeps writing no record (/v1 is
// soft-frozen).
func (c *Cluster) deleteServerLocal(ctx context.Context, nodeID string, srv raft.Server, force bool) (NodeDeleteResult, error) {
	alreadyDenied := c.fsm.isNodeDenied(nodeID)
	if srv.Suffrage == raft.Voter {
		voters, ok := c.currentVoterCount()
		if !ok {
			return NodeDeleteResult{}, fmt.Errorf("cluster: read raft configuration")
		}
		if voters <= 1 {
			return NodeDeleteResult{}, ErrLastVoter
		}
	}
	// A denied server is refused at gossip, so it reads as dead here; the
	// liveness rule applies only before the first record.
	if !alreadyDenied && !force && c.memberAlive(nodeID) {
		return NodeDeleteResult{}, ErrMemberStillAlive
	}
	role := ""
	if m, ok := c.gossip.memberlistMember(nodeID); ok {
		role = m.Role
	}
	owned := c.fsm.ownedCount(nodeID)
	deny, err := c.writeNodeDeny(ctx, nodeID, role)
	denied := err == nil
	switch {
	case errors.Is(err, ErrClusterVersion):
		// Mid-upgrade an older server can't apply the record (often the
		// very server being deleted, dead on its old build). Removing it
		// must still work, so it goes as before: out of Raft, no record.
		c.logger.Warn("cluster: deleting a server without a deny record; a server runs an older build", "node_id", nodeID, "err", err)
	case err != nil:
		return NodeDeleteResult{}, err
	case deny.Record.Role != "":
		role = deny.Record.Role
	}
	// force: the liveness check above already ran, and a deny makes the
	// node look dead to gossip.
	if err := c.removeMemberLocal(ctx, nodeID, true); err != nil {
		return NodeDeleteResult{}, err
	}
	if denied {
		c.invalidatePeerClient(nodeID)
		c.gossip.applyDenySet()
	}
	c.logger.Info("cluster: deleted server", "node_id", nodeID, "role", role, "denied", denied, "already_deleted", denied && !deny.Changed, "orphaned", owned, "force", force)
	return NodeDeleteResult{
		NodeID: nodeID, Role: role, RaftRemoved: true, Denied: denied, AlreadyDeleted: denied && !deny.Changed, Orphaned: owned,
	}, nil
}

func (c *Cluster) forwardDeleteNodeToLeader(ctx context.Context, nodeID string, force bool) (NodeDeleteResult, error) {
	leader := c.Leader()
	if leader == "" {
		return NodeDeleteResult{}, ErrNotLeader
	}
	if c.currentInternalClient() == nil || c.gossip == nil {
		return NodeDeleteResult{}, ErrPeerInternalURLRequired
	}
	peerInternal := c.gossip.peerInternalURL(leader)
	if peerInternal == "" {
		return NodeDeleteResult{}, ErrPeerInternalURLRequired
	}
	var out NodeDeleteResult
	err := c.doNodeLifecycleJSON(ctx, c.ClientForPeer(leader), strings.TrimRight(peerInternal, "/")+nodeDeletePath(nodeID, force), http.MethodDelete, &out)
	return out, err
}

func nodeDeletePath(nodeID string, force bool) string {
	path := PublicNodesPath + url.PathEscape(nodeID)
	if force {
		path += "?force=true"
	}
	return path
}

// doNodeLifecycleJSON is one leader hop with this node's PAT over mTLS.
func (c *Cluster) doNodeLifecycleJSON(ctx context.Context, client *http.Client, endpoint, method string, out any) error {
	reqCtx, cancel := context.WithTimeout(ctx, controlPlanePlacementRequestTimeout)
	defer cancel()
	req, err := http.NewRequestWithContext(reqCtx, method, endpoint, nil)
	if err != nil {
		return fmt.Errorf("cluster: build node request: %w", err)
	}
	SetPeerNodeIDHeader(req, c.nodeID)
	if c.patToken != "" {
		setPeerPAT(req, c.patToken)
	}
	resp, err := DoPeer(client, req)
	if err != nil {
		return fmt.Errorf("cluster: node request: %w", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode < 200 || resp.StatusCode > 299 {
		msg, _ := io.ReadAll(io.LimitReader(resp.Body, 1024))
		return nodeLifecycleError(resp.StatusCode, string(msg))
	}
	return decodeControlPlaneJSON(resp.Body, out)
}

// nodeLifecycleError restores a node route's sentinel from its status and
// message, so the verdict survives every forwarding hop.
func nodeLifecycleError(status int, message string) error {
	message = strings.TrimSpace(message)
	// The v1 routes answer {"error": "..."}; match on the text inside.
	var body struct {
		Error string `json:"error"`
	}
	if json.Unmarshal([]byte(message), &body) == nil && body.Error != "" {
		message = body.Error
	}
	for _, sentinel := range []error{ErrUnknownNode, ErrUnknownMember, ErrNodeStillServing, ErrMemberStillAlive, ErrLastVoter, ErrClusterVersion, ErrNotCaughtUp} {
		if strings.Contains(message, sentinel.Error()) {
			return fmt.Errorf("%w (%s)", sentinel, message)
		}
	}
	if status == http.StatusServiceUnavailable {
		return ErrNotLeader
	}
	return statusError{status: status, message: message}
}

// LocalNodeDetail reads one node from this server's gossip view and FSM
// alone. NodeDetail (node_detail_leader.go) asks the leader when this
// misses on a follower.
func (c *Cluster) LocalNodeDetail(_ context.Context, nodeID string, sandboxIDLimit int) (NodeDetail, error) {
	nodeID = strings.TrimSpace(nodeID)
	if c.fsm.isNodeDenied(nodeID) {
		return NodeDetail{}, ErrNodeDeleted
	}
	if !c.PlacementViewCaughtUp() {
		// A count from a view still catching up is short of rows the
		// cluster holds, and drain would read it as "empty".
		return NodeDetail{}, ErrNotCaughtUp
	}
	if nodeID == "" {
		return NodeDetail{}, ErrUnknownNode
	}
	var member Member
	found := false
	for _, m := range c.Members() {
		if m.NodeID == nodeID {
			member, found = m, true
			break
		}
	}
	if !found {
		if member, found = c.departedMember(nodeID); !found {
			return NodeDetail{}, ErrUnknownNode
		}
	}
	member = AnnotateRaftRoles(c, []Member{member})[0]
	d := c.fsm.nodeDetail(member, sandboxIDLimit, time.Now().Unix())
	d.ExternalCA = c.cfg.ClusterExternalCA
	return d, nil
}

// departedMember is NodeDetail's record of a node the member list does not
// hold, and false on deleteNodeLocal's ErrUnknownNode test without its
// admitted and rollout records (recordedNode says why the read leaves them
// out; the deny record is NodeDetail's own first check).
//
// Why: memberlist drops a dead node, and the next member refresh (about 5 s)
// drops it from the list, while the FSM keeps its placements until the
// dead-owner failover moves them. The operator read that 404 as "owns
// nothing" and could delete the node, or its pod, on it (#1880). Such a node
// now answers not alive, with the FSM's counts; a 404 means no trace at all.
//
//   - memberlist still has it (the list has not caught up yet): its entry;
//   - a Raft server: a bare record, its Voter from AnnotateRaftRoles;
//   - the FSM lists placements it owns, or a drain mark (a cordon): a bare
//     record. A cordon alone does not show the node ever joined; the
//     operator reads "not alive and owns nothing" that way.
//
// A bare record is not alive and has no role: gossip carried both, and a
// Raft server may be a server or a mixed node.
//
// Only a read that misses the list pays for these: one memberlist scan, as
// deleteNodeLocal's, and one Raft configuration read.
func (c *Cluster) departedMember(nodeID string) (Member, bool) {
	if c.gossip != nil {
		if m, ok := c.gossip.memberlistMember(nodeID); ok {
			return m, true
		}
	}
	if c.raft != nil && c.raft.raft != nil {
		if _, ok := c.configuredServer(nodeID); ok {
			return Member{NodeID: nodeID}, true
		}
	}
	if c.fsm.ownedCount(nodeID) > 0 || c.fsm.isNodeDrained(nodeID) {
		return Member{NodeID: nodeID}, true
	}
	return Member{}, false
}

func (f *placementFSM) nodeDetail(member Member, sandboxIDLimit int, now int64) NodeDetail {
	sandboxIDLimit = min(sandboxIDLimit, maxNodeDetailSandboxIDs)
	f.mu.RLock()
	defer f.mu.RUnlock()
	out := NodeDetail{
		Member:  member,
		Drained: f.drainedNodes[member.NodeID],
		Zone:    member.Capacity.Labels[models.PlacementZoneLabel],
		Labels:  member.Capacity.Labels,
	}
	if ids := f.ownerIndex[member.NodeID]; ids != nil {
		out.SandboxesOwned = ids.Len()
		if sandboxIDLimit > 0 {
			ids.Ascend(func(id string) bool {
				out.SandboxIDs = append(out.SandboxIDs, id)
				return len(out.SandboxIDs) < sandboxIDLimit
			})
		}
	}
	out.CreatesInFlight = f.livePendingReservationCountLocked(member.NodeID, now)
	out.SandboxesRunning, out.RunningKnown = out.SandboxesOwned, false
	if !member.CapacityStale && hasCapacitySnapshot(member.Capacity) {
		out.SandboxesRunning = max(member.Capacity.SandboxesActive-member.Capacity.ParkedSlots, 0)
		out.RunningKnown = true
	}
	return out
}

// ownedCount is the number of materialized placements nodeID owns: O(1).
func (f *placementFSM) ownedCount(nodeID string) int {
	f.mu.RLock()
	defer f.mu.RUnlock()
	if ids := f.ownerIndex[nodeID]; ids != nil {
		return ids.Len()
	}
	return 0
}

// ownerNodeIDs is every node that owns at least one placement: one entry
// per worker, so the dead-owner tick reads it every pass.
func (f *placementFSM) ownerNodeIDs() []string {
	f.mu.RLock()
	defer f.mu.RUnlock()
	out := make([]string, 0, len(f.ownerIndex))
	for id, ids := range f.ownerIndex {
		if ids != nil && ids.Len() > 0 {
			out = append(out, id)
		}
	}
	return out
}

// deniedNodeSet is the published deny set for one placement sweep. It is
// shared, copy-on-write: callers read it and never write to it.
func (f *placementFSM) deniedNodeSet() map[string]bool {
	if set := f.deniedSet.Load(); set != nil {
		return *set
	}
	return nil
}

// DeleteNode sends the delete to the server tier; any server takes it and
// forwards it to the leader.
//
// No call reaches it today: on a worker or gateway the route forwards the
// caller's request to a server first (pkg/api/v1 viaServers), marker and
// all. If one did, it would go out as the node itself, which the route
// names as a self-call (routetable selfCall, #2015) for a server's sake,
// and the route's grant still refuses a worker's or gateway's certificate.
// It stays as it is rather than being removed so the NodeDeleter seam
// keeps one shape on every role.
func (a *Agent) DeleteNode(ctx context.Context, nodeID string, force bool) (NodeDeleteResult, error) {
	nodeID = strings.TrimSpace(nodeID)
	if nodeID == "" {
		return NodeDeleteResult{}, fmt.Errorf("cluster: DeleteNode requires a node id")
	}
	path := nodeDeletePath(nodeID, force)
	var out NodeDeleteResult
	if err := a.doControlPlaneJSON(ctx, http.MethodDelete, path, path, nil, &out); err != nil {
		return NodeDeleteResult{}, agentNodeError(err)
	}
	return out, nil
}

// NodeDetail asks the server tier, which holds the FSM counts.
func (a *Agent) NodeDetail(ctx context.Context, nodeID string, sandboxIDLimit int) (NodeDetail, error) {
	nodeID = strings.TrimSpace(nodeID)
	path := PublicNodesPath + url.PathEscape(nodeID)
	if sandboxIDLimit > 0 {
		path += "?sandboxes=" + strconv.Itoa(sandboxIDLimit)
	}
	reqCtx, cancel := context.WithTimeout(ctx, controlPlaneRequestTimeout)
	defer cancel()
	var out NodeDetail
	if err := a.doControlPlaneJSON(reqCtx, http.MethodGet, path, path, nil, &out); err != nil {
		return NodeDetail{}, agentNodeError(err)
	}
	return out, nil
}

// agentNodeError restores the sentinel a server's refusal carried; the
// agent's transport already restores ErrUnknownMember, ErrMemberStillAlive
// and ErrLastVoter.
func agentNodeError(err error) error {
	var se statusError
	if errors.As(err, &se) {
		return nodeLifecycleError(se.status, se.message)
	}
	return err
}

// refuseDeniedPeer is the internal listener's deny check on a server.
func (c *Cluster) refuseDeniedPeer(nodeID string) bool {
	if !c.fsm.isNodeDenied(nodeID) {
		return false
	}
	c.denyHits.hit(denyHitPeer, nodeID)
	return true
}

// DeniedNodesSource serves the deny set to workers; only a server holds it.
type DeniedNodesSource interface {
	DeniedNodes(since uint64) (DeniedNodesResponse, bool)
}
