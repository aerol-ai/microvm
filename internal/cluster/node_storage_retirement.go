package cluster

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net/http"
	"strings"
	"time"

	"github.com/hashicorp/raft"
)

// NodeStorageRetirement is an operator's attestation that a node's storage was
// destroyed, replicated through the placement FSM.
//
// It has to be cluster state, not a row on the node that served the API call:
// the deletion obligations an attestation discharges live in the delete
// outbox of whichever node owns the secret, and an operator's request reaches
// an arbitrary ingress or server. A node-local table meant the owners never
// learned, and list/revoke through a different entry node saw a different set.
//
// The payload is tiny administrative metadata — one row per decommissioned
// node — so replicating it costs nothing like the placement state does.
type NodeStorageRetirement struct {
	NodeID string `json:"node_id"`
	Actor  string `json:"actor,omitempty"`
	Reason string `json:"reason,omitempty"`
	// AttestedUnixNano is the fence discharge compares copy provenance
	// against, in NANOSECONDS. Second granularity would round the attestation
	// backwards, so a copy distributed a few hundred milliseconds before it
	// would read as newer than the attestation and stay pinned forever.
	AttestedUnixNano int64 `json:"attested_unix_nano"`
	// CoverIndex says which owner reports the attestation covers in the
	// "owed, no job" list: those received at a lower log index
	// (attestationCoversLocked). The apply sets it from
	// storageCoverIndexFSMOpsVersion on (attestationCoverIndexLocked); 0
	// keeps the stamp rule. It is never the proposer's: the apply drops
	// what the entry carries. It changes no discharge: owners compare
	// copies with AttestedUnixNano.
	CoverIndex uint64 `json:"cover_index,omitempty"`
}

// AttestedAt is the fence discharge decisions compare obligation provenance
// against.
func (r NodeStorageRetirement) AttestedAt() time.Time {
	if r.AttestedUnixNano <= 0 {
		return time.Time{}
	}
	return time.Unix(0, r.AttestedUnixNano).UTC()
}

// NodeStorageRetirementsResponse is the agent-facing read.
type NodeStorageRetirementsResponse struct {
	Retirements []NodeStorageRetirement `json:"retirements"`
	// Authoritative distinguishes "no attestations" from "could not ask".
	// A discharge is irreversible evidence-wise, so a non-authoritative
	// answer must never be read as an empty set.
	Authoritative bool `json:"authoritative,omitempty"`
}

// RetireNodeStorage records the attestation in the replicated control plane.
func (c *Cluster) RetireNodeStorage(ctx context.Context, nodeID, actor, reason string, attestedAt time.Time) error {
	nodeID = strings.TrimSpace(nodeID)
	if c == nil {
		return fmt.Errorf("cluster: RetireNodeStorage requires a cluster")
	}
	if nodeID == "" {
		return fmt.Errorf("cluster: RetireNodeStorage requires non-empty nodeID")
	}
	// The clamp reads this node's view of the ID's delete. Right after a
	// restart the view can be behind a fresh join that is already in the
	// log, and an unclamped fence would discharge the new machine's
	// deletes. The caller retries once the view has caught up.
	if !c.PlacementViewCaughtUp() {
		return ErrNotCaughtUp
	}
	return c.applyCommand(ctx, c.retirementCommand(nodeID, actor, reason, attestedAt))
}

// retirementCommand is the attestation entry this node proposes. For an
// ID a new machine joined with after its delete, the fence is the
// delete's stamp, so the attestation never drops the new machine's
// deletes (clampRetirementToReusedID). The leader clamps again from its
// own FSM (stampProposal); this one also holds when that leader runs a
// build that does not.
func (c *Cluster) retirementCommand(nodeID, actor, reason string, attestedAt time.Time) command {
	if attestedAt.IsZero() {
		attestedAt = time.Now()
	}
	cmd := command{
		Op:     opRetireNodeStorage,
		NodeID: nodeID,
		StorageRetirement: &NodeStorageRetirement{
			NodeID:           nodeID,
			Actor:            strings.TrimSpace(actor),
			Reason:           strings.TrimSpace(reason),
			AttestedUnixNano: attestedAt.UTC().UnixNano(),
		},
	}
	cmd, _ = c.fsm.clampRetirementToReusedID(cmd)
	return cmd
}

// awaitRetirementView runs on the leader before it clamps an attestation
// (stampProposal), on its own call and on a forwarded one. The catch-up
// flag latches once per process, so a leader that did not restart passes
// it while its FSM may still be behind entries the old leader committed,
// a fresh join among them (#2706 review P3-1). One authoritative round
// applies every entry committed before the attestation came, so the
// clamp reads the join. Only an attestation waits: it is rare and
// operator-driven, and no other op reads the clamp.
//
// A round that fails leaves the view unknown, so the leader takes no
// attestation: ErrNotLeader stays itself (the sender tries the new
// leader), and any other failure is ErrNotCaughtUp (a 503 with
// Retry-After), never an unclamped fence.
func (c *Cluster) awaitRetirementView(ctx context.Context, cmd command) error {
	if cmd.Op != opRetireNodeStorage {
		return nil
	}
	if err := c.awaitAuthoritativeFSM(ctx); err != nil {
		if errors.Is(err, ErrNotLeader) {
			return err
		}
		return fmt.Errorf("%w: the leader's fsm round before the attestation: %v", ErrNotCaughtUp, err)
	}
	return nil
}

// RevokeNodeStorageRetirement withdraws the attestation cluster-wide.
func (c *Cluster) RevokeNodeStorageRetirement(ctx context.Context, nodeID string) error {
	nodeID = strings.TrimSpace(nodeID)
	if c == nil {
		return fmt.Errorf("cluster: RevokeNodeStorageRetirement requires a cluster")
	}
	if nodeID == "" {
		return fmt.Errorf("cluster: RevokeNodeStorageRetirement requires non-empty nodeID")
	}
	return c.applyCommand(ctx, command{Op: opRevokeNodeStorage, NodeID: nodeID})
}

// AuthoritativeNodeStorageRetirements answers from the leader, forwarding
// when this node is a follower.
//
// Discharging a deletion obligation without an ACK is irreversible, so it may
// not be authorized by a lagging replica or a cached set: an operator who
// revokes an attestation on one node must not have another node still
// discharging against it. A follower's own FSM says Authoritative=true about
// its own state and still cannot order itself against the revoke.
//
// Server and mixed nodes need this as much as workers do — they hold delete
// outboxes of their own, and without it every one of them fails closed
// forever on an attestation the operator did make.
func (c *Cluster) AuthoritativeNodeStorageRetirements(ctx context.Context) ([]NodeStorageRetirement, error) {
	if c == nil || c.fsm == nil || c.raft == nil || c.raft.raft == nil {
		return nil, fmt.Errorf("cluster: authoritative node storage retirement read unavailable")
	}
	if c.raft.raft.State() == raft.Leader {
		// Leadership is not enough. Election and log replication do not imply
		// this node's FSM has APPLIED everything that was committed before it
		// won: a follower can acknowledge replication of an operator's revoke,
		// become leader, and still be serving the old attestation. Authorizing
		// an irreversible discharge from that state is exactly the case this
		// read exists to prevent, so it takes a quorum-backed barrier first.
		if err := c.awaitAuthoritativeFSM(ctx); err != nil {
			return nil, err
		}
		return c.fsm.nodeStorageRetirementsSnapshot(), nil
	}
	reqCtx, cancel := context.WithTimeout(ctx, controlPlaneRequestTimeout)
	defer cancel()
	leader := c.Leader()
	if leader == "" {
		return nil, ErrNotLeader
	}
	if c.currentInternalClient() == nil || c.gossip == nil {
		return nil, ErrPeerInternalURLRequired
	}
	peerInternal := c.gossip.peerInternalURL(leader)
	if peerInternal == "" {
		return nil, ErrPeerInternalURLRequired
	}
	req, err := http.NewRequestWithContext(reqCtx, http.MethodGet,
		strings.TrimRight(peerInternal, "/")+PublicInternalNodeStorageRetirementsPath+"?authoritative=true", nil)
	if err != nil {
		return nil, fmt.Errorf("cluster: build authoritative retirement read: %w", err)
	}
	SetPeerNodeIDHeader(req, c.nodeID)
	if c.patToken != "" {
		setPeerPAT(req, c.patToken)
	}
	resp, err := DoPeer(c.ClientForPeer(leader), req)
	if err != nil {
		return nil, fmt.Errorf("cluster: authoritative retirement read: %w", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		msg, _ := io.ReadAll(io.LimitReader(resp.Body, 1024))
		if resp.StatusCode == http.StatusServiceUnavailable {
			return nil, ErrNotLeader
		}
		return nil, fmt.Errorf("cluster: authoritative retirement read: status %d: %s", resp.StatusCode, strings.TrimSpace(string(msg)))
	}
	var out NodeStorageRetirementsResponse
	if err := decodeControlPlaneJSON(resp.Body, &out); err != nil {
		return nil, fmt.Errorf("cluster: decode authoritative retirement read: %w", err)
	}
	if !out.Authoritative {
		return nil, fmt.Errorf("cluster: authoritative retirement read was not authoritative")
	}
	return out.Retirements, nil
}

// awaitAuthoritativeFSM makes a local FSM read linearizable: VerifyLeader is
// the quorum round that proves this node is STILL the leader (a deposed one's
// FSM is not the authority), and Barrier waits for every entry committed
// before now to be applied, because raft applies asynchronously.
//
// Anything that authorizes an irreversible act reads through here; a second
// leadership check alone would not close the apply lag.
//
// Callers share barriers. A caller joins the next barrier that has not
// started yet, so the barrier that answers it always started after it
// arrived, and proves what a barrier of its own would. Before, every caller
// ran its own barrier, one at a time, so N callers waited for N barriers in
// a row: a mass delete of the sandboxes left on a deleted node ran past its
// 5 s budget and answered 503 (route-wall review round 5 R5-2). Now every
// caller that arrives while one barrier runs waits for the next one only.
func (c *Cluster) awaitAuthoritativeFSM(ctx context.Context) error {
	if c == nil || (c.barrierHook == nil && (c.raft == nil || c.raft.raft == nil)) {
		return fmt.Errorf("cluster: authoritative read unavailable")
	}
	// The caller's deadline bounds its wait, and a caller that brought none
	// still gets one. Neither raft future is cancellable: Barrier's timeout
	// bounds enqueueing the entry, not waiting for the FSM to apply it, so a
	// stuck FSM would otherwise hold this caller — a maintenance loop, or a
	// peer handler whose client is already gone — indefinitely, and then
	// answer with a nil error long after its deadline.
	if _, ok := ctx.Deadline(); !ok {
		var cancel context.CancelFunc
		ctx, cancel = context.WithTimeout(ctx, c.barrierTimeout())
		defer cancel()
	}
	round := c.joinBarrierRound()
	select {
	case <-round.done:
		return round.err
	case <-ctx.Done():
		// Fail CLOSED: the barrier never completed, so nothing here is
		// authoritative and the caller must not treat the local FSM as such.
		return fmt.Errorf("cluster: authoritative read did not complete its fsm barrier: %w", ctx.Err())
	}
}

// barrierRound is one shared fsm barrier: done closes when it has returned,
// and err is then its answer for every caller that joined it.
type barrierRound struct {
	done   chan struct{}
	err    error
	joined int // callers that joined it, for tests
}

// joinBarrierRound returns the next barrier round, which has not started,
// and starts the runner when none is running.
func (c *Cluster) joinBarrierRound() *barrierRound {
	c.barrierMu.Lock()
	defer c.barrierMu.Unlock()
	if c.barrierNext == nil {
		c.barrierNext = &barrierRound{done: make(chan struct{})}
	}
	r := c.barrierNext
	r.joined++
	if !c.barrierRunning {
		c.barrierRunning = true
		go c.runBarrierRounds()
	}
	return r
}

// runBarrierRounds runs the next round until no caller is waiting for one.
// It takes a round out of barrierNext before its barrier starts, under the
// lock that callers join under, so no caller joins a round that has
// started: one that arrives during it waits for the round after.
func (c *Cluster) runBarrierRounds() {
	for {
		c.barrierMu.Lock()
		r := c.barrierNext
		c.barrierNext = nil
		if r == nil {
			c.barrierRunning = false
			c.barrierMu.Unlock()
			return
		}
		c.barrierMu.Unlock()
		r.err = c.runBarrier(c.barrierTimeout())
		close(r.done)
	}
}

func (c *Cluster) runBarrier(timeout time.Duration) error {
	if c.barrierHook != nil {
		return c.barrierHook(timeout)
	}
	return c.verifyLeaderAndBarrier(timeout)
}

// barrierTimeout bounds enqueueing one barrier, and a caller that brought no
// deadline.
func (c *Cluster) barrierTimeout() time.Duration {
	if c.commitTimeout > 0 {
		return c.commitTimeout
	}
	return controlPlaneRequestTimeout
}

// verifyLeaderAndBarrier is the uninterruptible half: a quorum round proving
// this node is still the leader, then a barrier proving its FSM has applied
// everything committed before now.
func (c *Cluster) verifyLeaderAndBarrier(timeout time.Duration) error {
	if err := c.raft.raft.VerifyLeader().Error(); err != nil {
		if errors.Is(err, raft.ErrNotLeader) || errors.Is(err, raft.ErrLeadershipLost) {
			return ErrNotLeader
		}
		return fmt.Errorf("cluster: verify leader for authoritative read: %w", err)
	}
	if err := c.raft.raft.Barrier(timeout).Error(); err != nil {
		if errors.Is(err, raft.ErrNotLeader) || errors.Is(err, raft.ErrLeadershipLost) {
			return ErrNotLeader
		}
		return fmt.Errorf("cluster: fsm barrier for authoritative read: %w", err)
	}
	return nil
}

// NodeStorageRetirementsForPeerAuthoritative is the peer-facing form of the
// same authoritative read: the barrier belongs to the read, not to the caller,
// so a worker asking the leader gets the same guarantee a server does.
func (c *Cluster) NodeStorageRetirementsForPeerAuthoritative(ctx context.Context) (NodeStorageRetirementsResponse, error) {
	recs, err := c.AuthoritativeNodeStorageRetirements(ctx)
	if err != nil {
		return NodeStorageRetirementsResponse{}, err
	}
	return NodeStorageRetirementsResponse{Retirements: recs, Authoritative: true}, nil
}

// NodeStorageRetirements reads the replicated attestation set from the local
// FSM. Server-role nodes hold the FSM, so this is a local read.
func (c *Cluster) NodeStorageRetirements(context.Context) ([]NodeStorageRetirement, error) {
	if c == nil || c.fsm == nil {
		return nil, fmt.Errorf("cluster: node holds no placement state")
	}
	return c.fsm.nodeStorageRetirementsSnapshot(), nil
}

// NodeStorageRetirementsForPeer answers the agent-facing read.
func (c *Cluster) NodeStorageRetirementsForPeer() NodeStorageRetirementsResponse {
	if c == nil || c.fsm == nil {
		return NodeStorageRetirementsResponse{}
	}
	return NodeStorageRetirementsResponse{
		Retirements:   c.fsm.nodeStorageRetirementsSnapshot(),
		Authoritative: true,
	}
}

// ErrOperatorCallOnServer refuses, on a worker or gateway, an operator's
// write that only a server takes from it: the API sends such a call on to
// a server with the operator's own credential (pkg/api/v1 server_tier.go),
// so reaching this is a bug, and the node's own certificate gets only what
// its role needs, which is not this.
var ErrOperatorCallOnServer = errors.New("cluster: this is an operator's call: a worker or gateway sends it on to a server with the caller's own credential")

// RetireNodeStorage is an operator attestation. A worker or gateway never
// proposes it as itself (peer_proposals.go); its API sends the operator's
// call on to a server.
func (a *Agent) RetireNodeStorage(context.Context, string, string, string, time.Time) error {
	return ErrOperatorCallOnServer
}

// RevokeNodeStorageRetirement is the same: a server's call.
func (a *Agent) RevokeNodeStorageRetirement(context.Context, string) error {
	return ErrOperatorCallOnServer
}

// NodeStorageRetirements reads the replicated set from the server tier. An
// unavailable control plane is an ERROR, never an empty set: discharging an
// obligation is irreversible, and so is failing to discharge one that the
// operator attested.
//
// This is the DISCOVERY read, answerable by any server. A caller about to act
// irreversibly uses AuthoritativeNodeStorageRetirements.
func (a *Agent) NodeStorageRetirements(ctx context.Context) ([]NodeStorageRetirement, error) {
	return a.nodeStorageRetirements(ctx, false)
}

// AuthoritativeNodeStorageRetirements asks the control plane for the LEADER's
// answer. A worker discharging an obligation without an ACK is doing
// something irreversible, so it must not be authorized by a server whose FSM
// has not yet applied the operator's revoke.
func (a *Agent) AuthoritativeNodeStorageRetirements(ctx context.Context) ([]NodeStorageRetirement, error) {
	return a.nodeStorageRetirements(ctx, true)
}

func (a *Agent) nodeStorageRetirements(ctx context.Context, authoritative bool) ([]NodeStorageRetirement, error) {
	if a == nil {
		return nil, fmt.Errorf("cluster: agent is not configured")
	}
	reqCtx, cancel := context.WithTimeout(ctx, controlPlaneRequestTimeout)
	defer cancel()
	path := PublicInternalNodeStorageRetirementsPath
	if authoritative {
		path += "?authoritative=true"
	}
	var resp NodeStorageRetirementsResponse
	// Both paths carry the query: the internal one is what is actually
	// dialled, and dropping "authoritative=true" there would silently turn a
	// leader read into a follower read.
	if err := a.doControlPlaneJSON(reqCtx, http.MethodGet, path, path, nil, &resp); err != nil {
		return nil, fmt.Errorf("cluster: read node storage retirements: %w", err)
	}
	if !resp.Authoritative {
		return nil, fmt.Errorf("cluster: node storage retirement read was not authoritative")
	}
	return resp.Retirements, nil
}
