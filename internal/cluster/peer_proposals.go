package cluster

import (
	"context"
	"crypto/x509"
	"errors"
	"fmt"
	"net"
	"strings"
	"time"

	"github.com/aerol-ai/microvm/internal/cloudidentity"
	"github.com/aerol-ai/microvm/pkg/models"
)

// What a worker or gateway may propose through the raw apply routes
// (POST /internal/apply on the internal listener, and the v1
// /v1/cluster/internal/apply). Node certificates get only what their role
// needs (peer_role.go): a server proposes any op, and every other node only
// the ops the Agent code sends (applyCommand), each about the sender
// itself:
//
//	op                                     a worker or gateway may send it when
//	place, claim orphan                    it names the sender as the owner (a
//	                                       claim also only of the sender's
//	                                       orphan; a place on a row that exists
//	                                       only from its owner, for a
//	                                       reservation its target); never a
//	                                       gateway, which owns no sandbox
//	spec, ports, custom domains            the sender owns the sandbox now
//	secret recipients, delete, begin       the write is fenced on the sender as
//	delete, move abort                     the owner (the FSM checks the fence)
//	delete                                 also, from a gateway only, on a
//	                                       leader that serves remote nodes,
//	                                       one fenced exactly on a placement
//	                                       this leader holds, after a
//	                                       barrier, left on a node its deny
//	                                       set holds (a remote gateway's
//	                                       DELETE of a sandbox on a deleted
//	                                       node: abandonedDeleteBound). A
//	                                       delete's volume reclaim names the
//	                                       sender or no node
//	reassign                               to the sender, of a WASM sandbox
//	                                       (the WASM migration's import)
//	drain mark, snapshot home, catalogue   the node it names is the sender
//	slice, obligation report, reclaim
//	claim
//	snapshot forget, reclaim ack           the entry is the sender's, or gone
//	reclaim claim                          also one the sender may adopt now:
//	                                       the rule the reclaim listing
//	                                       applies (mayAdoptVolumeReclaim)
//	custom domain add                      also a name the sandbox already
//	                                       holds (a replay, a rebuild, the
//	                                       owner's half of an attach): a new
//	                                       name is bound by a server, which
//	                                       checks the caller's DNS proof
//	                                       (the attach and create routes go
//	                                       there first)
//	reserve                                any: a reservation never enters
//	                                       the owner index (fsm.go); a retry
//	                                       of a live one only from the node
//	                                       that reserved it or its target, and
//	                                       never naming another account
//	cancel reserve                         the reservation is the sender's:
//	                                       it reserved it or is its target
//	volume rows and attachments            any (tenant rows, not a node's)
//
// The leader also writes what an op says about the nodes it names, rather
// than taking the sender's word (stampProposal): the API URL and data-plane
// host of the owner a worker's place, claim, reassign or reserve names come
// from that node's member record, and every reservation records the node
// that sent it.
//
// Everything with a route of its own (API tokens, identity, egress
// profiles, team quotas, warm pools, run states, join state, node denies,
// rollouts) and every operator attestation (storage retirement, another
// node's drain mark) is refused here: those come from a server, or through
// the route that checks its caller.
//
// The check runs on the leader before the proposal, never in the FSM's
// apply: what a peer may propose is a property of the request, and replay
// after a restart or a leader change applies every stored entry as it was.
// Ops fenced on an expected owner are checked against that fence, which the
// FSM enforces when it applies; the rest are checked against the leader's
// FSM at proposal time, so a sender acts only on what it held then.

// ErrPeerProposalRefused is a raw apply from a peer whose role may not
// propose that op (403 on both apply listeners).
var ErrPeerProposalRefused = errors.New("cluster: this node's role may not propose this change")

// ErrAbandonedDeleteNotTaken is a remote gateway's delete of a sandbox
// left on a deleted node that the leader did not take for a reason of
// state, not of role (abandonedDeleteBound): its barrier failed, or the
// placement is gone, has another lifetime or owner, is a reservation, or
// its node is not deleted after all. Each is normal around a leader
// change, a retried DELETE or a node that joined again, so the leader logs
// it at INFO with its reason, and the gateway reads the placement back
// (deleteAbandonedPlacement). It is a 403 on the wire, as the role refusal
// it used to be logged as at WARN, which sent operators looking for a rogue
// gateway (route-wall review round 5 R5-1).
var ErrAbandonedDeleteNotTaken = errors.New("cluster: the leader did not take this delete of a sandbox left on a deleted node")

// agentProposableOps are the ops Agent code proposes through the server
// tier, each with the rule that binds it to its sender (peerMayPropose). A
// new Agent op must be added here, or a worker's or gateway's proposal of
// it is refused (TestAgentProposalsAreProposable pins it).
var agentProposableOps = map[opCode]bool{
	opPlace:                    true,
	opDelete:                   true,
	opReassign:                 true,
	opUpsertSpec:               true,
	opAddExposedPort:           true,
	opRemoveExposedPort:        true,
	opReserve:                  true,
	opCancelReserve:            true,
	opSetNodeDrainState:        true,
	opClaimOrphan:              true,
	opAddCustomDomain:          true,
	opRemoveCustomDomain:       true,
	opUpsertVolume:             true,
	opDeleteVolume:             true,
	opPutVolumeAttach:          true,
	opDeleteVolumeAttach:       true,
	opUpdateSecretRecipients:   true,
	opBeginDelete:              true,
	opPublishArtifactCatalog:   true,
	opRegisterSnapshotNode:     true,
	opForgetSnapshotNode:       true,
	opReportStorageObligations: true,
	opClaimVolumeReclaim:       true,
	opAckVolumeReclaim:         true,
	opMoveHandoff:              true,
	// The owner's confirm of its restored rows (restore_holds.go).
	opConfirmRestoredPlacements: true,
	// A node's held list after a restore (restore_hold_reports.go).
	opReportRestoreHolds: true,
	// A node's word that it holds no copy of deleted lifetimes
	// (delete_proof_await.go).
	opConfirmDestroyed: true,
}

type applyPeerCtxKey struct{}

type applyPeer struct {
	nodeID string
	leaf   *x509.Certificate
}

// ContextWithApplyPeer records which peer sent a raw apply, and its
// verified certificate, for ApplyEncoded's role check. Both apply
// listeners set it after their own peer checks passed.
func ContextWithApplyPeer(ctx context.Context, nodeID string, leaf *x509.Certificate) context.Context {
	return context.WithValue(ctx, applyPeerCtxKey{}, applyPeer{nodeID: strings.TrimSpace(nodeID), leaf: leaf})
}

func applyPeerFromContext(ctx context.Context) (applyPeer, bool) {
	p, ok := ctx.Value(applyPeerCtxKey{}).(applyPeer)
	return p, ok && p.nodeID != ""
}

// checkPeerProposal refuses a raw apply the sending peer's role may not
// propose, and returns the sender and its role. A context with no recorded
// peer is refused like an unknown role: both listeners record one, so a
// missing peer is a bug, and it must not pass as a server.
func (c *Cluster) checkPeerProposal(ctx context.Context, cmd command) (sender, role string, err error) {
	peer, _ := applyPeerFromContext(ctx)
	if peer.nodeID != "" {
		role = PeerRole(c, peer.nodeID, peer.leaf)
	}
	var notTaken abandonedVerdict
	if peerMayPropose(role, peer.nodeID, cmd, leaderProposalState{placementFSM: c.fsm, c: c, now: time.Now(), ctx: ctx, notTaken: &notTaken}) {
		return peer.nodeID, role, nil
	}
	if notTaken.reason != "" {
		// Not a role refusal: the gateway may send this delete, and the
		// state said no (round 5 R5-1). INFO, with the reason.
		detail := abandonedNotTakenText[notTaken.reason]
		if notTaken.err != nil {
			detail += ": " + notTaken.err.Error()
		}
		if c.logger != nil {
			c.logger.Info("cluster: did not take a gateway's delete of a sandbox left on a deleted node",
				"peer", peer.nodeID, "sandbox_id", cmd.SandboxID, "reason", notTaken.reason, "detail", detail)
		}
		return "", "", fmt.Errorf("%w: gateway %q, sandbox %q: %s (%s)", ErrAbandonedDeleteNotTaken, peer.nodeID, cmd.SandboxID, detail, notTaken.reason)
	}
	if role == "" {
		role = "unknown"
	}
	if c.logger != nil {
		c.logger.Warn("cluster: refused a raw apply a peer's role may not propose",
			"peer", peer.nodeID, "role", role, "op", int(cmd.Op), "sandbox_id", cmd.SandboxID)
	}
	return "", "", fmt.Errorf("%w: node %q (role %s) sent op %d; a worker or gateway proposes changes only to what it owns or names itself, and an operator's change goes to a server",
		ErrPeerProposalRefused, peer.nodeID, role, cmd.Op)
}

// stampProposal writes what cmd says about the nodes it names from what
// this leader knows, never from the sender: a reservation records sender
// as the node that sent it, and a worker's or gateway's place, claim,
// reassign or reserve gets the named owner's API URL and data-plane host
// from that node's member record, which is where every other node then
// sends that sandbox's calls and traffic. A server's proposal keeps its
// addresses: servers are trusted with every op. Every reassign and orphan
// gets the restored-row freeze check once every server applies it
// (markRestoredFrozenCheck). The payload is re-encoded only when something
// changed.
func (c *Cluster) stampProposal(payload []byte, cmd command, sender string, server bool) ([]byte, command, error) {
	cmd, changed := c.markRestoredFrozenCheck(cmd)
	if cmd.Op == opReserve || cmd.Op == opReserveBatch {
		if cmd.ReservedBy != sender {
			cmd.ReservedBy, changed = sender, true
		}
	}
	if !server && cmd.Op == opUpsertVolume && cmd.Volume != nil {
		// Once servers sign, a worker's upsert passes only for a row that
		// exists (volume_proposals.go). The command carries that row, not
		// the sender's: should the row go between this check and the
		// apply, the get-or-create makes it again as a server made it,
		// never from a source the sender chose.
		if (leaderProposalState{placementFSM: c.fsm, c: c}).serversSign() {
			if row, ok := c.fsm.volumeByNameForProposal(cmd.Volume.Tenant, cmd.Volume.Name); ok && *cmd.Volume != row {
				row := row
				cmd.Volume, changed = &row, true
			}
		}
	}
	if !server {
		switch cmd.Op {
		case opPlace, opClaimOrphan, opReassign, opReserve:
			owner := strings.TrimSpace(cmd.OwnerNodeID)
			if owner == "" {
				break
			}
			m, ok := c.memberRecord(owner)
			if !ok {
				return nil, cmd, fmt.Errorf("%w: node %q names owner %q, which is not a member this leader knows", ErrPeerProposalRefused, sender, owner)
			}
			apiURL, dataPlaneHost := m.APIURL, m.DataPlaneHost
			// A member whose gossip meta was cut to a smaller tier
			// (gossip.go) carries no data-plane host, or no API URL. For
			// the sender's own sandboxes its word is what its record would
			// have said (a node gossips its own addresses); for another
			// node's, nothing is taken from the sender.
			if owner == sender {
				if strings.TrimSpace(apiURL) == "" {
					apiURL = cmd.OwnerAPIURL
				}
				if strings.TrimSpace(dataPlaneHost) == "" {
					dataPlaneHost = cmd.OwnerDataPlaneHost
				}
			} else if strings.TrimSpace(apiURL) == "" {
				return nil, cmd, fmt.Errorf("%w: node %q names owner %q, whose member record has no API URL", ErrPeerProposalRefused, sender, owner)
			}
			if cmd.OwnerAPIURL != apiURL || cmd.OwnerDataPlaneHost != dataPlaneHost {
				cmd.OwnerAPIURL, cmd.OwnerDataPlaneHost, changed = apiURL, dataPlaneHost, true
			}
		}
	}
	// Who proposed a delete the feeds serve is the leader's word, from the
	// sender's certificate, never the sender's (action_log_proposer.go).
	if p := c.proposerFor(cmd, sender, server); p != cmd.Proposer {
		cmd.Proposer, changed = p, true
	}
	// Whether a delete's record waits for the nodes that may hold a copy is
	// the leader's word too (delete_proof_await.go): a sender could ask to
	// keep records forever, or to drop the proof a cut-off node needs. Only
	// opDelete reads it here; opAdminEndFreeze is never forwarded, and the
	// leader's unplaced route sets it there itself (endFrozenRow).
	if cmd.Op != opAdminEndFreeze {
		if v, max := c.awaitStamp(cmd.Op == opDelete); v != cmd.AwaitOwnerConfirm || max != cmd.AuditAwaitMax {
			cmd.AwaitOwnerConfirm, cmd.AuditAwaitMax, changed = v, max, true
		}
	}
	// An attestation of a reused ID covers the old machine only, by this
	// leader's FSM, which a follower's may lag behind on the fresh join.
	// A leader that restarted and has not applied the log yet may be
	// behind the join itself, so it takes no attestation until it has.
	// One that did not restart may still be behind the old leader's last
	// commits; its callers run awaitRetirementView before this.
	if cmd.Op == opRetireNodeStorage && !c.PlacementViewCaughtUp() {
		return nil, cmd, ErrNotCaughtUp
	}
	if clamped, moved := c.fsm.clampRetirementToReusedID(cmd); moved {
		cmd, changed = clamped, true
	}
	if !changed {
		return payload, cmd, nil
	}
	out, err := encodeCommand(cmd)
	if err != nil {
		return nil, cmd, fmt.Errorf("cluster: encode command: %w", err)
	}
	return out, cmd, nil
}

// memberRecord is nodeID's member record as this leader's gossip view has
// it: this node's own, or the gossiped one. ok is false for a node with no
// record.
func (c *Cluster) memberRecord(nodeID string) (Member, bool) {
	if c.gossip == nil {
		return Member{}, false
	}
	if nodeID == c.nodeID {
		return c.gossip.selfMember(), true
	}
	return c.gossip.lookupMember(nodeID)
}

// identityKeptBy reports whether a worker's or gateway's cmd leaves a
// placement's cloud identity and owner as a server set them: a reservation
// carries no identity; a place or spec write carries none or the one the
// placement has; a place names no other owner. Dropping an identity is
// allowed: it only stops the tokens.
func identityKeptBy(cmd command, st proposalState) bool {
	wants := cmd.Spec != nil && cmd.Spec.Identity != nil
	switch cmd.Op {
	case opReserve:
		return !wants
	case opPlace, opUpsertSpec:
		if cmd.Op == opPlace && strings.TrimSpace(cmd.OwnerRef) != "" {
			if cur, ok := st.placementForProposal(cmd.SandboxID, false); ok && strings.TrimSpace(cur.OwnerRef) != strings.TrimSpace(cmd.OwnerRef) {
				return false
			}
		}
		if !wants {
			return true
		}
		cur, ok := st.placementForProposal(cmd.SandboxID, true)
		return ok && cur.Spec != nil && cur.Spec.Identity != nil &&
			cloudidentity.Request(*cur.Spec.Identity).Normalize() == cloudidentity.Request(*cmd.Spec.Identity).Normalize()
	}
	return true
}

// proposalState is what the rule reads from the leader: its FSM, its
// membership view and its configuration (leaderProposalState).
type proposalState interface {
	placementForProposal(sandboxID string, withSpec bool) (Placement, bool)
	snapshotHomeForProposal(name string) (string, bool)
	volumeReclaimForProposal(r VolumeReclaim) (VolumeReclaim, bool)
	// reclaimAdoptable reports whether sender may take cur over from the
	// node that holds it now, by the rule the listing applies
	// (volumeReclaimsFor).
	reclaimAdoptable(cur VolumeReclaim, sender string) bool
	// serversSign reports whether the server signing record exists.
	serversSign() bool
	// proposalNowUnix is the leader's clock, for whether a reservation is
	// still live.
	proposalNowUnix() int64
	// volumeForProposal and volumeByNameForProposal read one volume row
	// (volume_proposals.go).
	volumeForProposal(tenant, id string) (models.Volume, bool)
	volumeByNameForProposal(tenant, name string) (models.Volume, bool)
	// servesRemoteNodes reports whether this leader takes remote nodes'
	// calls (a link listener), and nodeDeletedForProposal whether its deny
	// set holds nodeID (abandonedDeleteBound).
	servesRemoteNodes() bool
	nodeDeletedForProposal(nodeID string) bool
	// authoritativeForProposal answers whether the leader is still the
	// leader and has applied every committed write (abandonedDeleteBound):
	// nil, or why not.
	authoritativeForProposal() error
	// noteAbandonedNotTaken records why abandonedDeleteBound did not take
	// a delete it was in scope for (checkPeerProposal logs it).
	noteAbandonedNotTaken(v abandonedVerdict)
}

func (s leaderProposalState) servesRemoteNodes() bool {
	return s.c != nil && strings.TrimSpace(s.c.cfg.ClusterLinkListenAddr) != ""
}

func (s leaderProposalState) nodeDeletedForProposal(nodeID string) bool {
	return s.isNodeDenied(strings.TrimSpace(nodeID))
}

func (s leaderProposalState) authoritativeForProposal() error {
	if s.c == nil {
		return errors.New("cluster: no leader to run a barrier")
	}
	ctx := s.ctx
	if ctx == nil {
		ctx = context.Background()
	}
	return s.c.awaitAuthoritativeFSM(ctx)
}

func (s leaderProposalState) noteAbandonedNotTaken(v abandonedVerdict) {
	if s.notTaken != nil {
		*s.notTaken = v
	}
}

func (s leaderProposalState) proposalNowUnix() int64 {
	if s.now.IsZero() {
		return time.Now().Unix()
	}
	return s.now.Unix()
}

func (s leaderProposalState) serversSign() bool {
	if s.placementFSM == nil {
		return false
	}
	_, ok := s.serverSigningRecord()
	return ok
}

// leaderProposalState is the leader's proposalState: its FSM, plus its
// membership view for the reclaim rule.
type leaderProposalState struct {
	*placementFSM
	c   *Cluster
	now time.Time
	// ctx bounds a barrier the rule runs (authoritativeForProposal): the
	// proposing peer's request.
	ctx context.Context
	// notTaken, when set, gets why an abandoned delete was not taken.
	notTaken *abandonedVerdict
}

func (s leaderProposalState) reclaimAdoptable(cur VolumeReclaim, sender string) bool {
	var g *gossipNode
	if s.c != nil {
		g = s.c.gossip
	}
	if g == nil {
		return false
	}
	return volumeReclaimAdoptableBy(cur, sender, gossipReclaimNodeState(g), gossipReclaimAdopters(g), s.now)
}

// IsClusterHostname reports whether host is a name of the cluster's own, or
// not a valid custom hostname at all: the base domain or a name under it,
// the API host, or a member's public host or a name under it. Custom
// hostnames route ahead of the API host and the per-sandbox routes on every
// gateway (the tls-mux inserts them first), so a server binds none of these
// for a caller (service BindCustomDomain).
func (c *Cluster) IsClusterHostname(host string) bool {
	if c == nil {
		return true
	}
	if models.ReservedCustomDomain(host, c.cfg.Domain, c.cfg.PublicHost, c.cfg.IngressAdvertiseHost) {
		return true
	}
	// A server may run with no domain of its own (on Kubernetes only the
	// gateways serve the edge), so the names the members serve count too:
	// each member's public host, and every name under it.
	if c.gossip == nil {
		return false
	}
	seen := map[string]bool{}
	for _, m := range c.gossip.members() {
		pub := strings.TrimSpace(m.PublicHost)
		if pub == "" || seen[pub] {
			continue
		}
		seen[pub] = true
		if h, _, err := net.SplitHostPort(pub); err == nil {
			pub = h
		}
		if models.ReservedCustomDomain(host, pub, pub) {
			return true
		}
	}
	return false
}

// peerMayPropose is the rule (see the table above). A server proposes
// anything; any other role, or an unknown one, only the Agent ops, each
// bound to the sender.
func peerMayPropose(role, sender string, cmd command, st proposalState) bool {
	if role == JoinRoleServer {
		return true
	}
	sender = strings.TrimSpace(sender)
	if sender == "" || !agentProposableOps[cmd.Op] {
		return false
	}
	// A placement's confidential record is a server's alone, at create
	// (fsm_confidential.go): no other node sets or changes it, in any op,
	// whether or not servers sign yet, so a record made before signing
	// began is a server's too.
	if hasConfidentialRecord(cmd) {
		return false
	}
	is := func(id string) bool { return strings.TrimSpace(id) == sender }
	fencedOnSender := cmd.ExpectedOwnerNodeIDSet && is(cmd.ExpectedOwnerNodeID)
	switch cmd.Op {
	case opPlace, opClaimOrphan, opReassign:
		// A gateway never owns a sandbox (CanOwnSandboxRole), so it never
		// makes itself an owner, nor does a peer an earlier gateway relays
		// for.
		if role == JoinRoleIngress {
			return false
		}
	}
	// Once servers sign (fsm_server_signing.go), a cloud identity in a
	// placement's spec, and the placement's owner, are what a server signs
	// the sandbox's identity tokens from: only a server sets either.
	if st.serversSign() && !identityKeptBy(cmd, st) {
		return false
	}
	switch cmd.Op {
	case opUpsertVolume, opDeleteVolume, opPutVolumeAttach, opDeleteVolumeAttach:
		if st.serversSign() {
			return volumeWriteBound(cmd, sender, st)
		}
	}
	switch cmd.Op {
	case opPlace:
		if !is(cmd.OwnerNodeID) {
			return false
		}
		// Only the node that runs a row places it again: a reservation's
		// target, a placement's owner.
		p, ok := st.placementForProposal(cmd.SandboxID, false)
		return !ok || is(p.OwnerNodeID)
	case opReserve:
		return reserveRetryBound(cmd, sender, st)
	case opClaimOrphan:
		if !is(cmd.OwnerNodeID) {
			return false
		}
		p, ok := st.placementForProposal(cmd.SandboxID, false)
		if !ok {
			return true // the FSM answers ErrUnknownSandbox
		}
		if p.IsOrphaned() {
			return is(p.OrphanedOwnerNodeID)
		}
		return is(p.OwnerNodeID)
	case opReassign:
		if !is(cmd.OwnerNodeID) || strings.TrimSpace(cmd.ExpectedMoveToken) != "" {
			return false
		}
		p, ok := st.placementForProposal(cmd.SandboxID, true)
		return ok && p.Spec != nil && strings.EqualFold(strings.TrimSpace(p.Spec.Runtime), models.RuntimeWasm)
	case opUpsertSpec, opAddExposedPort, opRemoveExposedPort, opAddCustomDomain, opRemoveCustomDomain:
		p, ok := st.placementForProposal(cmd.SandboxID, false)
		if !ok || !is(p.OwnerNodeID) {
			return false
		}
		// A new name is bound by a server, after the caller's DNS proof: the
		// owner writes only the sandbox, so its word on whose name it is
		// proves nothing. The owner re-adds what the sandbox holds.
		return cmd.Op != opAddCustomDomain || existingHasHostname(p, strings.TrimSpace(cmd.Hostname))
	case opUpdateSecretRecipients, opBeginDelete:
		return fencedOnSender
	case opDelete:
		// The reclaims a delete records are drained by the node it names
		// (fsm_volume_reclaims.go). An honest node names itself
		// (stampVolumeReclaims), as opDeleteVolume must
		// (volume_proposals.go); naming another would hand that node, or
		// none at all, the bytes to clean (route-wall review round 4 R4-1).
		if r := strings.TrimSpace(cmd.VolumeReclaimNodeID); r != "" && !is(r) {
			return false
		}
		if fencedOnSender {
			return true
		}
		v := abandonedDeleteBound(role, cmd, st)
		if !v.taken && v.reason != "" {
			st.noteAbandonedNotTaken(v)
		}
		return v.taken
	case opMoveHandoff:
		// Only the abort a source sends for itself; opening a handoff is the
		// leader's (beginMoveHandoff).
		return strings.TrimSpace(cmd.MoveToken) == "" && fencedOnSender
	case opSetNodeDrainState, opRegisterSnapshotNode, opPublishArtifactCatalog:
		return is(cmd.NodeID)
	case opConfirmRestoredPlacements:
		// A node confirms only its own rows: the apply also checks each
		// row's owner, but a confirm in another node's name is refused here.
		return cmd.RestoredConfirm != nil && is(cmd.RestoredConfirm.NodeID)
	case opReportRestoreHolds:
		// A node sends only its own list (11.4): a list in another node's
		// name would hide or invent that node's holds in the admin's list.
		return cmd.RestoreHoldReport != nil && is(cmd.RestoreHoldReport.NodeID)
	case opConfirmDestroyed:
		// A node speaks only for its own copies: a confirm in another
		// node's name would end the proof that node needs to destroy a
		// deleted sandbox it still runs.
		// ForDenied is the leader's release of a deleted node's records,
		// never a peer's.
		return cmd.DestroyedConfirm != nil && is(cmd.DestroyedConfirm.NodeID) && !cmd.DestroyedConfirm.ForDenied
	case opClaimVolumeReclaim:
		if !is(cmd.NodeID) || cmd.VolumeReclaim == nil {
			return false
		}
		cur, ok := st.volumeReclaimForProposal(*cmd.VolumeReclaim)
		if !ok || is(cur.NodeID) {
			return true // the FSM answers ErrVolumeReclaimMoved, or nothing moves
		}
		return st.reclaimAdoptable(cur, sender)
	case opCancelReserve:
		p, ok := st.placementForProposal(cmd.SandboxID, false)
		if !ok || !p.IsReserved() {
			return true // the FSM cancels only a reservation
		}
		// A reservation from before the leader recorded its sender names
		// no one: only its target or a server cancels it, and it expires.
		return is(p.OwnerNodeID) || is(p.ReservedBy)
	case opForgetSnapshotNode:
		home, ok := st.snapshotHomeForProposal(cmd.SnapshotName)
		return !ok || is(home)
	case opReportStorageObligations:
		if len(cmd.ObligationReports) == 0 {
			return false
		}
		for _, r := range cmd.ObligationReports {
			if !is(r.Reporter) {
				return false
			}
		}
		return true
	case opAckVolumeReclaim:
		if cmd.VolumeReclaim == nil {
			return false
		}
		cur, ok := st.volumeReclaimForProposal(*cmd.VolumeReclaim)
		return !ok || is(cur.NodeID)
	}
	// The tenant volume rows and attachments before servers sign: open to
	// any node (see the table above).
	return true
}

// abandonedDeleteBound reports whether a gateway's delete of a placement
// it does not own may go to the FSM: a gateway in remote mode deleting a
// sandbox left on a deleted node, for a caller it checked itself
// (abandoned_placement.go AbandonedDeleter, route-wall review round 3 N2).
//
//   - Only a gateway. It holds every caller's token, so the rule gives it
//     nothing it could not do as that caller. A worker runs tenant code: a
//     sandbox escape there must not delete every tenant's sandbox left on
//     a deleted node, with its recovery record and volume attachments
//     (round 4 R4-1). The leader cannot check the tenant itself.
//   - Only on a leader that serves remote nodes (a link listener), so a
//     flat cluster's leader refuses it as before.
//   - The delete names the lifetime exactly, and the leader holds that
//     placement after a barrier: every write committed before this check
//     is applied (awaitAuthoritativeFSM). Without it, a new leader still
//     catching up reads a placement it has not applied yet as gone, and a
//     delete let through then lands on it once applied (round 4 R4-2). A
//     placement that is gone, or not this fence's, is refused: the
//     gateway reads again and answers from that (deleteAbandonedPlacement).
//   - The leader's own deny set says the node the placement is left on was
//     deleted: a gateway's word, or its mirror, counts for nothing. A
//     reservation never qualifies: its create owns the rollback.
//
// The FSM compares the fence again when it applies, so a placement handed
// to a live node in between is left alone.
//
// The first two checks are of role and scope: a delete that fails them is
// one an honest gateway never sends, and the leader refuses it as any
// other role refusal. A delete that passes them and is not taken has a
// reason of state (round 5 R5-1), in the verdict.
func abandonedDeleteBound(role string, cmd command, st proposalState) abandonedVerdict {
	if role != JoinRoleIngress || !st.servesRemoteNodes() {
		return abandonedVerdict{}
	}
	inc := strings.TrimSpace(cmd.ExpectedIncarnationID)
	if !cmd.ExpectedOwnerNodeIDSet || inc == "" {
		return abandonedVerdict{}
	}
	if err := st.authoritativeForProposal(); err != nil {
		return abandonedVerdict{reason: notTakenBarrier, err: err}
	}
	p, ok := st.placementForProposal(cmd.SandboxID, false)
	switch {
	case !ok:
		return abandonedVerdict{reason: notTakenGone}
	case strings.TrimSpace(p.IncarnationID) != inc:
		return abandonedVerdict{reason: notTakenOtherLifetime}
	case strings.TrimSpace(p.OwnerNodeID) != strings.TrimSpace(cmd.ExpectedOwnerNodeID):
		return abandonedVerdict{reason: notTakenOwnerMoved}
	case p.IsReserved():
		return abandonedVerdict{reason: notTakenReserved}
	}
	node := p.OwnerNodeID
	if p.IsOrphaned() {
		node = p.OrphanedOwnerNodeID
	}
	if !st.nodeDeletedForProposal(node) {
		return abandonedVerdict{reason: notTakenNodeNotDeleted}
	}
	return abandonedVerdict{taken: true}
}

// abandonedVerdict is abandonedDeleteBound's answer: taken, or the reason
// a delete in scope was not, or neither (a role refusal).
type abandonedVerdict struct {
	taken  bool
	reason string
	err    error // the barrier's, for notTakenBarrier
}

// The reasons a gateway's delete in scope is not taken. Each is a log
// value, so an operator can tell them apart from a role refusal and from
// each other.
const (
	notTakenBarrier        = "barrier_failed"
	notTakenGone           = "placement_gone"
	notTakenOtherLifetime  = "other_lifetime"
	notTakenOwnerMoved     = "owner_moved"
	notTakenReserved       = "reserved"
	notTakenNodeNotDeleted = "node_not_deleted"
)

// abandonedNotTakenText says each reason in words, for the error the
// gateway gets back.
var abandonedNotTakenText = map[string]string{
	notTakenBarrier:        "the leader could not prove it is still the leader with every write applied",
	notTakenGone:           "the leader holds no placement for it (a retry of a delete that landed)",
	notTakenOtherLifetime:  "its placement has another lifetime now",
	notTakenOwnerMoved:     "its placement has another owner now",
	notTakenReserved:       "its placement is a reservation, whose create owns the rollback",
	notTakenNodeNotDeleted: "the leader's deny set does not hold its node",
}

// reserveRetryBound reports whether a worker's or gateway's reserve may
// go to the FSM. A new reservation, or one over an expired row, is open to
// any node. A reserve that names a live reservation's target is a retry
// (fsm.go isReservationRetry): it comes only from the node that reserved
// it or the target, as a cancel does, and names no other account, which
// would change whose create it is.
func reserveRetryBound(cmd command, sender string, st proposalState) bool {
	p, ok := st.placementForProposal(cmd.SandboxID, false)
	if !ok || !p.IsReserved() || p.OwnerNodeID != cmd.OwnerNodeID || st.proposalNowUnix() > p.ExpiresUnix {
		return true // the FSM answers a new reservation, or a conflict
	}
	is := func(id string) bool { id = strings.TrimSpace(id); return id != "" && id == sender }
	if !is(p.OwnerNodeID) && !is(p.ReservedBy) {
		return false
	}
	ref := strings.TrimSpace(cmd.OwnerRef)
	return ref == "" || ref == strings.TrimSpace(p.OwnerRef)
}

// placementForProposal reads one placement for the rule; withSpec resolves
// a spec kept in the recovery store.
func (f *placementFSM) placementForProposal(sandboxID string, withSpec bool) (Placement, bool) {
	if f == nil {
		return Placement{}, false
	}
	f.mu.RLock()
	defer f.mu.RUnlock()
	id := strings.TrimSpace(sandboxID)
	if withSpec {
		return f.fullPlacementLocked(id)
	}
	p, ok := f.placements[id]
	return p, ok
}

// snapshotHomeForProposal is the node a snapshot name points at.
func (f *placementFSM) snapshotHomeForProposal(name string) (string, bool) {
	if f == nil {
		return "", false
	}
	f.mu.RLock()
	defer f.mu.RUnlock()
	node, ok := f.snapshotNodeIndex[strings.TrimSpace(name)]
	return node, ok
}

// volumeReclaimForProposal is the stored entry a reclaim names.
func (f *placementFSM) volumeReclaimForProposal(r VolumeReclaim) (VolumeReclaim, bool) {
	if f == nil {
		return VolumeReclaim{}, false
	}
	f.mu.RLock()
	defer f.mu.RUnlock()
	cur, ok := f.volumeReclaims[r.key()]
	return cur, ok
}
