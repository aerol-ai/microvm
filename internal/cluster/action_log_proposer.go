package cluster

import (
	"context"
	"strings"

	"github.com/aerol-ai/microvm/pkg/models"
)

// Who proposed a delete the change feeds serve (Phase 4g A2c, decision
// Q10). A gateway checks the cell against what reaches the data plane (O2):
// each delete it sees in a feed is either the customer's own or a change
// the cell made, and only a change the cell made needs an event in the
// action log. At 100k sandboxes most placement deletes are the customer's
// own destroys, so the feed says who proposed each one:
//
//	worker / gateway ─► forward (mTLS) ─► leader: Proposer "node:<id>"   (the customer's own)
//	server           ─► leader         ─► leader: Proposer "server:<id>" (the cell's), its call id in the stamp
//	FSM apply        ─► change ring keeps proposer and call id ─► /internal/placements/changes, /internal/tokens
//
// A server's change with no admin call behind it (the token expiry sweep,
// the leader expiring an abandoned delete fence, the hand-off finishing a
// deleted node's delete) gets a system call of its own (systemActionLogCall),
// so it writes an event too and every server-made change has one.
//
// A token delete reaches the leader as a write call (WriteAPIToken), not
// a forwarded command, so its proposer travels in the call: the internal
// write route names a gateway from its mTLS peer (tokenDeleteProposer).
//
// A delete with no proposer is "unknown" to a gateway, which counts it and
// raises no alert: one from before the gate, one served by a server on an
// older build, one a gateway only sees by walking pages after a resnapshot.
// The proposer is the leader's word: a cell that names a customer node as
// the proposer of its own delete is a known limit (Q10).

// changeOrigin is a delete's proposer and the call id of its stamp, kept
// in the change rings with the change.
type changeOrigin struct {
	proposer string
	callID   string
}

// proposerOp reports whether op is a delete the change feeds serve with
// its proposer.
func proposerOp(op opCode) bool {
	// A token's first use deletes a renewal's old token
	// (fsm_token_first_use.go).
	return op == opDelete || op == opBeginDelete || op == opDeleteAPIToken || op == opMarkAPITokenFirstUse
}

// changeOriginOf is the origin the change rings keep for cmd, applied at
// the active version active, or nil. It reads only the entry and the
// active version at its index, replicated state that never lowers, so
// every server and every replay keeps the same. Below the gate it is nil
// whatever the entry says: a leader on an older build commits a forwarded
// delete as the sender wrote it, so a worker's own "server:<id>" would
// survive (#2171 review). At the gate every server runs this build, and
// its leader replaces the value (proposerFor).
func changeOriginOf(cmd command, active int) *changeOrigin {
	if cmd.Proposer == "" || !proposerOp(cmd.Op) || active < actionLogOriginFSMOpsVersion {
		return nil
	}
	o := &changeOrigin{proposer: cmd.Proposer}
	if cmd.ActionLogStamp != nil {
		o.callID = cmd.ActionLogStamp.CallID
	}
	return o
}

// proposerFor is the Proposer this leader writes on cmd, sent by sender:
// "server:<id>" when a server proposed it, "node:<id>" when a worker or
// gateway did. Whatever the sender wrote is replaced, and on an op the
// feeds do not serve, or below the gate, it is "". The gate is the active
// version alone, an atomic read: a sandbox delete pays no Raft
// configuration read, and before the cell has an active version its
// deletes go unnamed.
func (c *Cluster) proposerFor(cmd command, sender string, server bool) string {
	if !proposerOp(cmd.Op) || c.fsm == nil || c.fsm.activeFVValue() < actionLogOriginFSMOpsVersion {
		return ""
	}
	if server {
		return ServerProposer(sender)
	}
	return NodeProposer(sender)
}

// ServerProposer and NodeProposer are the two Proposer forms: a server's
// change, and a worker's or gateway's.
func ServerProposer(id string) string { return "server:" + id }

// NodeProposer: see ServerProposer.
func NodeProposer(id string) string { return "node:" + id }

// tokenDeleteProposer is the Proposer of a token delete this leader
// proposes. Every token write reaches the leader as a call, not a
// forwarded command, so stampProposal never sees it and the sender is in
// the request: proposedBy, which the internal write route sets from the
// mTLS peer of a gateway and which a server sets for its own revoke
// before it forwards (APITokenWriteRequest.ProposedBy). A customer's
// revoke at their gateway is "node:<gateway>", so it is not read as the
// cell's own (#2171 review P2-1). With none, or a value of neither form
// or whose id is not a node id (models.ValidClusterNodeID, which also
// keeps it free of JSON escapes for the feed's page budget), the delete
// is this leader's. Below the gate it is "".
func (c *Cluster) tokenDeleteProposer(cmd command, proposedBy string) string {
	self := c.proposerFor(cmd, c.nodeID, true)
	if self == "" {
		return ""
	}
	for _, form := range []func(string) string{ServerProposer, NodeProposer} {
		if id, ok := strings.CutPrefix(proposedBy, form("")); ok && models.ValidClusterNodeID(id) {
			return form(id)
		}
	}
	return self
}

// The actions of a server's own change, which no admin call made.
const (
	ActionLogTokenExpired           = "token.expired"
	ActionLogPlacementDeleteExpired = "placement.delete-expired"
	// ActionLogPlacementDeleteFinished is a delete a deleted node had
	// started, which the leader finishes for it (abandoned_placement.go).
	ActionLogPlacementDeleteFinished = "placement.delete-finished"
)

// systemActionLogCall is ctx with a call of the system's own for one
// change no admin call made, so the change writes its in-apply event under
// a call id of its own. ctx keeps a call it already carries: a change made
// inside an admin call is that call's. Off a remote cell's servers no
// event is written, so nothing is added.
func (c *Cluster) systemActionLogCall(ctx context.Context, action, target, reason string) context.Context {
	if ActionLogCallFrom(ctx) != nil || c.link == nil {
		return ctx
	}
	return ContextWithActionLogCall(ctx, &ActionLogCall{ID: NewActionLogCallID(), Action: action,
		Target: strings.TrimSpace(target), Reason: reason, Actor: ActionLogActorSystem, ActorKind: ActionLogActorSystem, InApply: true})
}
