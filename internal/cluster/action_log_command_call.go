package cluster

import "context"

// The cell's commands to a node carry their admin call (managed plane
// Phase 4g, "second record on customer nodes"; gap row R2a).
//
// A remote cell's servers reach a customer's gateway or worker only on
// the 4d allow-list (routetable's command rows). Four of those calls
// change something on the node: a rollout's upgrade step, the upgrade
// pre-step, an evacuate's move actions, and an admin's keep or delete of
// a restore hold. Each runs for an admin call the cell logs: the rollout's
// start (kept in the rollout record, rolloutCallFrom) or the handler's own
// call (evacuate, upgrade-prepare and unplaced keep|delete log their
// intent and outcome). From actionLogCommandCallFSMOpsVersion a server
// puts that call on the request (HeaderActionLogCall), so the node can
// keep its own record of what the cell made it do, and a gateway can
// match each record to an action-log event (R2b). A changed cell that
// leaves an event out then shows as a record with no event.
//
// The header is the one a server's forward to the leader already carries,
// and a node of any version ignores it: only a remote cell's servers run
// the action-log edge that reads it (pkg/api withActionLog, installed
// when cfg.RemoteCell), a node's own forwards set it from their context
// and so drop a copied one (forward_stamp.go), and a leader's edge takes
// it only from a server's certificate. A flat cluster's servers run no
// edge and keep no rollout call, so their commands carry none.
//
// The version gates only the reader. A node that sees every server at it
// knows each command from them carries its call (Agent.controlPlaneAtLeast),
// so R2b can count one without as a gap rather than an older cell. A
// server at this version sends the call to every node, whatever version
// the node advertises: its view of a node's version lags a rollout, and a
// node just upgraded to this version but still seen at the one before
// would get commands with no call and count each as a gap. A node from
// before this version ignores the header, as above. No FSM op and no Raft
// entry change.
//
// A member that can serve the control plane (a server, a mixed node, or a
// node from before roles were sent) gets no call. A remote cell's server
// takes the header from another server's certificate (withActionLog), so
// an upgrade step to a server would log the writes the step makes on that
// server under the admin's call, not their own. Servers keep no command
// records (R2b's records are on gateways and workers), so they need none,
// and what a server logs stays as it was before this version. The
// leader's own step runs in process and takes no call for the same reason
// (clusterNodeClient.Step). A gateway or worker is never left out: the
// cell keeps a node from a gateway's report only when its role is data
// plane only (CanServeDataPlaneOnly, link_sync.go).
const actionLogCommandCallFSMOpsVersion = 53

// commandCallContext is ctx for a command to m: ctx's call stays unless m
// can serve the control plane.
func commandCallContext(ctx context.Context, m Member) context.Context {
	if ActionLogCallFrom(ctx) == nil || !CanServeControlPlaneRole(m.Role) {
		return ctx
	}
	return ContextWithActionLogCall(ctx, nil)
}

// actionLogCall is the rollout's admin call as its step command to node
// carries it. The id is what counts: the rollout's start and each node's
// end event carry it too (rolloutNodeStamp).
func (c RolloutCall) actionLogCall(node string) *ActionLogCall {
	return &ActionLogCall{ID: c.ID, Route: c.Route, Action: c.Route, Target: node,
		Actor: c.Actor, ActorKind: c.ActorKind, AssertedBy: c.AssertedBy, Reason: c.Reason}
}
