package cluster

import (
	"context"
	"fmt"
	"strings"
)

// A remote cell's servers are Aerol's (plans/managed-sandbox-plane.md
// Phase 5 item 6). The node routes that take a node out of the cell or
// fence it (delete, Raft removal, "gone") are Aerol's there when they
// name a server, and stay the customer admin's for gateways and workers
// (pkg/api server_node.go). Which one a node is, only the leader says,
// from what the cell itself decided:
//
//	this server              a server
//	in the Raft config       a server: removing it removes a Raft seat
//	admitted as a server     a server, in or out of the Raft config
//	(or listed so in the     (a joining server, or one removed from Raft
//	rollout; mixed counts)   and not deleted, is still one to fence)
//	anything else            not a server: today's rule
//
// Gossip is not read, unlike NodeMayBeServer: any member can claim a role
// there, and a customer's worker that claimed "server" would take itself
// out of its own admin's reach.

// ServerNodeChecker is the leader's answer to "is this node one of the
// cell's servers?" (Cluster.ServerNodeAtLeader). Only a server holds the
// records: an Agent and Noop do not implement it.
type ServerNodeChecker interface {
	ServerNodeAtLeader(ctx context.Context, nodeID string) (bool, error)
}

// ServerNodeAtLeader reports whether nodeID is one of this cell's servers
// by the cell's records (the table above). Only the leader answers, and
// only after awaitAuthoritativeFSM: the answer lets a call fence a server
// or not, and a leader that took over a moment ago may not have applied
// the admission that made a node a server. A follower gets ErrNotLeader;
// a barrier that does not finish is an error, never "not a server". An
// empty ID counts as a server, so a doubt refuses rather than allows.
func (c *Cluster) ServerNodeAtLeader(ctx context.Context, nodeID string) (bool, error) {
	if c == nil || c.fsm == nil || c.raft == nil || c.raft.raft == nil {
		return false, fmt.Errorf("cluster: this node holds no Raft view")
	}
	if !c.IsLeader() {
		return false, ErrNotLeader
	}
	if err := c.awaitAuthoritativeFSM(ctx); err != nil {
		return false, err
	}
	nodeID = strings.TrimSpace(nodeID)
	if nodeID == "" || nodeID == c.nodeID {
		return true, nil
	}
	future := c.raft.raft.GetConfiguration()
	if err := future.Error(); err != nil {
		return false, fmt.Errorf("cluster: read the raft configuration: %w", err)
	}
	for _, srv := range future.Configuration().Servers {
		if string(srv.ID) == nodeID {
			return true, nil
		}
	}
	role, ok := c.recordedNode(nodeID)
	return ok && roleNamesServer(role), nil
}
