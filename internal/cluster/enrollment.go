package cluster

import (
	"context"
	"net"
	"net/http"
	"strings"

	"github.com/aerol-ai/microvm/internal/config"
	"github.com/aerol-ai/microvm/pkg/controlplane"
)

// What the cluster tells the enrollment credential's route grants (BYOC,
// plans/managed-sandbox-plane.md Phase 5 item 3; pkg/api/v1 enrollment.go):
// whether a request came over the link, and whether a node is, or may be,
// one of the cell's servers.

// linkCallAddr is the local address of a call stream from the link
// (linkCallHandler). http.Server puts it on each request's context under
// http.LocalAddrContextKey, which is how ArrivedOverLink knows. Nothing a
// caller sends can set it: it is this node's own end of the connection.
type linkCallAddr struct{ inner net.Addr }

func (a linkCallAddr) Network() string {
	if a.inner == nil {
		return "link"
	}
	return a.inner.Network()
}

func (a linkCallAddr) String() string {
	if a.inner == nil {
		return "link"
	}
	return a.inner.String()
}

// ArrivedOverLink reports whether r came in over the link: a call stream a
// gateway (or a worker behind one) opened to this orchestrator node, served
// by the internal listener's handler like a TCP connection. Only an
// orchestrator node with a link listener gets such calls. Everything on
// them comes from the customer's network, whatever credential it carries.
func ArrivedOverLink(r *http.Request) bool {
	if r == nil {
		return false
	}
	_, ok := r.Context().Value(http.LocalAddrContextKey).(linkCallAddr)
	return ok
}

// ContextArrivedOverLink returns ctx marked as a link call stream marks its
// requests' context. linkCallHandler's streams do this themselves; tests of
// what a node allows over the link use it.
func ContextArrivedOverLink(ctx context.Context) context.Context {
	inner, _ := ctx.Value(http.LocalAddrContextKey).(net.Addr)
	return context.WithValue(ctx, http.LocalAddrContextKey, linkCallAddr{inner})
}

// ServerNodeChecker is the server's answer to "may this node be one of the
// cell's servers?" (Cluster.NodeMayBeServer). Only a node that holds the
// Raft view implements it: a worker or gateway (Agent) cannot tell, and
// the enrollment grant that asks refuses there.
type ServerNodeChecker interface {
	NodeMayBeServer(nodeID string) bool
}

// NodeMayBeServer reports whether nodeID is, or may be, a server of this
// cell: this node itself, a member of the Raft configuration, a node
// admitted with the server role, or a member whose gossip role names
// server or mixed. When in doubt (an empty id, a Raft configuration it
// cannot read) it says yes. The enrollment credential may act on the
// cell's other nodes (its own gateways and workers) and never on these:
// deleting a server takes it out of Raft.
//
// A node it has no record of at all is not a server: the node routes then
// answer as they do for anyone (an unknown node is a 404, and a delete of
// one writes nothing, deleteNodeLocal).
func (c *Cluster) NodeMayBeServer(nodeID string) bool {
	nodeID = strings.TrimSpace(nodeID)
	if c == nil || c.fsm == nil || c.raft == nil || c.raft.raft == nil || nodeID == "" || nodeID == c.nodeID {
		return true
	}
	future := c.raft.raft.GetConfiguration()
	if future.Error() != nil {
		return true
	}
	for _, srv := range future.Configuration().Servers {
		if string(srv.ID) == nodeID {
			return true
		}
	}
	if role, ok := c.recordedNode(nodeID); ok && roleNamesServer(role) {
		return true
	}
	if m, ok := c.LookupMember(nodeID); ok && roleNamesServer(m.Role) {
		return true
	}
	return false
}

// roleNamesServer reports whether a node role (admitted, listed in the
// rollout, or gossiped) names a server: server or mixed, alone or in a
// list. Unlike CanServeControlPlaneRole, an empty role does not count:
// these roles only add refusals here, and the Raft configuration already
// names every server.
func roleNamesServer(role string) bool {
	for raw := range strings.SplitSeq(role, ",") {
		switch strings.ToLower(strings.TrimSpace(raw)) {
		case config.NodeRoleServer, config.NodeRoleMixed:
			return true
		}
	}
	return false
}

// enrollmentTokenFSMOpsVersion: opPutAPIToken takes a token with role
// enrollment. No new op: an older build's apply refuses the role
// (TokenRecord.Validate) while newer replicas store it.
const enrollmentTokenFSMOpsVersion = 30

// enrollmentTokenWriteAllowed is the leader's gate for an API token with
// role enrollment: every Raft server must accept the role before one is
// written. A build before enrollmentTokenFSMOpsVersion refuses the record in
// its apply (TokenRecord.Validate), so the replicas would part ways. A
// revoke, and a token of any other role, need no more than the token op.
func (c *Cluster) enrollmentTokenWriteAllowed(req APITokenWriteRequest) error {
	if req.Delete || req.Token.Role != controlplane.RoleEnrollment {
		return nil
	}
	return c.raftServersSupport(enrollmentTokenFSMOpsVersion, "enrollment tokens")
}
