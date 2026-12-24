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

// EnrollmentNodeChecker answers the enrollment credential's node grants
// (pkg/api/v1 enrollment.go): may this node be one of the cell's servers
// (Cluster.NodeMayBeServer), and is it one of the cell's own gateways or
// workers (Cluster.NodeIsWorkerOrGateway)? Only a node that holds the Raft
// view implements it: a worker or gateway (Agent) cannot tell, and the
// grants refuse there.
type EnrollmentNodeChecker interface {
	NodeMayBeServer(nodeID string) bool
	NodeIsWorkerOrGateway(nodeID string) bool
}

// LinkCell is a server that may take links from remote gateways
// (Cluster.ServesLink). Its gateways and workers run on a customer's
// network, so the server join token wall (pkg/api/v1 enrollment.go) gives
// a server token there only to Aerol's own fleet credentials.
type LinkCell interface {
	ServesLink() bool
}

// ServesLink reports whether this node takes links from remote gateways
// (SB_CLUSTER_LINK_LISTEN). New sets the link once, so the answer never
// changes while the node runs.
func (c *Cluster) ServesLink() bool { return c != nil && c.link != nil }

// NodeMayBeServer reports whether nodeID is, or may be, a server of this
// cell: this node itself, a member of the Raft configuration, a node
// admitted with the server role, or a member whose gossip role names
// server or mixed. When in doubt (an empty id, a Raft configuration it
// cannot read) it says yes. The enrollment credential may act on the
// cell's other nodes (its own gateways and workers) and never on these:
// deleting a server takes it out of Raft.
//
// A node it has no record of at all is not a server: the node reads then
// answer as they do for anyone (an unknown node is a 404). The node writes
// ask NodeIsWorkerOrGateway as well.
func (c *Cluster) NodeMayBeServer(nodeID string) bool {
	nodeID = strings.TrimSpace(nodeID)
	if c == nil || c.fsm == nil || c.raft == nil || c.raft.raft == nil || nodeID == "" || nodeID == c.nodeID {
		return true
	}
	future := c.raft.raft.GetConfiguration()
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
	// The raft in go.mod never fails this read. One that did would have
	// listed no server above, so the answer is then "may be a server".
	return future.Error() != nil
}

// NodeIsWorkerOrGateway reports whether nodeID is a node this cell knows
// as one of its own gateways or workers, and not as a server: admitted or
// listed in the rollout with that role, a gossip member with it (alive or
// not), or the owner of placements. The enrollment credential's writes to
// a node (cordon, evacuate, gone, delete, upgrade-prepare) need it, so
// they write nothing for an ID the cell never knew: a made-up one, or the
// ID of a server that has not joined yet. A drain mark alone does not
// count: a cordon is what writes one.
func (c *Cluster) NodeIsWorkerOrGateway(nodeID string) bool {
	nodeID = strings.TrimSpace(nodeID)
	if c.NodeMayBeServer(nodeID) {
		return false
	}
	if role, ok := c.recordedNode(nodeID); ok && roleNamesDataPlane(role) {
		return true
	}
	if c.gossip != nil {
		if m, ok := c.gossip.memberlistMember(nodeID); ok && roleNamesDataPlane(m.Role) {
			return true
		}
	}
	return c.fsm.ownedCount(nodeID) > 0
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

// roleNamesDataPlane reports whether a node role names a gateway or a
// worker, alone or in a list. NodeIsWorkerOrGateway asks it only once
// NodeMayBeServer has said no.
func roleNamesDataPlane(role string) bool {
	for raw := range strings.SplitSeq(role, ",") {
		switch strings.ToLower(strings.TrimSpace(raw)) {
		case config.NodeRoleWorker, config.NodeRoleIngress:
			return true
		}
	}
	return false
}

// enrollmentTokenFSMOpsVersion: opPutAPIToken takes a token with role
// enrollment. No new op: an older build's apply refuses the role
// (TokenRecord.Validate) while newer replicas store it.
const enrollmentTokenFSMOpsVersion = 30

// enrollmentTokenWriteAllowed is the gate for an API token with role
// enrollment: every Raft server must accept the role before one is
// written. A build before enrollmentTokenFSMOpsVersion refuses the record in
// its apply (TokenRecord.Validate), so the replicas would part ways. A
// revoke, and a token of any other role, need no more than the token op.
//
// Every server runs it, a follower before it forwards: the servers are
// upgraded one at a time with the leader last, and an older leader has no
// such check. It would propose the record, its own build and every other
// older one would refuse it, and the new ones would store it. Any server
// can answer: it reads the Raft configuration and the gossiped versions.
// No other path reaches an older leader. Its own service refuses the role,
// a worker or gateway may not send a token write (IsTokenWritePeer), and a
// newer follower forwards only once every server, that leader included,
// accepts the role.
func (c *Cluster) enrollmentTokenWriteAllowed(req APITokenWriteRequest) error {
	if req.Delete || req.Token.Role != controlplane.RoleEnrollment {
		return nil
	}
	return c.raftServersSupport(enrollmentTokenFSMOpsVersion, "enrollment tokens")
}
