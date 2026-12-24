package cluster

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"
)

// The enrollment credential's node writes, asked of the raft leader's copy
// (round-3 review of #1965).
//
// A node write (cordon, evacuate, gone, delete, upgrade-prepare) is granted
// only for a gateway or worker the cell knows (NodeIsWorkerOrGateway), and
// any other ID answers 404, which the remote operator takes as "already
// gone". A follower's copy can trail the leader's: by the entries it has
// not applied yet (a worker admitted a moment ago), or by more while it is
// cut off from the leader. So a follower that does not know a node asks
// the leader before it answers 404, as a router asks the leader after a
// "not here" (leader_lookup.go). Only that path asks: a known node, a
// server and a node on the leader itself are answered from this server's
// own copy, with no call.

// PublicInternalEnrollmentNodePath is the leader's read of one node for the
// enrollment grants, followed by the node id. A follower answers 503.
const PublicInternalEnrollmentNodePath = "/v1/cluster/internal/enrollment-node/"

// EnrollmentNodeView is one node as the enrollment grants see it, from one
// server's copy: NodeMayBeServer and NodeIsWorkerOrGateway.
type EnrollmentNodeView struct {
	MayBeServer     bool `json:"may_be_server"`
	WorkerOrGateway bool `json:"worker_or_gateway"`
}

// ErrLeaderLacksEnrollmentRead is a leader that answered the read with
// 404: an older build, from before the read. The read itself never answers
// 404, so the caller keeps its own answer, as every server did before.
var ErrLeaderLacksEnrollmentRead = errors.New("cluster: the leader's build has no enrollment node read")

// EnrollmentLeaderChecker is an EnrollmentNodeChecker that can also ask
// the raft leader's copy. Cluster implements it.
type EnrollmentLeaderChecker interface {
	EnrollmentNodeChecker
	LeaderEnrollmentNode(ctx context.Context, nodeID string) (EnrollmentNodeView, error)
}

var _ EnrollmentLeaderChecker = (*Cluster)(nil)

// EnrollmentNode is nodeID as this server's own copy sees it.
func (c *Cluster) EnrollmentNode(nodeID string) EnrollmentNodeView {
	return EnrollmentNodeView{MayBeServer: c.NodeMayBeServer(nodeID), WorkerOrGateway: c.NodeIsWorkerOrGateway(nodeID)}
}

// LeaderEnrollmentNode is EnrollmentNode answered by the raft leader. The
// leader (or a server with no raft, whose copy is the whole truth) answers
// from its own copy. A follower sends one read to the leader: no leader
// known is ErrNotLeader, a leader that has since lost the lead is
// ErrNotLeader, an older leader is ErrLeaderLacksEnrollmentRead, and any
// other failure is an error. Never a guess: an error is not "unknown".
func (c *Cluster) LeaderEnrollmentNode(ctx context.Context, nodeID string) (EnrollmentNodeView, error) {
	if c.readsOwnCopyAsLeader() {
		if err := c.LeaderReadReady(ctx); err != nil {
			return EnrollmentNodeView{}, err
		}
		return c.EnrollmentNode(nodeID), nil
	}
	ctx, cancel := context.WithTimeout(ctx, controlPlaneRequestTimeout)
	defer cancel()
	resp, err := c.leaderGet(ctx, PublicInternalEnrollmentNodePath+url.PathEscape(strings.TrimSpace(nodeID)), "leader enrollment node read")
	if err != nil {
		return EnrollmentNodeView{}, err
	}
	defer resp.Body.Close()
	switch resp.StatusCode {
	case http.StatusOK:
	case http.StatusNotFound:
		return EnrollmentNodeView{}, ErrLeaderLacksEnrollmentRead
	case http.StatusServiceUnavailable:
		return EnrollmentNodeView{}, ErrNotLeader
	default:
		msg, _ := io.ReadAll(io.LimitReader(resp.Body, 1024))
		return EnrollmentNodeView{}, fmt.Errorf("cluster: leader enrollment node read: status %d: %s", resp.StatusCode, strings.TrimSpace(string(msg)))
	}
	var view EnrollmentNodeView
	if err := decodeControlPlaneJSON(resp.Body, &view); err != nil {
		return EnrollmentNodeView{}, fmt.Errorf("cluster: decode leader enrollment node read: %w", err)
	}
	return view, nil
}
