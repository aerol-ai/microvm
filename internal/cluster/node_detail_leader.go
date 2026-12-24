package cluster

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strconv"
	"strings"
)

// Node reads asked of the raft leader's copy (#1990).
//
// A node read (GET /v1/cluster/nodes/{id}, and the audit-export and
// upgrade-prepare reads beside it) answered "unknown" from this server's
// own copy, and the operator takes that 404 as "owns nothing" or "nothing
// to wait for": a decommission could end its moves and delete the pod under
// sandboxes still running there. A follower's copy can trail the leader's,
// by the entries it has not applied yet or while gossip has not brought it
// the node. So a follower that does not know a node asks the leader before
// it answers 404, as the enrollment grants do (enrollment_leader.go). Only
// that path asks: a node this server knows, a read on the leader itself and
// a server with no raft answer from their own copy, with no call.

// PublicInternalNodeDetailPath is the leader's read of one node, followed
// by the node id (and ?sandboxes=N). A follower answers 503. It never
// answers 404, so a 404 is a leader from before the read.
const PublicInternalNodeDetailPath = "/v1/cluster/internal/node-detail/"

// LeaderNodeDetailAnswer is the leader read's body. An unknown or deleted
// node is a 200 too: a 404 is kept for "no such read".
type LeaderNodeDetailAnswer struct {
	Known   bool       `json:"known"`
	Deleted bool       `json:"deleted,omitempty"`
	Detail  NodeDetail `json:"detail"`
}

// ErrLeaderLacksNodeDetailRead is a leader that answered the read with
// 404: an older build, from before the read. The caller keeps its own
// answer, as every server did before.
var ErrLeaderLacksNodeDetailRead = errors.New("cluster: the leader's build has no node detail read")

// ErrNodeLeaderUnasked is a node this server does not know, on a server
// that could not ask the leader (no leader, a leader change, a failed
// call). It is not "unknown": the API answers 503 with Retry-After, so the
// operator asks again instead of taking a 404 as done.
var ErrNodeLeaderUnasked = errors.New("cluster: this server does not know the node and could not check with the cluster leader")

// NodeDetailLeaderReader is a NodeDetailer that can also read its own copy
// alone and ask the leader's copy. Cluster implements it.
type NodeDetailLeaderReader interface {
	NodeDetailer
	LocalNodeDetail(ctx context.Context, nodeID string, sandboxIDLimit int) (NodeDetail, error)
	LeaderNodeDetail(ctx context.Context, nodeID string, sandboxIDLimit int) (NodeDetail, error)
}

var _ NodeDetailLeaderReader = (*Cluster)(nil)

// NodeDetail reads one node. This server's own copy answers, unless it
// does not know the node and this server is a follower: then the leader's
// copy answers. An older leader without the read leaves this server's own
// ErrUnknownNode; a leader that cannot be asked, or this server leading
// before its copy is ready (LeaderReadReady), is ErrNodeLeaderUnasked.
func (c *Cluster) NodeDetail(ctx context.Context, nodeID string, sandboxIDLimit int) (NodeDetail, error) {
	d, err := c.LocalNodeDetail(ctx, nodeID, sandboxIDLimit)
	if !errors.Is(err, ErrUnknownNode) || errors.Is(err, ErrNodeDeleted) || strings.TrimSpace(nodeID) == "" {
		return d, err
	}
	if c.readsOwnCopyAsLeader() {
		// The leader's "unknown" is the leader read's answer: an operator
		// takes the 404 as done, so a new leader's copy must be current.
		if rerr := c.LeaderReadReady(ctx); rerr != nil {
			return NodeDetail{}, fmt.Errorf("%w: %v", ErrNodeLeaderUnasked, rerr)
		}
		return d, err
	}
	ld, lerr := c.askLeaderNodeDetail(ctx, nodeID, sandboxIDLimit)
	switch {
	case lerr == nil:
		return ld, nil
	case errors.Is(lerr, ErrLeaderLacksNodeDetailRead):
		return d, err
	case errors.Is(lerr, ErrUnknownNode):
		// ErrNodeDeleted included: the leader holds the deny record this
		// server has not applied yet.
		return NodeDetail{}, lerr
	}
	return NodeDetail{}, fmt.Errorf("%w: %v", ErrNodeLeaderUnasked, lerr)
}

// LeaderNodeDetail is LocalNodeDetail answered by the raft leader. The
// leader (or a server with no raft, whose copy is the whole truth) answers
// from its own copy. A follower sends one read to the leader: an unknown
// node is ErrUnknownNode, a deleted one ErrNodeDeleted, no leader or a
// leader that has since lost the lead ErrNotLeader, an older leader
// ErrLeaderLacksNodeDetailRead, and any other failure an error. Never a
// guess: an error is not "unknown".
func (c *Cluster) LeaderNodeDetail(ctx context.Context, nodeID string, sandboxIDLimit int) (NodeDetail, error) {
	if c.readsOwnCopyAsLeader() {
		if err := c.LeaderReadReady(ctx); err != nil {
			return NodeDetail{}, err
		}
		return c.LocalNodeDetail(ctx, nodeID, sandboxIDLimit)
	}
	return c.askLeaderNodeDetail(ctx, nodeID, sandboxIDLimit)
}

// askLeaderNodeDetail sends the read to the leader, whoever this server is:
// callers check readsOwnCopyAsLeader first, so the leader never asks itself.
func (c *Cluster) askLeaderNodeDetail(ctx context.Context, nodeID string, sandboxIDLimit int) (NodeDetail, error) {
	ctx, cancel := context.WithTimeout(ctx, controlPlaneRequestTimeout)
	defer cancel()
	path := PublicInternalNodeDetailPath + url.PathEscape(strings.TrimSpace(nodeID))
	if sandboxIDLimit > 0 {
		path += "?sandboxes=" + strconv.Itoa(sandboxIDLimit)
	}
	resp, err := c.leaderGet(ctx, path, "leader node detail read")
	if err != nil {
		return NodeDetail{}, err
	}
	defer resp.Body.Close()
	switch resp.StatusCode {
	case http.StatusOK:
	case http.StatusNotFound:
		return NodeDetail{}, ErrLeaderLacksNodeDetailRead
	case http.StatusServiceUnavailable:
		return NodeDetail{}, ErrNotLeader
	default:
		msg, _ := io.ReadAll(io.LimitReader(resp.Body, 1024))
		return NodeDetail{}, fmt.Errorf("cluster: leader node detail read: status %d: %s", resp.StatusCode, strings.TrimSpace(string(msg)))
	}
	var ans LeaderNodeDetailAnswer
	if err := decodeControlPlaneJSON(resp.Body, &ans); err != nil {
		return NodeDetail{}, fmt.Errorf("cluster: decode leader node detail read: %w", err)
	}
	switch {
	case ans.Deleted:
		return NodeDetail{}, ErrNodeDeleted
	case !ans.Known:
		return NodeDetail{}, ErrUnknownNode
	}
	return ans.Detail, nil
}
