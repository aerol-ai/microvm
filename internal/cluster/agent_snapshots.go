package cluster

import (
	"context"
	"fmt"
	"net/url"
	"strconv"
	"strings"
)

// Agent-role nodes have no local FSM replica. Snapshot-home writes forward to a
// server peer via applyCommand (the generic raft apply channel); the read
// forwards to the internal snapshot-node endpoint, which a server answers from
// its replicated FSM. Mirrors agent_volumes.go.

// SnapshotNodeQueryResponse is the wire shape of the internal snapshot-node read.
type SnapshotNodeQueryResponse struct {
	NodeID string `json:"node_id,omitempty"`
	Found  bool   `json:"found,omitempty"`
}

// SnapshotIndexQueryResponse is the wire shape of the internal snapshot-index
// read. A server that is still catching up answers 503 instead, so the agent
// never takes a short page as the whole one.
type SnapshotIndexQueryResponse struct {
	Entries []SnapshotIndexEntry `json:"entries"`
}

func (a *Agent) RegisterSnapshotNode(ctx context.Context, snapshotName, nodeID string) error {
	snapshotName = strings.TrimSpace(snapshotName)
	nodeID = strings.TrimSpace(nodeID)
	if snapshotName == "" || nodeID == "" {
		return fmt.Errorf("cluster agent: RegisterSnapshotNode requires snapshot name and node id")
	}
	return a.applyCommand(ctx, command{Op: opRegisterSnapshotNode, SnapshotName: snapshotName, NodeID: nodeID})
}

func (a *Agent) ForgetSnapshotNode(ctx context.Context, snapshotName string) error {
	snapshotName = strings.TrimSpace(snapshotName)
	if snapshotName == "" {
		return nil
	}
	return a.applyCommand(ctx, command{Op: opForgetSnapshotNode, SnapshotName: snapshotName})
}

func (a *Agent) SnapshotHomeNode(ctx context.Context, snapshotName string) (string, bool, error) {
	snapshotName = strings.TrimSpace(snapshotName)
	if snapshotName == "" {
		return "", false, nil
	}
	reqCtx, cancel := context.WithTimeout(ctx, controlPlaneRequestTimeout)
	defer cancel()
	path := PublicInternalSnapshotNodePath + "?" + url.Values{"name": {snapshotName}}.Encode()
	var resp SnapshotNodeQueryResponse
	if err := a.doControlPlaneJSON(reqCtx, "GET", path, path, nil, &resp); err != nil {
		// A 404 means "no home entry", which routing treats as serve-locally.
		if isStatus(err, 404) {
			return "", false, nil
		}
		return "", false, err
	}
	return resp.NodeID, resp.Found && resp.NodeID != "", nil
}

// SnapshotIndexPage asks a server, which answers from its replicated FSM.
// Any failure (no server answered, or each one is still catching up) comes
// back as the error, and the caller lists what it can with ready=false.
func (a *Agent) SnapshotIndexPage(ctx context.Context, owner string, allOwners bool, after string, limit int) ([]SnapshotIndexEntry, bool, error) {
	reqCtx, cancel := context.WithTimeout(ctx, controlPlaneRequestTimeout)
	defer cancel()
	q := url.Values{"owner": {strings.TrimSpace(owner)}, "limit": {strconv.Itoa(limit)}}
	if allOwners {
		q.Set("all", "1")
	}
	if after = strings.TrimSpace(after); after != "" {
		q.Set("after", after)
	}
	path := PublicInternalSnapshotIndexPath + "?" + q.Encode()
	var resp SnapshotIndexQueryResponse
	if err := a.doControlPlaneJSON(reqCtx, "GET", path, path, nil, &resp); err != nil {
		return nil, false, err
	}
	return resp.Entries, true, nil
}
