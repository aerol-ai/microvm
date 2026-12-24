package cluster

import (
	"context"
	"encoding/base64"
	"fmt"
	"io"
	"net/http"
	"strings"

	"github.com/hashicorp/raft"
)

// Placement reads from the raft leader's copy, for request routing (F7).
//
// A worker or ingress node sends each placement read to whichever server
// answers first, and a follower answers from its own copy, which can trail
// the leader by the entries it has not applied yet. A router that trusts
// such a copy can send a call to a node that no longer holds the sandbox. In
// a live EKS run (fu2, 2026-12-18) a DELETE sent right after its id was
// created again on another worker reached the old owner, which answered 404
// while the sandbox kept running on the new one. So when the node a forward
// reached says "not here", pkg/api/clusterroute routes the call once more
// from the leader's copy, which already holds every write a client has had
// an answer for.
//
// A leader read is a plain read of the leader's FSM, like the
// AuthoritativePlacementsByIDs the ownership lease sends: no raft barrier, so
// in the moment after an election a new leader may still be applying the
// last entries. It is asked only after a "not here", never on the hot path.

// LeaderReadQuery is the query a placement read carries to ask for the raft
// leader's copy. A follower on this build answers 503 and the agent asks the
// next server; a server on an older build ignores it and answers from its
// own copy, the answer every read got before.
const LeaderReadQuery = "authoritative=true"

// LeaderReader is a Client that can read one placement from the raft
// leader's copy. Agent and Cluster implement it; a client without it (Noop,
// test stubs) routes from its usual reads.
type LeaderReader interface {
	// LeaderOwnerOf is OwnerOf answered by the leader, with the placement
	// itself for the caller's tenant check. Errors as OwnerOf:
	// ErrUnknownSandbox, ErrOrphaned (the placement still comes back), or
	// a failed read.
	LeaderOwnerOf(ctx context.Context, sandboxID string) (Placement, OwnerInfo, error)
	// LeaderOwnerOfName is OwnerOfName answered by the leader.
	LeaderOwnerOfName(ctx context.Context, ownerRef, name string) (string, OwnerInfo, error)
}

// Both clients that route calls between nodes read the leader: without it a
// "not here" would route again from the same stale copy.
var (
	_ LeaderReader = (*Agent)(nil)
	_ LeaderReader = (*Cluster)(nil)
)

// placementPath is the placement read for sandboxID; leader asks for the
// leader's copy.
func placementPath(sandboxID string, leader bool) string {
	path := PublicInternalPlacementPath + sandboxID
	if leader {
		path += "?" + LeaderReadQuery
	}
	return path
}

// placementByNamePath is the placement read for one raw nameIndex key.
func placementByNamePath(key string, leader bool) string {
	path := PublicInternalPlacementByNamePath + base64.RawURLEncoding.EncodeToString([]byte(strings.TrimSpace(key)))
	if leader {
		path += "?" + LeaderReadQuery
	}
	return path
}

// LeaderOwnerOf asks the server tier for the leader's answer: a follower
// refuses the read (503) and doControlPlaneBytes moves on to the next
// server, so it costs one round trip per follower asked first.
func (a *Agent) LeaderOwnerOf(ctx context.Context, sandboxID string) (Placement, OwnerInfo, error) {
	lookup, ok, err := a.readPlacement(ctx, placementPath(sandboxID, true))
	if err != nil {
		return Placement{}, OwnerInfo{}, err
	}
	if !ok {
		return Placement{}, OwnerInfo{}, ErrUnknownSandbox
	}
	owner, err := ownerFromLookup(lookup, a.nodeID)
	return lookup.Placement, owner, err
}

// LeaderOwnerOfName is OwnerOfName with every key read from the leader.
func (a *Agent) LeaderOwnerOfName(ctx context.Context, ownerRef, name string) (string, OwnerInfo, error) {
	return ownerOfNameByKey(ownerRef, name, a.nodeID, func(key string) (PlacementLookupResponse, error) {
		return a.readPlacementByNameKey(ctx, placementByNamePath(key, true))
	})
}

// LeaderOwnerOf on a server: the leader (or a raft-less FSM, which is the
// whole truth) reads its own copy; a follower asks the leader the same read
// a worker sends.
func (c *Cluster) LeaderOwnerOf(ctx context.Context, sandboxID string) (Placement, OwnerInfo, error) {
	if c.readsOwnCopyAsLeader() {
		if err := c.LeaderReadReady(ctx); err != nil {
			return Placement{}, OwnerInfo{}, err
		}
		// The hot row: the router needs the owner, its epoch and the
		// tenant, never the recovery payload. One read answers all three,
		// so the tenant checked and the owner routed to are the same row.
		p, ok := c.fsm.getHot(sandboxID)
		if !ok {
			if !c.PlacementViewCaughtUp() {
				return Placement{}, OwnerInfo{}, ErrNotCaughtUp
			}
			return Placement{}, OwnerInfo{}, ErrUnknownSandbox
		}
		owner, err := c.ownerOfPlacement(p)
		return p, owner, err
	}
	lookup, ok, err := c.leaderPlacementRead(ctx, placementPath(sandboxID, true))
	if err != nil {
		return Placement{}, OwnerInfo{}, err
	}
	if !ok {
		return Placement{}, OwnerInfo{}, ErrUnknownSandbox
	}
	owner, err := ownerFromLookup(lookup, c.nodeID)
	return lookup.Placement, owner, err
}

// LeaderOwnerOfName is LeaderOwnerOf for a per-owner name.
func (c *Cluster) LeaderOwnerOfName(ctx context.Context, ownerRef, name string) (string, OwnerInfo, error) {
	if c.readsOwnCopyAsLeader() {
		if err := c.LeaderReadReady(ctx); err != nil {
			return "", OwnerInfo{}, err
		}
		return c.OwnerOfName(ownerRef, name)
	}
	return ownerOfNameByKey(ownerRef, name, c.nodeID, func(key string) (PlacementLookupResponse, error) {
		lookup, ok, err := c.leaderPlacementRead(ctx, placementByNamePath(key, true))
		if err == nil && !ok {
			err = ErrUnknownSandbox
		}
		return lookup, err
	})
}

// readsOwnCopyAsLeader reports whether this server's own FSM is the leader's
// copy: it is the raft leader, or it runs no raft at all.
func (c *Cluster) readsOwnCopyAsLeader() bool {
	if c == nil || c.raft == nil || c.raft.raft == nil {
		return true
	}
	return c.raft.raft.State() == raft.Leader
}

// leaderPlacementRead sends one placement read (path) to the leader over the
// node-pinned mTLS channel. found is false on a 404; a 503 (the node asked
// is no longer the leader, or is catching up) is ErrNotLeader.
func (c *Cluster) leaderPlacementRead(ctx context.Context, path string) (lookup PlacementLookupResponse, found bool, err error) {
	if c == nil || c.fsm == nil {
		return PlacementLookupResponse{}, false, fmt.Errorf("cluster: leader placement read unavailable")
	}
	ctx, cancel := context.WithTimeout(ctx, controlPlaneRequestTimeout)
	defer cancel()
	resp, err := c.leaderGet(ctx, path, "leader placement read")
	if err != nil {
		return PlacementLookupResponse{}, false, err
	}
	defer resp.Body.Close()
	switch resp.StatusCode {
	case http.StatusOK:
	case http.StatusNotFound:
		return PlacementLookupResponse{}, false, nil
	case http.StatusServiceUnavailable:
		return PlacementLookupResponse{}, false, ErrNotLeader
	default:
		msg, _ := io.ReadAll(io.LimitReader(resp.Body, 1024))
		return PlacementLookupResponse{}, false, fmt.Errorf("cluster: leader placement read: status %d: %s", resp.StatusCode, strings.TrimSpace(string(msg)))
	}
	if err := decodeControlPlaneJSON(resp.Body, &lookup); err != nil {
		return PlacementLookupResponse{}, false, fmt.Errorf("cluster: decode leader placement read: %w", err)
	}
	return lookup, true, nil
}

// leaderGet sends one GET (path) to the raft leader over the node-pinned
// mTLS channel, as this node, and returns the leader's answer for the
// caller to read and close. No leader known is ErrNotLeader; no address
// for it, or no internal client, is ErrPeerInternalURLRequired. what names
// the read in errors.
func (c *Cluster) leaderGet(ctx context.Context, path, what string) (*http.Response, error) {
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
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, strings.TrimRight(peerInternal, "/")+path, nil)
	if err != nil {
		return nil, fmt.Errorf("cluster: build %s: %w", what, err)
	}
	SetPeerNodeIDHeader(req, c.nodeID)
	if c.patToken != "" {
		setPeerPAT(req, c.patToken)
	}
	resp, err := DoPeer(c.ClientForPeer(leader), req)
	if err != nil {
		return nil, fmt.Errorf("cluster: %s: %w", what, err)
	}
	return resp, nil
}
