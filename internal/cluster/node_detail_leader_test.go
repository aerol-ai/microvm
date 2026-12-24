package cluster

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/aerol-ai/microvm/internal/config"
	"github.com/hashicorp/raft"
)

// nodeDetailLeaderServer answers the leader's node detail read for the
// follower tests, and keeps what it was sent and how often.
type nodeDetailLeaderServer struct {
	mu                      sync.Mutex
	status                  int
	body                    string
	calls                   int
	path, query, auth, peer string
}

func (s *nodeDetailLeaderServer) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.calls++
	s.path, s.query = r.URL.EscapedPath(), r.URL.RawQuery
	s.auth, s.peer = r.Header.Get("Authorization"), r.Header.Get(PeerNodeIDHeader)
	if s.status != 0 {
		w.WriteHeader(s.status)
	}
	_, _ = io.WriteString(w, s.body)
}

func (s *nodeDetailLeaderServer) answer(t *testing.T, status int, ans any) {
	t.Helper()
	body, ok := ans.(string)
	if !ok {
		b, err := json.Marshal(ans)
		if err != nil {
			t.Fatal(err)
		}
		body = string(b)
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	s.status, s.body, s.calls = status, body, 0
}

func (s *nodeDetailLeaderServer) called() int {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.calls
}

// A follower that does not know a node asks the raft leader's copy before
// it answers "unknown" (#1990). The leader's answer stands: known, unknown
// or deleted. An older leader (404) leaves this server's own "unknown", as
// before. A leader that cannot be asked is ErrNodeLeaderUnasked, which the
// API answers 503 with Retry-After: never the 404 the operator takes as
// "owns nothing".
func TestFollowerNodeDetailAsksTheLeader(t *testing.T) {
	follower, leaderID := newEgressInmemFollower(t)
	srv := &nodeDetailLeaderServer{}
	hs := httptest.NewServer(srv)
	t.Cleanup(hs.Close)
	newFollower := func(internalURL string) *Cluster {
		index := newGossipMemberIndex()
		if internalURL != "" {
			index.upsert(Member{NodeID: leaderID, InternalURL: internalURL, Alive: true})
		}
		index.upsert(Member{NodeID: "wkr-known", Alive: true})
		c := &Cluster{nodeID: "eg-raft-follower", patToken: "pat", fsm: newPlacementFSM(), raft: &raftNode{raft: follower}, gossip: &gossipNode{memberIndex: index}}
		c.setInternalClient(hs.Client())
		return c
	}
	c := newFollower(hs.URL)
	ctx := context.Background()
	leaderSees := NodeDetail{Member: Member{NodeID: "pod 9", Alive: true}, SandboxesOwned: 2, SandboxIDs: []string{"sb-a"}}

	srv.answer(t, http.StatusOK, LeaderNodeDetailAnswer{Known: true, Detail: leaderSees})
	d, err := c.NodeDetail(ctx, " pod 9 ", 3)
	if err != nil || d.NodeID != "pod 9" || !d.Alive || d.SandboxesOwned != 2 || len(d.SandboxIDs) != 1 {
		t.Fatalf("NodeDetail = %+v, %v; want the leader's", d, err)
	}
	srv.mu.Lock()
	path, query, auth, peer := srv.path, srv.query, srv.auth, srv.peer
	srv.mu.Unlock()
	if path != PublicInternalNodeDetailPath+"pod%209" || query != "sandboxes=3" || auth != "Bearer pat" || peer != "eg-raft-follower" {
		t.Fatalf("leader saw %q ?%q, Authorization %q, peer %q", path, query, auth, peer)
	}
	// LeaderNodeDetail on a follower always asks, even about a node this
	// server knows: the reads beside NodeDetail want the leader's view.
	if d, err := c.LeaderNodeDetail(ctx, "wkr-known", 0); err != nil || d.NodeID != "pod 9" {
		t.Fatalf("LeaderNodeDetail on a follower = %+v, %v; want the leader's", d, err)
	}

	for _, tc := range []struct {
		name    string
		status  int
		ans     any
		want    error // errors.Is target
		unasked bool  // ErrNodeLeaderUnasked: the API's 503
	}{
		{"the leader does not know it either", http.StatusOK, LeaderNodeDetailAnswer{}, ErrUnknownNode, false},
		{"the leader deleted it", http.StatusOK, LeaderNodeDetailAnswer{Deleted: true}, ErrNodeDeleted, false},
		{"an older leader", http.StatusNotFound, "404 page not found", ErrUnknownNode, false},
		{"the leader moved", http.StatusServiceUnavailable, "cluster: not leader", ErrNodeLeaderUnasked, true},
		{"the leader failed", http.StatusInternalServerError, "boom", ErrNodeLeaderUnasked, true},
		{"a garbled answer", http.StatusOK, "{not-json", ErrNodeLeaderUnasked, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			srv.answer(t, tc.status, tc.ans)
			d, err := c.NodeDetail(ctx, "pod-9", 0)
			if !errors.Is(err, tc.want) || errors.Is(err, ErrNodeLeaderUnasked) != tc.unasked || d.NodeID != "" {
				t.Fatalf("= %+v, %v; want %v (unasked %v)", d, err, tc.want, tc.unasked)
			}
			if srv.called() != 1 {
				t.Fatalf("the leader was asked %d times", srv.called())
			}
		})
	}

	// Only a miss asks. A node this follower knows, an empty id, a node it
	// holds a deny record for and a copy still catching up are answered
	// here, with no call.
	srv.answer(t, http.StatusOK, LeaderNodeDetailAnswer{Known: true, Detail: leaderSees})
	if d, err := c.NodeDetail(ctx, "wkr-known", 0); err != nil || d.NodeID != "wkr-known" {
		t.Fatalf("known here: %+v, %v", d, err)
	}
	if _, err := c.NodeDetail(ctx, " ", 0); !errors.Is(err, ErrUnknownNode) {
		t.Fatalf("empty id: %v", err)
	}
	applyOp(t, c.fsm, command{Op: opDenyNode, StampUnixNano: 1, NodeDeny: &NodeDenyRecord{NodeID: "wkr-gone", Role: config.NodeRoleWorker}})
	if _, err := c.NodeDetail(ctx, "wkr-gone", 0); !errors.Is(err, ErrNodeDeleted) {
		t.Fatalf("deleted here: %v", err)
	}
	c.catchingUp.Store(true)
	if _, err := c.NodeDetail(ctx, "pod-9", 0); !errors.Is(err, ErrNotCaughtUp) {
		t.Fatalf("catching up: %v", err)
	}
	c.catchingUp.Store(false)
	if n := srv.called(); n != 0 {
		t.Fatalf("the leader was asked %d times for answers this server has", n)
	}

	// No address for the leader, or a leader that cannot be reached: the
	// API's 503, never "unknown".
	gone := httptest.NewServer(http.NotFoundHandler())
	goneURL := gone.URL
	gone.Close()
	for name, fc := range map[string]*Cluster{"no leader address": newFollower(""), "unreachable": newFollower(goneURL)} {
		if _, err := fc.NodeDetail(ctx, "pod-9", 0); !errors.Is(err, ErrNodeLeaderUnasked) || errors.Is(err, ErrUnknownNode) {
			t.Fatalf("%s: %v, want ErrNodeLeaderUnasked", name, err)
		}
	}
}

// With no leader to ask (an election), a miss is ErrNodeLeaderUnasked. The
// leader itself, and a server with no raft (single node: its copy is the
// whole truth), answer "unknown" from their own copy with no call, as
// before.
func TestNodeDetailWithNoLeaderOrOnTheLeader(t *testing.T) {
	ctx := context.Background()
	_, lone := raft.NewInmemTransport("lone")
	electing := &Cluster{nodeID: "lone", fsm: newPlacementFSM(), raft: &raftNode{raft: newEgressInmemRaft(t, "lone", lone, nil, 30*time.Second)}}
	if _, err := electing.NodeDetail(ctx, "pod-9", 0); !errors.Is(err, ErrNodeLeaderUnasked) || !strings.Contains(err.Error(), ErrNotLeader.Error()) {
		t.Fatalf("no leader: %v", err)
	}

	_, st := raft.NewInmemTransport("solo")
	solo := newEgressInmemRaft(t, "solo", st, []raft.Server{{ID: "solo", Address: "solo", Suffrage: raft.Voter}}, 50*time.Millisecond)
	deadline := time.Now().Add(10 * time.Second)
	for solo.State() != raft.Leader {
		if time.Now().After(deadline) {
			t.Fatal("the one-voter raft never led")
		}
		time.Sleep(10 * time.Millisecond)
	}
	for name, c := range map[string]*Cluster{
		"the leader": {nodeID: "solo", fsm: newPlacementFSM(), raft: &raftNode{raft: solo}},
		"no raft":    {nodeID: "single", fsm: newPlacementFSM()},
	} {
		if _, err := c.NodeDetail(ctx, "pod-9", 0); !errors.Is(err, ErrUnknownNode) || errors.Is(err, ErrNodeLeaderUnasked) {
			t.Fatalf("%s: %v, want its own ErrUnknownNode", name, err)
		}
		if _, err := c.LeaderNodeDetail(ctx, "pod-9", 0); !errors.Is(err, ErrUnknownNode) {
			t.Fatalf("%s: the leader read %v, want its own copy's answer", name, err)
		}
	}
}

// The leader's node reads wait for its term's barrier when they answer
// from its own copy: LeaderNodeDetail always, NodeDetail when the copy does
// not know the node. NodeDetail's other answers are this server's own, as
// on any server, and run no barrier.
func TestLeaderNodeReadsWaitForTheTermBarrier(t *testing.T) {
	ctx := context.Background()
	for _, tc := range []struct {
		name         string
		barrierErr   error
		read         func(c *Cluster) error
		want         error
		wantBarriers int32
	}{
		{name: "the leader read, ready", read: func(c *Cluster) error { _, err := c.LeaderNodeDetail(ctx, "pod-9", 0); return err }, want: ErrUnknownNode, wantBarriers: 1},
		{name: "the leader read, not ready", barrierErr: errors.New("quorum lost"), read: func(c *Cluster) error { _, err := c.LeaderNodeDetail(ctx, "pod-9", 0); return err }, want: ErrLeaderReadNotReady, wantBarriers: 1},
		{name: "a node the leader does not know, ready", read: func(c *Cluster) error { _, err := c.NodeDetail(ctx, "pod-9", 0); return err }, want: ErrUnknownNode, wantBarriers: 1},
		{name: "a node the leader does not know, not ready", barrierErr: errors.New("quorum lost"), read: func(c *Cluster) error { _, err := c.NodeDetail(ctx, "pod-9", 0); return err }, want: ErrNodeLeaderUnasked, wantBarriers: 1},
		{name: "an empty node id is its own answer", barrierErr: errors.New("quorum lost"), read: func(c *Cluster) error { _, err := c.NodeDetail(ctx, " ", 0); return err }, want: ErrUnknownNode},
	} {
		h := newHookLeader(6)
		h.barrierErr = tc.barrierErr
		err := tc.read(h.Cluster)
		if !errors.Is(err, tc.want) || tc.want == ErrNodeLeaderUnasked && errors.Is(err, ErrUnknownNode) {
			t.Errorf("%s: %v, want %v", tc.name, err, tc.want)
		}
		if got := h.barriers.Load(); got != tc.wantBarriers {
			t.Errorf("%s: %d barriers, want %d", tc.name, got, tc.wantBarriers)
		}
	}
}
