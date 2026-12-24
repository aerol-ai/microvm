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

	"github.com/hashicorp/raft"
)

// enrollmentLeaderServer answers the leader's enrollment node read for the
// follower tests and keeps what it was sent.
type enrollmentLeaderServer struct {
	mu               sync.Mutex
	status           int
	body             string
	path, auth, peer string
}

func (s *enrollmentLeaderServer) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.path, s.auth, s.peer = r.URL.EscapedPath(), r.Header.Get("Authorization"), r.Header.Get(PeerNodeIDHeader)
	if s.status != 0 {
		w.WriteHeader(s.status)
	}
	_, _ = io.WriteString(w, s.body)
}

func (s *enrollmentLeaderServer) set(status int, body string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.status, s.body = status, body
}

// A follower asks the raft leader's copy about a node, on the leader's
// path, as itself, and reads every answer as the grant needs: the leader's
// view, an older leader (404), a leader that moved (503), or a failed read.
// A failed read is never "unknown": the grant answers 503, not 404.
func TestFollowerAsksTheLeaderForAnEnrollmentNode(t *testing.T) {
	follower, leaderID := newEgressInmemFollower(t)
	srv := &enrollmentLeaderServer{body: `{"may_be_server":false,"worker_or_gateway":true}`}
	hs := httptest.NewServer(srv)
	t.Cleanup(hs.Close)
	probe := func(internalURL string, client *http.Client) *Cluster {
		index := newGossipMemberIndex()
		if internalURL != "" {
			index.upsert(Member{NodeID: leaderID, InternalURL: internalURL, Alive: true})
		}
		c := &Cluster{nodeID: "eg-raft-follower", patToken: "pat", fsm: newPlacementFSM(), raft: &raftNode{raft: follower}, gossip: &gossipNode{memberIndex: index}}
		if client != nil {
			c.setInternalClient(client)
		}
		return c
	}
	c := probe(hs.URL, hs.Client())
	ctx := context.Background()

	// The follower's own copy knows no such node; the answer is the leader's.
	if own := c.EnrollmentNode("pod-9"); own.WorkerOrGateway {
		t.Fatalf("harness: the follower's own copy knows pod-9: %+v", own)
	}
	view, err := c.LeaderEnrollmentNode(ctx, " pod 9 ")
	if err != nil || view != (EnrollmentNodeView{WorkerOrGateway: true}) {
		t.Fatalf("LeaderEnrollmentNode = %+v, %v", view, err)
	}
	srv.mu.Lock()
	path, auth, peer := srv.path, srv.auth, srv.peer
	srv.mu.Unlock()
	if path != PublicInternalEnrollmentNodePath+"pod%209" || auth != "Bearer pat" || peer != "eg-raft-follower" {
		t.Fatalf("leader saw path %q, Authorization %q, peer %q", path, auth, peer)
	}

	for _, tc := range []struct {
		name   string
		status int
		body   string
		want   error  // errors.Is target, or nil to match text
		text   string // part of the error text
	}{
		{name: "a server", status: http.StatusOK, body: `{"may_be_server":true}`},
		{name: "an older leader", status: http.StatusNotFound, body: "404 page not found", want: ErrLeaderLacksEnrollmentRead},
		{name: "leader moved", status: http.StatusServiceUnavailable, body: "cluster: not leader", want: ErrNotLeader},
		{name: "server error", status: http.StatusInternalServerError, body: "boom", text: "status 500"},
		{name: "bad id", status: http.StatusBadRequest, body: "invalid node id", text: "status 400"},
		{name: "garbled", status: http.StatusOK, body: "{not-json", text: "decode leader enrollment node read"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			srv.set(tc.status, tc.body)
			view, err := c.LeaderEnrollmentNode(ctx, "pod-9")
			switch {
			case tc.want == nil && tc.text == "":
				if err != nil || view != (EnrollmentNodeView{MayBeServer: true}) {
					t.Fatalf("= %+v, %v", view, err)
				}
			case tc.want != nil && !errors.Is(err, tc.want):
				t.Fatalf("err = %v, want %v", err, tc.want)
			case tc.text != "" && (err == nil || !strings.Contains(err.Error(), tc.text)):
				t.Fatalf("err = %v, want it to mention %q", err, tc.text)
			}
			if err != nil && view != (EnrollmentNodeView{}) {
				t.Fatalf("a failed read came back with a view: %+v", view)
			}
		})
	}

	// No address for the leader, or no internal client: fail closed.
	for name, c := range map[string]*Cluster{
		"no leader address":  probe("", hs.Client()),
		"no internal client": probe(hs.URL, nil),
	} {
		if _, err := c.LeaderEnrollmentNode(ctx, "pod-9"); !errors.Is(err, ErrPeerInternalURLRequired) {
			t.Fatalf("%s: err = %v, want ErrPeerInternalURLRequired", name, err)
		}
	}
	// A leader that cannot be reached, or whose address is not a URL, is a
	// failed read, never an older leader.
	gone := httptest.NewServer(http.NotFoundHandler())
	goneURL := gone.URL
	gone.Close()
	for name, c := range map[string]*Cluster{
		"unreachable": probe(goneURL, hs.Client()),
		"bad address": probe("http://[::1", hs.Client()),
	} {
		_, err := c.LeaderEnrollmentNode(ctx, "pod-9")
		if err == nil || errors.Is(err, ErrLeaderLacksEnrollmentRead) || !strings.Contains(err.Error(), "leader enrollment node read") {
			t.Fatalf("%s: err = %v, want a failed leader read", name, err)
		}
	}
}

// A server that knows of no leader (an election) has no copy to ask: the
// read fails with ErrNotLeader, and a server with no raft at all answers
// from its own copy, which is the whole truth.
func TestEnrollmentNodeLeaderReadWithNoLeader(t *testing.T) {
	_, lone := raft.NewInmemTransport("lone")
	c := &Cluster{nodeID: "lone", fsm: newPlacementFSM(), raft: &raftNode{raft: newEgressInmemRaft(t, "lone", lone, nil, 30*time.Second)}}
	if _, err := c.LeaderEnrollmentNode(context.Background(), "pod-9"); !errors.Is(err, ErrNotLeader) {
		t.Fatalf("err = %v, want ErrNotLeader", err)
	}
	solo := &Cluster{nodeID: "solo", fsm: newPlacementFSM()}
	if got, err := solo.LeaderEnrollmentNode(context.Background(), "pod-9"); err != nil || got != solo.EnrollmentNode("pod-9") {
		t.Fatalf("no raft: %+v, %v; want its own copy %+v", got, err, solo.EnrollmentNode("pod-9"))
	}
}

// Both leader reads put the node ID in the leader's path, escaped: an ID
// holding ?, #, / or % would otherwise reach the leader as another ID (or
// as no route, which reads as an older leader). The leader here routes as
// the server does, with a {id} pattern, and hands back the ID it read.
// (Round 4 of the #1965 review: nothing pinned the escape.)
func TestLeaderReadsCarryTheNodeIDExactly(t *testing.T) {
	follower, leaderID := newEgressInmemFollower(t)
	var (
		mu   sync.Mutex
		seen []string
	)
	saw := func(r *http.Request) string {
		id := r.PathValue("id")
		mu.Lock()
		defer mu.Unlock()
		seen = append(seen, id)
		return id
	}
	mux := http.NewServeMux()
	mux.HandleFunc("GET "+PublicInternalEnrollmentNodePath+"{id}", func(w http.ResponseWriter, r *http.Request) {
		saw(r)
		_, _ = io.WriteString(w, `{"worker_or_gateway":true}`)
	})
	mux.HandleFunc("GET "+PublicInternalNodeDetailPath+"{id}", func(w http.ResponseWriter, r *http.Request) {
		_ = json.NewEncoder(w).Encode(LeaderNodeDetailAnswer{Known: true, Detail: NodeDetail{Member: Member{NodeID: saw(r)}}})
	})
	hs := httptest.NewServer(mux)
	t.Cleanup(hs.Close)
	index := newGossipMemberIndex()
	index.upsert(Member{NodeID: leaderID, InternalURL: hs.URL, Alive: true})
	c := &Cluster{nodeID: "eg-raft-follower", patToken: "pat", fsm: newPlacementFSM(), raft: &raftNode{raft: follower}, gossip: &gossipNode{memberIndex: index}}
	c.setInternalClient(hs.Client())
	ctx := context.Background()
	for _, id := range []string{"a?b", "a#b", "a/b", "a%2Fb", "50%", "a b"} {
		mu.Lock()
		seen = nil
		mu.Unlock()
		if v, err := c.LeaderEnrollmentNode(ctx, id); err != nil || !v.WorkerOrGateway {
			t.Errorf("%q: LeaderEnrollmentNode = %+v, %v", id, v, err)
		}
		if d, err := c.NodeDetail(ctx, id, 0); err != nil || d.NodeID != id {
			t.Errorf("%q: NodeDetail = %+v, %v", id, d, err)
		}
		mu.Lock()
		got := append([]string(nil), seen...)
		mu.Unlock()
		if len(got) != 2 || got[0] != id || got[1] != id {
			t.Errorf("%q: the leader read the IDs %q", id, got)
		}
	}
}

// The leader's own-copy enrollment read waits for its term's barrier: a
// new leader's copy may not yet hold a worker the old leader admitted, and
// its "unknown" reaches the operator as a 404 it takes as done.
func TestLeaderEnrollmentNodeWaitsForTheTermBarrier(t *testing.T) {
	ctx := context.Background()
	ready := newHookLeader(9)
	if view, err := ready.LeaderEnrollmentNode(ctx, "pod-9"); err != nil || view != ready.EnrollmentNode("pod-9") || ready.barriers.Load() != 1 {
		t.Fatalf("ready: %+v, %v after %d barriers", view, err, ready.barriers.Load())
	}
	unready := newHookLeader(9)
	unready.barrierErr = errors.New("quorum lost")
	if _, err := unready.LeaderEnrollmentNode(ctx, "pod-9"); !errors.Is(err, ErrLeaderReadNotReady) {
		t.Fatalf("not ready: %v, want ErrLeaderReadNotReady", err)
	}
}
