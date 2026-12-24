package cluster

import (
	"context"
	"encoding/base64"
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

// leaderLookupServer answers placement reads for the leader-read tests. It
// refuses any read that does not ask for the leader's copy, so a test that
// passes proves the query was sent on the path that is actually dialled.
type leaderLookupServer struct {
	mu      sync.Mutex
	status  int
	body    string // overrides the lookups below when set
	lookups map[string]PlacementLookupResponse
	auth    string
	peer    string
}

func (s *leaderLookupServer) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if r.URL.RawQuery != LeaderReadQuery {
		http.Error(w, "the read did not ask for the leader's copy", http.StatusBadRequest)
		return
	}
	s.auth, s.peer = r.Header.Get("Authorization"), r.Header.Get(PeerNodeIDHeader)
	if s.status != 0 {
		w.WriteHeader(s.status)
		_, _ = io.WriteString(w, s.body)
		return
	}
	lookup, ok := s.lookups[r.URL.Path]
	if !ok {
		http.NotFound(w, r)
		return
	}
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(lookup)
}

func (s *leaderLookupServer) set(status int, body string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.status, s.body = status, body
}

func newLeaderLookupServer() *leaderLookupServer {
	byName := func(key string) string {
		return PublicInternalPlacementByNamePath + base64.RawURLEncoding.EncodeToString([]byte(key))
	}
	moved := PlacementLookupResponse{
		SandboxID: "sb-1",
		Placement: Placement{SandboxID: "sb-1", OwnerNodeID: "worker-b", OwnerRef: "acct-a", OwnerEpoch: 42},
		Owner:     OwnerInfo{NodeID: "worker-b", APIURL: "http://worker-b", InternalURL: "https://worker-b:7002"},
	}
	return &leaderLookupServer{lookups: map[string]PlacementLookupResponse{
		PublicInternalPlacementPath + "sb-1": moved,
		PublicInternalPlacementPath + "sb-self": {
			SandboxID: "sb-self",
			Placement: Placement{SandboxID: "sb-self", OwnerNodeID: "worker-self", OwnerEpoch: 7},
			Owner:     OwnerInfo{NodeID: "worker-self"},
		},
		PublicInternalPlacementPath + "sb-orphan": {
			SandboxID: "sb-orphan",
			Placement: Placement{SandboxID: "sb-orphan", OwnerRef: "acct-a", OwnerEpoch: 9},
			Orphaned:  true,
		},
		byName(QualifiedSandboxName("acct-a", "box")): moved,
	}}
}

// A worker's leader read asks for the leader's copy on every path it dials,
// by id and by name, and reads the answer the way OwnerOf does.
func TestAgentLeaderReadsAskForTheLeadersCopy(t *testing.T) {
	srv := newLeaderLookupServer()
	agent := newAgentControlPlaneHarness(t, srv)
	ctx := context.Background()

	p, owner, err := agent.LeaderOwnerOf(ctx, "sb-1")
	if err != nil || p.OwnerRef != "acct-a" || owner.NodeID != "worker-b" || owner.Epoch != 42 || owner.IsSelf || owner.InternalURL == "" {
		t.Fatalf("LeaderOwnerOf(sb-1) = %+v, %+v, %v", p, owner, err)
	}
	if _, owner, err := agent.LeaderOwnerOf(ctx, "sb-self"); err != nil || !owner.IsSelf || owner.Epoch != 7 {
		t.Fatalf("LeaderOwnerOf(sb-self) = %+v, %v; want IsSelf at epoch 7", owner, err)
	}
	// An orphan's placement still comes back, for the tenant check.
	if p, _, err := agent.LeaderOwnerOf(ctx, "sb-orphan"); !errors.Is(err, ErrOrphaned) || p.OwnerRef != "acct-a" {
		t.Fatalf("LeaderOwnerOf(sb-orphan) = %+v, %v; want the placement and ErrOrphaned", p, err)
	}
	if _, _, err := agent.LeaderOwnerOf(ctx, "sb-gone"); !errors.Is(err, ErrUnknownSandbox) {
		t.Fatalf("LeaderOwnerOf(sb-gone) err = %v, want ErrUnknownSandbox", err)
	}

	id, owner, err := agent.LeaderOwnerOfName(ctx, "acct-a", "box")
	if err != nil || id != "sb-1" || owner.NodeID != "worker-b" || owner.Epoch != 42 {
		t.Fatalf("LeaderOwnerOfName(acct-a, box) = %q, %+v, %v", id, owner, err)
	}
	// Another tenant's namespace holds no such name; the plain key is not
	// there either.
	if _, _, err := agent.LeaderOwnerOfName(ctx, "acct-b", "box"); !errors.Is(err, ErrUnknownSandbox) {
		t.Fatalf("LeaderOwnerOfName(acct-b, box) err = %v, want ErrUnknownSandbox", err)
	}

	// A read that fails is an error, never "unknown": the router answers a
	// retryable 503 for it, not a 404.
	srv.set(http.StatusInternalServerError, "boom")
	if _, _, err := agent.LeaderOwnerOf(ctx, "sb-1"); err == nil || errors.Is(err, ErrUnknownSandbox) {
		t.Fatalf("failed read err = %v, want an error that is not ErrUnknownSandbox", err)
	}
	if _, _, err := agent.LeaderOwnerOfName(ctx, "acct-a", "box"); err == nil || errors.Is(err, ErrUnknownSandbox) {
		t.Fatalf("failed name read err = %v, want an error that is not ErrUnknownSandbox", err)
	}
}

// A server with no raft (one process holds the whole FSM), or the leader
// itself, answers a leader read from its own copy: one read gives the
// placement for the tenant check and the owner.
func TestClusterLeaderReadFromItsOwnCopy(t *testing.T) {
	c := &Cluster{nodeID: "srv-1", fsm: newPlacementFSM(), gossip: &gossipNode{memberIndex: newGossipMemberIndex()}}
	c.fsm.placements["sb-1"] = Placement{SandboxID: "sb-1", OwnerNodeID: "worker-b", OwnerRef: "acct-a", OwnerEpoch: 42, OwnerAPIURL: "http://worker-b"}
	c.fsm.placements["sb-here"] = Placement{SandboxID: "sb-here", OwnerNodeID: "srv-1", OwnerEpoch: 5}
	c.fsm.placements["sb-orphan"] = Placement{SandboxID: "sb-orphan", OwnerRef: "acct-a"}
	c.fsm.placements["sb-named"] = Placement{SandboxID: "sb-named", OwnerNodeID: "worker-b", OwnerRef: "acct-a", Name: "box", OwnerEpoch: 3}
	c.fsm.nameIndex[QualifiedSandboxName("acct-a", "box")] = "sb-named"
	c.fsm.placements["sb-named-orphan"] = Placement{SandboxID: "sb-named-orphan", OwnerRef: "acct-a", Name: "gone-box"}
	c.fsm.nameIndex[QualifiedSandboxName("acct-a", "gone-box")] = "sb-named-orphan"
	ctx := context.Background()

	p, owner, err := c.LeaderOwnerOf(ctx, "sb-1")
	if err != nil || p.OwnerRef != "acct-a" || owner.NodeID != "worker-b" || owner.Epoch != 42 || owner.IsSelf {
		t.Fatalf("LeaderOwnerOf(sb-1) = %+v, %+v, %v", p, owner, err)
	}
	if _, owner, err := c.LeaderOwnerOf(ctx, "sb-here"); err != nil || !owner.IsSelf {
		t.Fatalf("LeaderOwnerOf(sb-here) = %+v, %v; want IsSelf", owner, err)
	}
	if p, _, err := c.LeaderOwnerOf(ctx, "sb-orphan"); !errors.Is(err, ErrOrphaned) || p.OwnerRef != "acct-a" {
		t.Fatalf("LeaderOwnerOf(sb-orphan) = %+v, %v; want the placement and ErrOrphaned", p, err)
	}
	if _, _, err := c.LeaderOwnerOf(ctx, "sb-gone"); !errors.Is(err, ErrUnknownSandbox) {
		t.Fatalf("LeaderOwnerOf(sb-gone) err = %v, want ErrUnknownSandbox", err)
	}
	if id, owner, err := c.LeaderOwnerOfName(ctx, "acct-a", "box"); err != nil || id != "sb-named" || owner.NodeID != "worker-b" {
		t.Fatalf("LeaderOwnerOfName = %q, %+v, %v", id, owner, err)
	}
	// A name whose sandbox lost its owner comes back with the id, so a
	// delete can still find the placement (destroyAbandoned).
	if id, _, err := c.LeaderOwnerOfName(ctx, "acct-a", "gone-box"); !errors.Is(err, ErrOrphaned) || id != "sb-named-orphan" {
		t.Fatalf("LeaderOwnerOfName(gone-box) = %q, %v; want the id and ErrOrphaned", id, err)
	}

	// Before its view has caught up after a restart, a miss is a guess, not
	// "no such sandbox".
	c.catchingUp.Store(true)
	if _, _, err := c.LeaderOwnerOf(ctx, "sb-gone"); !errors.Is(err, ErrNotCaughtUp) {
		t.Fatalf("catching-up miss err = %v, want ErrNotCaughtUp", err)
	}
}

// A follower asks the leader over the node-pinned channel, with its node id
// and the cluster token, and reads every answer the leader can give.
func TestClusterFollowerLeaderReadAsksTheLeader(t *testing.T) {
	follower, leaderID := newEgressInmemFollower(t)
	srv := newLeaderLookupServer()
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

	// The follower's own copy is empty: every answer below is the leader's.
	p, owner, err := c.LeaderOwnerOf(ctx, "sb-1")
	if err != nil || p.OwnerRef != "acct-a" || owner.NodeID != "worker-b" || owner.Epoch != 42 {
		t.Fatalf("LeaderOwnerOf(sb-1) = %+v, %+v, %v", p, owner, err)
	}
	srv.mu.Lock()
	auth, peer := srv.auth, srv.peer
	srv.mu.Unlock()
	if auth != "Bearer pat" || peer != "eg-raft-follower" {
		t.Fatalf("leader saw Authorization %q and peer %q", auth, peer)
	}
	if _, _, err := c.LeaderOwnerOf(ctx, "sb-orphan"); !errors.Is(err, ErrOrphaned) {
		t.Fatalf("LeaderOwnerOf(sb-orphan) err = %v, want ErrOrphaned", err)
	}
	if _, _, err := c.LeaderOwnerOf(ctx, "sb-gone"); !errors.Is(err, ErrUnknownSandbox) {
		t.Fatalf("LeaderOwnerOf(sb-gone) err = %v, want ErrUnknownSandbox", err)
	}
	if id, owner, err := c.LeaderOwnerOfName(ctx, "acct-a", "box"); err != nil || id != "sb-1" || owner.NodeID != "worker-b" {
		t.Fatalf("LeaderOwnerOfName = %q, %+v, %v", id, owner, err)
	}
	if _, _, err := c.LeaderOwnerOfName(ctx, "acct-b", "box"); !errors.Is(err, ErrUnknownSandbox) {
		t.Fatalf("LeaderOwnerOfName(acct-b) err = %v, want ErrUnknownSandbox", err)
	}

	for _, tc := range []struct {
		name   string
		status int
		body   string
		want   error  // errors.Is target, or nil to match text
		text   string // part of the error text
	}{
		{name: "leader moved", status: http.StatusServiceUnavailable, body: "cluster: not leader", want: ErrNotLeader},
		{name: "server error", status: http.StatusInternalServerError, body: "boom", text: "status 500"},
		{name: "garbled", status: http.StatusOK, body: "{not-json", text: "decode leader placement read"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			srv.set(tc.status, tc.body)
			defer srv.set(0, "")
			_, _, err := c.LeaderOwnerOf(ctx, "sb-1")
			if tc.want != nil && !errors.Is(err, tc.want) {
				t.Fatalf("err = %v, want %v", err, tc.want)
			}
			if tc.text != "" && (err == nil || !strings.Contains(err.Error(), tc.text)) {
				t.Fatalf("err = %v, want it to mention %q", err, tc.text)
			}
			if errors.Is(err, ErrUnknownSandbox) {
				t.Fatalf("a failed read became ErrUnknownSandbox: %v", err)
			}
		})
	}

	// No address for the leader, or no internal client: the read fails
	// closed instead of falling back to the follower's own copy.
	for name, c := range map[string]*Cluster{
		"no leader address":  probe("", hs.Client()),
		"no internal client": probe(hs.URL, nil),
	} {
		if _, _, err := c.LeaderOwnerOf(ctx, "sb-1"); !errors.Is(err, ErrPeerInternalURLRequired) {
			t.Fatalf("%s: err = %v, want ErrPeerInternalURLRequired", name, err)
		}
		if _, err := c.AuthoritativePlacementsByIDs(ctx, []string{"sb-1"}); !errors.Is(err, ErrPeerInternalURLRequired) {
			t.Fatalf("%s: batch err = %v, want ErrPeerInternalURLRequired", name, err)
		}
	}
	if _, _, err := (&Cluster{}).leaderPlacementRead(ctx, placementPath("sb-1", true)); err == nil {
		t.Fatal("a Cluster with no FSM read a placement")
	}

	// A leader that cannot be reached, or whose address is not a URL, is a
	// failed read, never "no such sandbox".
	gone := httptest.NewServer(http.NotFoundHandler())
	goneURL := gone.URL
	gone.Close()
	for name, c := range map[string]*Cluster{
		"unreachable": probe(goneURL, hs.Client()),
		"bad address": probe("http://[::1", hs.Client()),
	} {
		_, _, err := c.LeaderOwnerOf(ctx, "sb-1")
		if err == nil || errors.Is(err, ErrUnknownSandbox) || !strings.Contains(err.Error(), "leader placement read") {
			t.Fatalf("%s: err = %v, want a failed leader read", name, err)
		}
	}
}

// A server that knows of no leader (an election in progress) has no copy to
// trust: the read fails with ErrNotLeader and the router answers 503.
func TestClusterLeaderReadWithNoLeader(t *testing.T) {
	_, lone := raft.NewInmemTransport("lone")
	c := &Cluster{nodeID: "lone", fsm: newPlacementFSM(), raft: &raftNode{raft: newEgressInmemRaft(t, "lone", lone, nil, 30*time.Second)}}
	if _, _, err := c.LeaderOwnerOf(context.Background(), "sb-1"); !errors.Is(err, ErrNotLeader) {
		t.Fatalf("err = %v, want ErrNotLeader", err)
	}
	if _, _, err := c.LeaderOwnerOfName(context.Background(), "acct-a", "box"); !errors.Is(err, ErrNotLeader) {
		t.Fatalf("name err = %v, want ErrNotLeader", err)
	}
	// The lifecycle reconciler's batch leader read and the leader address
	// say the same: no leader, no answer.
	if _, err := c.AuthoritativePlacementsByIDs(context.Background(), []string{"sb-1"}); !errors.Is(err, ErrNotLeader) {
		t.Fatalf("batch err = %v, want ErrNotLeader", err)
	}
	if got := c.LeaderAPIURL(); got != "" {
		t.Fatalf("LeaderAPIURL = %q, want empty", got)
	}
}

// The leader's own-copy owner reads wait for its term's barrier
// (LeaderReadReady): right after an election its copy can name the owner
// from before a failover, and the router would route to it or answer 404.
// A refused barrier is an error the router answers 503, never the copy.
func TestClusterLeaderOwnerReadsWaitForTheTermBarrier(t *testing.T) {
	ctx := context.Background()
	for _, tc := range []struct {
		name       string
		barrierErr error
		want       error
	}{
		{name: "ready", want: nil},
		{name: "not ready", barrierErr: errors.New("quorum lost"), want: ErrLeaderReadNotReady},
	} {
		h := newHookLeader(4)
		h.barrierErr = tc.barrierErr
		h.fsm.placements["sb-1"] = Placement{SandboxID: "sb-1", OwnerNodeID: "worker-b", OwnerRef: "acct-a", Name: "box", OwnerEpoch: 2}
		h.fsm.nameIndex[QualifiedSandboxName("acct-a", "box")] = "sb-1"

		_, owner, err := h.LeaderOwnerOf(ctx, "sb-1")
		if tc.want == nil && (err != nil || owner.NodeID != "worker-b") || tc.want != nil && (!errors.Is(err, tc.want) || owner.NodeID != "") {
			t.Errorf("%s: LeaderOwnerOf = %+v, %v; want %v", tc.name, owner, err, tc.want)
		}
		id, owner, err := h.LeaderOwnerOfName(ctx, "acct-a", "box")
		if tc.want == nil && (err != nil || id != "sb-1" || owner.NodeID != "worker-b") || tc.want != nil && (!errors.Is(err, tc.want) || id != "") {
			t.Errorf("%s: LeaderOwnerOfName = %q, %+v, %v; want %v", tc.name, id, owner, err, tc.want)
		}
		if got := h.barriers.Load(); tc.want == nil && got != 1 || tc.want != nil && got != 2 {
			t.Errorf("%s: %d barriers; a ready term runs one, a refused term one per read", tc.name, got)
		}
	}
}
