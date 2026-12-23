package cluster

import (
	"context"
	"net/http"
	"slices"
	"sync"
	"sync/atomic"
	"testing"

	"github.com/aerol-ai/microvm/internal/config"
)

func TestIsLeaderCall(t *testing.T) {
	for _, tc := range []struct {
		path string
		want bool
	}{
		{InternalAPIPath, true},
		{PublicInternalPlacementPath + "sb-1?" + LeaderReadQuery, true},
		{PublicInternalPlacementsByIDsPath + "?limit=5&" + LeaderReadQuery, true},
		{PublicInternalPlacementPath + "sb-1", false},
		{PublicInternalPlacementPath + "sb-1?authoritative=false", false},
		{PublicInternalPlacementPath + "sb-1?xauthoritative=true", false},
		{InternalAPIPath + "/x", false},
		{PublicInternalApplyPath, false},
	} {
		if got := isLeaderCall(tc.path); got != tc.want {
			t.Errorf("isLeaderCall(%q) = %v, want %v", tc.path, got, tc.want)
		}
	}
}

func TestAgentLeaderFirstOrder(t *testing.T) {
	ids := func(ms []Member) []string {
		out := make([]string, 0, len(ms))
		for _, m := range ms {
			out = append(out, m.NodeID)
		}
		return out
	}
	for _, tc := range []struct {
		name, hint, linkLeader string
		link                   bool
		want                   []string
	}{
		{name: "no hint keeps the order", want: []string{"s1", "s2", "s3", "s4"}},
		{name: "hint goes first, the rest keep their order", hint: "s3", want: []string{"s3", "s1", "s2", "s4"}},
		{name: "unknown hint", hint: "gone", want: []string{"s1", "s2", "s3", "s4"}},
		{name: "link leader without a hint", link: true, linkLeader: "s4", want: []string{"s4", "s1", "s2", "s3"}},
		{name: "hint, then the link leader", link: true, hint: "s3", linkLeader: "s2", want: []string{"s3", "s2", "s1", "s4"}},
		{name: "hint and link agree", link: true, hint: "s2", linkLeader: "s2", want: []string{"s2", "s1", "s3", "s4"}},
		{name: "link names no leader", link: true, hint: "s4", want: []string{"s4", "s1", "s2", "s3"}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			a := &Agent{}
			if tc.hint != "" {
				a.leaderHint.Store(tc.hint)
			}
			if tc.link {
				a.link = &agentLink{}
				a.link.info.Store(&LinkInfo{LeaderID: tc.linkLeader})
			}
			members := []Member{{NodeID: "s1"}, {NodeID: "s2"}, {NodeID: "s3"}, {NodeID: "s4"}}
			if got := ids(a.leaderFirst(members)); !slices.Equal(got, tc.want) {
				t.Fatalf("order = %v, want %v", got, tc.want)
			}
		})
	}
}

// leaderRig is three orchestrator nodes behind mTLS. Only the one named in
// leader takes a leader call; the others answer 503 "not leader", as
// ApplyEncoded and refuseLeaderReadOnFollower do. Every node answers a
// plain read.
type leaderRig struct {
	agent  *Agent
	leader atomic.Value // node id
	mu     sync.Mutex
	hits   map[string]int // node id → leader calls it saw
}

func newLeaderRig(t *testing.T, ids ...string) *leaderRig {
	t.Helper()
	dirs := writeTestClusterTLSDirs(t, append([]string{"worker-self"}, ids...)...)
	rig := &leaderRig{hits: map[string]int{}}
	rig.leader.Store(ids[0])
	index := newGossipMemberIndex()
	var client *http.Client
	for _, id := range ids {
		srv, c := newNodeBoundForwardServerWithDirs(t, dirs, "worker-self", id, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if isLeaderCall(r.URL.RequestURI()) {
				rig.mu.Lock()
				rig.hits[id]++
				rig.mu.Unlock()
				if rig.leader.Load().(string) != id {
					http.Error(w, "cluster: not leader", http.StatusServiceUnavailable)
					return
				}
			}
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write([]byte(`{"ok":true}`))
		}))
		client = c
		index.upsert(Member{NodeID: id, APIURL: srv.URL, InternalURL: srv.URL, Alive: true, Role: config.NodeRoleServer})
	}
	rig.agent = &Agent{nodeID: "worker-self", internalClient: client, gossip: &gossipNode{memberIndex: index}}
	return rig
}

func (r *leaderRig) call(t *testing.T, internalPath string) {
	t.Helper()
	method := http.MethodGet
	if internalPath == InternalAPIPath {
		method = http.MethodPost
	}
	var out struct {
		OK bool `json:"ok"`
	}
	if err := r.agent.doControlPlaneJSON(context.Background(), method, internalPath, internalPath, nil, &out); err != nil || !out.OK {
		t.Fatalf("%s: err=%v ok=%v", internalPath, err, out.OK)
	}
}

func (r *leaderRig) takeHits() map[string]int {
	r.mu.Lock()
	defer r.mu.Unlock()
	got := r.hits
	r.hits = map[string]int{}
	return got
}

// TestAgentLeaderCallsGoToTheLeaderFirst is the ER16 regression test. After
// one leader call finds the leader, every later one goes there first: no
// follower sees it and nothing is counted. A leader change costs one "not
// leader" answer, counted, and the walk finds the new leader. A plain read
// keeps the random order and never moves the hint.
func TestAgentLeaderCallsGoToTheLeaderFirst(t *testing.T) {
	rig := newLeaderRig(t, "server-1", "server-2", "server-3")
	authoritative := PublicInternalPlacementPath + "sb-1?" + LeaderReadQuery

	before := agentNotLeaderTotal.Value()
	rig.call(t, InternalAPIPath)
	first := rig.takeHits()
	if first["server-1"] != 1 || agentNotLeaderTotal.Value()-before != int64(first["server-2"]+first["server-3"]) {
		t.Fatalf("first call: hits %v, counted %d", first, agentNotLeaderTotal.Value()-before)
	}
	if got, _ := rig.agent.leaderHint.Load().(string); got != "server-1" {
		t.Fatalf("hint = %q, want server-1", got)
	}

	before = agentNotLeaderTotal.Value()
	for range 20 {
		rig.call(t, InternalAPIPath)
		rig.call(t, authoritative)
		rig.call(t, PublicInternalPlacementPath+"sb-1") // any node answers
	}
	if got := rig.takeHits(); got["server-1"] != 40 || got["server-2"]+got["server-3"] != 0 {
		t.Fatalf("leader calls after the first: hits %v, want all 40 on server-1", got)
	}
	if n := agentNotLeaderTotal.Value() - before; n != 0 {
		t.Fatalf("counted %d not-leader answers with a known leader", n)
	}
	if got, _ := rig.agent.leaderHint.Load().(string); got != "server-1" {
		t.Fatalf("hint = %q after plain reads, want server-1", got)
	}

	// The leader moves: one retry, counted, then the new leader first.
	rig.leader.Store("server-3")
	before = agentNotLeaderTotal.Value()
	rig.call(t, InternalAPIPath)
	moved := rig.takeHits()
	if moved["server-1"] != 1 || moved["server-3"] != 1 {
		t.Fatalf("call after the leader change: hits %v, want server-1 once then server-3", moved)
	}
	if n := agentNotLeaderTotal.Value() - before; n != int64(1+moved["server-2"]) {
		t.Fatalf("counted %d, want %d", n, 1+moved["server-2"])
	}
	before = agentNotLeaderTotal.Value()
	for range 10 {
		rig.call(t, authoritative)
	}
	if got := rig.takeHits(); got["server-3"] != 10 || len(got) != 1 {
		t.Fatalf("after the change: hits %v, want all 10 on server-3", got)
	}
	if n := agentNotLeaderTotal.Value() - before; n != 0 {
		t.Fatalf("counted %d after the agent learned the new leader", n)
	}
}

// TestAgentLeaderFirstSingleNode: one orchestrator node is the leader of
// every call, as before.
func TestAgentLeaderFirstSingleNode(t *testing.T) {
	rig := newLeaderRig(t, "server-1")
	before := agentNotLeaderTotal.Value()
	for range 5 {
		rig.call(t, InternalAPIPath)
	}
	if got := rig.takeHits(); got["server-1"] != 5 {
		t.Fatalf("hits %v, want 5 on server-1", got)
	}
	if n := agentNotLeaderTotal.Value() - before; n != 0 {
		t.Fatalf("counted %d on a single node", n)
	}
}

// TestAgentLeaderCallWithNoLeader: while no node takes the call (an
// election), the walk asks each node once, counts each answer and fails
// as before, so the caller's retry rules still apply.
func TestAgentLeaderCallWithNoLeader(t *testing.T) {
	rig := newLeaderRig(t, "server-1", "server-2")
	rig.leader.Store("")
	before := agentNotLeaderTotal.Value()
	err := rig.agent.doControlPlaneJSON(context.Background(), http.MethodPost, PublicInternalApplyPath, InternalAPIPath, nil, nil)
	if err == nil {
		t.Fatal("a call no node takes succeeded")
	}
	if got := rig.takeHits(); got["server-1"] != 1 || got["server-2"] != 1 {
		t.Fatalf("hits %v, want each node once", got)
	}
	if n := agentNotLeaderTotal.Value() - before; n != 2 {
		t.Fatalf("counted %d, want 2", n)
	}
	if got, _ := rig.agent.leaderHint.Load().(string); got != "" {
		t.Fatalf("hint = %q after a failed call, want none", got)
	}
}
