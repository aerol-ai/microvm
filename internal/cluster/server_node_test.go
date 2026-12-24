package cluster

import (
	"context"
	"errors"
	"fmt"
	"testing"
	"time"

	"github.com/aerol-ai/microvm/internal/config"
	"github.com/hashicorp/raft"
)

// The leader's answer comes from the cell's own records: this server, the
// Raft configuration, and the admitted record. Gossip, which any member can
// claim anything in, changes nothing either way.
func TestServerNodeAtLeader(t *testing.T) {
	leader, cleanup := newJoinTestCluster(t, "srvn-srv-1", true, nil, joinClusterOpts{caDir: writeSharedCAStore(t)})
	defer cleanup()
	waitForLeader(t, leader, 10*time.Second)
	ctx := context.Background()
	if _, err := leader.WriteJoin(ctx, JoinWriteRequest{Kind: joinWriteAdopt, Adopt: &JoinAdoptCommand{Nodes: []AdmittedNode{
		{NodeID: "srvn-wkr-1", Role: JoinRoleWorker, KeyHash: testKey("srvn-wkr-1")},
		{NodeID: "srvn-gw-1", Role: JoinRoleIngress, KeyHash: testKey("srvn-gw-1")},
		{NodeID: "srvn-srv-2", Role: JoinRoleServer, KeyHash: testKey("srvn-srv-2")},
		{NodeID: "srvn-wkr-raft", Role: JoinRoleWorker, KeyHash: testKey("srvn-wkr-raft")},
	}}}); err != nil {
		t.Fatal(err)
	}
	for i, id := range []string{"srvn-srv-3", "srvn-wkr-raft"} {
		if err := leader.raft.raft.AddNonvoter(raft.ServerID(id), raft.ServerAddress(fmt.Sprintf("127.0.0.1:%d", i+1)), 0, 0).Error(); err != nil {
			t.Fatal(err)
		}
	}
	stopGossipRefresh(t, leader)
	index := leader.gossip.currentMemberIndex()
	index.upsert(Member{NodeID: "srvn-gossip-srv", Role: config.NodeRoleServer, Alive: true})
	index.upsert(Member{NodeID: "srvn-wkr-1", Role: config.NodeRoleServer, Alive: true})

	for _, tc := range []struct {
		id     string
		server bool
	}{
		{"srvn-srv-1", true},       // the leader itself
		{" srvn-srv-1 ", true},     // padded, as the handlers trim
		{"", true},                 // a doubt refuses
		{"srvn-srv-2", true},       // admitted as a server, not in Raft yet
		{"srvn-srv-3", true},       // in Raft with no admitted record
		{"srvn-wkr-raft", true},    // admitted as a worker, yet holds a Raft seat
		{"srvn-wkr-1", false},      // admitted worker that gossips server
		{"srvn-gw-1", false},       // admitted gateway
		{"srvn-gossip-srv", false}, // gossips server, no record
		{"srvn-unknown", false},    // unknown: today's rule
		{"SRVN-SRV-2", false},      // IDs match exactly
	} {
		got, err := leader.ServerNodeAtLeader(ctx, tc.id)
		if err != nil || got != tc.server {
			t.Errorf("ServerNodeAtLeader(%q) = %v, %v; want %v", tc.id, got, err, tc.server)
		}
	}
	var _ ServerNodeChecker = leader
	if _, ok := any(&Agent{}).(ServerNodeChecker); ok {
		t.Fatal("an Agent holds no records: it must not answer")
	}
	if _, ok := any(NewNoop("n1", "", "")).(ServerNodeChecker); ok {
		t.Fatal("Noop has no servers")
	}

	// A barrier that fails is an error, never "not a server".
	barrierErr := errors.New("barrier stuck")
	leader.barrierHook = func(time.Duration) error { return barrierErr }
	if got, err := leader.ServerNodeAtLeader(ctx, "srvn-wkr-1"); !errors.Is(err, barrierErr) || got {
		t.Fatalf("a failed barrier: %v, %v", got, err)
	}
}

// Only the leader answers: a follower's records may lag, and nothing with
// no Raft view answers at all.
func TestServerNodeAtLeaderNeedsTheLeader(t *testing.T) {
	follower, _ := newEgressInmemFollower(t)
	c := &Cluster{nodeID: "eg-raft-follower", fsm: newPlacementFSM(), raft: &raftNode{raft: follower}}
	// It answers before any barrier: one that passed would not make a
	// follower's records the leader's.
	barriers := 0
	c.barrierHook = func(time.Duration) error { barriers++; return nil }
	if got, err := c.ServerNodeAtLeader(context.Background(), "srvn-any"); !errors.Is(err, ErrNotLeader) || got || barriers != 0 {
		t.Fatalf("a follower: %v, %v, %d barriers", got, err, barriers)
	}
	var nilCluster *Cluster
	for name, c := range map[string]*Cluster{"nil": nilCluster, "empty": {}, "no raft": {fsm: newPlacementFSM()}, "no raft node": {fsm: newPlacementFSM(), raft: &raftNode{}}} {
		if got, err := c.ServerNodeAtLeader(context.Background(), "srvn-any"); err == nil || got {
			t.Errorf("%s: %v, %v", name, got, err)
		}
	}
}
