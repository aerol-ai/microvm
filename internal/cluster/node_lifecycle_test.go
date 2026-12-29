package cluster

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/aerol-ai/microvm/internal/config"
	"github.com/aerol-ai/microvm/pkg/capacity"
	"github.com/aerol-ai/microvm/pkg/upgradewire"
	"github.com/hashicorp/memberlist"
	"github.com/hashicorp/raft"
)

// Regression tests for the any-role node delete and the node read
// (node_lifecycle.go), next to the cluster-correctness rules they pin:
// deny before orphaning, idempotent retries, the rolling-upgrade gate, and
// the old servers-only RemoveMember answering exactly as before.

func TestDeleteNodeLeaderPaths(t *testing.T) {
	if testing.Short() {
		t.Skip("starts a raft node")
	}
	leader, cleanup := newTestCluster(t, "del-ldr", true, nil)
	defer cleanup()
	waitForLeader(t, leader, 10*time.Second)
	stopGossipRefresh(t, leader)
	ctx := context.Background()
	index := leader.gossip.currentMemberIndex()

	if _, err := leader.DeleteNode(ctx, " ", false); err == nil {
		t.Fatal("empty node id accepted")
	}
	if _, err := leader.DeleteNode(ctx, "nobody", false); !errors.Is(err, ErrUnknownNode) {
		t.Fatalf("unknown node = %v", err)
	}

	// A live worker that owns a sandbox.
	index.upsert(Member{NodeID: "wkr-1", Alive: true, Role: config.NodeRoleWorker, APIURL: "http://wkr-1"})
	index.upsert(Member{NodeID: "wkr-2", Alive: true, Role: config.NodeRoleWorker, APIURL: "http://wkr-2"})
	if err := leader.applyCommand(ctx, command{Op: opPlace, SandboxID: "sb-1", OwnerNodeID: "wkr-1", OwnerAPIURL: "http://wkr-1", IncarnationID: "inc-1"}); err != nil {
		t.Fatal(err)
	}

	// The old route is unchanged: a worker is not a Raft member, so 404.
	if err := leader.RemoveMember(ctx, "wkr-1", true); !errors.Is(err, ErrUnknownMember) {
		t.Fatalf("RemoveMember(worker) = %v, want ErrUnknownMember", err)
	}

	// Rolling upgrade: an older server blocks the deny, and the gate runs
	// before anything else changes.
	if err := leader.raft.raft.AddNonvoter("old-srv", raft.ServerAddress("127.0.0.1:1"), 0, time.Second).Error(); err != nil {
		t.Fatal(err)
	}
	index.upsert(Member{NodeID: "old-srv", Alive: false, Role: config.NodeRoleServer, FSMOpsVersion: nodeDenyFSMOpsVersion - 1})
	if _, err := leader.DeleteNode(ctx, "wkr-1", true); !errors.Is(err, ErrClusterVersion) {
		t.Fatalf("delete with an old server = %v, want ErrClusterVersion", err)
	}
	if leader.IsNodeDrained("wkr-1") || leader.IsNodeDenied("wkr-1") {
		t.Fatal("a refused delete changed state")
	}

	// A Raft server goes through RemoveMember, gate or not.
	res, err := leader.DeleteNode(ctx, "old-srv", false)
	if err != nil || !res.RaftRemoved || res.Denied || res.Role != config.NodeRoleServer {
		t.Fatalf("delete server = %+v %v", res, err)
	}
	if _, ok := leader.configuredServer("old-srv"); ok {
		t.Fatal("the server is still in the Raft configuration")
	}
	if _, err := leader.DeleteNode(ctx, "del-ldr", true); !errors.Is(err, ErrLastVoter) {
		t.Fatalf("delete the last voter = %v", err)
	}

	// A live worker that still owns sandboxes needs force.
	if _, err := leader.DeleteNode(ctx, "wkr-1", false); !errors.Is(err, ErrNodeStillServing) {
		t.Fatalf("live worker without force = %v", err)
	}
	res, err = leader.DeleteNode(ctx, "wkr-1", true)
	if err != nil || !res.Denied || res.AlreadyDeleted || res.NoRecord || res.Orphaned != 1 || res.Role != config.NodeRoleWorker {
		t.Fatalf("delete worker = %+v %v", res, err)
	}
	if !leader.IsNodeDenied("wkr-1") || !leader.IsNodeDrained("wkr-1") {
		t.Fatal("worker not denied and drained")
	}
	if p, ok := leader.PlacementOf("sb-1"); !ok || !p.IsOrphaned() || p.OrphanedOwnerNodeID != "wkr-1" {
		t.Fatalf("placement = %+v %v, want orphaned from wkr-1", p, ok)
	}
	// Gone from the view, and it cannot come back through an update.
	index.upsert(Member{NodeID: "wkr-1", Alive: true, Role: config.NodeRoleWorker})
	for _, m := range leader.Members() {
		if m.NodeID == "wkr-1" {
			t.Fatal("a deleted worker is still listed")
		}
	}
	if !leader.refuseDeniedPeer("wkr-1") || leader.refuseDeniedPeer("wkr-2") {
		t.Fatal("refuseDeniedPeer disagrees with the deny set")
	}
	if !IsDeniedPeer(leader, "wkr-1") || IsDeniedPeer(leader, "wkr-2") || IsDeniedPeer(NewNoop("a", "http://a", ""), "wkr-1") {
		t.Fatal("IsDeniedPeer disagrees with the deny set")
	}

	// A retry finishes nothing new and says so.
	res, err = leader.DeleteNode(ctx, "wkr-1", false)
	if err != nil || !res.AlreadyDeleted || res.Orphaned != 0 {
		t.Fatalf("repeat delete = %+v %v", res, err)
	}

	// A node gone from gossip but still drained is known, and an empty live
	// worker needs no force.
	if err := leader.SetNodeDrainState(ctx, "wkr-gone", true); err != nil {
		t.Fatal(err)
	}
	if res, err := leader.DeleteNode(ctx, "wkr-gone", false); err != nil || !res.Denied || res.Role != "" {
		t.Fatalf("delete a drained, departed node = %+v %v", res, err)
	}
	// The delete above refreshed the view from memberlist, which knows only
	// this node; put the live worker back.
	index.upsert(Member{NodeID: "wkr-2", Alive: true, Role: config.NodeRoleWorker, APIURL: "http://wkr-2"})
	if res, err := leader.DeleteNode(ctx, "wkr-2", false); err != nil || !res.Denied {
		t.Fatalf("delete an empty live worker = %+v %v", res, err)
	}
}

// Live, EKS, run fu1 (2026-12-18): a worker whose machine died was deleted
// 30 s later, once gossip had dropped it and the failover had moved its
// sandboxes. The delete answered "unknown node" and wrote no deny record,
// so the rollout, which still listed the worker, could never finalize, and
// the worker's key stayed admitted. A node that joined, or that the
// rollout lists, is known: the delete denies it, which takes it out of the
// rollout and tombstones its key. A node with no record at all is still
// unknown, and a leader still catching up says so rather than a 404 the
// operator would take as done.
func TestDeleteNodeOfAJoinedNodeGossipDropped(t *testing.T) {
	if testing.Short() {
		t.Skip("starts a raft node")
	}
	leader, cleanup := newTestCluster(t, "del-lost", true, nil)
	defer cleanup()
	waitForLeader(t, leader, 10*time.Second)
	stopGossipRefresh(t, leader)
	ctx := context.Background()
	stamp := time.Now().UnixNano()
	_, rec := testJoinToken(t, JoinRoleWorker, stamp, time.Hour, true)
	worker := func(id string, order int) *RolloutNodeRecord {
		return &RolloutNodeRecord{NodeID: id, Role: config.NodeRoleWorker, Tier: rolloutTierWorker, Arch: "amd64", State: upgradewire.NodeDone, Version: "v2", Order: order, Batch: 1}
	}
	for _, cmd := range []command{
		putTokenCmd(rec, stamp),
		admitCmd(rec.ID, "wkr-lost", JoinRoleWorker, testKey("wkr-lost"), stamp),
		admitCmd(rec.ID, "wkr-admitted", JoinRoleWorker, testKey("wkr-admitted"), stamp),
		applyCmd("r1", "v2", worker("wkr-lost", 1), worker("wkr-listed", 2), worker("wkr-stays", 3)),
	} {
		if err := leader.applyCommand(ctx, cmd); err != nil {
			t.Fatal(err)
		}
	}
	listed := func(id string) bool {
		r, _ := leader.fsm.rolloutView()
		return r != nil && r.Nodes[id] != nil
	}
	if !listed("wkr-lost") || !listed("wkr-listed") {
		t.Fatal("the rollout does not list the test nodes")
	}
	if _, ok := leader.gossip.memberlistMember("wkr-lost"); ok {
		t.Fatal("gossip knows the lost worker; the test needs it dropped")
	}

	res, err := leader.DeleteNode(ctx, "wkr-lost", false)
	if err != nil || !res.Denied || res.AlreadyDeleted || res.NoRecord || res.Role != config.NodeRoleWorker {
		t.Fatalf("delete a joined worker gossip dropped = %+v %v, want denied as a worker", res, err)
	}
	if !leader.IsNodeDenied("wkr-lost") || listed("wkr-lost") {
		t.Fatalf("denied %t, still in the rollout %t; want denied and out", leader.IsNodeDenied("wkr-lost"), listed("wkr-lost"))
	}
	if _, ok := leader.fsm.admittedNode("wkr-lost"); ok {
		t.Fatal("the deleted worker's key is still admitted")
	}

	// Joined, no rollout running for it: the general lost worker.
	if listed("wkr-admitted") {
		t.Fatal("the rollout lists wkr-admitted; the case needs it admitted only")
	}
	res, err = leader.DeleteNode(ctx, "wkr-admitted", false)
	if err != nil || !res.Denied || res.Role != config.NodeRoleWorker {
		t.Fatalf("delete a joined worker no rollout lists = %+v %v, want denied as a worker", res, err)
	}
	if _, ok := leader.fsm.admittedNode("wkr-admitted"); ok {
		t.Fatal("the deleted worker's key is still admitted")
	}

	// Listed by the rollout only: known too.
	if res, err := leader.DeleteNode(ctx, "wkr-listed", false); err != nil || !res.Denied || res.Role != config.NodeRoleWorker {
		t.Fatalf("delete a node only the rollout lists = %+v %v, want denied with the rollout's role", res, err)
	}
	if listed("wkr-listed") || !listed("wkr-stays") {
		t.Fatal("the delete took the wrong nodes out of the rollout")
	}
	if _, err := leader.DeleteNode(ctx, "nobody", false); !errors.Is(err, ErrUnknownNode) {
		t.Fatalf("a node with no record = %v, want ErrUnknownNode", err)
	}

	// The catch-up watch latches once and returns: wait for it, so setting
	// the gate by hand is not undone under the test.
	deadline := time.Now().Add(10 * time.Second)
	for !leader.PlacementViewCaughtUp() && time.Now().Before(deadline) {
		time.Sleep(10 * time.Millisecond)
	}
	leader.catchingUp.Store(true)
	_, err = leader.DeleteNode(ctx, "nobody", false)
	leader.catchingUp.Store(false)
	if !errors.Is(err, ErrNotCaughtUp) {
		t.Fatalf("a node with no record on a leader catching up = %v, want ErrNotCaughtUp", err)
	}
}

// #2650: after a restore of the servers, a node that joined and was deleted
// after the backup has no trace in the restored cluster. Its certificate
// still chains to the cluster CA, and with no admitted record the key check
// takes it, so the restored servers trusted it again until it ended. A
// forced delete of such a node now writes the deny record: the internal
// listener refuses the ID first (refuseDeniedPeer, wired before the key
// check in New), gossip drops it, workers get it from the deny feed, and
// the record outlives every certificate the node could hold. A delete
// without force, and a leader still catching up, answer as before. A fresh
// join of the ID later replaces the deny and keeps the old certificate
// refused (J7). Single-node mode has no node delete at all.
func TestForcedDeleteDeniesANodeTheClusterDoesNotKnow(t *testing.T) {
	if testing.Short() {
		t.Skip("starts a raft node")
	}
	leader, cleanup := newJoinTestCluster(t, "unk-seed", true, nil, joinClusterOpts{caDir: writeSharedCAStore(t)})
	defer cleanup()
	waitForLeader(t, leader, 10*time.Second)
	stopGossipRefresh(t, leader)
	ctx := context.Background()
	const id = "wkr-after-backup"
	ca := leader.ca.get()
	oldKey, _, _ := NewNodeKey()
	_, oldLeaf, err := ca.SignNodeCert(NodeCertRequest{PublicKey: &oldKey.PublicKey, NodeID: id, Role: JoinRoleWorker, Now: time.Now().Add(-time.Hour)})
	if err != nil {
		t.Fatal(err)
	}
	// The hole: the restored cluster has no record of the node, so its
	// certificate passes the key check and nothing refuses the ID.
	if err := leader.CheckPeerKey(id, oldLeaf); err != nil || leader.refuseDeniedPeer(id) {
		t.Fatalf("before the delete: key check %v, refused %v", err, leader.refuseDeniedPeer(id))
	}

	if _, err := leader.DeleteNode(ctx, id, false); !errors.Is(err, ErrUnknownNode) {
		t.Fatalf("delete without force = %v, want ErrUnknownNode", err)
	}
	deadline := time.Now().Add(10 * time.Second)
	for !leader.PlacementViewCaughtUp() && time.Now().Before(deadline) {
		time.Sleep(10 * time.Millisecond)
	}
	leader.catchingUp.Store(true)
	_, err = leader.DeleteNode(ctx, id, true)
	leader.catchingUp.Store(false)
	if !errors.Is(err, ErrNotCaughtUp) {
		t.Fatalf("forced delete on a leader catching up = %v, want ErrNotCaughtUp", err)
	}
	if leader.IsNodeDenied(id) {
		t.Fatal("a refused delete wrote a deny")
	}

	res, err := leader.DeleteNode(ctx, id, true)
	if err != nil || !res.Denied || res.AlreadyDeleted || !res.NoRecord || res.RaftRemoved || res.Role != "" || res.Orphaned != 0 || res.Reassigned != 0 {
		t.Fatalf("forced delete of an unknown node = %+v %v", res, err)
	}
	if !leader.refuseDeniedPeer(id) || !IsDeniedPeer(leader, id) {
		t.Fatal("the internal listener still takes the node")
	}
	if !leader.DenyCoversPeerCert(id, oldLeaf) {
		t.Fatal("the refusal does not tell the node its certificate was deleted")
	}
	leader.gossip.currentMemberIndex().upsert(Member{NodeID: id, Alive: true, Role: config.NodeRoleWorker, APIURL: "http://" + id})
	for _, m := range leader.Members() {
		if m.NodeID == id {
			t.Fatal("gossip lists the denied node")
		}
	}
	rec, ok := leader.fsm.deniedRecord(id)
	if !ok || rec.ExpiresUnixNano != rec.DeniedUnixNano+int64(NodeCertLifetime)+int64(revokedKeySkew) || rec.ExpiresUnixNano <= oldLeaf.NotAfter.UnixNano() {
		t.Fatalf("deny record %+v does not outlive the certificate (not after %s)", rec, oldLeaf.NotAfter)
	}
	feed, changed := leader.DeniedNodes(0)
	agent := &Agent{denyHits: &denyHitRecorder{}}
	agent.deny.merge(feed)
	if !changed || !agent.IsNodeDenied(id) {
		t.Fatalf("workers do not get the deny: %+v %v", feed, changed)
	}
	// A retry finds the record and says so.
	if res, err := leader.DeleteNode(ctx, id, true); err != nil || !res.Denied || !res.AlreadyDeleted || res.NoRecord {
		t.Fatalf("repeat forced delete = %+v %v", res, err)
	}

	// A fresh join of the ID, with a new key, replaces the deny and keeps
	// the old certificate refused.
	tok, err := leader.CreateJoinToken(ctx, JoinTokenCreateRequest{Role: JoinRoleWorker})
	if err != nil {
		t.Fatal(err)
	}
	newKey, _, _ := NewNodeKey()
	_, newLeaf, _ := ca.SignNodeCert(NodeCertRequest{PublicKey: &newKey.PublicKey, NodeID: id, Role: JoinRoleWorker})
	written, err := leader.WriteJoin(ctx, JoinWriteRequest{Kind: joinWriteAdmit, Admit: &JoinAdmitCommand{
		TokenID: tok.ID, NodeID: id, Role: JoinRoleWorker, KeyHash: CertKeyHash(newLeaf),
	}})
	if err != nil || written.Admit == nil || !written.Admit.ReplacedDeny {
		t.Fatalf("fresh join after the delete = %+v %v", written, err)
	}
	if err := leader.CheckPeerKey(id, oldLeaf); !errors.Is(err, ErrPeerKeyRevoked) {
		t.Fatalf("old certificate after the fresh join = %v, want ErrPeerKeyRevoked", err)
	}
	if err := leader.CheckPeerKey(id, newLeaf); err != nil || leader.refuseDeniedPeer(id) {
		t.Fatalf("fresh join refused: %v", err)
	}

	// Mixed versions: with a server too old for the deny op, a forced
	// delete of an unknown node answers the old 404 (the operator's "done")
	// and writes nothing, rather than an error that holds the operator.
	if err := leader.raft.raft.AddNonvoter("old-srv", raft.ServerAddress("127.0.0.1:1"), 0, time.Second).Error(); err != nil {
		t.Fatal(err)
	}
	leader.gossip.currentMemberIndex().upsert(Member{NodeID: "old-srv", Alive: false, Role: config.NodeRoleServer, FSMOpsVersion: nodeDenyFSMOpsVersion - 1})
	if _, err := leader.DeleteNode(ctx, "wkr-mixed", true); !errors.Is(err, ErrUnknownNode) || leader.IsNodeDenied("wkr-mixed") {
		t.Fatalf("forced delete with an old server = %v, denied %v; want the old 404 and no deny", err, leader.IsNodeDenied("wkr-mixed"))
	}

	// Cluster mode off: Noop has no node delete, so nothing here runs.
	if _, ok := Client(NewNoop("solo", "http://solo", "")).(NodeDeleter); ok {
		t.Fatal("Noop grew a node delete")
	}
}

// A deleted server gets a deny record too (Phase 2b closes the 2a gap): its
// key is a tombstone and gossip refuses its ID, so voter auto-join can't
// add it back. A refused delete writes nothing, a retry reports the record
// it finds, and the old members route still writes none.
func TestDeleteServerWritesADenyRecord(t *testing.T) {
	if testing.Short() {
		t.Skip("starts a raft node")
	}
	leader, cleanup := newTestCluster(t, "dsrv-ldr", true, nil)
	defer cleanup()
	waitForLeader(t, leader, 10*time.Second)
	stopGossipRefresh(t, leader)
	ctx := context.Background()
	index := leader.gossip.currentMemberIndex()
	for i, id := range []string{"dsrv-2", "dsrv-3"} {
		addr := raft.ServerAddress(fmt.Sprintf("127.0.0.1:%d", i+1))
		if err := leader.raft.raft.AddNonvoter(raft.ServerID(id), addr, 0, time.Second).Error(); err != nil {
			t.Fatal(err)
		}
	}
	index.upsert(Member{NodeID: "dsrv-2", Alive: true, Role: config.NodeRoleServer, FSMOpsVersion: fsmOpsVersion})
	index.upsert(Member{NodeID: "dsrv-3", Alive: false, Role: config.NodeRoleServer, FSMOpsVersion: fsmOpsVersion})

	// Refusals come before any write.
	if _, err := leader.DeleteNode(ctx, "dsrv-ldr", true); !errors.Is(err, ErrLastVoter) || leader.IsNodeDenied("dsrv-ldr") {
		t.Fatalf("delete the last voter = %v, denied %t", err, leader.IsNodeDenied("dsrv-ldr"))
	}
	if _, err := leader.DeleteNode(ctx, "dsrv-2", false); !errors.Is(err, ErrMemberStillAlive) || leader.IsNodeDenied("dsrv-2") {
		t.Fatalf("delete a live server without force = %v, denied %t", err, leader.IsNodeDenied("dsrv-2"))
	}

	res, err := leader.DeleteNode(ctx, "dsrv-2", true)
	if err != nil || !res.RaftRemoved || !res.Denied || res.AlreadyDeleted {
		t.Fatalf("delete a server = %+v %v", res, err)
	}
	if !leader.IsNodeDenied("dsrv-2") {
		t.Fatal("the deleted server is not denied")
	}
	if _, ok := leader.configuredServer("dsrv-2"); ok {
		t.Fatal("the deleted server is still in the Raft configuration")
	}
	// Gossip refuses it, so it can't come back as a member (and voter
	// auto-join never sees it).
	index.upsert(Member{NodeID: "dsrv-2", Alive: true, Role: config.NodeRoleServer})
	for _, m := range leader.Members() {
		if m.NodeID == "dsrv-2" {
			t.Fatal("a deleted server is still listed")
		}
	}
	// A retry: no longer a Raft server, it finds the record and says so.
	if res, err := leader.DeleteNode(ctx, "dsrv-2", false); err != nil || !res.Denied || !res.AlreadyDeleted || res.RaftRemoved {
		t.Fatalf("repeat delete = %+v %v", res, err)
	}

	// The old route is unchanged: out of Raft, no record.
	if err := leader.RemoveMember(ctx, "dsrv-3", true); err != nil || leader.IsNodeDenied("dsrv-3") {
		t.Fatalf("RemoveMember = %v, denied %t", err, leader.IsNodeDenied("dsrv-3"))
	}
}

// A follower forwards one hop to the leader and restores each verdict.
func TestDeleteNodeFollowerForwards(t *testing.T) {
	if testing.Short() {
		t.Skip("starts two raft nodes")
	}
	leader, cleanupLeader := newTestCluster(t, "del-fwd-ldr", true, nil)
	defer cleanupLeader()
	waitForLeader(t, leader, 10*time.Second)
	follower, cleanupFollower := newTestCluster(t, "del-fwd-fol", false, []string{leader.gossip.selfGossipAddr})
	defer cleanupFollower()
	waitForVoter(t, leader, follower.nodeID, 20*time.Second)
	waitForLeader(t, follower, 20*time.Second)
	stopGossipRefresh(t, follower)

	internal := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodDelete || !strings.HasPrefix(r.URL.Path, PublicNodesPath) {
			http.NotFound(w, r)
			return
		}
		switch strings.TrimPrefix(r.URL.Path, PublicNodesPath) {
		case "wkr-ok":
			_ = json.NewEncoder(w).Encode(NodeDeleteResult{NodeID: "wkr-ok", Denied: true, Orphaned: 2})
		case "wkr-missing":
			http.Error(w, `{"error":"`+ErrUnknownNode.Error()+`"}`, http.StatusNotFound)
		case "wkr-busy":
			http.Error(w, `{"error":"`+ErrNodeStillServing.Error()+`: wkr-busy owns 3"}`, http.StatusConflict)
		case "wkr-moving":
			http.Error(w, "cluster: not leader", http.StatusServiceUnavailable)
		default:
			http.Error(w, "boom", http.StatusInternalServerError)
		}
	}))
	defer internal.Close()
	follower.setInternalClient(internal.Client())
	follower.gossip.memberIndex.upsert(Member{NodeID: leader.nodeID, InternalURL: internal.URL, APIURL: leader.apiURL, Alive: true, Role: config.NodeRoleServer})

	ctx := context.Background()
	if res, err := follower.DeleteNode(ctx, "wkr-ok", true); err != nil || res.Orphaned != 2 {
		t.Fatalf("forwarded delete = %+v %v", res, err)
	}
	for id, want := range map[string]error{"wkr-missing": ErrUnknownNode, "wkr-busy": ErrNodeStillServing, "wkr-moving": ErrNotLeader} {
		if _, err := follower.DeleteNode(ctx, id, false); !errors.Is(err, want) {
			t.Fatalf("%s = %v, want %v", id, err, want)
		}
	}
	var se statusError
	if _, err := follower.DeleteNode(ctx, "wkr-other", false); !errors.As(err, &se) || se.status != http.StatusInternalServerError {
		t.Fatalf("unmapped refusal = %v", err)
	}
	follower.gossip.memberIndex.upsert(Member{NodeID: leader.nodeID, APIURL: leader.apiURL, Alive: true, Role: config.NodeRoleServer})
	if _, err := follower.DeleteNode(ctx, "wkr-ok", false); !errors.Is(err, ErrPeerInternalURLRequired) {
		t.Fatalf("leader without an internal URL = %v", err)
	}
	follower.setInternalClient(nil)
	if _, err := follower.DeleteNode(ctx, "wkr-ok", false); !errors.Is(err, ErrPeerInternalURLRequired) {
		t.Fatalf("no internal client = %v", err)
	}
}

func TestDeleteNodeWithoutLeaderOrRaft(t *testing.T) {
	if _, err := (&Cluster{}).DeleteNode(context.Background(), "wkr-1", false); err == nil {
		t.Fatal("a cluster without raft deleted a node")
	}
	if testing.Short() {
		return
	}
	lone, cleanup := newTestCluster(t, "del-lone", false, nil)
	defer cleanup()
	if _, err := lone.DeleteNode(context.Background(), "wkr-1", false); !errors.Is(err, ErrNotLeader) {
		t.Fatalf("no leader = %v", err)
	}
}

func TestNodeLifecycleErrorRestoresSentinels(t *testing.T) {
	for _, tc := range []struct {
		status  int
		message string
		want    error
	}{
		{http.StatusNotFound, `{"error":"cluster: unknown node"}`, ErrUnknownNode},
		{http.StatusNotFound, "cluster: unknown raft member", ErrUnknownMember},
		{http.StatusConflict, ErrMemberStillAlive.Error(), ErrMemberStillAlive},
		{http.StatusConflict, ErrLastVoter.Error(), ErrLastVoter},
		{http.StatusConflict, ErrClusterVersion.Error() + ": server s1", ErrClusterVersion},
		{http.StatusServiceUnavailable, ErrNotCaughtUp.Error(), ErrNotCaughtUp},
		{http.StatusServiceUnavailable, "anything", ErrNotLeader},
	} {
		if got := nodeLifecycleError(tc.status, tc.message); !errors.Is(got, tc.want) {
			t.Fatalf("%d %q = %v, want %v", tc.status, tc.message, got, tc.want)
		}
	}
	if got := agentNodeError(errors.New("dial")); got.Error() != "dial" {
		t.Fatalf("non-status error changed: %v", got)
	}
	if got := agentNodeError(statusError{status: http.StatusNotFound, message: ErrUnknownNode.Error()}); !errors.Is(got, ErrUnknownNode) {
		t.Fatalf("agent 404 = %v", got)
	}
}

func nodeDetailCluster(t *testing.T, members ...Member) *Cluster {
	t.Helper()
	index := newGossipMemberIndex()
	index.replace(members)
	return &Cluster{nodeID: "srv", apiURL: "http://srv", fsm: newPlacementFSM(), gossip: &gossipNode{memberIndex: index}}
}

func TestNodeDetailCounts(t *testing.T) {
	heartbeat := recreateCandidate("wkr-1", config.NodeRoleWorker, 8)
	heartbeat.Capacity.SandboxesActive, heartbeat.Capacity.ParkedSlots = 5, 2
	heartbeat.Capacity.Labels = map[string]string{"zone": "az-1", "gpu": "a10"}
	stale := recreateCandidate("wkr-2", config.NodeRoleWorker, 8)
	stale.CapacityStale = true
	c := nodeDetailCluster(t, heartbeat, stale)
	for i, id := range []string{"sb-c", "sb-a", "sb-b"} {
		applyOp(t, c.fsm, command{Op: opPlace, SandboxID: id, OwnerNodeID: "wkr-1", IncarnationID: "inc-" + string(rune('0'+i))})
	}
	applyOp(t, c.fsm, command{Op: opPlace, SandboxID: "sb-z", OwnerNodeID: "wkr-2", IncarnationID: "inc-z"})
	c.fsm.drainedNodes["wkr-1"] = true
	ctx := context.Background()

	d, err := c.NodeDetail(ctx, "wkr-1", 2)
	if err != nil {
		t.Fatal(err)
	}
	if d.SandboxesOwned != 3 || d.SandboxesRunning != 3 || !d.RunningKnown || !d.Drained || d.Zone != "az-1" || d.Labels["gpu"] != "a10" {
		t.Fatalf("detail = %+v", d)
	}
	if strings.Join(d.SandboxIDs, ",") != "sb-a,sb-b" {
		t.Fatalf("sandbox ids = %v, want the first two in id order", d.SandboxIDs)
	}
	// The cluster's CA mode rides every answer (#2473): with an external
	// CA no node holds a key, and describe says so.
	if d.ExternalCA {
		t.Fatal("a cluster with its own CA answered external_ca")
	}
	c.cfg.ClusterExternalCA = true
	if d, err := c.NodeDetail(ctx, "wkr-1", 0); err != nil || !d.ExternalCA {
		t.Fatalf("external-CA detail = %+v %v", d, err)
	}
	c.cfg.ClusterExternalCA = false
	// No fresh heartbeat: running is unknown and falls back to owned.
	if d, _ := c.NodeDetail(ctx, "wkr-2", 0); d.RunningKnown || d.SandboxesRunning != 1 || d.SandboxIDs != nil {
		t.Fatalf("stale detail = %+v", d)
	}
	if _, err := c.NodeDetail(ctx, "nobody", 0); !errors.Is(err, ErrUnknownNode) {
		t.Fatalf("unknown = %v", err)
	}
	if _, err := c.NodeDetail(ctx, "", 0); !errors.Is(err, ErrUnknownNode) {
		t.Fatalf("empty = %v", err)
	}
	// A deleted node still in gossip reads as gone, and says why.
	applyOp(t, c.fsm, command{Op: opDenyNode, StampUnixNano: 1, NodeDeny: &NodeDenyRecord{NodeID: "wkr-2", Role: config.NodeRoleWorker}})
	if _, err := c.NodeDetail(ctx, "wkr-2", 0); !errors.Is(err, ErrNodeDeleted) || !errors.Is(err, ErrUnknownNode) {
		t.Fatalf("deleted = %v, want ErrNodeDeleted (an ErrUnknownNode)", err)
	}
	// Parked slots never push running below zero, and owning nothing is 0.
	parked := recreateCandidate("wkr-3", config.NodeRoleWorker, 8)
	parked.Capacity.ParkedSlots = 4
	c.gossip.memberIndex.upsert(parked)
	if d, _ := c.NodeDetail(ctx, "wkr-3", maxNodeDetailSandboxIDs+5); d.SandboxesRunning != 0 || d.SandboxesOwned != 0 {
		t.Fatalf("parked detail = %+v", d)
	}
	c.catchingUp.Store(true)
	if _, err := c.NodeDetail(ctx, "wkr-1", 0); !errors.Is(err, ErrNotCaughtUp) {
		t.Fatalf("catching up = %v", err)
	}
	if n := c.fsm.ownedCount("nobody"); n != 0 {
		t.Fatalf("ownedCount(nobody) = %d", n)
	}
}

// A node the member list dropped is still read while anything holds a trace
// of it (#1880). A dead worker leaves the list within one member refresh
// (about 5 s) while the FSM keeps its placements until the failover moves
// them, and the 404 it got told the operator it owned nothing. Only a node
// with no trace is ErrUnknownNode: deleteNodeLocal's test without the
// admitted and rollout records, which only the delete counts (recordedNode).
func TestNodeDetailOfANodeTheMemberListDropped(t *testing.T) {
	c := nodeDetailCluster(t, recreateCandidate("wkr-live", config.NodeRoleWorker, 8))
	c.gossip.nodes = newGossipNodeTable()
	ctx := context.Background()
	for i, id := range []string{"sb-2", "sb-1"} {
		applyOp(t, c.fsm, command{Op: opPlace, SandboxID: id, OwnerNodeID: "wkr-dead", IncarnationID: fmt.Sprintf("inc-%d", i)})
	}

	// Dead and dropped, still owning two: not alive, with the FSM's counts.
	// No heartbeat, so running is unknown and at most what it owns.
	d, err := c.NodeDetail(ctx, "wkr-dead", 5)
	if err != nil {
		t.Fatalf("a dropped node that owns sandboxes = %v, want its detail", err)
	}
	if d.NodeID != "wkr-dead" || d.Alive || d.SandboxesOwned != 2 || d.RunningKnown || d.SandboxesRunning != 2 ||
		strings.Join(d.SandboxIDs, ",") != "sb-1,sb-2" || d.Role != "" {
		t.Fatalf("dropped detail = %+v", d)
	}

	// A cordon's drain mark alone (the operator cordons a worker that never
	// joined): answered, not alive, owning nothing.
	applyOp(t, c.fsm, command{Op: opSetNodeDrainState, NodeID: "wkr-cordoned", Drained: true, StampUnixNano: 1})
	if d, err := c.NodeDetail(ctx, "wkr-cordoned", 0); err != nil || d.Alive || !d.Drained || d.SandboxesOwned != 0 {
		t.Fatalf("drained-only detail = %+v %v", d, err)
	}

	// memberlist has it and the list has not caught up yet: its entry.
	c.gossip.nodes.put(&memberlist.Node{Name: "wkr-new", State: memberlist.StateAlive})
	if d, err := c.NodeDetail(ctx, "wkr-new", 0); err != nil || !d.Alive || d.NodeID != "wkr-new" {
		t.Fatalf("memberlist-only detail = %+v %v", d, err)
	}

	// The failover moved everything a dead node owned: no trace is left, so
	// the 404 is exact.
	applyOp(t, c.fsm, command{Op: opPlace, SandboxID: "sb-9", OwnerNodeID: "wkr-gone", IncarnationID: "inc-9"})
	applyOp(t, c.fsm, command{Op: opOrphanOwner, NodeID: "wkr-gone"})
	for _, id := range []string{"wkr-gone", "nobody"} {
		if _, err := c.NodeDetail(ctx, id, 0); !errors.Is(err, ErrUnknownNode) {
			t.Fatalf("NodeDetail(%s) = %v, want ErrUnknownNode", id, err)
		}
	}
	// The list's own answer is unchanged, and a deleted node stays deleted
	// whatever the FSM still holds for it.
	if d, err := c.NodeDetail(ctx, "wkr-live", 0); err != nil || !d.Alive {
		t.Fatalf("listed detail = %+v %v", d, err)
	}
	applyOp(t, c.fsm, denyCmd("wkr-dead", 2))
	if _, err := c.NodeDetail(ctx, "wkr-dead", 0); !errors.Is(err, ErrNodeDeleted) {
		t.Fatalf("deleted = %v, want ErrNodeDeleted", err)
	}
	// Without gossip (a server mid-boot) the FSM's trace still answers.
	c.gossip = nil
	if d, err := c.NodeDetail(ctx, "wkr-cordoned", 0); err != nil || d.Alive {
		t.Fatalf("detail without gossip = %+v %v", d, err)
	}
}

// A Raft server gossip dropped is still a known node, as deleteNodeLocal
// counts it: read as not alive, never a 404.
func TestNodeDetailOfARaftServerTheMemberListDropped(t *testing.T) {
	if testing.Short() {
		t.Skip("starts a raft node")
	}
	leader, cleanup := newTestCluster(t, "detail-ldr", true, nil)
	defer cleanup()
	waitForLeader(t, leader, 10*time.Second)
	stopGossipRefresh(t, leader)
	if err := leader.raft.raft.AddNonvoter("srv-gone", raft.ServerAddress("127.0.0.1:1"), 0, time.Second).Error(); err != nil {
		t.Fatal(err)
	}
	ctx := context.Background()
	deadline := time.Now().Add(10 * time.Second)
	for !leader.PlacementViewCaughtUp() && time.Now().Before(deadline) {
		time.Sleep(10 * time.Millisecond)
	}
	d, err := leader.NodeDetail(ctx, "srv-gone", 0)
	if err != nil || d.Alive || d.NodeID != "srv-gone" || d.Role != "" {
		t.Fatalf("dropped server = %+v %v, want its detail, not alive", d, err)
	}
	if _, err := leader.NodeDetail(ctx, "nobody", 0); !errors.Is(err, ErrUnknownNode) {
		t.Fatalf("unknown = %v", err)
	}
}

// A denied node gets no placements: not from SelectPlacement, not from a
// failover recreate, and not through a router's stale reservation.
func TestDeniedNodeGetsNoPlacements(t *testing.T) {
	c := nodeDetailCluster(t,
		recreateCandidate("wkr-gone", config.NodeRoleWorker, 120),
		recreateCandidate("wkr-ok", config.NodeRoleWorker, 8),
	)
	applyOp(t, c.fsm, denyCmd("wkr-gone", 1))
	before := expvarMapValue(denyHits, denyHitPlacement)
	for range 20 {
		target, candidates, err := c.SelectPlacementWithCandidates(capacity.Request{CPU: 1, MemoryMB: 256})
		if err != nil || target.NodeID != "wkr-ok" || len(candidates) != 1 {
			t.Fatalf("SelectPlacement = %+v %v %v", target, candidates, err)
		}
	}
	if expvarMapValue(denyHits, denyHitPlacement) == before {
		t.Fatal("placement refusals were not counted")
	}
	if target, ok := c.selectRecreationTarget(Placement{Spec: failoverRecreateSpec()}, "srv"); !ok || target.NodeID != "wkr-ok" {
		t.Fatalf("recreate target = %+v %v", target, ok)
	}
	err := c.admitReservationCommand(command{Op: opReserve, SandboxID: "sb-new", OwnerNodeID: "wkr-gone", IncarnationID: "inc-new", Spec: failoverRecreateSpec()})
	if !errors.Is(err, ErrNoPlacementTarget) || !strings.Contains(err.Error(), "deleted") {
		t.Fatalf("reservation onto a deleted node = %v", err)
	}
	if err := c.admitReservationCommand(command{Op: opReserve, SandboxID: "sb-ok", OwnerNodeID: "wkr-ok", IncarnationID: "inc-ok", Spec: failoverRecreateSpec()}); err != nil {
		t.Fatalf("reservation onto a live node = %v", err)
	}
}

// The backstop: a denied node that still owns placements (its delete failed
// after the deny landed, and nobody retried) is evicted by the dead-owner
// loop like any dead owner.
func TestDeadOwnerLoopEvictsDeniedNodeStillOwningPlacements(t *testing.T) {
	if testing.Short() {
		t.Skip("starts a raft node")
	}
	leader, cleanup := newTestClusterWithCfg(t, "deny-backstop", true, nil, func(cfg *config.Config) {
		cfg.ClusterDeadOwnerGrace = time.Millisecond
	})
	defer cleanup()
	waitForLeader(t, leader, 10*time.Second)
	ctx := context.Background()
	if err := leader.applyCommand(ctx, command{Op: opPlace, SandboxID: "sb-left", OwnerNodeID: "wkr-half", OwnerAPIURL: "http://wkr-half", IncarnationID: "inc-left"}); err != nil {
		t.Fatal(err)
	}
	if _, err := leader.writeNodeDeny(ctx, "wkr-half", config.NodeRoleWorker); err != nil {
		t.Fatal(err)
	}
	deadline := time.Now().Add(10 * time.Second)
	for time.Now().Before(deadline) {
		leader.reconcileDeadOwners(ctx)
		if p, ok := leader.PlacementOf("sb-left"); ok && p.IsOrphaned() {
			return
		}
		time.Sleep(20 * time.Millisecond)
	}
	p, _ := leader.PlacementOf("sb-left")
	t.Fatalf("placement of a denied node = %+v, want orphaned", p)
}
