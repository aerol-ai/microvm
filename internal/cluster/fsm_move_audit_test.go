package cluster

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/aerol-ai/microvm/pkg/models"
)

func handoffHash(i int) string { return fmt.Sprintf("%064x", i) }

// movedTo is sb-m after a swap to node-b, the way a snapshot move leaves it.
func movedTo(t *testing.T, f *placementFSM) {
	t.Helper()
	placeForHandoff(t, f)
	if got := applyDenyLogAt(t, f, 2, swapWith("")); asError(got) != nil {
		t.Fatalf("swap: %v", got)
	}
}

func recordAudit(h AuditHandoff) command {
	return command{Op: opRecordMoveAudit, SandboxID: "sb-m", ExpectedIncarnationID: "inc-m", MoveAudit: &h}
}

func handoffsOf(t *testing.T, f *placementFSM) []AuditHandoff {
	t.Helper()
	p, ok := f.get("sb-m")
	if !ok {
		t.Fatal("sb-m is gone")
	}
	return p.AuditHandoffs
}

// The summary lands on the placement the swap moved to its target, once,
// stamped with its Raft index; every other shape is refused and changes
// nothing.
func TestPlacementFSMRecordMoveAudit(t *testing.T) {
	good := AuditHandoff{From: "node-a", To: "node-b", Handoff: handoffHash(1), Records: 3, Complete: true}
	f := newPlacementFSM()
	movedTo(t, f)
	if got := applyDenyLogAt(t, f, 3, recordAudit(good)); got != nil {
		t.Fatalf("record: %v", got)
	}
	// A leader that proposes it again (a retried apply) adds nothing.
	if got := applyDenyLogAt(t, f, 4, recordAudit(good)); got != nil {
		t.Fatalf("again: %v", got)
	}
	list := handoffsOf(t, f)
	want := good
	want.Index = 3
	if len(list) != 1 || list[0] != want {
		t.Fatalf("handoffs = %+v, want %+v", list, want)
	}
	for _, tc := range []struct {
		name string
		cmd  command
		want error
	}{
		{"no summary", command{Op: opRecordMoveAudit, SandboxID: "sb-m", ExpectedIncarnationID: "inc-m"}, ErrIncarnationConflict},
		{"one node", recordAudit(AuditHandoff{From: "node-b", To: "node-b", Handoff: handoffHash(2)}), ErrIncarnationConflict},
		{"no hash", recordAudit(AuditHandoff{From: "node-a", To: "node-b", Handoff: "abc"}), ErrIncarnationConflict},
		{"fewer than no records", recordAudit(AuditHandoff{From: "node-a", To: "node-b", Handoff: handoffHash(2), Records: -1}), ErrIncarnationConflict},
		{"an unknown sandbox", command{Op: opRecordMoveAudit, SandboxID: "sb-x", ExpectedIncarnationID: "inc-m", MoveAudit: &good}, ErrUnknownSandbox},
		{"another lifetime", command{Op: opRecordMoveAudit, SandboxID: "sb-m", ExpectedIncarnationID: "inc-old", MoveAudit: &good}, ErrIncarnationConflict},
		{"no lifetime", command{Op: opRecordMoveAudit, SandboxID: "sb-m", MoveAudit: &good}, ErrIncarnationConflict},
		{"a move the swap did not make", recordAudit(AuditHandoff{From: "node-b", To: "node-c", Handoff: handoffHash(2)}), ErrMoveHandoffMoved},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if got := applyDenyLogAt(t, f, 5, tc.cmd); !errors.Is(asError(got), tc.want) {
				t.Fatalf("got %v, want %v", got, tc.want)
			}
			if got := handoffsOf(t, f); !reflect.DeepEqual(got, list) {
				t.Fatalf("a refused record changed the list: %+v", got)
			}
		})
	}
}

// The list keeps the newest maxPlacementAuditHandoffs, and it survives every
// later rewrite of the placement: another swap, a re-place, a snapshot
// restore, and a delete, which hands it to the post-delete ACL.
func TestPlacementFSMMoveAuditListLasts(t *testing.T) {
	f := newPlacementFSM()
	movedTo(t, f)
	for i := range maxPlacementAuditHandoffs + 3 {
		h := AuditHandoff{From: "node-a", To: "node-b", Handoff: handoffHash(i), Records: i}
		if got := applyDenyLogAt(t, f, uint64(10+i), recordAudit(h)); got != nil {
			t.Fatalf("record %d: %v", i, got)
		}
	}
	list := handoffsOf(t, f)
	if len(list) != maxPlacementAuditHandoffs || list[0].Handoff != handoffHash(3) || list[len(list)-1].Records != maxPlacementAuditHandoffs+2 {
		t.Fatalf("list of %d, first %+v", len(list), list[0])
	}
	// A clone does not share the list with the FSM.
	got, _ := f.get("sb-m")
	got.AuditHandoffs[0].Records = -9
	if handoffsOf(t, f)[0].Records == -9 {
		t.Fatal("a read shares the FSM's list")
	}
	hot := cloneHotPlacement(got)
	hot.AuditHandoffs[0].Records = -8
	if got.AuditHandoffs[0].Records == -8 {
		t.Fatal("a hot clone shares the list")
	}
	// A re-place of the same lifetime keeps it.
	if r := applyDenyLogAt(t, f, 100, command{Op: opPlace, SandboxID: "sb-m", OwnerNodeID: "node-b", IncarnationID: "inc-m", ExpectedIncarnationID: "inc-m",
		Spec: &models.CreateSandboxRequest{Image: "alpine", Runtime: models.RuntimeFirecracker}}); asError(r) != nil {
		t.Fatalf("re-place: %v", r)
	}
	if !reflect.DeepEqual(handoffsOf(t, f), list) {
		t.Fatal("a re-place dropped the summaries")
	}
	// A restored replica holds the same list.
	snap, err := f.Snapshot()
	if err != nil {
		t.Fatal(err)
	}
	sink := &fakeSnapshotSink{Buffer: &bytes.Buffer{}}
	if err := snap.Persist(sink); err != nil {
		t.Fatal(err)
	}
	restored := newPlacementFSM()
	if err := restored.Restore(io.NopCloser(sink.Buffer)); err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(handoffsOf(t, restored), list) {
		t.Fatalf("restored list = %+v", handoffsOf(t, restored))
	}
	// The delete hands the list to the post-delete ACL.
	if r := applyDenyLogAt(t, f, 101, command{Op: opDelete, SandboxID: "sb-m", ExpectedIncarnationID: "inc-m", ExpiresUnix: time.Now().Add(time.Hour).Unix()}); asError(r) != nil {
		t.Fatalf("delete: %v", r)
	}
	acl, ok := f.auditACLForSandbox("sb-m", "inc-m", time.Now().Unix())
	if !ok || !reflect.DeepEqual(acl.AuditHandoffs, list) {
		t.Fatalf("acl = %+v, %v", acl, ok)
	}
	acl.AuditHandoffs[0].Records = -7
	if again, _ := f.auditACLForSandbox("sb-m", "inc-m", time.Now().Unix()); again.AuditHandoffs[0].Records == -7 {
		t.Fatal("an ACL read shares the FSM's list")
	}
}

// Two replicas that apply the same log hold the same list: the apply reads
// no clock and no node state.
func TestPlacementFSMMoveAuditReplays(t *testing.T) {
	log := []command{
		{Op: opPlace, SandboxID: "sb-m", OwnerNodeID: "node-a", IncarnationID: "inc-m", Spec: &models.CreateSandboxRequest{Image: "alpine", Runtime: models.RuntimeFirecracker}},
		swapWith(""),
		recordAudit(AuditHandoff{From: "node-a", To: "node-b", Handoff: handoffHash(1), Records: 2}),
		recordAudit(AuditHandoff{From: "node-a", To: "node-b", Handoff: handoffHash(1), Records: 2}),
		recordAudit(AuditHandoff{From: "node-x", To: "node-y", Handoff: handoffHash(2)}),
	}
	var lists [2][]AuditHandoff
	for r := range lists {
		f := newPlacementFSM()
		for i, cmd := range log {
			applyDenyLogAt(t, f, uint64(i+1), cmd)
		}
		lists[r] = handoffsOf(t, f)
	}
	if !reflect.DeepEqual(lists[0], lists[1]) || len(lists[0]) != 1 {
		t.Fatalf("replicas disagree: %+v vs %+v", lists[0], lists[1])
	}
}

// Through a real single-server Raft: the leader records a summary; with an
// older server in the configuration it proposes none, refuses one forwarded
// by a peer, and a worker may never propose one.
func TestClusterMoveAuditGate(t *testing.T) {
	if testing.Short() {
		t.Skip("integration test: requires real raft socket")
	}
	c, cleanup := newTestClusterWithCfg(t, "move-audit", true, nil, nil)
	defer cleanup()
	waitForLeader(t, c, 10*time.Second)
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	const id = "sb-a"
	if err := c.RecordPlacement(ctx, id, &models.CreateSandboxRequest{Image: "alpine"}, PlacementSecrets{IncarnationID: "inc-a"}); err != nil {
		t.Fatal(err)
	}
	p, _ := c.fsm.get(id)
	if !c.moveAuditReplicated() {
		t.Fatal("a cluster of this build must record move audits")
	}
	// A finalized cluster version one below the gate (26, the identity next
	// key) keeps summaries off; the gate's own version turns them on.
	c.fsm.activeFV.Store(moveAuditFSMOpsVersion - 1)
	if c.moveAuditReplicated() {
		t.Fatalf("cluster version %d recorded move audits", moveAuditFSMOpsVersion-1)
	}
	c.fsm.activeFV.Store(moveAuditFSMOpsVersion)
	if !c.moveAuditReplicated() {
		t.Fatalf("cluster version %d did not record move audits", moveAuditFSMOpsVersion)
	}
	c.fsm.activeFV.Store(0)
	h := &AuditHandoff{From: "node-old", To: c.nodeID, Handoff: handoffHash(7), Records: 1}
	before := moveAuditRecordedTotal.Value()
	c.recordMoveAudit(ctx, p, h)
	if got, _ := c.fsm.get(id); len(got.AuditHandoffs) != 1 || got.AuditHandoffs[0].Handoff != h.Handoff || moveAuditRecordedTotal.Value() != before+1 {
		t.Fatalf("handoffs = %+v", got.AuditHandoffs)
	}
	c.recordMoveAudit(ctx, p, nil) // nothing carried: nothing proposed
	if peerMayPropose(JoinRoleWorker, c.nodeID, command{Op: opRecordMoveAudit, SandboxID: id, MoveAudit: h}, fakeProposalState{}) {
		t.Fatal("a worker may propose a move audit summary")
	}

	if err := c.raft.raft.AddNonvoter("old-server", "127.0.0.1:1", 0, 2*time.Second).Error(); err != nil {
		t.Fatalf("add old server: %v", err)
	}
	if c.moveAuditReplicated() {
		t.Fatal("a server that does not report the version must keep summaries off")
	}
	if got, err := c.checkMoveAudit(ctx, Member{NodeID: "node-old"}, p, h); got != nil || err != nil {
		t.Fatalf("check during the upgrade = %+v, %v; want nothing", got, err)
	}
	unrecorded := moveAuditUnrecordedTotal.Value()
	h2 := &AuditHandoff{From: "node-old", To: c.nodeID, Handoff: handoffHash(8)}
	c.recordMoveAudit(ctx, p, h2)
	if got, _ := c.fsm.get(id); len(got.AuditHandoffs) != 1 || moveAuditUnrecordedTotal.Value() != unrecorded+1 {
		t.Fatalf("a summary landed during the upgrade: %+v", got.AuditHandoffs)
	}
	forwarded, _ := encodeCommand(command{Op: opRecordMoveAudit, SandboxID: id, ExpectedIncarnationID: "inc-a", MoveAudit: h2})
	if err := c.ApplyEncoded(ContextWithApplyPeer(ctx, c.nodeID, nil), forwarded); !errors.Is(err, ErrClusterVersion) {
		t.Fatalf("forwarded record during the upgrade = %v, want ErrClusterVersion", err)
	}
	if (*Cluster)(nil).moveAuditReplicated() || (&Cluster{}).moveAuditReplicated() {
		t.Fatal("a cluster without raft cannot record move audits")
	}
	if !strings.Contains(describeAuditHandoff(nil), "none") || !strings.Contains(describeAuditHandoff(h), "node-old->") {
		t.Fatal("summary descriptions")
	}
}
