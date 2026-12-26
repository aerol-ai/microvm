package cluster

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"slices"
	"testing"
	"time"

	"github.com/google/btree"
)

// TestDeleteProofThroughTheLink: on a real remote cell (Raft, the link,
// a gateway and a worker behind it), a server's delete of the worker's
// sandbox keeps a record that waits for the worker. The worker's gate
// turns on from the link's servers (its gossip holds none), and the
// worker reads its records through the gateway and the link, as itself,
// through the interface the service's pass uses; its confirm ends the
// wait. The gateway cannot confirm in the worker's name, and its own gate
// stays off.
func TestDeleteProofThroughTheLink(t *testing.T) {
	rc := startRemoteCell(t, http.NotFoundHandler())
	writeActiveVersionForTest(t, rc.orch)
	// The cell's API route (pkg/api/v1 clusterInternalDeleteProofs) is
	// not mounted in the lab: this is its read, for the caller's identity.
	rc.orch.internalServer.SetExtraHandler(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != PublicInternalDeleteProofsPath {
			http.NotFound(w, r)
			return
		}
		peer, _ := InternalPeerFromContext(r.Context())
		q := r.URL.Query()
		after := DestroyedRow{SandboxID: q.Get("after_sandbox_id"), IncarnationID: q.Get("after_incarnation_id")}
		_ = json.NewEncoder(w).Encode(rc.orch.DeleteProofsAwaitingFor(peer, after, MaxDestroyedConfirmRows))
	}))
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()

	applyRaftCommand(t, rc.orch, command{Op: opPlace, SandboxID: "sb-1", OwnerNodeID: "w-1", IncarnationID: "inc-sb-1"})
	// The worker is cut off; the cell deletes its sandbox (an orphan's
	// delete, the admin's, the fence's expiry: a server's own write).
	if err := rc.orch.DeletePlacementExact(ctx, "sb-1", "w-1", "inc-sb-1"); err != nil {
		t.Fatal(err)
	}
	waits := func() []string {
		rc.orch.fsm.mu.RLock()
		defer rc.orch.fsm.mu.RUnlock()
		return slices.Clone(rc.orch.fsm.auditACLs[auditACLKey("sb-1", "inc-sb-1")].AwaitNodes)
	}
	if got := waits(); !slices.Equal(got, []string{"w-1"}) {
		t.Fatalf("the record waits for %v, want w-1", got)
	}

	// The service's pass (confirmDeleteProofsOnce) asks the gate first,
	// then reads and confirms through this interface.
	var dc DeleteProofConfirmer = rc.w
	linkWaitLong(t, "the worker's gate, from the link's servers", dc.AwaitsDeleteConfirms)
	if rc.gw.AwaitsDeleteConfirms() {
		t.Fatal("the gateway asks for delete records: it owns no sandboxes")
	}
	var page DeleteProofsPage
	linkWaitLong(t, "the worker's read of its records through the link", func() bool {
		var err error
		page, err = dc.DeleteProofsAwaiting(ctx, DestroyedRow{}, MaxDestroyedConfirmRows)
		return err == nil && len(page.Rows) == 1
	})
	if page.Rows[0] != (DestroyedRow{SandboxID: "sb-1", IncarnationID: "inc-sb-1"}) || page.More {
		t.Fatalf("the worker read %+v", page)
	}
	if gwPage, err := rc.gw.DeleteProofsAwaiting(ctx, DestroyedRow{}, MaxDestroyedConfirmRows); err != nil || len(gwPage.Rows) != 0 {
		t.Fatalf("the gateway read the worker's records: %+v, %v", gwPage, err)
	}

	if err := rc.gw.applyCommand(ctx, destroyedConfirmCommand("w-1", page.Rows)); err == nil {
		t.Fatal("the leader took a confirm in another node's name")
	}
	if got := waits(); !slices.Equal(got, []string{"w-1"}) {
		t.Fatalf("after the gateway's try the record waits for %v", got)
	}
	if err := dc.ConfirmDestroyed(ctx, page.Rows); err != nil {
		t.Fatal(err)
	}
	if got := waits(); got != nil {
		t.Fatalf("after the worker's confirm the record waits for %v", got)
	}
}

// TestReleaseDeniedDeleteProofs: the deny's apply takes a deleted node off
// only its first records; the leader's release confirms the rest in the
// node's name through Raft, and stops on a page it cannot change. A server
// that does not lead sends nothing.
func TestReleaseDeniedDeleteProofs(t *testing.T) {
	old, oldPages, oldRows := denyReleaseBatch, deniedReleaseMaxPages, deniedReleasePageRows
	t.Cleanup(func() { denyReleaseBatch, deniedReleaseMaxPages, deniedReleasePageRows = old, oldPages, oldRows })
	// One record a page, two pages a call: three records left after the
	// deny take two calls.
	denyReleaseBatch, deniedReleaseMaxPages, deniedReleasePageRows = 1, 2, 1

	c, cleanup := newTestCluster(t, "s-1", true, nil)
	defer cleanup()
	waitForLeader(t, c, 10*time.Second)
	writeActiveVersionForTest(t, c)
	ids := []string{"sb-1", "sb-2", "sb-3", "sb-4"}
	for _, id := range ids {
		applyRaftCommand(t, c, command{Op: opPlace, SandboxID: id, OwnerNodeID: "w-a", IncarnationID: "inc-" + id})
		applyRaftCommand(t, c, command{Op: opDelete, SandboxID: id, ExpectedIncarnationID: "inc-" + id,
			ExpiresUnix: time.Now().Add(time.Hour).Unix(), Proposer: ServerProposer("s-1"), AwaitOwnerConfirm: true})
	}
	// w-b is waited for and not deleted: the release leaves it alone.
	applyRaftCommand(t, c, command{Op: opPlace, SandboxID: "sb-b", OwnerNodeID: "w-b", IncarnationID: "inc-sb-b"})
	applyRaftCommand(t, c, command{Op: opDelete, SandboxID: "sb-b", ExpectedIncarnationID: "inc-sb-b",
		ExpiresUnix: time.Now().Add(time.Hour).Unix(), Proposer: ServerProposer("s-1"), AwaitOwnerConfirm: true})
	if n := c.fsm.deleteProofsAwaitingCount(); n != 5 {
		t.Fatalf("%d records wait, want 5", n)
	}
	applyRaftCommand(t, c, denyCmd("w-a", time.Now().UnixNano()))
	if n := c.fsm.deleteProofsAwaitingCount(); n != 4 {
		t.Fatalf("after the deny %d records wait, want 4 (the batch is 1)", n)
	}

	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	// A fresh join replaces the deny between the leader's read and its
	// write (one replica here, so its FSM is the cell's). The release is
	// marked ForDenied, so the apply refuses it and nothing changes; an
	// unmarked one would be an ordinary confirm, and release a live
	// node's records. The call moves on and reports no error.
	c.fsm.mu.RLock()
	deny := c.fsm.deniedNodes["w-a"]
	c.fsm.mu.RUnlock()
	t.Cleanup(func() { releaseDeniedBeforeWrite = nil })
	releaseDeniedBeforeWrite = func(node string) {
		releaseDeniedBeforeWrite = nil
		c.fsm.mu.Lock()
		delete(c.fsm.deniedNodes, node)
		c.fsm.mu.Unlock()
	}
	if n, err := c.ReleaseDeniedDeleteProofs(ctx); n != 0 || err != nil {
		t.Fatalf("a release raced by a join released %d, %v", n, err)
	}
	if n := c.fsm.deleteProofsAwaitingCount(); n != 4 {
		t.Fatalf("after the refused release %d records wait, want 4", n)
	}
	c.fsm.mu.Lock()
	c.fsm.deniedNodes["w-a"] = deny
	c.fsm.mu.Unlock()

	if n, err := (&Cluster{}).ReleaseDeniedDeleteProofs(ctx); n != 0 || err != nil {
		t.Fatalf("a server with no Raft released %d, %v", n, err)
	}
	canceled, stop := context.WithCancel(ctx)
	stop()
	if _, err := c.ReleaseDeniedDeleteProofs(canceled); err == nil {
		t.Fatal("a release whose write failed reported no error")
	}
	if n, err := c.ReleaseDeniedDeleteProofs(ctx); err != nil || n != 2 {
		t.Fatalf("the leader's first call released %d, %v; want 2 (its page budget)", n, err)
	}
	if n := c.fsm.deleteProofsAwaitingCount(); n != 2 {
		t.Fatalf("after one call %d records wait, want 2 (sb-4 and w-b's)", n)
	}
	if n, err := c.ReleaseDeniedDeleteProofs(ctx); err != nil || n != 1 {
		t.Fatalf("the next call released %d, %v; want the last 1", n, err)
	}
	if got := c.fsm.deniedNodesAwaited(); len(got) != 0 {
		t.Fatalf("deleted nodes still waited for: %v", got)
	}
	if page := c.fsm.deleteProofsAwaiting("w-b", DestroyedRow{}, MaxDestroyedConfirmRows); !slices.Equal(page.Rows, []DestroyedRow{rowOf("sb-b")}) {
		t.Fatalf("w-b's records: %+v", page)
	}
	if n, err := c.ReleaseDeniedDeleteProofs(ctx); n != 0 || err != nil {
		t.Fatalf("a second release took %d, %v", n, err)
	}
	// The leader's own write in a live node's name is refused by the apply.
	live := destroyedConfirmCommand("w-b", []DestroyedRow{rowOf("sb-b")})
	live.DestroyedConfirm.ForDenied = true
	if err := c.applyCommand(ctx, live); !errors.Is(err, ErrDestroyedConfirmNotDenied) {
		t.Fatalf("a release for a live node: %v", err)
	}
	if page := c.fsm.deleteProofsAwaiting("w-b", DestroyedRow{}, MaxDestroyedConfirmRows); len(page.Rows) != 1 {
		t.Fatalf("the refused release changed w-b's records: %+v", page)
	}

	// An index row the apply cannot change (no record behind it) stops the
	// call after one write instead of looping.
	c.fsm.mu.Lock()
	ghost := btree.NewG[DestroyedRow](32, destroyedRowLess)
	ghost.ReplaceOrInsert(rowOf("sb-ghost"))
	c.fsm.auditACLAwaitByNode["w-a"] = ghost
	c.fsm.mu.Unlock()
	if n, err := c.ReleaseDeniedDeleteProofs(ctx); n != 0 || err != nil {
		t.Fatalf("a page that changes nothing: released %d, %v", n, err)
	}
}

// TestReleaseDeniedDeleteProofsBudgetIsPerCall: the page budget is the
// whole call's, across every deleted node, so a mass deny adds at most
// deniedReleaseMaxPages Raft entries a tick. The nodes go in id order, and
// the next call finishes the rest.
func TestReleaseDeniedDeleteProofsBudgetIsPerCall(t *testing.T) {
	old, oldPages, oldRows := denyReleaseBatch, deniedReleaseMaxPages, deniedReleasePageRows
	t.Cleanup(func() { denyReleaseBatch, deniedReleaseMaxPages, deniedReleasePageRows = old, oldPages, oldRows })
	// One record a page, three pages a call; each node keeps two records
	// after its deny, four in all.
	denyReleaseBatch, deniedReleaseMaxPages, deniedReleasePageRows = 1, 3, 1

	c, cleanup := newTestCluster(t, "s-1", true, nil)
	defer cleanup()
	waitForLeader(t, c, 10*time.Second)
	writeActiveVersionForTest(t, c)
	for _, node := range []string{"w-a", "w-c"} {
		for i := 1; i <= 3; i++ {
			id := fmt.Sprintf("sb-%s-%d", node, i)
			applyRaftCommand(t, c, command{Op: opPlace, SandboxID: id, OwnerNodeID: node, IncarnationID: "inc-" + id})
			applyRaftCommand(t, c, command{Op: opDelete, SandboxID: id, ExpectedIncarnationID: "inc-" + id,
				ExpiresUnix: time.Now().Add(time.Hour).Unix(), Proposer: ServerProposer("s-1"), AwaitOwnerConfirm: true})
		}
		applyRaftCommand(t, c, denyCmd(node, time.Now().UnixNano()))
	}
	waiting := func(node string) int {
		return len(c.fsm.deleteProofsAwaiting(node, DestroyedRow{}, MaxDestroyedConfirmRows).Rows)
	}
	if a, b := waiting("w-a"), waiting("w-c"); a != 2 || b != 2 {
		t.Fatalf("after the denies w-a waits on %d, w-c on %d; want 2 each", a, b)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	if n, err := c.ReleaseDeniedDeleteProofs(ctx); err != nil || n != 3 {
		t.Fatalf("the first call released %d, %v; want 3, the budget for both nodes together", n, err)
	}
	if a, b := waiting("w-a"), waiting("w-c"); a != 0 || b != 1 {
		t.Fatalf("after one call w-a waits on %d, w-c on %d; want 0 and 1", a, b)
	}
	if n, err := c.ReleaseDeniedDeleteProofs(ctx); err != nil || n != 1 {
		t.Fatalf("the next call released %d, %v; want the last 1", n, err)
	}
	if got := c.fsm.deniedNodesAwaited(); len(got) != 0 {
		t.Fatalf("deleted nodes still waited for: %v", got)
	}
}

// TestReleaseDeniedDeleteProofsCountsWhatTheApplyTookOff: the call reports
// the records its writes took a deleted node off, not the rows it sent. A
// row that another write took the node off first, between the leader's
// read and its write, is not counted.
func TestReleaseDeniedDeleteProofsCountsWhatTheApplyTookOff(t *testing.T) {
	old, oldPages, oldRows := denyReleaseBatch, deniedReleaseMaxPages, deniedReleasePageRows
	t.Cleanup(func() { denyReleaseBatch, deniedReleaseMaxPages, deniedReleasePageRows = old, oldPages, oldRows })
	// The deny takes one record; the other two make one page of two.
	denyReleaseBatch, deniedReleaseMaxPages, deniedReleasePageRows = 1, 1, 2

	c, cleanup := newTestCluster(t, "s-1", true, nil)
	defer cleanup()
	waitForLeader(t, c, 10*time.Second)
	writeActiveVersionForTest(t, c)
	for i := 1; i <= 3; i++ {
		id := fmt.Sprintf("sb-w-a-%d", i)
		applyRaftCommand(t, c, command{Op: opPlace, SandboxID: id, OwnerNodeID: "w-a", IncarnationID: "inc-" + id})
		applyRaftCommand(t, c, command{Op: opDelete, SandboxID: id, ExpectedIncarnationID: "inc-" + id,
			ExpiresUnix: time.Now().Add(time.Hour).Unix(), Proposer: ServerProposer("s-1"), AwaitOwnerConfirm: true})
	}
	applyRaftCommand(t, c, denyCmd("w-a", time.Now().UnixNano()))
	if n := c.fsm.deleteProofsAwaitingCount(); n != 2 {
		t.Fatalf("after the deny %d records wait, want 2 (the batch is 1)", n)
	}

	t.Cleanup(func() { releaseDeniedBeforeWrite = nil })
	releaseDeniedBeforeWrite = func(node string) {
		releaseDeniedBeforeWrite = nil
		page := c.fsm.deleteProofsAwaiting(node, DestroyedRow{}, 2)
		r := page.Rows[1]
		c.fsm.mu.Lock()
		c.fsm.releaseAwaitNodeLocked(auditACLKey(r.SandboxID, r.IncarnationID), node)
		c.fsm.mu.Unlock()
	}
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	if n, err := c.ReleaseDeniedDeleteProofs(ctx); err != nil || n != 1 {
		t.Fatalf("released %d, %v; want 1: the page sent two rows, and the apply took the node off one", n, err)
	}
	if n := c.fsm.deleteProofsAwaitingCount(); n != 0 {
		t.Fatalf("after the release %d records wait, want 0", n)
	}
}

// TestServerConfirmDestroyedNeedsTheGate: a server's own confirm and a
// forwarded one reach the leader's admit rule, which refuses op 76 until
// the cell's active version is the feature's; at the gate the server's
// confirm applies.
func TestServerConfirmDestroyedNeedsTheGate(t *testing.T) {
	c, cleanup := newTestCluster(t, "s-1", true, nil)
	defer cleanup()
	waitForLeader(t, c, 10*time.Second)
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	rows := []DestroyedRow{rowOf("sb-1")}
	if err := c.ConfirmDestroyed(ctx, rows); !errors.Is(err, ErrClusterVersion) {
		t.Fatalf("a server's confirm below the gate: %v", err)
	}
	payload, err := encodeCommand(destroyedConfirmCommand("s-1", rows))
	if err != nil {
		t.Fatal(err)
	}
	if err := c.ApplyEncoded(ContextWithApplyPeer(ctx, c.nodeID, nil), payload); !errors.Is(err, ErrClusterVersion) {
		t.Fatalf("a forwarded confirm below the gate: %v", err)
	}
	if err := (&Cluster{}).ConfirmDestroyed(ctx, rows); err == nil {
		t.Fatal("a server with no Raft confirmed")
	}
	writeActiveVersionForTest(t, c)
	if err := c.ConfirmDestroyed(ctx, rows); err != nil {
		t.Fatalf("a server's confirm at the gate: %v", err)
	}
}
