package cluster

import (
	"context"
	"encoding/json"
	"net/http"
	"slices"
	"testing"
	"time"
)

// TestDeleteProofThroughTheLink: on a real remote cell (Raft, the link,
// a gateway and a worker behind it), a server's delete of the worker's
// sandbox keeps a record that waits for the worker. The worker reads its
// records through the gateway and the link, as itself, and its confirm
// ends the wait. The gateway cannot confirm in the worker's name.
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

	var page DeleteProofsPage
	linkWaitLong(t, "the worker's read of its records through the link", func() bool {
		var err error
		page, err = rc.w.DeleteProofsAwaiting(ctx, DestroyedRow{}, MaxDestroyedConfirmRows)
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
	if err := rc.w.ConfirmDestroyed(ctx, page.Rows); err != nil {
		t.Fatal(err)
	}
	if got := waits(); got != nil {
		t.Fatalf("after the worker's confirm the record waits for %v", got)
	}
}
