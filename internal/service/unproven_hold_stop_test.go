package service

import (
	"context"
	"database/sql"
	"errors"
	"net/http/httptest"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/aerol-ai/microvm/internal/cluster"
	"github.com/aerol-ai/microvm/internal/config"
	"github.com/aerol-ai/microvm/internal/store"
	"github.com/aerol-ai/microvm/pkg/caddy"
	"github.com/aerol-ai/microvm/pkg/models"
)

// seedHeldCopy seeds a started Docker row for id, of the lifetime
// inc-<id> and older than the grace, lets edit change it, and holds it as
// unproven under genB, as the ownership replay does.
func seedHeldCopy(t *testing.T, st *store.Store, id string, edit func(*models.Sandbox)) {
	t.Helper()
	ctx := context.Background()
	at := time.Now().Add(-2 * time.Hour)
	sb := &models.Sandbox{
		ID: id, Image: "alpine", Status: models.SandboxStatusStarted, Runtime: models.RuntimeDocker,
		ContainerID: "ctr-" + id, AuditIncarnationID: "inc-" + id,
		CreatedAt: at, UpdatedAt: at, LastActiveAt: at,
	}
	if edit != nil {
		edit(sb)
	}
	if err := st.Create(ctx, sb); err != nil {
		t.Fatalf("seed %s: %v", id, err)
	}
	if opened, err := st.HoldUnprovenCopy(ctx, id, "inc-"+id, genB, time.Now()); !opened || err != nil {
		t.Fatalf("hold %s = %v, %v", id, opened, err)
	}
}

// stoppedByRecheck reports whether the recheck stopped id's copy: the row
// says stopped with the lifetime_deleted reason, no wake, no restart.
func stoppedByRecheck(t *testing.T, st *store.Store, id string) bool {
	t.Helper()
	sb, err := st.Get(context.Background(), id)
	if err != nil {
		t.Fatalf("get %s: %v", id, err)
	}
	return sb.Status == models.SandboxStatusStopped && sb.StatusReason == statusReasonLifetimeDeleted &&
		!sb.WakeArmed && sb.RestartAt == nil
}

// TestStopDeletedUnprovenCopiesOutcomes is issue #2272's table, on the
// owner's decision: once the cell has a delete record for a held unproven
// copy's exact lifetime, a Reconcile pass stops the copy (no wake, no
// restart) and keeps its disk and its hold. Every other answer, every
// failed read, and every node the pass does not run on leaves the copy as
// it was. Nothing is ever destroyed, and the hold always stays open.
func TestStopDeletedUnprovenCopiesOutcomes(t *testing.T) {
	const id = "sb-1"
	inc := "inc-" + id
	stopped := func(sb *models.Sandbox) {
		sb.Status, sb.StatusReason = models.SandboxStatusStopped, models.StatusReasonIdle
	}
	cases := []struct {
		name string
		// record is the lifetime the cell's delete record names, if any.
		record   string
		edit     func(*models.Sandbox)
		auditErr error
		// otherRecord: the read answers a record of another lifetime.
		otherRecord bool
		strictErr   error
		placedNow   *cluster.Placement
		hintHere    bool
		flat        bool
		off         bool
		unconfirmed bool
		olderHold   bool
		// confidential: a Firecracker copy on a node without KMS, whose
		// disk key lives only in its guest. A pod-mode copy is edit's.
		confidential bool
		wantAudit    int
		wantStrict   int
		wantStopped  bool
		wantFailure  bool
		wantCounted  string
	}{
		{name: "a record for this lifetime: stopped", record: inc, wantAudit: 1, wantStrict: 1, wantStopped: true, wantCounted: unplacedStoppedDeleted},
		{name: "a record for another lifetime: left running", record: "inc-other", wantAudit: 1},
		{name: "no record: left running", wantAudit: 1},
		{name: "the read answers a record of another lifetime: left running", otherRecord: true, wantAudit: 1},
		{name: "the record read fails: left running", record: inc, auditErr: errors.New("control plane unreachable"), wantAudit: 1, wantFailure: true},
		{name: "the cell places the copy by now: left running", record: inc,
			placedNow: &cluster.Placement{SandboxID: id, OwnerNodeID: "node-z", IncarnationID: inc, State: cluster.PlacementStatePlaced}, wantAudit: 1, wantStrict: 1},
		{name: "the strict read fails: left running", record: inc, strictErr: errors.New("no leader"), wantAudit: 1, wantStrict: 1, wantFailure: true},
		{name: "already stopped: no read", record: inc, edit: stopped},
		{name: "stopped and armed for wake: disarmed", record: inc, edit: func(sb *models.Sandbox) {
			stopped(sb)
			sb.WakeArmed = true
		}, wantAudit: 1, wantStrict: 1, wantStopped: true, wantCounted: unplacedStoppedDeleted},
		{name: "a restart on failure pending: stopped for good", record: inc, edit: func(sb *models.Sandbox) {
			restartAt := time.Now().Add(time.Minute).UTC()
			sb.Status, sb.StatusReason, sb.RestartAt = models.SandboxStatusStopped, models.StatusReasonCrashed, &restartAt
			sb.Lifecycle.RestartOnFailure = true
		}, wantAudit: 1, wantStrict: 1, wantStopped: true, wantCounted: unplacedStoppedDeleted},
		{name: "a confidential copy whose disk key is in its guest: left running", record: inc, confidential: true,
			edit: func(sb *models.Sandbox) { sb.Runtime = models.RuntimeFirecracker }, wantAudit: 1, wantStrict: 1, wantCounted: unplacedRunningKeepsFiles},
		{name: "a pod-mode copy, whose stop deletes its pod: left running", record: inc,
			edit: func(sb *models.Sandbox) { sb.Engine = models.ContainerEngineKubepod }, wantAudit: 1, wantStrict: 1, wantCounted: unplacedRunningKeepsFiles},
		{name: "the hint places this copy here: no record read", record: inc, hintHere: true, wantStrict: 1},
		{name: "a flat cluster", record: inc, flat: true},
		{name: "cluster mode off", record: inc, off: true},
		{name: "the cell id is not confirmed", record: inc, unconfirmed: true},
		{name: "a hold under an older cell id", record: inc, olderHold: true},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			ctx := context.Background()
			svc, st, rt, c := newRecheckHarness(t)
			seedHeldCopy(t, st, id, tc.edit)
			if tc.confidential {
				svc.firecracker = confidentialRecording{rt}
			}
			if tc.record != "" {
				c.deleted = map[string]string{id: tc.record}
			}
			if tc.placedNow != nil {
				c.authoritative[id] = *tc.placedNow
			}
			if tc.hintHere {
				c.hint[id] = copyOf(id, "self", inc)
			}
			c.auditErr, c.authErr, c.unconfirmed = tc.auditErr, tc.strictErr, tc.unconfirmed
			c.auditOtherLifetime = tc.otherRecord
			svc.cfg.ClusterOrchestratorRemote = !tc.flat
			svc.cfg.EnableCluster = !tc.off
			if tc.olderHold {
				c.gen = genA
			}
			before, _ := st.Get(ctx, id)
			failures := expvarMapValue(restoreReleaseFailures, unprovenRecheckCause)
			counted := map[string]int64{}
			for _, k := range []string{unplacedStoppedDeleted, unplacedRunningKeepsFiles} {
				counted[k] = expvarMapValue(clusterUnplacedRows, k)
			}

			svc.recheckUnprovenHolds(ctx)

			if c.auditReads != tc.wantAudit || c.strictReads != tc.wantStrict {
				t.Fatalf("reads: record %d strict %d, want %d and %d", c.auditReads, c.strictReads, tc.wantAudit, tc.wantStrict)
			}
			if got := expvarMapValue(restoreReleaseFailures, unprovenRecheckCause) - failures; got != map[bool]int64{true: 1}[tc.wantFailure] {
				t.Fatalf("failures counted %d, want failure %v", got, tc.wantFailure)
			}
			for k, v := range counted {
				want := int64(0)
				if k == tc.wantCounted {
					want = 1
				}
				if got := expvarMapValue(clusterUnplacedRows, k) - v; got != want {
					t.Fatalf("%s counted %d, want %d", k, got, want)
				}
			}
			after, err := st.Get(ctx, id)
			if err != nil || len(rt.destroyIDs) != 0 {
				t.Fatalf("the pass destroyed: row %v, runtime %v", err, rt.destroyIDs)
			}
			if tc.wantStopped {
				if !stoppedByRecheck(t, st, id) || !slices.Equal(rt.stopRefs, []string{"ctr-" + id}) {
					t.Fatalf("not stopped: row %s/%s wake=%v restart=%v, runtime stops %v",
						after.Status, after.StatusReason, after.WakeArmed, after.RestartAt, rt.stopRefs)
				}
			} else if len(rt.stopRefs) != 0 || after.Status != before.Status || after.StatusReason != before.StatusReason || after.WakeArmed != before.WakeArmed {
				t.Fatalf("the copy changed: %s/%s wake=%v -> %s/%s wake=%v, runtime stops %v",
					before.Status, before.StatusReason, before.WakeArmed, after.Status, after.StatusReason, after.WakeArmed, rt.stopRefs)
			}
			// Never ends the hold: the admin still decides.
			requireHold(t, st, id, store.RestoreHoldOpen, store.RestoreHoldUnproven)
			if !st.CellHeld(id) {
				t.Fatal("the copy is no longer held")
			}
		})
	}
}

// TestStoppedDeletedCopyStaysForTheAdmin: after the stop, the copy is still
// in the node's list, held, with RUNNING no, and the admin's actions work
// on it as before: view shows it held, the node's keep step finds no
// placement of it (the leader answers lifetime_deleted before it asks),
// so the hold stays and the copy stays stopped; delete destroys it.
func TestStoppedDeletedCopyStaysForTheAdmin(t *testing.T) {
	const id = "sb-1"
	ctx := context.Background()
	svc, st, rt, c := newRecheckHarness(t)
	seedHeldCopy(t, st, id, nil)
	c.deleted = map[string]string{id: "inc-" + id}
	running := func() bool {
		t.Helper()
		holds, err := st.OpenRestoreHolds(ctx)
		if err != nil {
			t.Fatal(err)
		}
		report, err := svc.restoreHoldReport(ctx, genB, holds, time.Now())
		if err != nil || len(report.Rows) != 1 || report.Rows[0].SandboxID != id {
			t.Fatalf("report = %+v, %v", report, err)
		}
		return report.Rows[0].Running
	}
	if !running() {
		t.Fatal("before the stop the list says the copy does not run")
	}

	svc.recheckUnprovenHolds(ctx)

	if !stoppedByRecheck(t, st, id) || running() {
		t.Fatal("the stopped copy is not shown as stopped in the list")
	}
	action := func(name string) cluster.RestoreHoldActionResult {
		t.Helper()
		res, err := svc.RestoreHoldAction(ctx, cluster.RestoreHoldAction{Action: name, SandboxID: id, IncarnationID: "inc-" + id,
			Generation: genB, CallID: "call-" + name, Actor: "Ana (tok_1)", ActorKind: "token"})
		if err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		return res
	}
	if res := action(cluster.RestoreHoldActionView); res.Outcome != cluster.RestoreHoldHeld {
		t.Fatalf("view = %+v, want held", res)
	}
	if res := action(cluster.RestoreHoldActionKept); res.Outcome != cluster.RestoreHoldNotPlaced {
		t.Fatalf("keep = %+v, want not_kept", res)
	}
	requireHold(t, st, id, store.RestoreHoldOpen, store.RestoreHoldUnproven)
	if !stoppedByRecheck(t, st, id) {
		t.Fatal("the keep changed the stopped copy")
	}
	// A second pass finds the copy stopped: no record read, no stop.
	reads := c.auditReads
	svc.recheckUnprovenHolds(ctx)
	if c.auditReads != reads || len(rt.stopRefs) != 1 {
		t.Fatalf("a pass over a stopped copy: %d more record reads, stops %v", c.auditReads-reads, rt.stopRefs)
	}
	if res := action(cluster.RestoreHoldActionDelete); res.Outcome != cluster.RestoreHoldDestroyed {
		t.Fatalf("delete = %+v, want destroyed", res)
	}
	if _, err := st.Get(ctx, id); !errors.Is(err, store.ErrNotFound) || !slices.Equal(rt.destroyIDs, []string{id}) || st.CellHeld(id) {
		t.Fatalf("after the delete: row %v, destroyed %v, held %v", err, rt.destroyIDs, st.CellHeld(id))
	}
}

// TestStopDeletedUnprovenCopyRereadsUnderTheLock: a step lands between the
// pass's strict read and the stop. The stop reads the hold, the row and
// the cell id again under the lifecycle lock and stops nothing when one
// changed. The other copy in the batch is still stopped, unless the step
// changed it too.
func TestStopDeletedUnprovenCopyRereadsUnderTheLock(t *testing.T) {
	cases := []struct {
		name string
		step func(ctx context.Context, st *store.Store, c *recheckCluster) error
		both bool
	}{
		{name: "the admin's keep ended the hold", step: func(ctx context.Context, st *store.Store, _ *recheckCluster) error {
			_, err := st.ReleaseRestoreHolds(ctx, genB, map[string]string{"sb-1": store.RestoreHoldReleasedAdminKeep})
			return err
		}},
		{name: "a reset's confirm wrote it as pending", step: func(ctx context.Context, st *store.Store, _ *recheckCluster) error {
			_, err := st.ConfirmCellGenerationReset(ctx, genB, "none", time.Now(), store.CellGenerationReset{Hold: true})
			return err
		}, both: true},
		{name: "a new lifetime of the id, held in its turn", step: func(ctx context.Context, st *store.Store, _ *recheckCluster) error {
			if err := st.Delete(withCellLocalDecision(ctx, cellReasonUserDelete), "sb-1"); err != nil {
				return err
			}
			if err := st.Create(ctx, &models.Sandbox{ID: "sb-1", Image: "alpine", Status: models.SandboxStatusStarted,
				Runtime: models.RuntimeDocker, ContainerID: "ctr-sb-1b", AuditIncarnationID: "inc-new"}); err != nil {
				return err
			}
			_, err := st.HoldUnprovenCopy(ctx, "sb-1", "inc-new", genB, time.Now())
			return err
		}},
		{name: "a user's stop", step: func(ctx context.Context, st *store.Store, _ *recheckCluster) error {
			_, err := st.SetStatusReasonIfStatus(ctx, "sb-1", models.SandboxStatusStarted, models.StatusReasonUserStop, nil)
			if err != nil {
				return err
			}
			return st.UpdateStatus(ctx, "sb-1", models.SandboxStatusStopped, "")
		}},
		{name: "the node saw another cell id", step: func(_ context.Context, _ *store.Store, c *recheckCluster) error {
			c.unconfirmed = true
			return nil
		}, both: true},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			ctx := context.Background()
			svc, st, rt, c := newRecheckHarness(t)
			seedHeldCopy(t, st, "sb-1", nil)
			seedHeldCopy(t, st, "sb-2", nil)
			c.deleted = map[string]string{"sb-1": "inc-sb-1", "sb-2": "inc-sb-2"}
			c.onStrict = func() {
				if err := tc.step(ctx, st, c); err != nil {
					t.Error(err)
				}
			}

			svc.recheckUnprovenHolds(ctx)

			if c.strictReads != 1 || c.auditReads != 2 {
				t.Fatalf("reads: strict %d record %d, want 1 and 2", c.strictReads, c.auditReads)
			}
			want := []string{"ctr-sb-2"}
			if tc.both {
				want = nil
			}
			if !slices.Equal(rt.stopRefs, want) {
				t.Fatalf("runtime stops %v, want %v", rt.stopRefs, want)
			}
			if sb, err := st.Get(ctx, "sb-1"); err == nil && sb.StatusReason == statusReasonLifetimeDeleted {
				t.Fatalf("sb-1 was stopped after %s", tc.name)
			}
			if len(rt.destroyIDs) != 0 {
				t.Fatalf("destroyed %v", rt.destroyIDs)
			}
		})
	}
}

// TestStopDeletedUnprovenCopiesSkipsAndFails (#2272 follow-up): a hold
// the pass cannot act on is skipped with no record read: one with no
// lifetime, and one whose row is gone since the pass listed the holds. A
// failed store read ends the pass with its error and stops nothing more:
// a row the store cannot read, and a read under the lock that fails when
// a shutdown cancels the pass. The next pass asks again.
func TestStopDeletedUnprovenCopiesSkipsAndFails(t *testing.T) {
	heldAs := func(t *testing.T, st *store.Store, id string) store.RestoreHold {
		t.Helper()
		h, open, err := st.RestoreHoldFor(context.Background(), id)
		if err != nil || !open {
			t.Fatalf("hold of %s = %v, %v", id, open, err)
		}
		return h
	}
	both := func(t *testing.T, st *store.Store) []store.RestoreHold {
		return []store.RestoreHold{heldAs(t, st, "sb-1"), heldAs(t, st, "sb-2")}
	}
	cases := []struct {
		name  string
		holds func(t *testing.T, st *store.Store) []store.RestoreHold
		// unreadable is a row made unreadable before the pass: its sealed
		// toolbox token no longer opens.
		unreadable     string
		cancelOnStrict bool
		wantAudit      int
		wantStops      []string
		wantErr        string
	}{
		{name: "a hold with no lifetime: no record read", holds: func(t *testing.T, st *store.Store) []store.RestoreHold {
			h := heldAs(t, st, "sb-1")
			h.IncarnationID = ""
			return []store.RestoreHold{h}
		}},
		{name: "a row gone since the list: skipped, the next copy stopped", holds: func(t *testing.T, st *store.Store) []store.RestoreHold {
			gone := heldAs(t, st, "sb-1")
			gone.SandboxID, gone.IncarnationID = "sb-gone", "inc-sb-gone"
			return []store.RestoreHold{gone, heldAs(t, st, "sb-2")}
		}, wantAudit: 1, wantStops: []string{"ctr-sb-2"}},
		{name: "the row read fails: the pass ends with the error", holds: both, unreadable: "sb-2", wantAudit: 1, wantErr: "open toolbox token"},
		{name: "the read under the lock fails: the pass ends with the error", holds: both, cancelOnStrict: true, wantAudit: 2, wantErr: context.Canceled.Error()},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			ctx, cancel := context.WithCancel(context.Background())
			t.Cleanup(cancel)
			svc, st, rt, c, path := newRecheckHarnessWithFile(t)
			seedHeldCopy(t, st, "sb-1", nil)
			seedHeldCopy(t, st, "sb-2", nil)
			c.deleted = map[string]string{"sb-1": "inc-sb-1", "sb-2": "inc-sb-2", "sb-gone": "inc-sb-gone"}
			if tc.unreadable != "" {
				rawExec(t, path, `UPDATE sandboxes SET toolbox_token_sealed = X'0102030405' WHERE id = '`+tc.unreadable+`'`)
			}
			if tc.cancelOnStrict {
				c.onStrict = cancel
			}

			n, err := svc.stopDeletedUnprovenCopies(ctx, c, genB, tc.holds(t, st))

			if tc.wantErr == "" && err != nil || tc.wantErr != "" && (err == nil || !strings.Contains(err.Error(), tc.wantErr)) {
				t.Fatalf("err = %v, want %q", err, tc.wantErr)
			}
			if n != len(tc.wantStops) || !slices.Equal(rt.stopRefs, tc.wantStops) {
				t.Fatalf("stopped %d, runtime stops %v; want %v", n, rt.stopRefs, tc.wantStops)
			}
			if c.auditReads != tc.wantAudit {
				t.Fatalf("record reads %d, want %d", c.auditReads, tc.wantAudit)
			}
			for _, id := range []string{"sb-1", "sb-2"} {
				if id != tc.unreadable {
					if got, want := stoppedByRecheck(t, st, id), slices.Contains(tc.wantStops, "ctr-"+id); got != want {
						t.Fatalf("%s stopped %v, want %v", id, got, want)
					}
				}
				requireHold(t, st, id, store.RestoreHoldOpen, store.RestoreHoldUnproven)
			}
		})
	}
}

// rawExec runs stmt on the store's database file through a second
// connection, as the coverage96 tests do: it writes a state the store's
// own methods refuse to write, or a row they cannot read back.
func rawExec(t *testing.T, path, stmt string) {
	t.Helper()
	db, err := sql.Open("sqlite3", path+"?_busy_timeout=5000")
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	if _, err := db.Exec(stmt); err != nil {
		t.Fatalf("exec %q: %v", stmt, err)
	}
}

// newRecheckHarnessWithFile is newRecheckHarness with no holds, on a
// database file whose path it returns, for a test that writes the file
// directly (rawExec).
func newRecheckHarnessWithFile(t *testing.T) (*Service, *store.Store, *recordingRuntime, *recheckCluster, string) {
	t.Helper()
	path := filepath.Join(t.TempDir(), "state.db")
	rt := &recordingRuntime{}
	svc, st, _ := newServiceRuntimeHarnessAtPath(t, path, rt)
	svc.cfg.EnableCluster = true
	svc.cfg.ClusterOrchestratorRemote = true
	svc.cfg.AuditDeletedGrace = time.Hour
	c := newRecheckCluster()
	svc.AttachCluster(c)
	return svc, st, rt, c, path
}

// TestStopDeletedUnprovenCopyRowChangedUnderTheLock (#2272 follow-up): the
// stop reads the row again under the lock, and a row that no longer is the
// hold's lifetime is left alone with no error, so the pass goes on to the
// next copy. The store refuses both states through its own methods (a
// held id's delete closes its hold; a row's lifetime never changes), so
// the test writes them to the file during the strict read.
func TestStopDeletedUnprovenCopyRowChangedUnderTheLock(t *testing.T) {
	cases := []struct {
		name string
		stmt string
	}{
		{name: "the row names another lifetime", stmt: `UPDATE sandboxes SET audit_incarnation_id = 'inc-other' WHERE id = 'sb-1'`},
		{name: "the row is gone", stmt: `DELETE FROM sandboxes WHERE id = 'sb-1'`},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			ctx := context.Background()
			svc, st, rt, c, path := newRecheckHarnessWithFile(t)
			seedHeldCopy(t, st, "sb-1", nil)
			seedHeldCopy(t, st, "sb-2", nil)
			c.deleted = map[string]string{"sb-1": "inc-sb-1", "sb-2": "inc-sb-2"}
			c.onStrict = func() { rawExec(t, path, tc.stmt) }
			failures := expvarMapValue(restoreReleaseFailures, unprovenRecheckCause)

			svc.recheckUnprovenHolds(ctx)

			if !slices.Equal(rt.stopRefs, []string{"ctr-sb-2"}) {
				t.Fatalf("runtime stops %v, want [ctr-sb-2]", rt.stopRefs)
			}
			if got := expvarMapValue(restoreReleaseFailures, unprovenRecheckCause) - failures; got != 0 {
				t.Fatalf("failures counted %d, want 0", got)
			}
			if sb, err := st.Get(ctx, "sb-1"); err == nil && sb.StatusReason == statusReasonLifetimeDeleted {
				t.Fatalf("sb-1 was stopped after %s", tc.name)
			}
			requireHold(t, st, "sb-1", store.RestoreHoldOpen, store.RestoreHoldUnproven)
			if !stoppedByRecheck(t, st, "sb-2") {
				t.Fatal("sb-2 was not stopped")
			}
		})
	}
}

// TestStopDeletedUnprovenCopiesSkipsABusyLockAndGoesOn: the stop does not
// wait for a lifecycle lock another step holds, and a failed stop is
// counted while the pass goes on to the next copy. Each is tried again on
// the next pass.
func TestStopDeletedUnprovenCopiesSkipsABusyLockAndGoesOn(t *testing.T) {
	ctx := context.Background()
	svc, st, rt, c := newRecheckHarness(t)
	seedHeldCopy(t, st, "sb-1", nil)
	seedHeldCopy(t, st, "sb-2", nil)
	c.deleted = map[string]string{"sb-1": "inc-sb-1", "sb-2": "inc-sb-2"}

	release := holdLifecycleLock(t, svc, "sb-1")
	skips := expvarMapValue(reconcileLockSkips, lockSkipUnprovenStop)
	returnsWhileLocked(t, release, func() error {
		svc.recheckUnprovenHolds(ctx)
		return nil
	})
	if got := expvarMapValue(reconcileLockSkips, lockSkipUnprovenStop) - skips; got != 1 {
		t.Fatalf("skips counted %d, want 1", got)
	}
	if !slices.Equal(rt.stopRefs, []string{"ctr-sb-2"}) || !stoppedByRecheck(t, st, "sb-2") {
		t.Fatalf("the copy after the busy one: runtime stops %v", rt.stopRefs)
	}
	release()

	// Two failed stops: both are tried and counted.
	seedHeldCopy(t, st, "sb-3", nil)
	c.deleted["sb-3"] = "inc-sb-3"
	rt.stopErr = errors.New("runtime busy")
	failures := expvarMapValue(restoreReleaseFailures, unprovenRecheckCause)
	svc.recheckUnprovenHolds(ctx)
	if got := expvarMapValue(restoreReleaseFailures, unprovenRecheckCause) - failures; got != 2 {
		t.Fatalf("failed stops counted %d, want 2", got)
	}
	if !slices.Equal(rt.stopRefs, []string{"ctr-sb-2", "ctr-sb-1", "ctr-sb-3"}) {
		t.Fatalf("runtime stops %v, want both held copies tried", rt.stopRefs)
	}

	rt.stopErr = nil
	svc.recheckUnprovenHolds(ctx)
	for _, id := range []string{"sb-1", "sb-2", "sb-3"} {
		if !stoppedByRecheck(t, st, id) {
			t.Fatalf("%s is not stopped after the next pass", id)
		}
	}
}

// TestDeletedCopyMayAct: the copies a stop is for.
func TestDeletedCopyMayAct(t *testing.T) {
	restartAt := time.Now().Add(time.Minute)
	for _, tc := range []struct {
		name string
		sb   *models.Sandbox
		want bool
	}{
		{"none", nil, false},
		{"started", &models.Sandbox{Status: models.SandboxStatusStarted}, true},
		{"stopped", &models.Sandbox{Status: models.SandboxStatusStopped}, false},
		{"stopped, armed for wake", &models.Sandbox{Status: models.SandboxStatusStopped, WakeArmed: true}, true},
		{"stopped, a restart on failure pending", &models.Sandbox{Status: models.SandboxStatusStopped, RestartAt: &restartAt,
			StatusReason: models.StatusReasonCrashed, Lifecycle: models.Lifecycle{RestartOnFailure: true}}, true},
		{"passivated", &models.Sandbox{Status: models.SandboxStatusPassivated}, false},
		{"error", &models.Sandbox{Status: models.SandboxStatusError}, false},
	} {
		if got := deletedCopyMayAct(tc.sb); got != tc.want {
			t.Errorf("%s: %v, want %v", tc.name, got, tc.want)
		}
	}
}

// TestReconstructWakeLeavesADeletedLifetimeStopped: wake reconstruction
// arms a stopped serverless sandbox on every reconcile pass, but not a
// copy the recheck stopped because the cell deleted its lifetime: traffic
// must not start it again before the admin decides.
func TestReconstructWakeLeavesADeletedLifetimeStopped(t *testing.T) {
	for _, tc := range []struct {
		reason    string
		wantArmed bool
	}{
		{reason: models.StatusReasonIdle, wantArmed: true},
		{reason: statusReasonLifetimeDeleted, wantArmed: false},
	} {
		t.Run(tc.reason, func(t *testing.T) {
			ctx := context.Background()
			fake := newRouteFake()
			svc, st := newServerlessHarness(t, &fakeCapacityRuntime{})
			server := httptest.NewServer(fake.handler(t))
			t.Cleanup(server.Close)
			svc.caddy = caddy.New(config.Config{CaddyAdminURL: server.URL, CaddyServerID: "srv0", Domain: "sandbox.example.com",
				EnableCaddy: true, HTTPClientTimeout: 2 * time.Second})
			svc.cfg.InternalIngressAddr = "127.0.0.1:21213"
			svc.cfg.Domain = "sandbox.example.com"
			svc.cfg.EnableCaddy = true
			sb := seedServerlessSandbox(t, st, "sb-wake", true)
			if err := st.UpsertPort(ctx, models.ExposedPort{SandboxID: sb.ID, Port: 3000, Protocol: models.ExposedPortProtocolHTTP,
				CreatedAt: time.Now().UTC()}); err != nil {
				t.Fatal(err)
			}
			sb.Status, sb.StatusReason, sb.WakeArmed = models.SandboxStatusStopped, tc.reason, false
			if err := st.Upsert(ctx, sb); err != nil {
				t.Fatal(err)
			}
			row, err := st.Get(ctx, sb.ID)
			if err != nil {
				t.Fatal(err)
			}

			svc.ReconstructWakeArmedIfNeeded(ctx, row)

			final, err := st.Get(ctx, sb.ID)
			if err != nil {
				t.Fatal(err)
			}
			if final.WakeArmed != tc.wantArmed || row.WakeArmed != tc.wantArmed {
				t.Fatalf("wake armed: store %v, row %v; want %v", final.WakeArmed, row.WakeArmed, tc.wantArmed)
			}
			if routes := fake.routeIDs(); (len(routes) > 0) != tc.wantArmed {
				t.Fatalf("wake routes %v, want armed %v", routes, tc.wantArmed)
			}
		})
	}
}
