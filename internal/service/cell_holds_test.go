package service

import (
	"context"
	"errors"
	"expvar"
	"slices"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/aerol-ai/microvm/internal/cluster"
	"github.com/aerol-ai/microvm/internal/store"
	"github.com/aerol-ai/microvm/pkg/docker"
	"github.com/aerol-ai/microvm/pkg/models"
	"github.com/aerol-ai/microvm/pkg/secrets"
)

// The cell holds' layers 1 and 3 (the cut-off design note, 9.6): a cell-side
// path never destroys, tombs or hands off a sandbox the cell has not decided
// yet, and every local decision still acts on it and closes its journal row.

func cellSkipCount(path string) int64 {
	if v, ok := cellHoldSkips.Get(path).(*expvar.Int); ok {
		return v.Value()
	}
	return 0
}

// holdID writes an open journal row for (id, incarnationID).
func holdID(t *testing.T, st *store.Store, id, incarnationID string) {
	t.Helper()
	if err := st.InsertCutoffJournalRow(context.Background(), store.CutoffJournalRow{
		SandboxID: id, IncarnationID: incarnationID, State: store.CutoffJournalPending,
	}); err != nil {
		t.Fatalf("hold %s: %v", id, err)
	}
}

// requireClosedAs checks id's row is gone and its journal rows all closed as
// deleted with reason.
func requireClosedAs(t *testing.T, st *store.Store, id, reason string) {
	t.Helper()
	ctx := context.Background()
	if _, err := st.Get(ctx, id); !errors.Is(err, store.ErrNotFound) {
		t.Fatalf("row of %s after a local destroy: %v, want gone", id, err)
	}
	rows, err := st.CutoffJournalRowsFor(ctx, id)
	if err != nil {
		t.Fatal(err)
	}
	if len(rows) == 0 {
		t.Fatalf("journal of %s is empty", id)
	}
	for _, r := range rows {
		if r.State != store.CutoffJournalDeleted || r.Reason != reason {
			t.Fatalf("journal row of %s = %s/%q, want %s/%q", id, r.State, r.Reason, store.CutoffJournalDeleted, reason)
		}
	}
	if st.CellHeld(id) {
		t.Fatalf("%s is still held after its row went", id)
	}
}

// Layer 1: each of the four teardown orchestrators refuses a held id that
// a caller reaches without the act token, before it touches the runtime,
// and leaves the row.
func TestTeardownGateRefusesAHeldIDWithoutTheToken(t *testing.T) {
	ctx := context.Background()
	const id, inc = "sb-held", "inc-held"
	// gate is the name the orchestrator's gate puts first in its error: the
	// store guard alone would refuse later, with another message. keepsTimer
	// marks the two that cancel a restart timer first thing.
	orchestrators := map[string]struct {
		gate       string
		keepsTimer bool
		run        func(svc *Service, sb *models.Sandbox) error
	}{
		"destroySandboxLocked": {"destroy", true, func(svc *Service, _ *models.Sandbox) error { return svc.destroySandboxLocked(ctx, id) }},
		"reapGoneSandbox":      {"reap gone", false, func(svc *Service, sb *models.Sandbox) error { return svc.reapGoneSandbox(ctx, sb) }},
		"destroyEventTeardown": {"destroy event", true, func(svc *Service, sb *models.Sandbox) error {
			_, err := svc.destroyEventTeardown(ctx, sb)
			return err
		}},
		"finalizeStaleLocalSandboxRemoved": {"stale teardown", false, func(svc *Service, sb *models.Sandbox) error {
			_, err := svc.finalizeStaleLocalSandboxRemoved(ctx, sb, cluster.Placement{
				SandboxID: id, IncarnationID: "inc-elsewhere", OwnerNodeID: "node-b", State: cluster.PlacementStatePlaced,
			}, false)
			return err
		}},
	}
	for name, o := range orchestrators {
		t.Run(name, func(t *testing.T) {
			rt := &recordingRuntime{}
			svc, st, _ := newServiceRuntimeHarness(t, rt)
			seedReplayRow(t, st, id, inc, time.Now().UTC())
			// The reap destroys a runtime only for a VM-like sandbox (a gone
			// container has none left), so it runs on a Firecracker row:
			// without the gate its runtime destroy shows, not only the store
			// guard's refusal at the very end.
			svc.SetFirecrackerRuntime(rt)
			row, err := st.Get(ctx, id)
			if err != nil {
				t.Fatal(err)
			}
			row.Runtime = models.RuntimeFirecracker
			if err := st.Upsert(ctx, row); err != nil {
				t.Fatal(err)
			}
			holdID(t, st, id, inc)
			// A pending restart on failure: a refused teardown must leave it.
			svc.restartTimers = map[string]restartTimerEntry{id: {timer: stoppedTimer{}, gen: 1}}
			sb, err := st.Get(ctx, id)
			if err != nil {
				t.Fatal(err)
			}
			err = o.run(svc, sb)
			if !errors.Is(err, store.ErrCellHeld) {
				t.Fatalf("%s on a held id = %v, want ErrCellHeld", name, err)
			}
			if !strings.HasPrefix(err.Error(), o.gate+": ") {
				t.Fatalf("%s was refused by %q, want its own gate %q first", name, err, o.gate)
			}
			if _, ok := svc.restartTimers[id]; o.keepsTimer && !ok {
				t.Fatalf("%s cancelled the restart timer of a held id", name)
			}
			if len(rt.destroyIDs) != 0 {
				t.Fatalf("%s destroyed the runtime of a held id: %v", name, rt.destroyIDs)
			}
			if _, err := st.Get(ctx, id); err != nil {
				t.Fatalf("%s removed a held row: %v", name, err)
			}
			if !st.CellHeld(id) {
				t.Fatalf("%s released the hold", name)
			}
		})
	}
}

// Every local decision takes the act token when it starts, so it acts on
// a held sandbox and closes its journal row with its own reason. One row
// per caller in the 9.6 decision table.
func TestLocalDecisionsActOnAHeldID(t *testing.T) {
	ctx := context.Background()
	cases := []struct {
		name   string
		reason string
		// run seeds a held sandbox id on a fresh harness, runs the caller
		// and returns the store.
		run func(t *testing.T, id string) (*store.Store, error)
	}{
		{"DestroySandbox (the user's delete)", cellReasonUserDelete, func(t *testing.T, id string) (*store.Store, error) {
			svc, st, _ := newServiceRuntimeHarness(t, &recordingRuntime{})
			seedReplayRow(t, st, id, "inc-1", time.Now().UTC())
			holdID(t, st, id, "inc-1")
			return st, svc.DestroySandbox(ctx, id)
		}},
		{"DeleteByOwner (a fleet delete)", cellReasonFleetDelete, func(t *testing.T, id string) (*store.Store, error) {
			svc, st, _ := newServiceRuntimeHarness(t, &recordingRuntime{})
			now := time.Now().UTC()
			if err := st.Create(ctx, &models.Sandbox{
				ID: id, Image: "alpine", Status: models.SandboxStatusStarted, Runtime: models.RuntimeDocker,
				ContainerID: "ctr-" + id, AuditIncarnationID: "inc-1", OwnerRef: "acct-fleet",
				CreatedAt: now, UpdatedAt: now, LastActiveAt: now,
			}); err != nil {
				t.Fatal(err)
			}
			holdID(t, st, id, "inc-1")
			return st, svc.DeleteByOwner(ctx, "acct-fleet")
		}},
		{"runLifecycleAction (an auto-delete)", cellReasonAutoDelete, func(t *testing.T, id string) (*store.Store, error) {
			h := newExitHarness(t)
			exited := time.Now().UTC().Add(-time.Hour)
			h.seed(t, id, models.SandboxStatusStarted, models.RuntimeDocker, time.Second, &exited)
			holdID(t, h.st, id, "inc-"+id)
			return h.st, h.svc.runLifecycleAction(ctx, id, time.Now().UTC(), 0, false)
		}},
		{"the runtime-removed event (events.go)", cellReasonRuntimeRemoved, func(t *testing.T, id string) (*store.Store, error) {
			svc, st, _ := newServiceRuntimeHarness(t, &recordingRuntime{})
			seedReplayRow(t, st, id, "inc-1", time.Now().UTC())
			holdID(t, st, id, "inc-1")
			return st, svc.handleDockerEvent(ctx, docker.DockerEvent{SandboxID: id, Action: "destroy", Time: time.Now().UTC()})
		}},
		{"handleDestroyEvent", cellReasonRuntimeRemoved, func(t *testing.T, id string) (*store.Store, error) {
			svc, st, _ := newServiceRuntimeHarness(t, &recordingRuntime{})
			seedReplayRow(t, st, id, "inc-1", time.Now().UTC())
			holdID(t, st, id, "inc-1")
			sb, err := st.Get(ctx, id)
			if err != nil {
				t.Fatal(err)
			}
			return st, svc.handleDestroyEvent(ctx, sb)
		}},
		{"a create undoing itself keeps its own reason", cellReasonCreateUndo, func(t *testing.T, id string) (*store.Store, error) {
			svc, st, _ := newServiceRuntimeHarness(t, &recordingRuntime{})
			seedReplayRow(t, st, id, "inc-1", time.Now().UTC())
			holdID(t, st, id, "inc-1")
			return st, svc.DestroySandbox(withCellLocalDecision(ctx, cellReasonCreateUndo), id)
		}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			const id = "sb-local"
			st, err := tc.run(t, id)
			if err != nil {
				t.Fatalf("local decision on a held id: %v", err)
			}
			requireClosedAs(t, st, id, tc.reason)
		})
	}
}

// The reap a Reconcile pass runs for a runtime that is definitively gone is
// a local decision too: the runtime lists nothing and answers "not found"
// to the targeted Inspect, so the pass reaps the held row with its token.
func TestReconcileReapOfAGoneRuntimeActsOnAHeldID(t *testing.T) {
	ctx := context.Background()
	svc, st, _ := newServiceRuntimeHarness(t, &recordingRuntime{})
	seedReplayRow(t, st, "sb-gone", "inc-1", time.Now().UTC())
	holdID(t, st, "sb-gone", "inc-1")
	if err := svc.Reconcile(ctx); err != nil {
		t.Fatalf("Reconcile: %v", err)
	}
	requireClosedAs(t, st, "sb-gone", cellReasonRuntimeGone)
}

// A hold written while a local destroy is in flight (after the runtime is
// gone, before the row delete) must not strand a half-destroyed sandbox:
// the token was taken at the start, so the row delete closes the new row.
func TestAHoldWrittenMidDestroyDoesNotStrandTheTeardown(t *testing.T) {
	ctx := context.Background()
	rt := &recordingRuntime{}
	svc, st, _ := newServiceRuntimeHarness(t, rt)
	seedReplayRow(t, st, "sb-mid", "inc-1", time.Now().UTC())
	rt.onDestroy = func() { holdID(t, st, "sb-mid", "inc-1") }
	done := make(chan error, 1)
	go func() { done <- svc.DestroySandbox(ctx, "sb-mid") }()
	select {
	case err := <-done:
		if err != nil {
			t.Fatalf("destroy with a hold written mid-way: %v", err)
		}
	case <-time.After(10 * time.Second):
		t.Fatal("the destroy hung after a hold was written mid-way")
	}
	if !slices.Contains(rt.destroyIDs, "sb-mid") {
		t.Fatal("the runtime was not destroyed")
	}
	requireClosedAs(t, st, "sb-mid", cellReasonUserDelete)
}

// Rows 1 and 2: the ownership replay neither destroys a held row (one the
// cluster deleted, here) nor hands it to AssertOwnership.
func TestReplayClusterOwnershipSkipsAHeldRow(t *testing.T) {
	ctx := context.Background()
	rt := &recordingRuntime{}
	svc, st, _ := newServiceRuntimeHarness(t, rt)
	svc.cfg.EnableCluster = true
	svc.cfg.AuditDeletedGrace = time.Hour
	c := newDeletedLifecycleCluster(map[string]string{"sb-held": "inc-held", "sb-free": "inc-free"})
	svc.AttachCluster(c)
	now := time.Now().UTC()
	seedReplayRow(t, st, "sb-held", "inc-held", now)
	seedReplayRow(t, st, "sb-free", "inc-free", now)
	// Young, with no delete record: without the skip the replay would hand
	// it to AssertOwnership, which places it by opPlace (row 2).
	seedReplayRow(t, st, "sb-young", "inc-young", now)
	holdID(t, st, "sb-held", "inc-held")
	holdID(t, st, "sb-young", "inc-young")
	before := cellSkipCount(cellPathUnplacedRow)

	if _, err := svc.ReplayClusterOwnership(ctx); err != nil {
		t.Fatalf("ReplayClusterOwnership: %v", err)
	}
	for _, id := range []string{"sb-held", "sb-young"} {
		if _, err := st.Get(ctx, id); err != nil {
			t.Fatalf("the replay removed held %s: %v", id, err)
		}
		if slices.Contains(rt.destroyIDs, id) || slices.Contains(c.assertedIDs(), id) {
			t.Fatalf("the replay touched held %s: destroys=%v asserted=%v", id, rt.destroyIDs, c.assertedIDs())
		}
	}
	if got := cellSkipCount(cellPathUnplacedRow) - before; got != 2 {
		t.Fatalf("skips{key=%s} moved by %d, want 2", cellPathUnplacedRow, got)
	}
	// The same pass still settles a row that is not held.
	if _, err := st.Get(ctx, "sb-free"); !errors.Is(err, store.ErrNotFound) {
		t.Fatalf("the deleted row that is not held was kept: %v", err)
	}
}

// A hold written after the replay's loop skipped held rows, but before its
// destroy, wins: the re-check under the lifecycle lock skips it, before it
// asks the cell anything. The cell read fails here (a cut), so a missing
// re-check shows as that error, not only as the store guard's refusal.
func TestUnplacedDestroyRechecksTheHoldUnderTheLock(t *testing.T) {
	ctx := context.Background()
	rt := &recordingRuntime{}
	svc, st, _ := newServiceRuntimeHarness(t, rt)
	svc.cfg.EnableCluster = true
	c := newDeletedLifecycleCluster(nil)
	c.authErr = errors.New("link cut")
	svc.AttachCluster(c)
	seedReplayRow(t, st, "sb-late", "inc-1", time.Now().UTC())
	holdID(t, st, "sb-late", "inc-1")
	before := cellSkipCount(cellPathUnplacedRow)
	if err := svc.destroyUnplacedLocalSandbox(ctx, "sb-late", "inc-1", unplacedDestroyedDeleted); err != nil {
		t.Fatalf("destroyUnplacedLocalSandbox on a held row: %v", err)
	}
	if _, err := st.Get(ctx, "sb-late"); err != nil || len(rt.destroyIDs) != 0 {
		t.Fatalf("a held row was destroyed: err=%v destroys=%v", err, rt.destroyIDs)
	}
	if got := cellSkipCount(cellPathUnplacedRow) - before; got != 1 {
		t.Fatalf("skips{key=%s} moved by %d, want 1", cellPathUnplacedRow, got)
	}
}

// Row 3: a held row whose id is placed on another node is left alone.
func TestStaleOwnershipPassSkipsAHeldRow(t *testing.T) {
	ctx := context.Background()
	rt := &recordingRuntime{}
	svc, st, _ := newServiceRuntimeHarness(t, rt)
	svc.cfg.EnableCluster = true
	c := newDeletedLifecycleCluster(nil)
	c.placements["sb-twin"] = cluster.Placement{SandboxID: "sb-twin", OwnerNodeID: "node-b", IncarnationID: "inc-b", State: cluster.PlacementStatePlaced}
	svc.AttachCluster(c)
	seedReplayRow(t, st, "sb-twin", "inc-a", time.Now().UTC())
	holdID(t, st, "sb-twin", "inc-a")
	before := cellSkipCount(cellPathStaleOwnership)

	svc.reconcileStaleOwnership(ctx)
	if _, err := st.Get(ctx, "sb-twin"); err != nil || len(rt.destroyIDs) != 0 {
		t.Fatalf("the stale pass destroyed a held row: err=%v destroys=%v", err, rt.destroyIDs)
	}
	if got := cellSkipCount(cellPathStaleOwnership) - before; got != 1 {
		t.Fatalf("skips{key=%s} moved by %d, want 1", cellPathStaleOwnership, got)
	}
}

// Row 4: a held id is never obsolete, and asks the cell nothing, so a read
// that fails in a cut ends no destroy and no Reconcile pass.
func TestObsoleteLocalPlacementTreatsAHeldIDAsCurrent(t *testing.T) {
	ctx := context.Background()
	svc, st, _ := newServiceRuntimeHarness(t, &recordingRuntime{})
	svc.cfg.EnableCluster = true
	c := newDeletedLifecycleCluster(nil)
	c.authErr = errors.New("link cut")
	svc.AttachCluster(c)
	seedReplayRow(t, st, "sb-held", "inc-1", time.Now().UTC())
	seedReplayRow(t, st, "sb-free", "inc-1", time.Now().UTC())
	holdID(t, st, "sb-held", "inc-1")
	for id, wantErr := range map[string]bool{"sb-held": false, "sb-free": true} {
		sb, err := st.Get(ctx, id)
		if err != nil {
			t.Fatal(err)
		}
		_, obsolete, err := svc.obsoleteLocalPlacement(ctx, sb)
		if obsolete || (err != nil) != wantErr {
			t.Fatalf("%s: obsolete=%v err=%v, want obsolete=false, error=%v", id, obsolete, err, wantErr)
		}
	}
}

// Rows 5 and 6: the stale-secret retirement keeps a held sandbox's seal.
// Row 7: the put-outbox reconcile keeps its put for after registration.
func TestSecretPathsKeepAHeldSandboxSeal(t *testing.T) {
	ctx := context.Background()
	svc, st, _ := newServiceRuntimeHarness(t, &recordingRuntime{})
	svc.cfg.EnableCluster = true
	svc.AttachCluster(newDeletedLifecycleCluster(nil))
	put := func(id string) store.ClusterSecretRecord {
		t.Helper()
		if _, err := st.PutClusterSecret(ctx, store.ClusterSecretRecord{
			Ref: secrets.FormatRef(id, "inc-1", secrets.RefVersion), SandboxID: id, Version: secrets.RefVersion,
			Recipients: []string{"self", "peer"}, SealedPayload: []byte("sealed-bytes-not-plaintext"), SealGeneration: 1,
		}); err != nil {
			t.Fatalf("PutClusterSecret(%s): %v", id, err)
		}
		rec, err := st.GetClusterSecretForSandboxIncarnation(ctx, id, "inc-1")
		if err != nil {
			t.Fatal(err)
		}
		holdID(t, st, id, "inc-1")
		return *rec
	}
	kept := func(id string) {
		t.Helper()
		if _, err := st.GetClusterSecretForSandboxIncarnation(ctx, id, "inc-1"); err != nil {
			t.Fatalf("the seal of held %s was retired: %v", id, err)
		}
	}

	rec := put("sb-retire")
	before := cellSkipCount(cellPathSecretRetire)
	if err := svc.retireStaleSecretRow(ctx, rec, "inc-1"); err != nil {
		t.Fatalf("retireStaleSecretRow on a held id: %v", err)
	}
	kept("sb-retire")
	if got := cellSkipCount(cellPathSecretRetire) - before; got != 1 {
		t.Fatalf("skips{key=%s} moved by %d, want 1", cellPathSecretRetire, got)
	}
	// The skip comes before the store: with a context that has ended, a
	// missing skip shows as the store's error, not only as the store
	// guard's refusal (which counts on the same key).
	ended, cancel := context.WithCancel(ctx)
	cancel()
	if err := svc.retireStaleSecretRow(ended, rec, "inc-1"); err != nil {
		t.Fatalf("retireStaleSecretRow on a held id reached the store: %v", err)
	}

	put("sb-outbox")
	before = cellSkipCount(cellPathSecretPutOutbox)
	svc.reconcileSecretPutOutboxRecord(ctx, &store.SecretPutOutboxRecord{
		SandboxID: "sb-outbox", IncarnationID: "inc-1", SealGeneration: 1, Recipients: []string{"self", "peer"},
	}, map[string]cluster.Placement{})
	kept("sb-outbox")
	if got := cellSkipCount(cellPathSecretPutOutbox) - before; got != 1 {
		t.Fatalf("skips{key=%s} moved by %d, want 1", cellPathSecretPutOutbox, got)
	}
}

// Row 8: the rollback-pending sweep skips a held marked row quietly.
func TestRollbackPendingSweepSkipsAHeldRow(t *testing.T) {
	ctx := context.Background()
	rt := &recordingRuntime{}
	svc, st, _ := newServiceRuntimeHarness(t, rt)
	seedReplayRow(t, st, "sb-rb", "inc-1", time.Now().UTC())
	if err := st.MarkSandboxRollbackPending(ctx, "sb-rb"); err != nil {
		t.Fatal(err)
	}
	holdID(t, st, "sb-rb", "inc-2")
	before := cellSkipCount(cellPathRollbackPending)
	svc.reconcileRollbackPending(ctx)
	if _, err := st.Get(ctx, "sb-rb"); err != nil || len(rt.destroyIDs) != 0 {
		t.Fatalf("the sweep destroyed a held row: err=%v destroys=%v", err, rt.destroyIDs)
	}
	if got := cellSkipCount(cellPathRollbackPending) - before; got != 1 {
		t.Fatalf("skips{key=%s} moved by %d, want 1", cellPathRollbackPending, got)
	}
}

// Row 12: a held sandbox has no placement yet, but its egress audit records
// bind to this node with its journal row's incarnation.
func TestEgressAuditBindingOfAHeldSandboxIsSelf(t *testing.T) {
	ctx := context.Background()
	svc, st, _ := newServiceRuntimeHarness(t, &recordingRuntime{})
	svc.cfg.EnableCluster = true
	svc.AttachCluster(newDeletedLifecycleCluster(nil))
	holdID(t, st, "sb-cut", "inc-cut")

	lease, err := svc.resolveAuditBinding(ctx, "sb-cut")
	if err != nil {
		t.Fatal(err)
	}
	if !lease.ownedBySelf || lease.incarnationID != "inc-cut" {
		t.Fatalf("binding of a held sandbox = %+v, want self with inc-cut", lease)
	}
	lease, err = svc.resolveAuditBinding(ctx, "sb-unknown")
	if err != nil {
		t.Fatal(err)
	}
	if lease.ownedBySelf {
		t.Fatalf("an unplaced id that is not held bound to self: %+v", lease)
	}
}

func TestWithCellLocalDecisionKeepsTheFirstReason(t *testing.T) {
	ctx := withCellLocalDecision(context.Background(), cellReasonFleetDelete)
	ctx = withCellLocalDecision(ctx, cellReasonUserDelete)
	if reason, ok := store.CellLocalDecision(ctx); !ok || reason != cellReasonFleetDelete {
		t.Fatalf("reason = %q, %v; want %q", reason, ok, cellReasonFleetDelete)
	}
	var nilSvc *Service
	if nilSvc.cellHeld("sb") {
		t.Fatal("a nil service holds an id")
	}
}

// unconfirmedCluster is a node that saw another cell generation id and has
// not confirmed it yet (cluster.Agent.CellGenerationUnconfirmed).
type unconfirmedCluster struct {
	*cluster.Noop
	held atomic.Bool
}

func (c *unconfirmedCluster) CellGenerationUnconfirmed() bool { return c.held.Load() }

// The node-wide source (plans/cell-generation-id.md 2.3): while the node
// has not confirmed a cell generation id it saw, every id is held, though
// no journal row holds it. A cell-side path skips it, counted by path; a
// teardown without the act token is refused before it touches the runtime;
// a local decision still acts. Once the node confirms, nothing is held. The
// skip counter moves for every id a path meets while the node is held.
func TestCellHeldWhileTheCellGenerationIsUnconfirmed(t *testing.T) {
	ctx := context.Background()
	rt := &recordingRuntime{}
	svc, st, _ := newServiceRuntimeHarness(t, rt)
	c := &unconfirmedCluster{Noop: cluster.NewNoop("self", "http://self", "")}
	svc.AttachCluster(c)
	seedReplayRow(t, st, "sb-any", "inc-any", time.Now().UTC())
	if svc.cellHeld("sb-any") {
		t.Fatal("held with the id confirmed")
	}

	c.held.Store(true)
	if !svc.cellHeld("sb-any") || !svc.cellHeld("sb-unknown") {
		t.Fatal("an unconfirmed node did not hold every id")
	}
	if st.CellHeld("sb-any") {
		t.Fatal("the node-wide hold wrote a per-id hold")
	}
	before := cellSkipCount(cellPathRollbackPending)
	if !svc.skipCellHeld("sb-any", cellPathRollbackPending) || cellSkipCount(cellPathRollbackPending)-before != 1 {
		t.Fatal("a cell-side path did not skip, counted, while the node is held")
	}
	if err := svc.destroySandboxLocked(ctx, "sb-any"); !errors.Is(err, store.ErrCellHeld) || len(rt.destroyIDs) != 0 {
		t.Fatalf("a teardown without the act token = %v (destroys %v), want ErrCellHeld before the runtime", err, rt.destroyIDs)
	}
	// A move action (the cell's word) neither stops nor fences a held
	// sandbox, whatever its purpose; the leader gets an error and asks
	// again later (review R2-3 on #2079).
	seedReplayRow(t, st, "sb-move", "inc-move", time.Now().UTC())
	moveSkips := cellSkipCount(cellPathMoveRelease)
	for _, purpose := range []stopPurpose{stopAtDeadline, releaseForRecreate, releaseForSnapshot} {
		got := svc.stopEach(ctx, []string{"sb-move"}, map[string]string{"sb-move": "inc-move"}, purpose)["sb-move"]
		if !strings.HasPrefix(got, "error: ") || !strings.Contains(got, store.ErrCellHeld.Error()) {
			t.Fatalf("purpose %d while held: answer %q, want an error naming the hold", purpose, got)
		}
	}
	if len(rt.stopRefs) != 0 || svc.moves.known("sb-move") || cellSkipCount(cellPathMoveRelease)-moveSkips != 3 {
		t.Fatalf("a held sandbox was stopped %v or fenced %v, or not counted", rt.stopRefs, svc.moves.known("sb-move"))
	}
	if err := svc.destroySandboxLocked(withCellLocalDecision(ctx, cellReasonUserDelete), "sb-any"); err != nil {
		t.Fatalf("a local decision while the node is held: %v", err)
	}

	c.held.Store(false)
	if svc.cellHeld("sb-unknown") || svc.skipCellHeld("sb-unknown", cellPathRollbackPending) {
		t.Fatal("still held after the node confirmed")
	}
	// No cluster at all: never held.
	svc.ClearClusterForTest()
	if svc.cellHeld("sb-unknown") {
		t.Fatal("held with no cluster")
	}
}
