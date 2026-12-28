package cluster

import (
	"bytes"
	"context"
	"errors"
	"io"
	"strings"
	"testing"
	"time"

	"github.com/aerol-ai/microvm/pkg/models"
	"github.com/hashicorp/raft"
)

// applyOp is a helper that encodes + applies one command and returns the
// Apply result (nil on success, error otherwise). Mirrors the pattern in
// fsm_test.go but folds the encode + assert noise into one line so the
// reservation tests stay focused on state transitions.
func applyOp(t *testing.T, fsm *placementFSM, cmd command) any {
	t.Helper()
	if cmd.ExpectedIncarnationID == "" && (cmd.Op == opAddExposedPort || cmd.Op == opRemoveExposedPort || cmd.Op == opAddCustomDomain || cmd.Op == opRemoveCustomDomain) {
		if placement, ok := fsm.get(cmd.SandboxID); ok {
			cmd.ExpectedIncarnationID = placement.IncarnationID
		}
	}
	payload, err := encodeCommand(cmd)
	if err != nil {
		t.Fatalf("encode: %v", err)
	}
	return fsm.Apply(&raft.Log{Data: payload})
}

// TestFSMReserveWritesReservedState pins the basic write contract: a fresh
// opReserve creates a Placement with State=Reserved, ExpiresUnix populated,
// and the redacted spec + secret handle carried in the command preserved.
// Without this, the promote step (opPlace with nil Spec) would have nothing
// to inherit and we'd silently lose the create payload.
func TestFSMReserveWritesReservedState(t *testing.T) {
	fsm := newPlacementFSM()
	expiry := time.Now().Add(120 * time.Second).Unix()
	spec := &models.CreateSandboxRequest{Image: "alpine", Name: "demo", CPU: 2, MemoryMB: 1024}

	if got := applyOp(t, fsm, command{
		Op: opReserve, SandboxID: "sb1", OwnerNodeID: "B", OwnerAPIURL: "http://b",
		Spec: spec, IncarnationID: "inc-reserve", SecretRef: testSecretRef("sb1", "inc-reserve"), SecretVersion: 1, SecretSealGeneration: 1, ExpiresUnix: expiry,
	}); got != nil {
		t.Fatalf("opReserve returned %v, want nil", got)
	}

	p, ok := fsm.get("sb1")
	if !ok {
		t.Fatal("expected reservation row")
	}
	if !p.IsReserved() {
		t.Fatalf("State = %q, want %q", p.State, PlacementStateReserved)
	}
	if p.ExpiresUnix != expiry {
		t.Fatalf("ExpiresUnix = %d, want %d", p.ExpiresUnix, expiry)
	}
	if p.OwnerNodeID != "B" {
		t.Fatalf("OwnerNodeID = %q, want B", p.OwnerNodeID)
	}
	if p.Spec == nil || p.Spec.Image != "alpine" {
		t.Fatalf("Spec = %+v, want preserved alpine spec", p.Spec)
	}
	if p.SecretRef != testSecretRef("sb1", "inc-reserve") || p.SecretVersion != 1 {
		t.Fatalf("secret handle = (%q,%d), want preserved", p.SecretRef, p.SecretVersion)
	}
	pending := fsm.pendingReservationsByNode(time.Now().Unix())
	if got := pending["B"]; got.CPU != 2 || got.MemoryMB != 1024 {
		t.Fatalf("pending capacity for B = %+v, want CPU=2 MemoryMB=1024", got)
	}
}

// TestFSMReserveIdempotentRefreshesExpiry pins the retry contract: a
// re-reserve from the same owner before the original expires must succeed
// and bump ExpiresUnix to the new value. Without this, a router that retries
// a forward (e.g. transient network blip) would either get spurious 409s or
// keep the stale shorter TTL — both leak headroom.
func TestFSMReserveIdempotentRefreshesExpiry(t *testing.T) {
	fsm := newPlacementFSM()
	first := time.Now().Add(60 * time.Second).Unix()
	applyOp(t, fsm, command{Op: opReserve, SandboxID: "sb1", OwnerNodeID: "B", ExpiresUnix: first})

	later := time.Now().Add(120 * time.Second).Unix()
	if got := applyOp(t, fsm, command{Op: opReserve, SandboxID: "sb1", OwnerNodeID: "B", ExpiresUnix: later}); got != nil {
		t.Fatalf("re-reserve returned %v, want nil", got)
	}

	p, _ := fsm.get("sb1")
	if p.ExpiresUnix != later {
		t.Fatalf("ExpiresUnix = %d, want refreshed to %d", p.ExpiresUnix, later)
	}
	if !p.IsReserved() {
		t.Fatalf("State = %q, want still reserved", p.State)
	}
}

// TestFSMReserveRejectsPlacedRow pins the safety property the router relies
// on: once a sandbox is Placed, no router can race in and reserve over it.
// A stale router whose SelectPlacement view points at a sandbox that has
// already completed must see ErrReservationConflict, not silently overwrite.
func TestFSMReserveRejectsPlacedRow(t *testing.T) {
	fsm := newPlacementFSM()
	applyOp(t, fsm, command{Op: opPlace, SandboxID: "sb1", OwnerNodeID: "A"})

	got := applyOp(t, fsm, command{Op: opReserve, SandboxID: "sb1", OwnerNodeID: "B", ExpiresUnix: time.Now().Add(60 * time.Second).Unix()})
	err, ok := got.(error)
	if !ok || !errors.Is(err, ErrReservationConflict) {
		t.Fatalf("opReserve over placed row = %v, want ErrReservationConflict", got)
	}
}

// TestFSMReserveRejectsLiveReservationByDifferentOwner pins the cluster-wide
// mutual exclusion the reservation flow gives us: two routers that both pick
// the same sandbox ID + different owners can't both succeed, even before
// either reaches the promote step.
func TestFSMReserveRejectsLiveReservationByDifferentOwner(t *testing.T) {
	fsm := newPlacementFSM()
	applyOp(t, fsm, command{Op: opReserve, SandboxID: "sb1", OwnerNodeID: "B", ExpiresUnix: time.Now().Add(60 * time.Second).Unix()})

	got := applyOp(t, fsm, command{Op: opReserve, SandboxID: "sb1", OwnerNodeID: "C", ExpiresUnix: time.Now().Add(60 * time.Second).Unix()})
	err, ok := got.(error)
	if !ok || !errors.Is(err, ErrReservationConflict) {
		t.Fatalf("opReserve by different owner = %v, want ErrReservationConflict", got)
	}
}

// TestFSMReserveOverwritesExpiredReservation pins the GC race-resolution
// contract: an opReserve that arrives after the previous reservation's TTL
// elapsed (but before the GC sweep cancelled it) must be allowed to overwrite,
// otherwise stuck reservations would deny placements until the next GC tick.
func TestFSMReserveOverwritesExpiredReservation(t *testing.T) {
	fsm := newPlacementFSM()
	applyOp(t, fsm, command{Op: opReserve, SandboxID: "sb1", OwnerNodeID: "B", ExpiresUnix: time.Now().Add(-time.Second).Unix()})

	freshExpiry := time.Now().Add(120 * time.Second).Unix()
	if got := applyOp(t, fsm, command{Op: opReserve, SandboxID: "sb1", OwnerNodeID: "C", ExpiresUnix: freshExpiry}); got != nil {
		t.Fatalf("opReserve over expired reservation = %v, want nil", got)
	}

	p, _ := fsm.get("sb1")
	if p.OwnerNodeID != "C" {
		t.Fatalf("OwnerNodeID = %q, want C (expired reservation should be overwritten)", p.OwnerNodeID)
	}
	if p.ExpiresUnix != freshExpiry {
		t.Fatalf("ExpiresUnix = %d, want %d", p.ExpiresUnix, freshExpiry)
	}
}

// TestFSMReserveRejectsNameCollision pins B10's name-uniqueness invariant for
// the reservation path: two reservations with the same Name on different
// sandbox IDs must conflict at reservation time, before any docker side
// effect. Without this, the conflict would only surface at promote time —
// after both targets had already pulled images and possibly raced into
// docker create.
func TestFSMReserveRejectsNameCollision(t *testing.T) {
	fsm := newPlacementFSM()
	first := &models.CreateSandboxRequest{Name: "duplicate"}
	applyOp(t, fsm, command{Op: opReserve, SandboxID: "sb1", OwnerNodeID: "B", Spec: first, ExpiresUnix: time.Now().Add(60 * time.Second).Unix()})

	second := &models.CreateSandboxRequest{Name: "duplicate"}
	got := applyOp(t, fsm, command{Op: opReserve, SandboxID: "sb2", OwnerNodeID: "C", Spec: second, ExpiresUnix: time.Now().Add(60 * time.Second).Unix()})
	err, ok := got.(error)
	if !ok || !errors.Is(err, ErrNameConflict) {
		t.Fatalf("opReserve with duplicate Name = %v, want ErrNameConflict", got)
	}
}

// TestFSMReserveOverExpiredRowRejectsNameCollisionWithoutRelease pins that a
// reserve refused for its name changes nothing, even when it would have
// overwritten an expired reservation. The old code released the expired
// row's indexes first and checked the name second, so a refused entry still
// dropped the old row's name claim while the row itself stayed.
func TestFSMReserveOverExpiredRowRejectsNameCollisionWithoutRelease(t *testing.T) {
	fsm := newPlacementFSM()
	applyOp(t, fsm, command{
		Op: opReserve, SandboxID: "sb-expired", OwnerNodeID: "B", IncarnationID: "inc-old",
		Spec: &models.CreateSandboxRequest{Name: "old-name"}, ExpiresUnix: time.Now().Add(-time.Second).Unix(),
	})
	applyOp(t, fsm, command{
		Op: opReserve, SandboxID: "sb-holder", OwnerNodeID: "C", IncarnationID: "inc-holder",
		Spec: &models.CreateSandboxRequest{Name: "taken"}, ExpiresUnix: time.Now().Add(60 * time.Second).Unix(),
	})

	got := applyOp(t, fsm, command{
		Op: opReserve, SandboxID: "sb-expired", OwnerNodeID: "C", IncarnationID: "inc-new",
		Spec: &models.CreateSandboxRequest{Name: "taken"}, ExpiresUnix: time.Now().Add(60 * time.Second).Unix(),
	})
	if err, ok := got.(error); !ok || !errors.Is(err, ErrNameConflict) {
		t.Fatalf("opReserve over expired row with a held name = %v, want ErrNameConflict", got)
	}
	if id, ok := fsm.sandboxIDByName("old-name"); !ok || id != "sb-expired" {
		t.Fatalf("name old-name -> (%q, %v) after a refused reserve, want still held by sb-expired", id, ok)
	}
	if p, _ := fsm.get("sb-expired"); p.IncarnationID != "inc-old" || p.OwnerNodeID != "B" {
		t.Fatalf("expired row changed by a refused reserve: %+v", p)
	}
}

func TestFSMReserveBatchWritesReservationsAtomically(t *testing.T) {
	fsm := newPlacementFSM()
	expiry := time.Now().Add(60 * time.Second).Unix()
	got := applyOp(t, fsm, command{
		Op: opReserveBatch,
		Reservations: []reservationCommand{
			{SandboxID: "sb-batch-1", OwnerNodeID: "worker-a", Spec: &models.CreateSandboxRequest{Name: "batch-a", CPU: 1}, ExpiresUnix: expiry},
			{SandboxID: "sb-batch-2", OwnerNodeID: "worker-a", Spec: &models.CreateSandboxRequest{Name: "batch-b", CPU: 2}, ExpiresUnix: expiry},
		},
	})
	if got != nil {
		t.Fatalf("opReserveBatch returned %v, want nil", got)
	}
	if p, ok := fsm.get("sb-batch-1"); !ok || !p.IsReserved() || p.OwnerNodeID != "worker-a" {
		t.Fatalf("sb-batch-1 = %+v ok=%v, want reserved on worker-a", p, ok)
	}
	if p, ok := fsm.get("sb-batch-2"); !ok || !p.IsReserved() || p.OwnerNodeID != "worker-a" {
		t.Fatalf("sb-batch-2 = %+v ok=%v, want reserved on worker-a", p, ok)
	}
	if got := fsm.pendingReservationsByNode(time.Now().Unix())["worker-a"].CPU; got != 3 {
		t.Fatalf("pending CPU after batch = %v, want 3", got)
	}
}

func TestFSMReserveBatchRejectsDuplicateNameWithoutPartialWrite(t *testing.T) {
	fsm := newPlacementFSM()
	expiry := time.Now().Add(60 * time.Second).Unix()
	got := applyOp(t, fsm, command{
		Op: opReserveBatch,
		Reservations: []reservationCommand{
			{SandboxID: "sb-batch-1", OwnerNodeID: "worker-a", Spec: &models.CreateSandboxRequest{Name: "same"}, ExpiresUnix: expiry},
			{SandboxID: "sb-batch-2", OwnerNodeID: "worker-a", Spec: &models.CreateSandboxRequest{Name: "same"}, ExpiresUnix: expiry},
		},
	})
	err, ok := got.(error)
	if !ok || !errors.Is(err, ErrNameConflict) {
		t.Fatalf("opReserveBatch duplicate name = %v, want ErrNameConflict", got)
	}
	if _, ok := fsm.get("sb-batch-1"); ok {
		t.Fatal("first batch row was written despite duplicate-name rejection")
	}
	if _, ok := fsm.get("sb-batch-2"); ok {
		t.Fatal("second batch row was written despite duplicate-name rejection")
	}
}

// TestFSMReserveBatchRejectsLaterItemWithoutPartialWrite pins that a batch is
// all-or-nothing for every rule a single opReserve enforces, not only the
// ones the batch pre-check used to repeat. Each case puts a valid fresh
// reservation first and a reservation that a single opReserve would refuse
// second. Before the fix the pre-check missed these rules, so the first item
// was stored, the second failed, and Raft recorded a failed entry that had
// still changed state: a held name, pending capacity, and a refreshed TTL on
// the live row that nobody asked to keep.
func TestFSMReserveBatchRejectsLaterItemWithoutPartialWrite(t *testing.T) {
	const (
		liveID  = "sb-batch-live"
		freshID = "sb-batch-fresh"
		owner   = "worker-a"
	)
	cases := []struct {
		name string
		// live is applied as a single opReserve before the batch; nil means
		// the batch's second item has no existing row.
		live    *command
		second  reservationCommand
		wantErr error
	}{
		{
			name: "same-owner retry changed its incarnation",
			live: &command{Op: opReserve, SandboxID: liveID, OwnerNodeID: owner, IncarnationID: "inc-live"},
			second: reservationCommand{
				SandboxID: liveID, OwnerNodeID: owner, IncarnationID: "inc-other",
			},
			wantErr: ErrIncarnationConflict,
		},
		{
			name: "same-owner retry changed its secret handle",
			live: &command{
				Op: opReserve, SandboxID: liveID, OwnerNodeID: owner, IncarnationID: "inc-live",
				SecretRef: testSecretRef(liveID, "inc-live"), SecretVersion: 1, SecretSealGeneration: 1,
			},
			second: reservationCommand{
				SandboxID: liveID, OwnerNodeID: owner, IncarnationID: "inc-live",
				SecretRef: testSecretRef(liveID, "inc-live"), SecretVersion: 1, SecretSealGeneration: 2,
			},
			wantErr: ErrInvalidSecretHandle,
		},
		{
			name: "secret handle names another sandbox",
			second: reservationCommand{
				SandboxID: liveID, OwnerNodeID: owner, IncarnationID: "inc-live",
				SecretRef: testSecretRef("sb-someone-else", "inc-live"), SecretVersion: 1, SecretSealGeneration: 1,
			},
			wantErr: ErrInvalidSecretHandle,
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			fsm := newPlacementFSM()
			liveExpiry := time.Now().Add(60 * time.Second).Unix()
			var before Placement
			if tc.live != nil {
				live := *tc.live
				live.ExpiresUnix = liveExpiry
				if got := applyOp(t, fsm, live); got != nil {
					t.Fatalf("seed opReserve = %v, want nil", got)
				}
				before, _ = fsm.get(liveID)
			}
			pendingBefore := fsm.pendingReservationsByNode(time.Now().Unix())[owner]

			batchExpiry := time.Now().Add(300 * time.Second).Unix()
			second := tc.second
			second.ExpiresUnix = batchExpiry
			got := applyOp(t, fsm, command{
				Op: opReserveBatch,
				Reservations: []reservationCommand{
					{SandboxID: freshID, OwnerNodeID: owner, IncarnationID: "inc-fresh", Spec: &models.CreateSandboxRequest{Name: "fresh-name", CPU: 1}, ExpiresUnix: batchExpiry},
					second,
				},
			})
			err, ok := got.(error)
			if !ok || !errors.Is(err, tc.wantErr) {
				t.Fatalf("opReserveBatch = %v, want %v", got, tc.wantErr)
			}
			if p, ok := fsm.get(freshID); ok {
				t.Fatalf("first batch item was stored despite the batch failing: %+v", p)
			}
			if id, ok := fsm.sandboxIDByName("fresh-name"); ok {
				t.Fatalf("name %q is held by %q after a failed batch", "fresh-name", id)
			}
			if got := fsm.pendingReservationsByNode(time.Now().Unix())[owner]; got.CPU != pendingBefore.CPU || got.MemoryMB != pendingBefore.MemoryMB {
				t.Fatalf("pending capacity on %s = %+v after failed batch, want unchanged %+v", owner, got, pendingBefore)
			}
			after, exists := fsm.get(liveID)
			if tc.live == nil {
				if exists {
					t.Fatalf("second batch item was stored despite its own rejection: %+v", after)
				}
				return
			}
			if after.ExpiresUnix != before.ExpiresUnix || after.Version != before.Version || after.IncarnationID != before.IncarnationID {
				t.Fatalf("live reservation changed by a failed batch: before %+v after %+v", before, after)
			}
		})
	}
}

// TestFSMPlacePromotesReservationInheritsSpec pins the central invariant of
// the reservation→placed transition: opPlace with an empty payload must
// (a) clear State and ExpiresUnix and (b) preserve the Spec + secret handle
// the reservation step replicated. This is the property that lets the
// router-side reserve avoid duplicating the payload on the wire when the
// target promotes.
func TestFSMPlacePromotesReservationInheritsSpec(t *testing.T) {
	fsm := newPlacementFSM()
	spec := &models.CreateSandboxRequest{Image: "alpine", Name: "demo"}
	applyOp(t, fsm, command{
		Op: opReserve, SandboxID: "sb1", OwnerNodeID: "B",
		Spec: spec, IncarnationID: "inc-reserve", SecretRef: testSecretRef("sb1", "inc-reserve"), SecretVersion: 1, SecretSealGeneration: 1,
		ExpiresUnix: time.Now().Add(60 * time.Second).Unix(),
	})

	if got := applyOp(t, fsm, command{Op: opPlace, SandboxID: "sb1", OwnerNodeID: "B", IncarnationID: "inc-reserve", ExpectedIncarnationID: "inc-reserve"}); got != nil {
		t.Fatalf("opPlace promote = %v, want nil", got)
	}

	p, _ := fsm.get("sb1")
	if p.IsReserved() {
		t.Fatalf("State = %q, want placed after promote", p.State)
	}
	if p.ExpiresUnix != 0 {
		t.Fatalf("ExpiresUnix = %d, want cleared after promote", p.ExpiresUnix)
	}
	if p.Spec == nil || p.Spec.Image != "alpine" {
		t.Fatalf("Spec = %+v, want inherited from reservation", p.Spec)
	}
	if p.SecretRef != testSecretRef("sb1", "inc-reserve") || p.SecretVersion != 1 {
		t.Fatalf("secret handle lost during promote: (%q,%d)", p.SecretRef, p.SecretVersion)
	}
}

// TestFSMCancelReserveRemovesReservedRow pins the rollback contract: opCancel
// removes a Reserved row entirely, freeing both the slot and the name index
// claim so a retry with the same Name can succeed.
func TestFSMCancelReserveRemovesReservedRow(t *testing.T) {
	fsm := newPlacementFSM()
	spec := &models.CreateSandboxRequest{Name: "demo"}
	applyOp(t, fsm, command{Op: opReserve, SandboxID: "sb1", OwnerNodeID: "B", IncarnationID: "inc-sb1", Spec: spec, ExpiresUnix: time.Now().Add(60 * time.Second).Unix()})

	if got := applyOp(t, fsm, command{Op: opCancelReserve, SandboxID: "sb1", ExpectedIncarnationID: "inc-sb1"}); got != nil {
		t.Fatalf("opCancelReserve = %v, want nil", got)
	}

	if _, ok := fsm.get("sb1"); ok {
		t.Fatal("reservation should be gone after cancel")
	}
	// Name index should be free — a fresh reservation with the same Name on a
	// different sandbox ID must succeed.
	if got := applyOp(t, fsm, command{Op: opReserve, SandboxID: "sb2", OwnerNodeID: "C", Spec: &models.CreateSandboxRequest{Name: "demo"}, ExpiresUnix: time.Now().Add(60 * time.Second).Unix()}); got != nil {
		t.Fatalf("re-reserve under same Name after cancel = %v, want nil (name should be released)", got)
	}
}

func TestFSMCancelReserveIsIncarnationFencedAcrossIDReuse(t *testing.T) {
	fsm := newPlacementFSM()
	applyOp(t, fsm, command{
		Op: opReserve, SandboxID: "sb-reused", OwnerNodeID: "node-new", IncarnationID: "inc-new",
		ExpiresUnix: time.Now().Add(time.Minute).Unix(),
	})
	if got := applyOp(t, fsm, command{Op: opCancelReserve, SandboxID: "sb-reused", ExpectedIncarnationID: "inc-old"}); got != nil {
		t.Fatalf("stale cancel = %v, want acknowledged no-op", got)
	}
	if p, ok := fsm.get("sb-reused"); !ok || !p.IsReserved() || p.IncarnationID != "inc-new" {
		t.Fatalf("stale cancel removed replacement reservation: %+v ok=%v", p, ok)
	}
	if got := applyOp(t, fsm, command{Op: opCancelReserve, SandboxID: "sb-reused"}); !errors.Is(got.(error), ErrIncarnationConflict) {
		t.Fatalf("unfenced cancel = %v, want ErrIncarnationConflict", got)
	}
}

// TestFSMCancelReserveNoOpOnPlacedRow pins the safety property the router
// relies on for rollback: a stale opCancelReserve that arrives after the
// target successfully promoted MUST NOT delete the placed row. Without this,
// a network-retry race would silently destroy a working sandbox's FSM entry.
func TestFSMCancelReserveNoOpOnPlacedRow(t *testing.T) {
	fsm := newPlacementFSM()
	applyOp(t, fsm, command{Op: opPlace, SandboxID: "sb1", OwnerNodeID: "A"})

	if got := applyOp(t, fsm, command{Op: opCancelReserve, SandboxID: "sb1"}); got != nil {
		t.Fatalf("opCancelReserve on placed row = %v, want nil (no-op)", got)
	}

	p, ok := fsm.get("sb1")
	if !ok {
		t.Fatal("placed row was destroyed by stale cancel — must be preserved")
	}
	if p.IsReserved() {
		t.Fatalf("State = %q, want placed (cancel must not flip state)", p.State)
	}
}

// TestFSMCancelReserveNoOpOnMissingRow pins the idempotency guarantee: cancel
// on a row that never existed (TTL GC racing a successful promote that
// already deleted, etc) must be a clean no-op.
func TestFSMCancelReserveNoOpOnMissingRow(t *testing.T) {
	fsm := newPlacementFSM()
	if got := applyOp(t, fsm, command{Op: opCancelReserve, SandboxID: "sb-missing"}); got != nil {
		t.Fatalf("opCancelReserve on missing row = %v, want nil", got)
	}
}

// TestFSMSnapshotRoundTripPreservesReservedState pins back-compat with the
// raft snapshot envelope: a Reserved row's State and ExpiresUnix must survive
// Snapshot → Restore exactly. Without this, a leader cold-restart would lose
// every in-flight reservation and silently allow double-booking immediately
// after recovery.
func TestFSMSnapshotRoundTripPreservesReservedState(t *testing.T) {
	src := newPlacementFSM()
	expiry := time.Now().Add(120 * time.Second).Unix()
	applyOp(t, src, command{
		Op: opReserve, SandboxID: "sb-r", OwnerNodeID: "B",
		Spec:          &models.CreateSandboxRequest{Image: "alpine", Name: "named-reservation"},
		IncarnationID: "inc-r", SecretRef: testSecretRef("sb-r", "inc-r"), SecretVersion: 1, SecretSealGeneration: 1,
		ExpiresUnix: expiry,
	})
	applyOp(t, src, command{Op: opPlace, SandboxID: "sb-p", OwnerNodeID: "A"})

	snap, err := src.Snapshot()
	if err != nil {
		t.Fatalf("snapshot: %v", err)
	}
	sink := &fakeSnapshotSink{Buffer: &bytes.Buffer{}}
	if err := snap.Persist(sink); err != nil {
		t.Fatalf("persist: %v", err)
	}

	dst := newPlacementFSMWithRecoveryStore(src.recoveryStore)
	if err := dst.Restore(io.NopCloser(sink.Buffer)); err != nil {
		t.Fatalf("restore: %v", err)
	}
	got, ok := dst.get("sb-r")
	if !ok {
		t.Fatal("reserved row missing after restore")
	}
	if !got.IsReserved() {
		t.Fatalf("State after restore = %q, want reserved", got.State)
	}
	if got.ExpiresUnix != expiry {
		t.Fatalf("ExpiresUnix after restore = %d, want %d", got.ExpiresUnix, expiry)
	}
	pending := dst.pendingReservationsByNode(time.Now().Unix())
	if got := pending["B"]; got.CPU != models.DefaultCPU || got.MemoryMB != models.DefaultMemoryMB {
		t.Fatalf("restored pending capacity for B = %+v, want default request from reserved spec", got)
	}
	if got.Spec == nil || got.Spec.Name != "named-reservation" {
		t.Fatalf("Spec lost during restore: %+v", got.Spec)
	}
	if got.SecretRef != testSecretRef("sb-r", "inc-r") {
		t.Fatalf("secret handle lost during restore: %q", got.SecretRef)
	}
	// Placed row alongside it must restore as Placed (zero-value State), not
	// accidentally promoted-to-reserved by a back-compat shim.
	placed, _ := dst.get("sb-p")
	if placed.IsReserved() {
		t.Fatalf("placed row restored as reserved: %+v", placed)
	}
}

// TestFSMPendingReservationsByNodeSumsAndExcludesExpired pins the input the
// reservation-aware SelectPlacement reads: the map sums per-owner capacity
// across every live reservation and excludes expired ones (so the GC race
// can't double-count headroom that's about to be reclaimed).
func TestFSMPendingReservationsByNodeSumsAndExcludesExpired(t *testing.T) {
	fsm := newPlacementFSM()
	now := time.Now()

	live1 := &models.CreateSandboxRequest{CPU: 2, MemoryMB: 1024, DiskGB: 10}
	live2 := &models.CreateSandboxRequest{CPU: 1, MemoryMB: 512, DiskGB: 5}
	expired := &models.CreateSandboxRequest{CPU: 8, MemoryMB: 8192, DiskGB: 100}

	applyOp(t, fsm, command{Op: opReserve, SandboxID: "sb1", OwnerNodeID: "B", Spec: live1, ExpiresUnix: now.Add(60 * time.Second).Unix()})
	applyOp(t, fsm, command{Op: opReserve, SandboxID: "sb2", OwnerNodeID: "B", Spec: live2, ExpiresUnix: now.Add(60 * time.Second).Unix()})
	applyOp(t, fsm, command{Op: opReserve, SandboxID: "sb3", OwnerNodeID: "B", Spec: expired, ExpiresUnix: now.Add(-time.Second).Unix()})
	// Placed rows must be excluded — they're already in the gossip ledger.
	applyOp(t, fsm, command{Op: opPlace, SandboxID: "sb4", OwnerNodeID: "B", Spec: &models.CreateSandboxRequest{CPU: 4}})

	got := fsm.pendingReservationsByNode(now.Unix())
	bSum := got["B"]
	if bSum.CPU != 3 {
		t.Fatalf("B CPU = %v, want 3 (live1+live2 only, exclude expired and placed)", bSum.CPU)
	}
	if bSum.MemoryMB != 1536 {
		t.Fatalf("B MemoryMB = %d, want 1536", bSum.MemoryMB)
	}
	if bSum.DiskGB != 15 {
		t.Fatalf("B DiskGB = %v, want 15", bSum.DiskGB)
	}
	if _, present := got["other"]; present {
		t.Fatalf("got entry for other unowned node: %+v", got)
	}
	if _, ok := fsm.pendingReservationClaims["sb3"]; ok {
		t.Fatalf("expired reservation remains in pending index after read")
	}
}

func TestFSMExpiredReservationIDsSurviveCapacityPrune(t *testing.T) {
	fsm := newPlacementFSM()
	now := time.Now()
	applyOp(t, fsm, command{
		Op:            opReserve,
		SandboxID:     "sb-expired",
		OwnerNodeID:   "B",
		IncarnationID: "inc-expired",
		Spec:          &models.CreateSandboxRequest{CPU: 2},
		ExpiresUnix:   now.Add(-time.Second).Unix(),
	})

	if got := fsm.pendingReservationsByNode(now.Unix()); len(got) != 0 {
		t.Fatalf("expired reservation counted as pending capacity: %+v", got)
	}
	ids := fsm.expiredReservationIDs(now.Unix())
	if len(ids) != 1 || ids[0] != "sb-expired" {
		t.Fatalf("expiredReservationIDs = %+v, want [sb-expired]", ids)
	}

	applyOp(t, fsm, command{Op: opCancelReserve, SandboxID: "sb-expired", ExpectedIncarnationID: "inc-expired"})
	if ids := fsm.expiredReservationIDs(now.Unix()); len(ids) != 0 {
		t.Fatalf("expired reservation remained after cancel: %+v", ids)
	}
}

func TestFSMPendingReservationIndexReleasesOnStateTransitions(t *testing.T) {
	fsm := newPlacementFSM()
	expiry := time.Now().Add(60 * time.Second).Unix()

	applyOp(t, fsm, command{Op: opReserve, SandboxID: "sb1", OwnerNodeID: "B", IncarnationID: "inc-sb1", Spec: &models.CreateSandboxRequest{CPU: 2}, ExpiresUnix: expiry})
	applyOp(t, fsm, command{Op: opReserve, SandboxID: "sb2", OwnerNodeID: "B", IncarnationID: "inc-sb2", Spec: &models.CreateSandboxRequest{CPU: 1}, ExpiresUnix: expiry})
	if got := fsm.pendingReservationsByNode(time.Now().Unix())["B"].CPU; got != 3 {
		t.Fatalf("pending CPU after two reservations = %v, want 3", got)
	}

	if got := applyOp(t, fsm, command{Op: opPlace, SandboxID: "sb1", OwnerNodeID: "B", IncarnationID: "inc-sb1", ExpectedIncarnationID: "inc-sb1"}); got != nil {
		t.Fatalf("promote sb1: %v", got)
	}
	if got := fsm.pendingReservationsByNode(time.Now().Unix())["B"].CPU; got != 1 {
		t.Fatalf("pending CPU after promote = %v, want only sb2=1", got)
	}
	if _, ok := fsm.pendingReservationClaims["sb1"]; ok {
		t.Fatalf("promoted reservation sb1 still has a pending claim")
	}

	if got := applyOp(t, fsm, command{Op: opCancelReserve, SandboxID: "sb2", ExpectedIncarnationID: "inc-sb2"}); got != nil {
		t.Fatalf("cancel sb2: %v", got)
	}
	if _, ok := fsm.pendingReservationsByNode(time.Now().Unix())["B"]; ok {
		t.Fatalf("owner B still has pending capacity after cancel")
	}

	applyOp(t, fsm, command{Op: opReserve, SandboxID: "sb3", OwnerNodeID: "B", IncarnationID: "inc-sb3", Spec: &models.CreateSandboxRequest{CPU: 4}, ExpiresUnix: expiry})
	if got := applyOp(t, fsm, command{Op: opReassign, SandboxID: "sb3", OwnerNodeID: "C", ExpectedIncarnationID: "inc-sb3"}); got != nil {
		t.Fatalf("reassign sb3: %v", got)
	}
	pending := fsm.pendingReservationsByNode(time.Now().Unix())
	if _, ok := pending["B"]; ok {
		t.Fatalf("old owner B still has pending capacity after reservation reassign: %+v", pending)
	}
	if got := pending["C"].CPU; got != 4 {
		t.Fatalf("new owner C pending CPU = %v, want 4", got)
	}
	if got := applyOp(t, fsm, command{Op: opDelete, SandboxID: "sb3", ExpectedIncarnationID: "inc-sb3"}); got != nil {
		t.Fatalf("delete sb3: %v", got)
	}
	if len(fsm.pendingReservationsByNode(time.Now().Unix())) != 0 {
		t.Fatalf("pending capacity not empty after deleting last reservation: %+v", fsm.pendingReservationsByNode(time.Now().Unix()))
	}
}

func TestFSMPendingReservationIndexRefreshesExpiryWithoutDoubleCounting(t *testing.T) {
	fsm := newPlacementFSM()
	now := time.Now()
	first := now.Add(10 * time.Second).Unix()
	later := now.Add(60 * time.Second).Unix()
	applyOp(t, fsm, command{Op: opReserve, SandboxID: "sb1", OwnerNodeID: "B", Spec: &models.CreateSandboxRequest{CPU: 2}, ExpiresUnix: first})
	if got := applyOp(t, fsm, command{Op: opReserve, SandboxID: "sb1", OwnerNodeID: "B", ExpiresUnix: later}); got != nil {
		t.Fatalf("refresh reserve: %v", got)
	}

	beforeLater := fsm.pendingReservationsByNode(now.Add(20 * time.Second).Unix())
	if got := beforeLater["B"].CPU; got != 2 {
		t.Fatalf("pending CPU after stale expiry passed = %v, want 2 without double-counting", got)
	}
	afterLater := fsm.pendingReservationsByNode(now.Add(90 * time.Second).Unix())
	if _, ok := afterLater["B"]; ok {
		t.Fatalf("pending capacity remained after refreshed expiry elapsed: %+v", afterLater)
	}
}

func TestFSMPendingReservationIndexUpdatesOnReservedSpecUpsert(t *testing.T) {
	fsm := newPlacementFSM()
	expiry := time.Now().Add(60 * time.Second).Unix()
	applyOp(t, fsm, command{Op: opReserve, SandboxID: "sb1", OwnerNodeID: "B", IncarnationID: "inc-reserve-index", Spec: &models.CreateSandboxRequest{CPU: 1, MemoryMB: 512}, ExpiresUnix: expiry})
	if got := applyOp(t, fsm, command{Op: opUpsertSpec, SandboxID: "sb1", ExpectedIncarnationID: "inc-reserve-index", Spec: &models.CreateSandboxRequest{CPU: 3, MemoryMB: 2048}}); got != nil {
		t.Fatalf("upsert reserved spec: %v", got)
	}
	got := fsm.pendingReservationsByNode(time.Now().Unix())["B"]
	if got.CPU != 3 || got.MemoryMB != 2048 {
		t.Fatalf("pending after reserved spec upsert = %+v, want CPU=3 MemoryMB=2048", got)
	}
}

// A write to a sandbox another owner holds is refused with
// ErrReservationConflict, and the refusal names the sandbox, not the owner.
// The text reaches tenants (a v1 create's placement-commit answer, a
// facade's 400), and tenants never see node names.
func TestFSMReservationConflictNamesNoOwner(t *testing.T) {
	const owner = "owner-node-7f3"
	spec := &models.CreateSandboxRequest{Image: "i"}
	live := time.Now().Add(time.Minute).Unix()
	for _, tc := range []struct {
		name  string
		setup []command
		cmd   command
	}{
		{"place on a placed sandbox",
			[]command{{Op: opPlace, SandboxID: "sb-1", OwnerNodeID: owner, Spec: spec, IncarnationID: "inc-1"}},
			command{Op: opPlace, SandboxID: "sb-1", OwnerNodeID: "other", Spec: spec, IncarnationID: "inc-1", ExpectedIncarnationID: "inc-1"}},
		{"claim a live placement",
			[]command{{Op: opPlace, SandboxID: "sb-1", OwnerNodeID: owner, Spec: spec, IncarnationID: "inc-1"}},
			command{Op: opClaimOrphan, SandboxID: "sb-1", OwnerNodeID: "other", IncarnationID: "inc-1"}},
		{"reserve a placed sandbox",
			[]command{{Op: opPlace, SandboxID: "sb-1", OwnerNodeID: owner, Spec: spec, IncarnationID: "inc-1"}},
			command{Op: opReserve, SandboxID: "sb-1", OwnerNodeID: "other", Spec: spec, IncarnationID: "inc-2", ExpiresUnix: live}},
		{"reserve over a live reservation",
			[]command{{Op: opReserve, SandboxID: "sb-1", OwnerNodeID: owner, Spec: spec, IncarnationID: "inc-1", ExpiresUnix: live}},
			command{Op: opReserve, SandboxID: "sb-1", OwnerNodeID: "other", Spec: spec, IncarnationID: "inc-2", ExpiresUnix: live}},
		{"begin delete with a stale owner",
			[]command{{Op: opPlace, SandboxID: "sb-1", OwnerNodeID: owner, Spec: spec, IncarnationID: "inc-1"}},
			command{Op: opBeginDelete, SandboxID: "sb-1", ExpectedIncarnationID: "inc-1", ExpectedOwnerNodeID: "other", ExpectedOwnerNodeIDSet: true}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			fsm := newPlacementFSM()
			for _, c := range tc.setup {
				if got := applyOp(t, fsm, c); asError(got) != nil {
					t.Fatalf("setup: %v", got)
				}
			}
			err := asError(applyOp(t, fsm, tc.cmd))
			if !errors.Is(err, ErrReservationConflict) {
				t.Fatalf("err = %v, want ErrReservationConflict", err)
			}
			if strings.Contains(err.Error(), owner) || !strings.Contains(err.Error(), "sb-1") {
				t.Fatalf("err = %q: want the sandbox named and the owner not", err)
			}
		})
	}
}

// A reservation must expire. The FSM reads ExpiresUnix 0 three ways (the
// sweep keeps the row forever, a new reserve overwrites it as expired, a
// renew is refused as expired), so a proposal with no expiry is refused
// before it enters Raft, where the apply side never sees it (#2435). A
// renew and a place carry no expiry and pass.
func TestValidateCommandLifecycleRefusesAReservationWithNoExpiry(t *testing.T) {
	reserve := func(id string, expires int64) command {
		return command{Op: opReserve, SandboxID: id, OwnerNodeID: "wkr-1", IncarnationID: "inc-" + id, ExpiresUnix: expires}
	}
	batch := func(items ...command) command {
		cmd := command{Op: opReserveBatch}
		for _, it := range items {
			cmd.Reservations = append(cmd.Reservations, reservationFromCommand(it))
		}
		return cmd
	}
	for _, tc := range []struct {
		name    string
		cmd     command
		refused bool
	}{
		{"a reserve with no expiry", reserve("sb-a", 0), true},
		{"a reserve with an expiry below zero", reserve("sb-a", -5), true},
		{"a reserve with an expiry", reserve("sb-a", 1), false},
		{"a renew carries a hold, not an expiry", command{Op: opReserve, RenewOnly: true, SandboxID: "sb-a", OwnerNodeID: "wkr-1",
			IncarnationID: "inc-sb-a", RenewTTLSeconds: 60}, false},
		{"a place carries no expiry", command{Op: opPlace, SandboxID: "sb-a", OwnerNodeID: "wkr-1", IncarnationID: "inc-sb-a"}, false},
		{"a batch with one item with no expiry", batch(reserve("sb-a", 1), reserve("sb-b", 0)), true},
		{"a batch where every item expires", batch(reserve("sb-a", 1), reserve("sb-b", 2)), false},
	} {
		err := validateCommandLifecycle(tc.cmd)
		if tc.refused != (err != nil) || err != nil && !strings.Contains(err.Error(), "has no expiry") {
			t.Fatalf("%s: validateCommandLifecycle = %v, want refused %v", tc.name, err, tc.refused)
		}
	}
}

// The same on the leader, on both ways a reservation reaches it: its own
// proposal and a server's forward. The refusal comes before Raft, so no
// row is written.
func TestReserveWithNoExpiryNeverEntersTheLog(t *testing.T) {
	if testing.Short() {
		t.Skip("integration test: requires real raft socket")
	}
	c, cleanup := newDeletedLifecycleTestCluster(t, "no-expiry")
	defer cleanup()
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	server := ContextWithApplyPeer(context.Background(), c.nodeID, roleCert(c.nodeID, ""))
	spec := &models.CreateSandboxRequest{Image: "alpine", CPU: 1, MemoryMB: 64}
	reserve := func(id string) command {
		return command{Op: opReserve, SandboxID: id, OwnerNodeID: c.nodeID, IncarnationID: "inc-" + id, Spec: spec}
	}
	for _, tc := range []struct {
		name string
		id   string
		send func(cmd command) error
	}{
		{"the leader's own reserve", "sb-own", func(cmd command) error { return c.applyCommand(ctx, cmd) }},
		{"a server's forward", "sb-forward", func(cmd command) error {
			raw, err := encodeCommand(cmd)
			if err != nil {
				t.Fatal(err)
			}
			return c.ApplyEncoded(server, raw)
		}},
		{"a batch", "sb-batch", func(cmd command) error {
			return c.applyCommand(ctx, command{Op: opReserveBatch, Reservations: []reservationCommand{reservationFromCommand(cmd)}})
		}},
	} {
		if err := tc.send(reserve(tc.id)); err == nil || !strings.Contains(err.Error(), "has no expiry") {
			t.Fatalf("%s: %v, want the no-expiry refusal", tc.name, err)
		}
		if p, ok := c.fsm.get(tc.id); ok {
			t.Fatalf("%s: a row was written: %+v", tc.name, p)
		}
	}
}
