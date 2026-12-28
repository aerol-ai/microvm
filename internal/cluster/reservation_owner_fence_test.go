package cluster

import (
	"bytes"
	"context"
	"errors"
	"io"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/hashicorp/raft"

	"github.com/aerol-ai/microvm/pkg/models"
)

// fenceLog applies entries to one FSM, each at its own entry time, as the
// leader appends them.
type fenceLog struct {
	t   *testing.T
	fsm *placementFSM
	idx uint64
}

func newFenceLog(t *testing.T) *fenceLog {
	return &fenceLog{t: t, fsm: newPlacementFSM()}
}

func (l *fenceLog) apply(at int64, cmd command) error {
	l.t.Helper()
	payload, err := encodeCommand(cmd)
	if err != nil {
		l.t.Fatal(err)
	}
	l.idx++
	err, _ = l.fsm.Apply(&raft.Log{Index: l.idx, Data: payload, AppendedAt: time.Unix(at, 0)}).(error)
	return err
}

func (l *fenceLog) must(at int64, cmd command) {
	l.t.Helper()
	if err := l.apply(at, cmd); err != nil {
		l.t.Fatalf("setup %v %s: %v", cmd.Op, cmd.SandboxID, err)
	}
}

const fenceT0 = int64(1_700_000_000)

func fenceReserve(id, owner, incarnation string, expires int64) command {
	return command{Op: opReserve, SandboxID: id, OwnerNodeID: owner, IncarnationID: incarnation, ExpiresUnix: expires}
}

func withExpires(cmd command, expires int64) command {
	cmd.ExpiresUnix = expires
	return cmd
}

// fenceRenew is a renew that holds the row ttl seconds past its entry.
func fenceRenew(id, owner, incarnation string, ttl int64) command {
	return command{Op: opReserve, RenewOnly: true, SandboxID: id, OwnerNodeID: owner, IncarnationID: incarnation, RenewTTLSeconds: ttl}
}

func fencePlace(id, owner, incarnation string, refuse bool) command {
	return command{Op: opPlace, SandboxID: id, OwnerNodeID: owner, IncarnationID: incarnation,
		ExpectedIncarnationID: incarnation, RefuseOtherOwnerReservation: refuse}
}

// #2355 path 1: a renew moves the expiry of a live reservation, held by
// the node that sends it, for the same lifetime. Anything else is refused
// and writes nothing; a renew never makes a row. An opReserve written
// before the fence (RenewOnly unset) still applies as a plain reserve.
func TestPlacementFSMReservationRenew(t *testing.T) {
	const id, inc = "sb-r", "inc-r"
	expires := fenceT0 + 120
	cases := []struct {
		name   string
		before []command
		at     int64
		cmd    command
		// wantErr is the refusal and wantText a part of its text; nil
		// accepts.
		wantErr  error
		wantText string
		// wantExpires is the row's expiry after an accepted entry.
		wantExpires int64
		// wantOwner is the row's owner after an accepted entry.
		wantOwner string
	}{
		{name: "live, same owner and lifetime: the expiry moves", at: fenceT0 + 40,
			cmd: fenceRenew(id, "node-a", inc, 120), wantExpires: fenceT0 + 160, wantOwner: "node-a"},
		{name: "a hold that ends before the row's: the expiry stays", at: fenceT0 + 40,
			cmd: fenceRenew(id, "node-a", inc, 60), wantExpires: expires, wantOwner: "node-a"},
		{name: "at the expiry second: still live", at: expires,
			cmd: fenceRenew(id, "node-a", inc, 120), wantExpires: expires + 120, wantOwner: "node-a"},
		// P3-2: the entry's time decides. A proposer whose clock is far
		// behind or ahead sends the same hold and gets the same expiry.
		{name: "an expiry in the entry is ignored", at: fenceT0 + 40,
			cmd: withExpires(fenceRenew(id, "node-a", inc, 120), fenceT0+90_000), wantExpires: fenceT0 + 160, wantOwner: "node-a"},
		{name: "a hold above the cap is capped", at: fenceT0 + 40,
			cmd: fenceRenew(id, "node-a", inc, 3600), wantExpires: fenceT0 + 40 + int64(MaxReservationRenewTTL/time.Second), wantOwner: "node-a"},
		{name: "past its expiry: refused", at: expires + 1,
			cmd: fenceRenew(id, "node-a", inc, 120), wantErr: ErrReservationConflict, wantText: "expired before its renew"},
		{name: "another node: refused", at: fenceT0 + 40,
			cmd: fenceRenew(id, "node-b", inc, 120), wantErr: ErrReservationConflict, wantText: "reserved for node node-a"},
		{name: "another lifetime: refused", at: fenceT0 + 40,
			cmd: fenceRenew(id, "node-a", "inc-other", 120), wantErr: ErrIncarnationConflict},
		{name: "promoted: refused as placed", at: fenceT0 + 40,
			before: []command{fencePlace(id, "node-a", inc, true)},
			// "is already placed": the sentinel's own words say "already
			// placed or reserved", so the bare phrase matched every refusal.
			cmd: fenceRenew(id, "node-a", inc, 120), wantErr: ErrReservationConflict, wantText: id + " is already placed"},
		{name: "cancelled by the sweep: refused, not made again", at: expires + 6,
			before: []command{{Op: opCancelReserve, SandboxID: id, ExpectedIncarnationID: inc}},
			cmd:    fenceRenew(id, "node-a", inc, 120), wantErr: ErrReservationConflict, wantText: "has no reservation to renew"},
		{name: "entry from before the fence: a plain reserve over the expired row", at: expires + 1,
			cmd: fenceReserve(id, "node-b", "inc-b", expires+121), wantExpires: expires + 121, wantOwner: "node-b"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			l := newFenceLog(t)
			l.must(fenceT0, fenceReserve(id, "node-a", inc, expires))
			for _, cmd := range tc.before {
				l.must(fenceT0+10, cmd)
			}
			before, hadRow := l.fsm.get(id)
			err := l.apply(tc.at, tc.cmd)
			after, hasRow := l.fsm.get(id)
			if tc.wantErr != nil {
				if !errors.Is(err, tc.wantErr) || !strings.Contains(err.Error(), tc.wantText) {
					t.Fatalf("renew = %v, want %v saying %q", err, tc.wantErr, tc.wantText)
				}
				if hadRow != hasRow || !reflect.DeepEqual(before, after) {
					t.Fatalf("a refused renew wrote the row:\nbefore %+v (%v)\nafter  %+v (%v)", before, hadRow, after, hasRow)
				}
				return
			}
			if err != nil {
				t.Fatalf("entry = %v, want accepted", err)
			}
			if !hasRow || !after.IsReserved() || after.ExpiresUnix != tc.wantExpires || after.OwnerNodeID != tc.wantOwner {
				t.Fatalf("row after = %+v (%v), want Reserved by %s until %d", after, hasRow, tc.wantOwner, tc.wantExpires)
			}
			// A write that moves the row raises its Version and stamps it
			// with the entry's time, so a reader that compares versions sees
			// the change; one that keeps the expiry writes nothing.
			if moved := tc.wantExpires != before.ExpiresUnix; moved != (after.Version > before.Version) ||
				(moved && after.UpdatedUnix != tc.at) || (!moved && !reflect.DeepEqual(before, after)) {
				t.Fatalf("row version %d -> %d, updated %d -> %d at %d; want a raised version and the entry's time only when the expiry moved",
					before.Version, after.Version, before.UpdatedUnix, after.UpdatedUnix, tc.at)
			}
			if claim, ok := l.fsm.pendingReservationClaims[id]; !ok || claim.ExpiresUnix != tc.wantExpires {
				t.Fatalf("pending claim = %+v (%v), want its expiry at %d: the held capacity must follow the row", claim, ok, tc.wantExpires)
			}
		})
	}

	t.Run("a renew whose row cannot be stored leaves the held capacity's expiry", func(t *testing.T) {
		l := newFenceLog(t)
		reserve := fenceReserve(id, "node-a", inc, expires)
		// A spec puts the row's recovery part through the recovery store.
		reserve.Spec = &models.CreateSandboxRequest{Image: "alpine:3.20"}
		l.must(fenceT0, reserve)
		var gets, puts int
		l.fsm.recoveryStore = noIORecoveryStore{l.fsm.recoveryStore, &gets, &puts}
		if err := l.apply(fenceT0+40, fenceRenew(id, "node-a", inc, fenceT0+160)); err == nil || !strings.Contains(err.Error(), "forced put failure") {
			t.Fatalf("renew = %v, want the store's failure", err)
		}
		if claim := l.fsm.pendingReservationClaims[id]; claim.ExpiresUnix != expires {
			t.Fatalf("pending claim expires %d after a renew that did not store, want %d", claim.ExpiresUnix, expires)
		}
	})

	t.Run("a renew that names no sandbox, owner or hold is refused", func(t *testing.T) {
		l := newFenceLog(t)
		l.must(fenceT0, fenceReserve(id, "node-a", inc, expires))
		before, _ := l.fsm.get(id)
		for _, tc := range []struct {
			cmd  command
			want string
		}{
			{fenceRenew(" ", "node-a", inc, 60), "requires sandbox_id and owner_node_id"},
			{fenceRenew(id, " ", inc, 60), "requires sandbox_id and owner_node_id"},
			// An entry with only an expiry, as the first renews were sent.
			{withExpires(fenceRenew(id, "node-a", inc, 0), expires+60), "requires renew_ttl_seconds"},
			{fenceRenew(id, "node-a", inc, -5), "requires renew_ttl_seconds"},
		} {
			if err := l.apply(fenceT0+1, tc.cmd); err == nil || !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("renew %+v = %v, want %q", tc.cmd, err, tc.want)
			}
		}
		if after, _ := l.fsm.get(id); !reflect.DeepEqual(before, after) {
			t.Fatal("a malformed renew wrote the row")
		}
	})

	t.Run("a renew of an id with no row makes none", func(t *testing.T) {
		l := newFenceLog(t)
		if err := l.apply(fenceT0, fenceRenew("sb-none", "node-a", inc, fenceT0+120)); !errors.Is(err, ErrReservationConflict) {
			t.Fatalf("renew = %v, want ErrReservationConflict", err)
		}
		if p, ok := l.fsm.get("sb-none"); ok {
			t.Fatalf("a renew made a row: %+v", p)
		}
		if _, ok := l.fsm.pendingReservationClaims["sb-none"]; ok {
			t.Fatal("a renew held capacity for a row it did not make")
		}
	})
}

// #2355 path 2: a reassign moved a reservation to node-b while node-a's
// create still ran. node-a's late promote used to take the row back. With
// the fence it is refused, and the move stands; an entry from before the
// fence still applies as it did.
func TestPlacementFSMPlaceRefusesOtherOwnerReservation(t *testing.T) {
	const id, inc = "sb-m", "inc-m"
	cases := []struct {
		name      string
		place     command
		refused   bool
		wantOwner string
	}{
		{name: "the first target's late promote: refused", place: fencePlace(id, "node-a", inc, true), refused: true},
		{name: "entry from before the fence: takes the row, as it always did", place: fencePlace(id, "node-a", inc, false), wantOwner: "node-a"},
		{name: "the node the reservation names: placed", place: fencePlace(id, "node-b", inc, true), wantOwner: "node-b"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			l := newFenceLog(t)
			l.must(fenceT0, fenceReserve(id, "node-a", inc, fenceT0+120))
			l.must(fenceT0+5, command{Op: opReassign, SandboxID: id, OwnerNodeID: "node-b", ExpectedIncarnationID: inc})
			before, _ := l.fsm.get(id)
			if !before.IsReserved() || before.OwnerNodeID != "node-b" {
				t.Fatalf("setup: the reassign left %+v", before)
			}
			err := l.apply(fenceT0+10, tc.place)
			after, _ := l.fsm.get(id)
			if tc.refused {
				if !errors.Is(err, ErrReservationConflict) || !strings.Contains(err.Error(), "node-b") {
					t.Fatalf("opPlace = %v, want ErrReservationConflict naming node-b", err)
				}
				if !reflect.DeepEqual(before, after) {
					t.Fatalf("a refused promote wrote the row:\nbefore %+v\nafter  %+v", before, after)
				}
				return
			}
			if err != nil || after.IsReserved() || after.OwnerNodeID != tc.wantOwner {
				t.Fatalf("opPlace = %v, row %+v; want placed on %s", err, after, tc.wantOwner)
			}
		})
	}

	t.Run("a row that is not a reservation keeps its old checks", func(t *testing.T) {
		l := newFenceLog(t)
		if err := l.apply(fenceT0, fencePlace("sb-new", "node-a", "inc-new", true)); err != nil {
			t.Fatalf("a new row: %v", err)
		}
		if err := l.apply(fenceT0+1, fencePlace("sb-new", "node-b", "inc-new", true)); !errors.Is(err, ErrReservationConflict) {
			t.Fatalf("another node's place of a placed row = %v, want the placed-row conflict", err)
		}
	})
}

// Replay: a server that applies the same entries again, live or after a
// restore from a snapshot taken part way, reaches the same rows and gives
// the same answers. Both checks read only the row and the entry, never a
// clock or a member list.
func TestReservationOwnerFenceReplaysTheSame(t *testing.T) {
	type entry struct {
		at  int64
		cmd command
	}
	log := []entry{
		{fenceT0, fenceReserve("sb-1", "node-a", "inc-1", fenceT0+120)},
		{fenceT0, fenceReserve("sb-2", "node-a", "inc-2", fenceT0+120)},
		{fenceT0 + 40, fenceRenew("sb-1", "node-a", "inc-1", 120)},
		{fenceT0 + 41, command{Op: opReassign, SandboxID: "sb-2", OwnerNodeID: "node-b", ExpectedIncarnationID: "inc-2"}},
		// split here
		{fenceT0 + 42, fencePlace("sb-2", "node-a", "inc-2", true)},
		{fenceT0 + 100, fenceRenew("sb-2", "node-b", "inc-2", 140)},
		{fenceT0 + 150, fenceRenew("sb-1", "node-a", "inc-1", 120)},
		{fenceT0 + 151, fencePlace("sb-1", "node-a", "inc-1", true)},
		{fenceT0 + 152, fencePlace("sb-2", "node-a", "inc-2", false)},
		// The sweep read sb-3 expired at its first expiry, and a renew
		// landed before the cancel: kept. A cancel of the expiry the row
		// has then ends it.
		{fenceT0 + 153, fenceReserve("sb-3", "node-a", "inc-3", fenceT0+160)},
		{fenceT0 + 155, fenceRenew("sb-3", "node-a", "inc-3", 120)},
		{fenceT0 + 161, sweepCancel("sb-3", "inc-3", fenceT0+160)},
		{fenceT0 + 276, sweepCancel("sb-3", "inc-3", fenceT0+275)},
	}
	const split = 4
	run := func(l *fenceLog, from int) []string {
		var answers []string
		for _, e := range log[from:] {
			answers = append(answers, errString(l.apply(e.at, e.cmd)))
		}
		return answers
	}
	live := newFenceLog(t)
	first := run(live, 0)

	replay := newFenceLog(t)
	if got := run(replay, 0); !reflect.DeepEqual(got, first) {
		t.Fatalf("replayed answers %q, live %q", got, first)
	}

	part := newFenceLog(t)
	for _, e := range log[:split] {
		part.must(e.at, e.cmd)
	}
	snap, err := part.fsm.Snapshot()
	if err != nil {
		t.Fatal(err)
	}
	sink := &fakeSnapshotSink{Buffer: &bytes.Buffer{}}
	if err := snap.Persist(sink); err != nil {
		t.Fatal(err)
	}
	restored := &fenceLog{t: t, fsm: newPlacementFSM(), idx: split}
	if err := restored.fsm.Restore(io.NopCloser(sink.Buffer)); err != nil {
		t.Fatal(err)
	}
	// The renewed row's capacity hold comes back with the renewed expiry.
	if got, want := restored.fsm.pendingReservationClaims["sb-1"], part.fsm.pendingReservationClaims["sb-1"]; got.ExpiresUnix != want.ExpiresUnix || want.ExpiresUnix != fenceT0+160 {
		t.Fatalf("restored claim expires %d, before the snapshot %d; want %d", got.ExpiresUnix, want.ExpiresUnix, fenceT0+160)
	}
	if got := run(restored, split); !reflect.DeepEqual(got, first[split:]) {
		t.Fatalf("answers after a restore %q, live %q", got, first[split:])
	}
	for _, id := range []string{"sb-1", "sb-2", "sb-3"} {
		want, wantOK := live.fsm.get(id)
		for name, l := range map[string]*fenceLog{"replay": replay, "restored": restored} {
			if got, ok := l.fsm.get(id); ok != wantOK || !reflect.DeepEqual(got, want) {
				t.Fatalf("%s %s = %+v (%v), live %+v (%v)", name, id, got, ok, want, wantOK)
			}
		}
	}
	if _, ok := live.fsm.get("sb-3"); ok {
		t.Fatal("the cancel of the renewed expiry left sb-3")
	}
	// The fence did its work in this log: the late promote of sb-2 was
	// refused, its renew by node-b landed, and only the entry from before
	// the fence took it back.
	if !strings.Contains(first[4], "reserved for node node-b") || first[5] != "" || first[8] != "" {
		t.Fatalf("answers %q", first)
	}
}

// sweepCancel is the reservation sweep's cancel of a row it read expiring
// at expires.
func sweepCancel(id, incarnation string, expires int64) command {
	return command{Op: opCancelReserve, SandboxID: id, ExpectedIncarnationID: incarnation, ExpectedExpiresUnix: expires}
}

// rawApply puts cmd straight into c's log, past every proposer check.
func rawApply(t *testing.T, c *Cluster, cmd command) {
	t.Helper()
	if err := c.raft.raft.Apply(mustEncode(t, cmd), 2*time.Second).Error(); err != nil {
		t.Fatalf("raw apply %v %s: %v", cmd.Op, cmd.SandboxID, err)
	}
}

// P3-1: the sweep reads a row expired, and an entry moves the row's
// expiry before the sweep's cancel applies (a renew already in flight when
// the sweep read, or a fresh reserve of the same lifetime). The cancel
// names the expiry the sweep read, so it leaves that row; a row nothing
// moved is cancelled as before.
func TestReservationSweepSkipsARowThatMovedAfterItsRead(t *testing.T) {
	if testing.Short() {
		t.Skip("integration test: requires real raft socket")
	}
	c, cleanup := newDeletedLifecycleTestCluster(t, "fence-sweep")
	defer cleanup()
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	// This test runs the sweep itself, at the moment it chooses.
	c.reservationGCStop()
	past, future := time.Now().Add(-5*time.Second).Unix(), time.Now().Add(time.Minute).Unix()
	c.reservationSweepReadHook = func(id string) {
		if id == "sb-moved" {
			rawApply(t, c, fenceReserve("sb-moved", c.nodeID, "inc-moved", future))
		}
	}
	rawApply(t, c, fenceReserve("sb-moved", c.nodeID, "inc-moved", past))
	rawApply(t, c, fenceReserve("sb-still", c.nodeID, "inc-still", past))
	c.reconcileReservations(ctx)
	if p, ok := c.fsm.get("sb-moved"); !ok || !p.IsReserved() || p.ExpiresUnix != future {
		t.Fatalf("sb-moved = %+v (%v); want it kept, reserved until %d", p, ok, future)
	}
	if p, ok := c.fsm.get("sb-still"); ok {
		t.Fatalf("the sweep left a row nothing moved: %+v", p)
	}

	// The cancel itself: an expiry the row no longer has leaves it, the
	// one it has ends it.
	p, _ := c.fsm.get("sb-moved")
	stale := p
	stale.ExpiresUnix = past
	if err := c.cancelExpiredReservation(ctx, stale); err != nil {
		t.Fatal(err)
	}
	if got, ok := c.fsm.get("sb-moved"); !ok || !reflect.DeepEqual(got, p) {
		t.Fatalf("a cancel of an expiry the row no longer has changed it: %+v (%v)", got, ok)
	}
	if err := c.cancelExpiredReservation(ctx, p); err != nil {
		t.Fatal(err)
	}
	if got, ok := c.fsm.get("sb-moved"); ok {
		t.Fatalf("a cancel of the row's own expiry left it: %+v", got)
	}
	if err := c.cancelExpiredReservation(ctx, Placement{SandboxID: "sb-placed"}); err != nil {
		t.Fatalf("a cancel of a row that is not reserved = %v, want nothing", err)
	}
	if err := c.cancelExpiredReservation(ctx, Placement{SandboxID: "sb-x", State: PlacementStateReserved}); !errors.Is(err, ErrIncarnationConflict) {
		t.Fatalf("a cancel with no lifetime = %v, want ErrIncarnationConflict", err)
	}
}

// The same, one step earlier: an entry lands after the sweep lists the
// row expired and before it reads the row. A renew appended while the row
// was live and applied after the list does this, as does a fresh reserve
// of the same lifetime. The sweep's read finds the row live again, so it
// sends no cancel. Before, the cancel named the new expiry it read, the
// FSM matched it, and the sweep ended a row the create still held. A row
// promoted in that gap is not a reservation any more, and is left too.
// The sweep's clock is fixed, so the boundary rows sit exactly on its
// now and one second before it in every run (#2435).
func TestReservationSweepSkipsARowThatMovedBeforeItsRead(t *testing.T) {
	if testing.Short() {
		t.Skip("integration test: requires real raft socket")
	}
	c, cleanup := newDeletedLifecycleTestCluster(t, "fence-sweep-list")
	defer cleanup()
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	// This test runs the sweep itself, at the moment it chooses.
	c.reservationGCStop()
	sweepNow := time.Now().Unix()
	c.reservationSweepNowHook = func() int64 { return sweepNow }
	past, future := sweepNow-5, sweepNow+60
	c.reservationSweepBeforeReadHook = func(id string) {
		switch id {
		case "sb-moved":
			rawApply(t, c, fenceReserve("sb-moved", c.nodeID, "inc-moved", future))
		case "sb-promoted":
			rawApply(t, c, fencePlace("sb-promoted", c.nodeID, "inc-promoted", true))
		case "sb-at-now":
			// The boundary: an expiry of the sweep's own second. Not
			// expired yet: it expires the second after
			// (reservationExpiredAt).
			rawApply(t, c, fenceReserve("sb-at-now", c.nodeID, "inc-at-now", sweepNow))
		case "sb-second-past":
			// The other side: expired one second ago, so it goes on to
			// the cancel.
			rawApply(t, c, fenceReserve("sb-second-past", c.nodeID, "inc-second-past", sweepNow-1))
		}
	}
	var read []string
	c.reservationSweepReadHook = func(id string) { read = append(read, id) }
	for _, id := range []string{"sb-at-now", "sb-moved", "sb-promoted", "sb-second-past", "sb-still"} {
		rawApply(t, c, fenceReserve(id, c.nodeID, "inc-"+strings.TrimPrefix(id, "sb-"), past))
	}
	c.reconcileReservations(ctx)
	if p, ok := c.fsm.get("sb-moved"); !ok || !p.IsReserved() || p.ExpiresUnix != future {
		t.Fatalf("sb-moved = %+v (%v); want it kept, reserved until %d", p, ok, future)
	}
	if p, ok := c.fsm.get("sb-at-now"); !ok || !p.IsReserved() || p.ExpiresUnix != sweepNow {
		t.Fatalf("sb-at-now = %+v (%v); want it kept, reserved until %d", p, ok, sweepNow)
	}
	if p, ok := c.fsm.get("sb-second-past"); ok {
		t.Fatalf("the sweep left a row that expired a second before its now: %+v", p)
	}
	if p, ok := c.fsm.get("sb-promoted"); !ok || p.IsReserved() || p.OwnerNodeID != c.nodeID {
		t.Fatalf("sb-promoted = %+v (%v); want it kept, placed", p, ok)
	}
	if p, ok := c.fsm.get("sb-still"); ok {
		t.Fatalf("the sweep left a row nothing moved: %+v", p)
	}
	// Only the rows still expired at the sweep's read went on to the cancel.
	if !reflect.DeepEqual(read, []string{"sb-second-past", "sb-still"}) {
		t.Fatalf("the sweep went on past its read for %v; want sb-second-past and sb-still", read)
	}
}

// TestReservationExpiredAt pins the one rule the sweep lists rows by and
// checks them again by, at its boundary: a row expires the second after
// its ExpiresUnix.
func TestReservationExpiredAt(t *testing.T) {
	const now = int64(1_000)
	reserved := func(expires int64) Placement {
		return Placement{SandboxID: "sb", State: PlacementStateReserved, ExpiresUnix: expires}
	}
	cases := []struct {
		name string
		p    Placement
		ok   bool
		want bool
	}{
		{"expired a second ago", reserved(now - 1), true, true},
		{"expires this second", reserved(now), true, false},
		{"expires next second", reserved(now + 1), true, false},
		{"no expiry", reserved(0), true, false},
		{"no row", Placement{}, false, false},
		{"placed, with an old expiry", Placement{SandboxID: "sb", State: PlacementStatePlaced, ExpiresUnix: now - 1}, true, false},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if got := reservationExpiredAt(tc.p, tc.ok, now); got != tc.want {
				t.Fatalf("reservationExpiredAt(%+v, %v, %d) = %v, want %v", tc.p, tc.ok, now, got, tc.want)
			}
		})
	}
	// The list uses the same rule, at the same boundary.
	f := newPlacementFSM()
	applyDenyLogAt(t, f, 1, fenceReserve("sb-at", "node-1", "inc-at", now))
	applyDenyLogAt(t, f, 2, fenceReserve("sb-past", "node-1", "inc-past", now-1))
	if got := f.expiredReservationIDs(now); !reflect.DeepEqual(got, []string{"sb-past"}) {
		t.Fatalf("expiredReservationIDs(%d) = %v, want [sb-past]", now, got)
	}
	if got := f.expiredReservationIDs(now + 1); !reflect.DeepEqual(got, []string{"sb-at", "sb-past"}) {
		t.Fatalf("expiredReservationIDs(%d) = %v, want both", now+1, got)
	}
}

func errString(err error) string {
	if err == nil {
		return ""
	}
	return err.Error()
}

// The proposers set the fields only once every server applies them: a
// server that does not report reservationOwnerFenceFSMOpsVersion would
// apply a renew as a plain reserve and a refused promote as a placement.
func TestReservationOwnerFenceGatesOnServerVersions(t *testing.T) {
	if testing.Short() {
		t.Skip("integration test: requires real raft socket")
	}
	c, cleanup := newDeletedLifecycleTestCluster(t, "fence-owner")
	defer cleanup()
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	if !c.reservationOwnerFenceReplicated() {
		t.Fatal("a single current server must enable the fence")
	}
	future := time.Now().Add(time.Minute).Unix()
	for _, cmd := range []command{
		fenceReserve("sb-other", "other-node", "inc-other", future),
		fenceReserve("sb-own", c.nodeID, "inc-own", future),
	} {
		// Straight into the log: the proposer's alive-target check would
		// refuse a reservation for a node this test does not run.
		rawApply(t, c, cmd)
	}

	if err := c.RecordPlacement(ctx, "sb-other", nil, PlacementSecrets{IncarnationID: "inc-other"}); !errors.Is(err, ErrReservationConflict) {
		t.Fatalf("promote of another node's reservation = %v, want ErrReservationConflict", err)
	}
	// The same promote forwarded by a peer keeps the field while every
	// server applies it.
	peerCtx := ContextWithApplyPeer(ctx, c.nodeID, nil)
	if err := c.ApplyEncoded(peerCtx, mustEncode(t, fencePlace("sb-other", c.nodeID, "inc-other", true))); !errors.Is(err, ErrReservationConflict) {
		t.Fatalf("forwarded promote of another node's reservation = %v, want ErrReservationConflict", err)
	}
	if p, _ := c.fsm.get("sb-other"); !p.IsReserved() || p.OwnerNodeID != "other-node" {
		t.Fatalf("the refused promote moved the row: %+v", p)
	}
	if err := c.RenewReservation(ctx, "sb-own", "inc-own", 2*time.Minute); err != nil {
		t.Fatalf("renew of its own reservation: %v", err)
	}
	if p, _ := c.fsm.get("sb-own"); p.ExpiresUnix <= future {
		t.Fatalf("the renew left the expiry at %d, want past %d", p.ExpiresUnix, future)
	}
	// other-node sends no capacity heartbeat here. A renew must reach the
	// FSM anyway: it asks for no capacity, so the leader's create
	// admission (capacity, pending cap, quotas) never refuses it.
	if err := c.RenewReservation(ctx, "sb-other", "inc-other", 2*time.Minute); !errors.Is(err, ErrReservationConflict) ||
		!strings.Contains(err.Error(), "reserved for node other-node") {
		t.Fatalf("renew of another node's reservation = %v, want the FSM's ErrReservationConflict naming other-node", err)
	}
	for _, tc := range []struct {
		cmd  command
		want bool
	}{
		{fenceReserve("sb", "n", "i", 1), true},
		{command{Op: opReserveBatch}, true},
		{fenceRenew("sb", "n", "i", 1), false},
		{fencePlace("sb", "n", "i", true), false},
	} {
		if got := takesReservationAdmission(tc.cmd); got != tc.want {
			t.Fatalf("takesReservationAdmission(%v renew=%v) = %v", tc.cmd.Op, tc.cmd.RenewOnly, got)
		}
	}
	for _, bad := range []struct {
		id, inc string
		ttl     time.Duration
	}{{"", "inc-own", time.Minute}, {"sb-own", " ", time.Minute}, {"sb-own", "inc-own", 0}} {
		if err := c.RenewReservation(ctx, bad.id, bad.inc, bad.ttl); err == nil || errors.Is(err, ErrReservationRenewUnavailable) {
			t.Fatalf("renew(%q, %q, %v) = %v, want an argument error", bad.id, bad.inc, bad.ttl, err)
		}
	}

	if err := c.raft.raft.AddNonvoter("old-server", "127.0.0.1:1", 0, 2*time.Second).Error(); err != nil {
		t.Fatalf("add old server: %v", err)
	}
	if c.reservationOwnerFenceReplicated() {
		t.Fatal("a server that does not report the fence version must keep it off")
	}
	own, _ := c.fsm.get("sb-own")
	if err := c.RenewReservation(ctx, "sb-own", "inc-own", 5*time.Minute); !errors.Is(err, ErrReservationRenewUnavailable) {
		t.Fatalf("renew with an old server = %v, want ErrReservationRenewUnavailable", err)
	}
	if p, _ := c.fsm.get("sb-own"); p.ExpiresUnix != own.ExpiresUnix {
		t.Fatal("a renew with an old server wrote the row")
	}
	// P3-4: the leader checks the fields against its own Raft
	// configuration, whatever the sender judged. A renew that skipped the
	// proposer's check, or a worker's whose view missed the old server, is
	// refused on a local apply and on a forward, and the refusal survives
	// the forward's status.
	renew, err := reservationRenewCommand("sb-own", "inc-own", c.nodeID, 5*time.Minute)
	if err != nil {
		t.Fatal(err)
	}
	if err := c.applyCommand(ctx, renew); !errors.Is(err, ErrReservationRenewUnavailable) {
		t.Fatalf("renew applied past the proposer's check = %v, want ErrReservationRenewUnavailable", err)
	}
	if err := c.ApplyEncoded(peerCtx, mustEncode(t, renew)); !errors.Is(err, ErrReservationRenewUnavailable) {
		t.Fatalf("forwarded renew with an old server = %v, want ErrReservationRenewUnavailable", err)
	}
	if p, _ := c.fsm.get("sb-own"); p.ExpiresUnix != own.ExpiresUnix {
		t.Fatal("a gated renew wrote the row")
	}
	if got := forwardApplyStatus(ApplyErrorStatus(ErrReservationRenewUnavailable), ErrReservationRenewUnavailable.Error()); !errors.Is(got, ErrReservationRenewUnavailable) ||
		errors.Is(got, ErrReservationConflict) {
		t.Fatalf("the renew refusal after a forward = %v", got)
	}
	// The other fields are dropped, so the entry applies as before the
	// fence on every server: a forwarded promote takes another node's
	// reservation, and the sweep's cancel ends a row whatever expiry it
	// names.
	rawApply(t, c, fenceReserve("sb-fwd", "other-node", "inc-fwd", future))
	if err := c.ApplyEncoded(peerCtx, mustEncode(t, fencePlace("sb-fwd", c.nodeID, "inc-fwd", true))); err != nil {
		t.Fatalf("forwarded promote with an old server = %v, want the old behaviour", err)
	}
	if p, _ := c.fsm.get("sb-fwd"); p.IsReserved() || p.OwnerNodeID != c.nodeID {
		t.Fatalf("row after the forwarded promote = %+v", p)
	}
	rawApply(t, c, fenceReserve("sb-gated", c.nodeID, "inc-gated", future))
	if err := c.applyCommand(ctx, sweepCancel("sb-gated", "inc-gated", future-1)); err != nil {
		t.Fatalf("sweep cancel with an old server = %v", err)
	}
	if p, ok := c.fsm.get("sb-gated"); ok {
		t.Fatalf("the cancel kept the row as a newer server would: %+v", p)
	}
	rawApply(t, c, fenceReserve("sb-gated-fwd", c.nodeID, "inc-gated-fwd", future))
	if err := c.ApplyEncoded(peerCtx, mustEncode(t, sweepCancel("sb-gated-fwd", "inc-gated-fwd", future-1))); err != nil {
		t.Fatalf("forwarded sweep cancel with an old server = %v", err)
	}
	if p, ok := c.fsm.get("sb-gated-fwd"); ok {
		t.Fatalf("the forwarded cancel kept the row as a newer server would: %+v", p)
	}
	gated, changed, err := c.gateFenceFields(command{Op: opPlace, SandboxID: "sb", RefuseDeletedLifecycle: true, RefuseOtherOwnerReservation: true})
	if err != nil || !changed || gated.RefuseDeletedLifecycle || gated.RefuseOtherOwnerReservation {
		t.Fatalf("gated promote = %+v, %v, %v; want both fields dropped", gated, changed, err)
	}
	if gated, changed, err := c.gateFenceFields(command{Op: opPlace, SandboxID: "sb"}); err != nil || changed || gated.SandboxID != "sb" {
		t.Fatalf("a promote with no fence field = %+v, %v, %v; want it unchanged", gated, changed, err)
	}
	// The promote keeps its old behaviour while an old server may apply it.
	if err := c.RecordPlacement(ctx, "sb-other", nil, PlacementSecrets{IncarnationID: "inc-other"}); err != nil {
		t.Fatalf("promote with an old server = %v, want the old behaviour", err)
	}
	if p, _ := c.fsm.get("sb-other"); p.IsReserved() || p.OwnerNodeID != c.nodeID {
		t.Fatalf("row after the old-behaviour promote = %+v", p)
	}

	if (*Cluster)(nil).reservationOwnerFenceReplicated() || (&Cluster{}).reservationOwnerFenceReplicated() {
		t.Fatal("a cluster without raft cannot enable the fence")
	}
	if err := (*Cluster)(nil).RenewReservation(ctx, "sb-own", "inc-own", time.Minute); !errors.Is(err, ErrReservationRenewUnavailable) {
		t.Fatalf("renew on a nil cluster = %v", err)
	}
}

// A worker's side of the gate reads the servers it knows (the control
// plane), and the leader applies what it sends.
func TestAgentReservationOwnerFence(t *testing.T) {
	ctx := context.Background()
	for _, tc := range []struct {
		name string
		v    int
		on   bool
	}{
		{name: "servers at the fence", v: reservationOwnerFenceFSMOpsVersion, on: true},
		{name: "a server below it", v: reservationOwnerFenceFSMOpsVersion - 1},
	} {
		t.Run(tc.name, func(t *testing.T) {
			capture := &agentControlPlaneCapture{}
			agent := newAgentControlPlaneHarness(t, capture.handler(t, nil))
			server, ok := agent.gossip.lookupMember("server-1")
			if !ok {
				t.Fatal("setup: no server-1")
			}
			server.FSMOpsVersion = tc.v
			index := newGossipMemberIndex()
			index.upsert(server)
			agent.gossip.setMemberIndex(index)

			if err := agent.RecordPlacement(ctx, "sb-a", nil, PlacementSecrets{IncarnationID: "inc-a"}); err != nil {
				t.Fatalf("RecordPlacement: %v", err)
			}
			err := agent.RenewReservation(ctx, "sb-a", "inc-a", time.Minute)
			cmds := capture.commandsSnapshot()
			if len(cmds) == 0 || cmds[0].Op != opPlace || cmds[0].RefuseOtherOwnerReservation != tc.on {
				t.Fatalf("promote sent %+v, want opPlace with RefuseOtherOwnerReservation=%v", cmds, tc.on)
			}
			if !tc.on {
				if !errors.Is(err, ErrReservationRenewUnavailable) || len(cmds) != 1 {
					t.Fatalf("renew below the fence = %v with %d commands sent, want ErrReservationRenewUnavailable and nothing sent", err, len(cmds))
				}
				return
			}
			if err != nil || len(cmds) != 2 {
				t.Fatalf("renew = %v with %d commands, want it sent", err, len(cmds))
			}
			if err := agent.RenewReservation(ctx, "sb-a", " ", time.Minute); err == nil || len(capture.commandsSnapshot()) != 2 {
				t.Fatalf("renew with no incarnation = %v; want an argument error and nothing sent", err)
			}
			r := cmds[1]
			// The hold, not an expiry: the leader's entry time sets that.
			if r.Op != opReserve || !r.RenewOnly || r.SandboxID != "sb-a" || r.OwnerNodeID != "worker-self" || r.IncarnationID != "inc-a" ||
				r.Spec != nil || r.RenewTTLSeconds != 60 || r.ExpiresUnix != 0 {
				t.Fatalf("renew sent %+v, want a RenewOnly opReserve of sb-a for worker-self, inc-a, holding 60 s", r)
			}
			// A hold that is not whole seconds rounds up.
			if cmd, err := reservationRenewCommand("sb-a", "inc-a", "worker-self", 1500*time.Millisecond); err != nil || cmd.RenewTTLSeconds != 2 {
				t.Fatalf("renew of 1.5 s = %+v, %v; want a 2 s hold", cmd, err)
			}
		})
	}
	if (*Agent)(nil).reservationOwnerFenceReplicated() {
		t.Fatal("a nil agent cannot enable the fence")
	}
}

// The renew passes the leader's rule for a worker's proposals when it is
// the node the reservation names (reserveRetryBound); a node that is
// neither its target nor its edge cannot renew it for the target.
func TestPeerMayProposeReservationRenew(t *testing.T) {
	st := fakeProposalState{placements: map[string]Placement{
		"sb-r": {SandboxID: "sb-r", OwnerNodeID: "w-1", ReservedBy: "gw-1", State: PlacementStateReserved,
			IncarnationID: "inc-r", ExpiresUnix: time.Now().Add(time.Minute).Unix()},
	}}
	if !peerMayPropose(JoinRoleWorker, "w-1", fenceRenew("sb-r", "w-1", "inc-r", 0), st) {
		t.Fatal("the reservation's target may not renew it")
	}
	if peerMayPropose(JoinRoleWorker, "w-2", fenceRenew("sb-r", "w-1", "inc-r", 0), st) {
		t.Fatal("another worker renewed a reservation for its target")
	}
	// A renew naming the sender, of a row another node holds, goes to the
	// FSM, which refuses it.
	if !peerMayPropose(JoinRoleWorker, "w-2", fenceRenew("sb-r", "w-2", "inc-r", 0), st) {
		t.Fatal("a renew the FSM refuses was stopped before it")
	}
}

// With cluster mode off nothing expires, so there is nothing to renew.
func TestNoopRenewReservation(t *testing.T) {
	if err := NewNoop("n", "http://n", "").RenewReservation(context.Background(), "sb", "inc", time.Minute); err != nil {
		t.Fatalf("Noop renew = %v", err)
	}
}
