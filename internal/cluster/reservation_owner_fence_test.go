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

func fenceRenew(id, owner, incarnation string, expires int64) command {
	cmd := fenceReserve(id, owner, incarnation, expires)
	cmd.RenewOnly = true
	return cmd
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
			cmd: fenceRenew(id, "node-a", inc, fenceT0+160), wantExpires: fenceT0 + 160, wantOwner: "node-a"},
		{name: "an older renew behind a newer one: the expiry stays", at: fenceT0 + 40,
			cmd: fenceRenew(id, "node-a", inc, fenceT0+100), wantExpires: expires, wantOwner: "node-a"},
		{name: "at the expiry second: still live", at: expires,
			cmd: fenceRenew(id, "node-a", inc, expires+120), wantExpires: expires + 120, wantOwner: "node-a"},
		{name: "past its expiry: refused", at: expires + 1,
			cmd: fenceRenew(id, "node-a", inc, expires+121), wantErr: ErrReservationConflict, wantText: "expired before its renew"},
		{name: "another node: refused", at: fenceT0 + 40,
			cmd: fenceRenew(id, "node-b", inc, fenceT0+160), wantErr: ErrReservationConflict, wantText: "reserved for node node-a"},
		{name: "another lifetime: refused", at: fenceT0 + 40,
			cmd: fenceRenew(id, "node-a", "inc-other", fenceT0+160), wantErr: ErrIncarnationConflict},
		{name: "promoted: refused as placed", at: fenceT0 + 40,
			before: []command{fencePlace(id, "node-a", inc, true)},
			// "is already placed": the sentinel's own words say "already
			// placed or reserved", so the bare phrase matched every refusal.
			cmd: fenceRenew(id, "node-a", inc, fenceT0+160), wantErr: ErrReservationConflict, wantText: id + " is already placed"},
		{name: "cancelled by the sweep: refused, not made again", at: expires + 6,
			before: []command{{Op: opCancelReserve, SandboxID: id, ExpectedIncarnationID: inc}},
			cmd:    fenceRenew(id, "node-a", inc, expires+126), wantErr: ErrReservationConflict, wantText: "has no reservation to renew"},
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

	t.Run("a renew that names no sandbox or owner is refused", func(t *testing.T) {
		l := newFenceLog(t)
		l.must(fenceT0, fenceReserve(id, "node-a", inc, expires))
		before, _ := l.fsm.get(id)
		for _, cmd := range []command{fenceRenew(" ", "node-a", inc, expires+60), fenceRenew(id, " ", inc, expires+60)} {
			if err := l.apply(fenceT0+1, cmd); err == nil || !strings.Contains(err.Error(), "requires sandbox_id and owner_node_id") {
				t.Fatalf("renew %+v = %v", cmd, err)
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
		{fenceT0 + 40, fenceRenew("sb-1", "node-a", "inc-1", fenceT0+160)},
		{fenceT0 + 41, command{Op: opReassign, SandboxID: "sb-2", OwnerNodeID: "node-b", ExpectedIncarnationID: "inc-2"}},
		// split here
		{fenceT0 + 42, fencePlace("sb-2", "node-a", "inc-2", true)},
		{fenceT0 + 100, fenceRenew("sb-2", "node-b", "inc-2", fenceT0+240)},
		{fenceT0 + 150, fenceRenew("sb-1", "node-a", "inc-1", fenceT0+270)},
		{fenceT0 + 151, fencePlace("sb-1", "node-a", "inc-1", true)},
		{fenceT0 + 152, fencePlace("sb-2", "node-a", "inc-2", false)},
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
	for _, id := range []string{"sb-1", "sb-2"} {
		want, _ := live.fsm.get(id)
		for name, l := range map[string]*fenceLog{"replay": replay, "restored": restored} {
			if got, _ := l.fsm.get(id); !reflect.DeepEqual(got, want) {
				t.Fatalf("%s %s = %+v, live %+v", name, id, got, want)
			}
		}
	}
	// The fence did its work in this log: the late promote of sb-2 was
	// refused, its renew by node-b landed, and only the entry from before
	// the fence took it back.
	if !strings.Contains(first[4], "reserved for node node-b") || first[5] != "" || first[8] != "" {
		t.Fatalf("answers %q", first)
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
		payload, err := encodeCommand(cmd)
		if err != nil {
			t.Fatal(err)
		}
		if err := c.raft.raft.Apply(payload, 2*time.Second).Error(); err != nil {
			t.Fatalf("reserve %s: %v", cmd.SandboxID, err)
		}
	}

	if err := c.RecordPlacement(ctx, "sb-other", nil, PlacementSecrets{IncarnationID: "inc-other"}); !errors.Is(err, ErrReservationConflict) {
		t.Fatalf("promote of another node's reservation = %v, want ErrReservationConflict", err)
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
			start := time.Now()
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
			if r.Op != opReserve || !r.RenewOnly || r.SandboxID != "sb-a" || r.OwnerNodeID != "worker-self" || r.IncarnationID != "inc-a" ||
				r.Spec != nil || r.ExpiresUnix < start.Add(time.Minute).Unix() || r.ExpiresUnix > time.Now().Add(time.Minute).Unix() {
				t.Fatalf("renew sent %+v, want a RenewOnly opReserve of sb-a for worker-self, inc-a, a minute out", r)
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
