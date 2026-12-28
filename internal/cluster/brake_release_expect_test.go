package cluster

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"strings"
	"testing"
	"time"
)

// TestBrakeReleaseExpect is the regression test for #2012 item 1: a
// release that names the held nodes its caller saw frees them only while
// the brake holds exactly those. A cut that grew while the call was on its
// way is refused whole, nothing is released, and the error names the nodes
// held now. The order of the names does not matter, nor a name twice, nor
// space around one.
func TestBrakeReleaseExpect(t *testing.T) {
	b := newBrakeCell(t, 0, true, nil)
	ctx := context.Background()
	b.place("sb-1", "w-1")
	b.ticks()
	if got := b.c.brake.heldNodeIDs(); !slices.Equal(got, []string{"w-1"}) {
		t.Fatalf("held = %v, want w-1", got)
	}
	saw := b.c.BrakeStatus().HeldNodes
	expect := []string{saw[0].NodeID}

	// The cut grows: w-2 is held too before the release lands.
	b.place("sb-2", "w-2")
	b.ticks()
	releasesBefore := brakeReleases.Value()
	_, err := b.c.ReleaseBrake(ctx, brakeAdmin("alice"), "site 1 is gone", expect)
	if !errors.Is(err, ErrBrakeHoldChanged) || !strings.Contains(err.Error(), "held now: w-1, w-2") {
		t.Fatalf("release of w-1 while w-1 and w-2 are held = %v", err)
	}
	if b.c.fsm.brakeRecord().Release != nil || len(brakeReleaseEvents(b.c.fsm)) != 0 || brakeReleases.Value() != releasesBefore {
		t.Fatal("a refused release wrote a release")
	}
	b.c.reconcileDeadOwners(ctx)
	b.wantOwner("sb-1", "w-1")
	b.wantOwner("sb-2", "w-2")
	// An empty list says the caller saw nothing held.
	if _, err := b.c.ReleaseBrake(ctx, brakeAdmin("alice"), "site 1 is gone", []string{}); !errors.Is(err, ErrBrakeHoldChanged) {
		t.Fatalf("release that saw nothing held = %v", err)
	}

	st, err := b.c.ReleaseBrake(ctx, brakeAdmin("alice"), "sites 1 and 2 are gone", []string{"w-2", " w-1", "w-2"})
	if err != nil {
		t.Fatal(err)
	}
	if st.LastRelease == nil || !slices.Equal(st.LastRelease.Nodes, []string{"w-1", "w-2"}) {
		t.Fatalf("release = %+v, want w-1 and w-2", st.LastRelease)
	}
	b.c.reconcileDeadOwners(ctx)
	b.wantMoved("sb-1")
	b.wantMoved("sb-2")
}

// TestBrakeExpectOverTheCap: a cut wider than one release's cap is still
// checked whole, and the release frees the first nodes of it, as one with
// no expect does.
func TestBrakeExpectOverTheCap(t *testing.T) {
	b := &massDeathBrake{holding: map[string]brakeHold{}}
	var all []string
	for i := range maxBrakeReleaseNodes + 2 {
		id := fmt.Sprintf("w-%05d", i)
		b.holding[id] = brakeHold{}
		all = append(all, id)
	}
	ids, ok := b.heldNodesIf(all)
	if !ok || len(ids) != maxBrakeReleaseNodes || ids[0] != all[0] {
		t.Fatalf("whole cut named: %d nodes, %v", len(ids), ok)
	}
	if ids, ok := b.heldNodesIf(all[:maxBrakeReleaseNodes]); ok || len(ids) != len(all) {
		t.Fatalf("the cut less its last two: %d nodes, %v", len(ids), ok)
	}
	// The 409 names a long hold's first ten nodes and a count.
	if got, want := brakeNodeList(all[:12]), strings.Join(all[:10], ", ")+" and 2 more"; got != want {
		t.Fatalf("a long hold's list: %q, want %q", got, want)
	}
	var none *massDeathBrake
	if ids, ok := none.heldNodesIf(nil); ids != nil || !ok {
		t.Fatal("no brake")
	}
	if _, ok := none.heldNodesIf([]string{"w-1"}); ok {
		t.Fatal("no brake, a node expected")
	}
}

// TestBrakeReleaseKeepsViaAndTeam is #2012 item 4: the release's audit
// event carries where the call came through and the caller's team, and the
// same actor reaches a create-control or cutoff-keep record the same way
// (clipped).
func TestBrakeReleaseKeepsViaAndTeam(t *testing.T) {
	b := newBrakeCell(t, 0, true, nil)
	b.place("sb-1", "w-1")
	b.ticks()
	by := BrakeActor{Kind: "token", ID: " tok_1 ", Name: "Ana", Via: " gw-1 ", Team: strings.Repeat("t", maxBrakeByLen+5)}
	if _, err := b.c.ReleaseBrake(context.Background(), by, "site 1 is gone", nil); err != nil {
		t.Fatal(err)
	}
	b.rec.mu.Lock()
	defer b.rec.mu.Unlock()
	var got *BrakeActor
	for i := range b.rec.events {
		if b.rec.events[i].Kind == "released" {
			got = &b.rec.events[i].Actor
		}
	}
	if got == nil || got.ID != "tok_1" || got.Via != "gw-1" || len(got.Team) != maxBrakeByLen {
		t.Fatalf("released by %+v", got)
	}
}

// TestBrakeStatusShowsEachHeldNodesGrace is #2012 item 6: the status's
// grace is the cell's, the least a node waits; a held node that told the
// cell a long ownership lease (an old one, so it does not raise the
// cell's) shows its own, twice that lease.
func TestBrakeStatusShowsEachHeldNodesGrace(t *testing.T) {
	b := newBrakeCell(t, 0, true, nil)
	b.place("sb-1", "w-1")
	b.place("sb-2", "w-2")
	b.c.capacityLeases.setReportedUnmarked("w-1", leaseSnapshot(10*time.Minute), time.Now().Add(-2*time.Hour))
	ageZoneFact(b.c, "w-1", 2*time.Hour) // told long ago: not the cell's grace
	b.ticks()
	st := b.c.BrakeStatus()
	if len(st.HeldNodes) != 2 {
		t.Fatalf("status %+v, want w-1 and w-2 held", st)
	}
	// The test cell's grace is brakeTestGrace, 50 ms, so the cell's and
	// w-2's show as 0 s: only w-1's long lease shows a grace of its own.
	byID := map[string]int{}
	for _, n := range st.HeldNodes {
		byID[n.NodeID] = n.GraceSeconds
	}
	if byID["w-1"] != int((20*time.Minute)/time.Second) || byID["w-2"] != st.GraceSeconds || st.GraceSeconds >= byID["w-1"] {
		t.Fatalf("held graces %v, cell %d s: want w-1 at twice its lease and w-2 at the cell's", byID, st.GraceSeconds)
	}
}
