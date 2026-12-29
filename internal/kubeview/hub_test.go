package kubeview

import (
	"context"
	"errors"
	"fmt"
	"testing"
	"time"

	"github.com/aerol-ai/microvm/internal/cluster"
)

func row(id, owner string, version uint64) cluster.Placement {
	return cluster.Placement{SandboxID: id, OwnerRef: owner, OwnerNodeID: "w1", Version: version}
}

func upsert(p cluster.Placement, index uint64) cluster.PlacementChange {
	return cluster.PlacementChange{SandboxID: p.SandboxID, Index: index, Placement: &p}
}

func del(p cluster.Placement, index uint64) cluster.PlacementChange {
	return cluster.PlacementChange{SandboxID: p.SandboxID, Index: index, Deleted: true, Placement: &p}
}

func readyHub(t *testing.T, opts Options, rows ...cluster.Placement) *Hub {
	t.Helper()
	h := New(opts)
	h.Apply(cluster.PlacementFeedEvent{View: true, Full: rows, Next: 10})
	return h
}

// next reads one event, or fails after a second.
func next(t *testing.T, ch <-chan Event) Event {
	t.Helper()
	select {
	case ev, ok := <-ch:
		if !ok {
			t.Fatal("the watch ended")
		}
		return ev
	case <-time.After(time.Second):
		t.Fatal("no event")
	}
	return Event{}
}

func TestHubNotReadyUntilAView(t *testing.T) {
	h := New(Options{})
	if _, err := h.Position(); !errors.Is(err, ErrNotReady) {
		t.Fatalf("Position = %v", err)
	}
	if _, _, _, err := h.List("team:a", "", 0); !errors.Is(err, ErrNotReady) {
		t.Fatalf("List = %v", err)
	}
	if _, _, err := h.Get("team:a", "sb1"); !errors.Is(err, ErrNotReady) {
		t.Fatalf("Get = %v", err)
	}
	if _, err := h.Watch(context.Background(), "team:a", RV{Index: 0}); !errors.Is(err, ErrNotReady) {
		t.Fatalf("Watch = %v", err)
	}
	if _, err := h.Owners(); !errors.Is(err, ErrNotReady) {
		t.Fatalf("Owners = %v", err)
	}
	// Deltas before the first view are not a view.
	h.Apply(cluster.PlacementFeedEvent{Changes: []cluster.PlacementChange{upsert(row("sb1", "team:a", 5), 5)}, Next: 5})
	if _, err := h.Position(); !errors.Is(err, ErrNotReady) {
		t.Fatal("ready from deltas alone")
	}
}

func TestHubListGetAndOwners(t *testing.T) {
	reserved := row("sb-r", "team:a", 3)
	reserved.State = cluster.PlacementStateReserved
	h := readyHub(t, Options{}, row("sb2", "team:a", 4), row("sb1", "team:a", 3), row("sb3", "team:b", 5), reserved, row("sb-op", "", 6))
	items, rv, more, err := h.List("team:a", "", 0)
	if err != nil || rv != (RV{Index: 10}) || more || len(items) != 2 || items[0].Placement.SandboxID != "sb1" || items[1].Placement.SandboxID != "sb2" {
		t.Fatalf("List = %+v %v %v %v", items, rv, more, err)
	}
	page, _, more, _ := h.List("team:a", "", 1)
	if len(page) != 1 || !more {
		t.Fatalf("first page = %+v more=%v", page, more)
	}
	page, _, more, _ = h.List("team:a", page[0].Placement.SandboxID, 1)
	if len(page) != 1 || page[0].Placement.SandboxID != "sb2" || more {
		t.Fatalf("second page = %+v more=%v", page, more)
	}
	if it, ok, err := h.Get("team:a", "sb2"); err != nil || !ok || it.RV != (RV{Index: 4}) {
		t.Fatalf("Get = %+v %v %v", it, ok, err)
	}
	if _, ok, _ := h.Get("team:b", "sb2"); ok {
		t.Fatal("another owner's sandbox")
	}
	if _, ok, _ := h.Get("team:a", "sb-r"); ok {
		t.Fatal("a reservation is shown")
	}
	owners, err := h.Owners()
	if err != nil || fmt.Sprint(owners) != "[team:a team:b]" {
		t.Fatalf("Owners = %v %v", owners, err)
	}
}

// A row's resourceVersion is the later of its Version and its run state.
func TestItemRV(t *testing.T) {
	if got := ItemRV(cluster.Placement{Version: 5, RunStateIndex: 9}); got != 9 {
		t.Fatalf("ItemRV = %d", got)
	}
	if got := ItemRV(cluster.Placement{Version: 12, RunStateIndex: 9}); got != 12 {
		t.Fatalf("ItemRV = %d", got)
	}
}

func TestHubLiveEvents(t *testing.T) {
	h := readyHub(t, Options{}, row("sb1", "team:a", 3))
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	ch, err := h.Watch(ctx, "team:a", RV{Index: 10})
	if err != nil {
		t.Fatal(err)
	}
	stopped := row("sb1", "team:a", 3)
	stopped.RunState, stopped.RunStateIndex = cluster.RunStateSuspended, 12
	h.Apply(cluster.PlacementFeedEvent{Changes: []cluster.PlacementChange{
		upsert(row("sb2", "team:a", 11), 11),
		upsert(row("sb9", "team:b", 11), 11), // another owner's
		upsert(stopped, 12),
	}, Next: 12})
	if ev := next(t, ch); ev.Type != Added || ev.Item.Placement.SandboxID != "sb2" || ev.Item.RV != (RV{Index: 11}) {
		t.Fatalf("event = %+v", ev)
	}
	if ev := next(t, ch); ev.Type != Modified || ev.Item.Placement.RunState != cluster.RunStateSuspended || ev.Item.RV != (RV{Index: 12}) {
		t.Fatalf("event = %+v", ev)
	}
	// Moving to another owner leaves this namespace.
	moved := row("sb2", "team:b", 13)
	h.Apply(cluster.PlacementFeedEvent{Changes: []cluster.PlacementChange{upsert(moved, 13)}, Next: 13})
	if ev := next(t, ch); ev.Type != Deleted || ev.Item.Placement.SandboxID != "sb2" {
		t.Fatalf("event = %+v", ev)
	}
	h.Apply(cluster.PlacementFeedEvent{Changes: []cluster.PlacementChange{del(row("sb1", "team:a", 3), 14)}, Next: 14})
	if ev := next(t, ch); ev.Type != Deleted || ev.Item.Placement.SandboxID != "sb1" || ev.Item.RV != (RV{Index: 14}) {
		t.Fatalf("event = %+v", ev)
	}
	// A delete of an unknown row, or one turning into a reservation, is ignored or a delete.
	h.Apply(cluster.PlacementFeedEvent{Changes: []cluster.PlacementChange{del(row("sb-x", "team:a", 1), 15)}, Next: 15})
	cancel()
	for range ch {
	}
}

// A watch from an older position gets each sandbox the owner changed since,
// at its current state, before live events.
func TestHubResume(t *testing.T) {
	h := readyHub(t, Options{}, row("sb1", "team:a", 3), row("sb2", "team:a", 4))
	h.Apply(cluster.PlacementFeedEvent{Changes: []cluster.PlacementChange{upsert(row("sb1", "team:a", 11), 11)}, Next: 11})
	h.Apply(cluster.PlacementFeedEvent{Changes: []cluster.PlacementChange{upsert(row("sb3", "team:a", 12), 12)}, Next: 12})
	h.Apply(cluster.PlacementFeedEvent{Changes: []cluster.PlacementChange{del(row("sb2", "team:a", 4), 13)}, Next: 13})
	h.Apply(cluster.PlacementFeedEvent{Changes: []cluster.PlacementChange{upsert(row("sb4", "team:a", 14), 14)}, Next: 14})
	h.Apply(cluster.PlacementFeedEvent{Changes: []cluster.PlacementChange{del(row("sb4", "team:a", 14), 15)}, Next: 15})
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	ch, err := h.Watch(ctx, "team:a", RV{Index: 10})
	if err != nil {
		t.Fatal(err)
	}
	want := []string{"MODIFIED sb1 11", "ADDED sb3 12", "DELETED sb2 13"} // sb4 came and went: nothing
	for _, w := range want {
		ev := next(t, ch)
		if got := fmt.Sprintf("%s %s %d", ev.Type, ev.Item.Placement.SandboxID, ev.Item.RV.Index); got != w {
			t.Fatalf("event = %s, want %s", got, w)
		}
	}
	h.Apply(cluster.PlacementFeedEvent{Changes: []cluster.PlacementChange{upsert(row("sb5", "team:a", 16), 16)}, Next: 16})
	if ev := next(t, ch); ev.Item.Placement.SandboxID != "sb5" {
		t.Fatalf("live after the backlog = %+v", ev)
	}

	// From 0: every current sandbox as Added.
	all, err := h.Watch(ctx, "team:a", RV{Index: 0})
	if err != nil {
		t.Fatal(err)
	}
	for _, id := range []string{"sb1", "sb3", "sb5"} {
		if ev := next(t, all); ev.Type != Added || ev.Item.Placement.SandboxID != id {
			t.Fatalf("from 0 = %+v, want %s", ev, id)
		}
	}
	// Then the end of the initial list, at the position it was read at.
	if ev, pos := next(t, all), h.position; ev.Type != Bookmark || ev.RV != (RV{Index: pos}) {
		t.Fatalf("after the replay = %+v, want a Bookmark at %d", ev, pos)
	}
	// A watch from a version replays changes only: no such marker.
	h.Apply(cluster.PlacementFeedEvent{Changes: []cluster.PlacementChange{upsert(row("sb5", "team:a", 17), 17)}, Next: 17})
	if ev := next(t, ch); ev.Type != Modified {
		t.Fatalf("a watch from a version = %+v", ev)
	}
}

// Sandboxes changed by one log entry share its index. The backlog sends
// them in ID order, so a resume reads the same on every hub and on every
// try, whatever order the hub's map gives.
func TestHubResumeOrdersOneIndexByID(t *testing.T) {
	h := readyHub(t, Options{})
	ids := []string{"sb5", "sb3", "sb1", "sb4", "sb2"}
	var changes []cluster.PlacementChange
	for _, id := range ids {
		changes = append(changes, upsert(row(id, "team:a", 11), 11))
	}
	h.Apply(cluster.PlacementFeedEvent{Changes: changes, Next: 11})
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	ch, err := h.Watch(ctx, "team:a", RV{Index: 10})
	if err != nil {
		t.Fatal(err)
	}
	for _, id := range []string{"sb1", "sb2", "sb3", "sb4", "sb5"} {
		if ev := next(t, ch); ev.Type != Added || ev.Item.Placement.SandboxID != id || ev.Item.RV.Index != 11 {
			t.Fatalf("event = %s %s %d, want ADDED %s 11", ev.Type, ev.Item.Placement.SandboxID, ev.Item.RV.Index, id)
		}
	}
}

func TestHubExpiredAndTooNew(t *testing.T) {
	h := readyHub(t, Options{RingSize: 2, TooNewWait: 50 * time.Millisecond}, row("sb1", "team:a", 3))
	ctx := context.Background()
	if _, err := h.Watch(ctx, "team:a", RV{Index: 9}); !errors.Is(err, ErrExpired) {
		t.Fatalf("before the ring's start: %v", err)
	}
	for i := uint64(11); i <= 13; i++ {
		h.Apply(cluster.PlacementFeedEvent{Changes: []cluster.PlacementChange{upsert(row("sb1", "team:a", i), i)}, Next: i})
	}
	// The ring holds 12 and 13 now: 10 is no longer covered.
	if _, err := h.Watch(ctx, "team:a", RV{Index: 10}); !errors.Is(err, ErrExpired) {
		t.Fatalf("past the ring: %v", err)
	}
	if _, err := h.Watch(ctx, "team:a", RV{Index: 99}); !errors.Is(err, ErrTooNew) {
		t.Fatalf("ahead of the view: %v", err)
	}
	// Ahead, then the view catches up within the wait.
	h2 := readyHub(t, Options{TooNewWait: 2 * time.Second})
	go func() {
		time.Sleep(20 * time.Millisecond)
		h2.Apply(cluster.PlacementFeedEvent{Next: 12})
	}()
	if _, err := h2.Watch(ctx, "team:a", RV{Index: 12}); err != nil {
		t.Fatalf("a view that caught up: %v", err)
	}
	cctx, cancel := context.WithCancel(ctx)
	cancel()
	if _, err := h2.Watch(cctx, "team:a", RV{Index: 99}); !errors.Is(err, context.Canceled) {
		t.Fatalf("a cancelled wait: %v", err)
	}
}

// A resync, or the real view back after the in-flux one, ends every watch:
// what changed in between is unknown.
func TestHubResyncAndInFlux(t *testing.T) {
	h := readyHub(t, Options{}, row("sb1", "team:a", 3))
	ctx := context.Background()
	ch, err := h.Watch(ctx, "team:a", RV{Index: 10})
	if err != nil {
		t.Fatal(err)
	}
	h.Apply(cluster.PlacementFeedEvent{View: true, Full: []cluster.Placement{row("sb1", "team:a", 3)}, Next: 20, InFlux: true})
	if _, err := h.Position(); !errors.Is(err, ErrNotReady) {
		t.Fatalf("in flux: %v", err)
	}
	h.Apply(cluster.PlacementFeedEvent{View: true, Full: []cluster.Placement{row("sb2", "team:a", 21)}, Next: 21})
	if ev := next(t, ch); ev.Type != Closed || !errors.Is(ev.Err, ErrExpired) {
		t.Fatalf("after a resync = %+v", ev)
	}
	if _, ok := <-ch; ok {
		t.Fatal("the watch did not end")
	}
	if _, err := h.Watch(ctx, "team:a", RV{Index: 20}); !errors.Is(err, ErrExpired) {
		t.Fatalf("a position before the resync: %v", err)
	}
	items, rv, _, err := h.List("team:a", "", 0)
	if err != nil || rv != (RV{Index: 21}) || len(items) != 1 || items[0].Placement.SandboxID != "sb2" {
		t.Fatalf("after the resync = %+v %v %v", items, rv, err)
	}
}

// A restore's first view (Reset) moves the position and the floor down to
// the restored history's, ends every watch, and a list and a watch then
// work from the new position. Without it the hub kept the old high: a
// list handed out an RV of the history the restore dropped, and a watch
// from it never saw a change of the new history at or below it. A view
// without Reset, and the in-flux view of a reset, never move it down.
func TestHubRestoreMovesThePositionBack(t *testing.T) {
	h := readyHub(t, Options{TooNewWait: 20 * time.Millisecond}, row("sb1", "team:a", 3))
	ctx := context.Background()
	for i := uint64(11); i <= 50; i++ {
		h.Apply(cluster.PlacementFeedEvent{Changes: []cluster.PlacementChange{upsert(row("sb1", "team:a", i), i)}, Next: i})
	}
	ch, err := h.Watch(ctx, "team:a", RV{Index: 50})
	if err != nil {
		t.Fatal(err)
	}
	// Neither a lower plain view nor the in-flux view moves it down.
	h.Apply(cluster.PlacementFeedEvent{View: true, Full: []cluster.Placement{row("sb1", "team:a", 50)}, Next: 40})
	if rv, _ := h.Position(); rv != (RV{Index: 50}) {
		t.Fatalf("a plain view moved the position to %v", rv)
	}
	if ev := next(t, ch); ev.Type != Closed || !errors.Is(ev.Err, ErrExpired) {
		t.Fatalf("after the plain view = %+v", ev)
	}
	ch, err = h.Watch(ctx, "team:a", RV{Index: 50})
	if err != nil {
		t.Fatal(err)
	}
	h.Apply(cluster.PlacementFeedEvent{View: true, Full: []cluster.Placement{row("sb1", "team:a", 50)}, Next: 50, InFlux: true, Reset: true})
	if _, err := h.Position(); !errors.Is(err, ErrNotReady) {
		t.Fatalf("a reset's in-flux view: %v", err)
	}
	// The restored cell's history is at 30.
	h.Apply(cluster.PlacementFeedEvent{View: true, Full: []cluster.Placement{row("sb1", "team:a", 25), row("sb9", "team:a", 30)}, Next: 30, Reset: true})
	if ev := next(t, ch); ev.Type != Closed || !errors.Is(ev.Err, ErrExpired) {
		t.Fatalf("after the restore = %+v", ev)
	}
	items, rv, _, err := h.List("team:a", "", 0)
	if err != nil || rv != (RV{Index: 30}) || len(items) != 2 {
		t.Fatalf("list after the restore = %+v %v %v", items, rv, err)
	}
	if _, err := h.Watch(ctx, "team:a", RV{Index: 29}); !errors.Is(err, ErrExpired) {
		t.Fatalf("below the new floor: %v", err)
	}
	ch, err = h.Watch(ctx, "team:a", rv)
	if err != nil {
		t.Fatal(err)
	}
	// The new history's next change, at 31, reaches the watch: with the
	// old position (50) kept, the watch from 50 would never see it.
	h.Apply(cluster.PlacementFeedEvent{Changes: []cluster.PlacementChange{upsert(row("sb9", "team:a", 31), 31)}, Next: 31})
	if ev := next(t, ch); ev.Item.RV != (RV{Index: 31}) || ev.Item.Placement.SandboxID != "sb9" {
		t.Fatalf("the new history's change = %+v", ev)
	}
}

// A watcher too slow to take its events is ended, not silently skipped.
func TestHubSlowWatcherIsEnded(t *testing.T) {
	h := readyHub(t, Options{WatchBuffer: 1})
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	ch, err := h.Watch(ctx, "team:a", RV{Index: 10})
	if err != nil {
		t.Fatal(err)
	}
	// The stream goroutine may take one event into its hands; flood past it.
	for i := uint64(11); i < 20; i++ {
		h.Apply(cluster.PlacementFeedEvent{Changes: []cluster.PlacementChange{upsert(row(fmt.Sprintf("sb%d", i), "team:a", i), i)}, Next: i})
	}
	deadline := time.After(2 * time.Second)
	for {
		select {
		case _, ok := <-ch:
			if !ok {
				h.mu.Lock()
				n := len(h.watchers)
				h.mu.Unlock()
				if n != 0 {
					t.Fatalf("%d watchers left", n)
				}
				return
			}
		case <-deadline:
			t.Fatal("a slow watcher was never ended")
		}
	}
}

// Cancelling a watch removes it.
func TestHubWatchCancel(t *testing.T) {
	h := readyHub(t, Options{})
	ctx, cancel := context.WithCancel(context.Background())
	ch, err := h.Watch(ctx, "team:a", RV{Index: 10})
	if err != nil {
		t.Fatal(err)
	}
	cancel()
	for range ch {
	}
	h.mu.Lock()
	defer h.mu.Unlock()
	if len(h.watchers) != 0 {
		t.Fatalf("%d watchers left", len(h.watchers))
	}
}

type fakeFeed struct{ events []cluster.PlacementFeedEvent }

func (f *fakeFeed) WatchPlacementFeed(_ context.Context, fn cluster.PlacementFeedHandler) bool {
	for _, ev := range f.events {
		fn(ev)
	}
	return true
}

func TestHubFollow(t *testing.T) {
	h := New(Options{})
	if !h.Follow(context.Background(), &fakeFeed{events: []cluster.PlacementFeedEvent{{View: true, Full: []cluster.Placement{row("sb1", "team:a", 3)}, Next: 7}}}) {
		t.Fatal("Follow refused")
	}
	if rv, err := h.Position(); err != nil || rv != (RV{Index: 7}) {
		t.Fatalf("Position = %v %v", rv, err)
	}
}

// An empty cluster's view (no rows at all) still makes the hub ready.
func TestHubReadyOnAnEmptyView(t *testing.T) {
	h := New(Options{})
	h.Apply(cluster.PlacementFeedEvent{View: true, Next: 4})
	if rv, err := h.Position(); err != nil || rv != (RV{Index: 4}) {
		t.Fatalf("Position = %v %v", rv, err)
	}
}

// AllOwners watches every owner at once: the backlog and live events of
// each.
func TestHubWatchAllOwners(t *testing.T) {
	h := readyHub(t, Options{}, row("sb1", "team:a", 3), row("sb2", "team:b", 4))
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	all, err := h.Watch(ctx, AllOwners, RV{Index: 0})
	if err != nil {
		t.Fatal(err)
	}
	got := map[string]bool{}
	got[next(t, all).Item.Placement.SandboxID] = true
	got[next(t, all).Item.Placement.SandboxID] = true
	if !got["sb1"] || !got["sb2"] {
		t.Fatalf("backlog = %v", got)
	}
	if ev := next(t, all); ev.Type != Bookmark {
		t.Fatalf("after the backlog = %+v, want its end", ev)
	}
	h.Apply(cluster.PlacementFeedEvent{Changes: []cluster.PlacementChange{upsert(row("sb3", "team:c", 11), 11)}, Next: 11})
	if ev := next(t, all); ev.Item.Placement.SandboxID != "sb3" {
		t.Fatalf("live = %+v", ev)
	}
	resumed, err := h.Watch(ctx, AllOwners, RV{Index: 10})
	if err != nil {
		t.Fatal(err)
	}
	if ev := next(t, resumed); ev.Type != Added || ev.Item.Placement.SandboxID != "sb3" {
		t.Fatalf("resumed = %+v", ev)
	}
}

// The cell generation ids of the tests: an id is 32 hex characters.
const (
	genA = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
	genB = "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"
)

// genHub is a hub whose first view is generation gen at index 10, with
// one change of sb1 at each index 11..top.
func genHub(t *testing.T, gen string, top uint64) *Hub {
	t.Helper()
	h := New(Options{TooNewWait: 50 * time.Millisecond})
	h.Apply(cluster.PlacementFeedEvent{View: true, Full: []cluster.Placement{row("sb1", "team:a", 3)}, Next: 10, Generation: gen})
	for i := uint64(11); i <= top; i++ {
		h.Apply(cluster.PlacementFeedEvent{Changes: []cluster.PlacementChange{upsert(row("sb1", "team:a", i), i)}, Next: i, Generation: gen})
	}
	return h
}

// restore applies a cell restore to h: the reset's in-flux view, then the
// restored history's first view at index at, in generation gen.
func restore(h *Hub, gen string, at uint64, rows ...cluster.Placement) {
	h.Apply(cluster.PlacementFeedEvent{View: true, InFlux: true})
	h.Apply(cluster.PlacementFeedEvent{View: true, Full: rows, Next: at, Reset: true, Generation: gen})
}

func TestRVStringAndParse(t *testing.T) {
	for _, tc := range []struct {
		in   string
		want RV
		bad  bool
	}{
		{in: "12", want: RV{Index: 12}},
		{in: "0", want: RV{}},
		{in: genA + ".7", want: RV{Gen: genA, Index: 7}},
		{in: "ab12.0", want: RV{Gen: "ab12", Index: 0}},
		{in: "", bad: true},
		{in: "x", bad: true},
		{in: "-1", bad: true},
		{in: ".7", bad: true},
		{in: genA + ".", bad: true},
		{in: "ABCD.7", bad: true},
		{in: "zz.7", bad: true},
		{in: genA + ".7.8", bad: true},
		{in: genA + genA + "a.7", bad: true},
		{in: "18446744073709551616", bad: true},
	} {
		got, err := ParseRV(tc.in)
		if tc.bad {
			if !errors.Is(err, ErrBadRV) {
				t.Errorf("ParseRV(%q) = %+v, %v; want ErrBadRV", tc.in, got, err)
			}
			continue
		}
		if err != nil || got != tc.want {
			t.Errorf("ParseRV(%q) = %+v, %v; want %+v", tc.in, got, err, tc.want)
		}
		if back, _ := ParseRV(got.String()); back != got {
			t.Errorf("%q does not round-trip: %q", tc.in, got.String())
		}
	}
	if got := (RV{Gen: genA, Index: 9}).String(); got != genA+".9" {
		t.Fatalf("String = %q", got)
	}
}

// TestHubRefusesAnRVOfAnotherGeneration is issue #2081: a client resumes a
// watch with a resourceVersion handed out before a restore, whose index is
// above the restored history's floor and at or below its position. By
// number alone it would resume, and miss every change of the new history
// up to that index. With the generation in it, it is 410 (ErrExpired);
// the same generation resumes; a list then a watch from its version works;
// the events, the bookmark and every read carry the new generation.
func TestHubRefusesAnRVOfAnotherGeneration(t *testing.T) {
	ctx := context.Background()
	h := genHub(t, genA, 60)
	held := RV{Gen: genA, Index: 55}
	if err := h.Check(held); err != nil {
		t.Fatalf("before the restore: %v", err)
	}
	if rv, _ := h.Position(); rv != (RV{Gen: genA, Index: 60}) {
		t.Fatalf("Position = %+v", rv)
	}
	if it, ok, _ := h.Get("team:a", "sb1"); !ok || it.RV != (RV{Gen: genA, Index: 60}) {
		t.Fatalf("Get = %+v", it)
	}
	// The restore puts the cell back at 30; its history then passes 55.
	restore(h, genB, 30, row("sb1", "team:a", 25), row("sb9", "team:a", 30))
	for i := uint64(31); i <= 70; i++ {
		h.Apply(cluster.PlacementFeedEvent{Changes: []cluster.PlacementChange{upsert(row("sb9", "team:a", i), i)}, Next: i, Generation: genB})
	}
	if _, err := h.Watch(ctx, "team:a", held); !errors.Is(err, ErrExpired) {
		t.Fatalf("the old generation's 55 (inside 30..70): %v, want ErrExpired", err)
	}
	if err := h.Check(held); !errors.Is(err, ErrExpired) {
		t.Fatalf("Check of the old generation: %v", err)
	}
	// The same index in the new generation resumes, and gets sb9 at 70.
	ch, err := h.Watch(ctx, "team:a", RV{Gen: genB, Index: 55})
	if err != nil {
		t.Fatal(err)
	}
	if ev := next(t, ch); ev.Type != Modified || ev.Item.RV != (RV{Gen: genB, Index: 70}) {
		t.Fatalf("resumed in the new generation = %+v", ev)
	}
	// A list, then a watch from its version: live events carry genB.
	items, rv, _, err := h.List("team:a", "", 0)
	if err != nil || rv != (RV{Gen: genB, Index: 70}) || len(items) != 2 || items[0].RV.Gen != genB {
		t.Fatalf("List = %+v %+v %v", items, rv, err)
	}
	if err := h.Check(rv); err != nil {
		t.Fatalf("Check of the list's version: %v", err)
	}
	live, err := h.Watch(ctx, "team:a", rv)
	if err != nil {
		t.Fatal(err)
	}
	h.Apply(cluster.PlacementFeedEvent{Changes: []cluster.PlacementChange{del(row("sb1", "team:a", 25), 71)}, Next: 71, Generation: genB})
	if ev := next(t, live); ev.Type != Deleted || ev.Item.RV != (RV{Gen: genB, Index: 71}) {
		t.Fatalf("live after the list = %+v", ev)
	}
	all, err := h.Watch(ctx, AllOwners, RV{})
	if err != nil {
		t.Fatal(err)
	}
	if ev := next(t, all); ev.Type != Added || ev.Item.RV.Gen != genB {
		t.Fatalf("initial event = %+v", ev)
	}
	if ev := next(t, all); ev.Type != Bookmark || ev.RV != (RV{Gen: genB, Index: 71}) {
		t.Fatalf("bookmark = %+v", ev)
	}
	// Index 0 of the current generation replays as no version does; of
	// another, it is refused.
	if _, err := h.Watch(ctx, "team:a", RV{Gen: genB}); err != nil {
		t.Fatalf("genB.0: %v", err)
	}
	if _, err := h.Watch(ctx, "team:a", RV{Gen: genA}); !errors.Is(err, ErrExpired) {
		t.Fatalf("genA.0: %v", err)
	}
}

// TestHubBareNumbers: a bare resourceVersion (a build before #2081, or a
// hub of a cell with no id) is taken as this hub's generation only while
// no view since the start brought another id; never guessed after.
func TestHubBareNumbers(t *testing.T) {
	ctx := context.Background()
	t.Run("no change since the start", func(t *testing.T) {
		h := genHub(t, genA, 60)
		if _, err := h.Watch(ctx, "team:a", RV{Index: 55}); err != nil {
			t.Fatalf("bare 55: %v", err)
		}
		// A view of the same id (a resync) is no change.
		h.Apply(cluster.PlacementFeedEvent{View: true, Full: []cluster.Placement{row("sb1", "team:a", 60)}, Next: 60, Generation: genA})
		if err := h.Check(RV{Index: 60}); err != nil {
			t.Fatalf("bare 60 after a resync: %v", err)
		}
	})
	t.Run("after a restore", func(t *testing.T) {
		h := genHub(t, genA, 60)
		restore(h, genB, 30, row("sb9", "team:a", 30))
		h.Apply(cluster.PlacementFeedEvent{Changes: []cluster.PlacementChange{upsert(row("sb9", "team:a", 40), 40)}, Next: 40, Generation: genB})
		if _, err := h.Watch(ctx, "team:a", RV{Index: 35}); !errors.Is(err, ErrExpired) {
			t.Fatalf("bare 35 after the restore: %v", err)
		}
		if err := h.Check(RV{Index: 35}); !errors.Is(err, ErrExpired) {
			t.Fatalf("Check bare 35: %v", err)
		}
		// No version at all still lists and watches from the start.
		if err := h.Check(RV{}); err != nil {
			t.Fatalf("Check of no version: %v", err)
		}
		if _, err := h.Watch(ctx, "team:a", RV{}); err != nil {
			t.Fatalf("watch from no version: %v", err)
		}
	})
	t.Run("a cell with no id that gets one", func(t *testing.T) {
		h := genHub(t, "", 20)
		if rv, _ := h.Position(); rv.String() != "20" {
			t.Fatalf("with no id the version is bare: %q", rv.String())
		}
		if _, err := h.Watch(ctx, "team:a", RV{Gen: genA, Index: 15}); !errors.Is(err, ErrExpired) {
			t.Fatalf("an id this hub has not seen: %v", err)
		}
		// The first id (a resync after the cell got one): bare numbers
		// may now name another history, so they are refused.
		h.Apply(cluster.PlacementFeedEvent{View: true, Full: []cluster.Placement{row("sb1", "team:a", 20)}, Next: 20, Generation: genA})
		if _, err := h.Watch(ctx, "team:a", RV{Index: 20}); !errors.Is(err, ErrExpired) {
			t.Fatalf("bare 20 after the first id: %v", err)
		}
		if _, err := h.Watch(ctx, "team:a", RV{Gen: genA, Index: 20}); err != nil {
			t.Fatalf("genA.20: %v", err)
		}
	})
	// A hub that starts (a gateway restart) on an id whose history is cut
	// knows nothing of the restore but the view's HistoryCut, which the
	// node keeps in its database (#2232). It refuses every bare number,
	// from either side of the cut. On the cell's first id it takes one.
	for _, tc := range []struct {
		name string
		gen  string
		cut  bool
		want error
	}{
		{"a start on a restored id", genB, true, ErrExpired},
		{"a start on the cell's first id", genA, false, nil},
		{"a start with no id", "", false, nil},
	} {
		t.Run(tc.name, func(t *testing.T) {
			h := New(Options{TooNewWait: 50 * time.Millisecond})
			h.Apply(cluster.PlacementFeedEvent{View: true, Full: []cluster.Placement{row("sb9", "team:a", 30)}, Next: 30, Generation: tc.gen, HistoryCut: tc.cut})
			h.Apply(cluster.PlacementFeedEvent{Changes: []cluster.PlacementChange{upsert(row("sb9", "team:a", 40), 40)}, Next: 40, Generation: tc.gen, HistoryCut: tc.cut})
			// 20 is below the cut, 35 above it: both refused after a
			// cut, both taken on the first id (Check; a watch from 20 is
			// below this hub's floor either way).
			for _, bare := range []uint64{20, 35} {
				if err := h.Check(RV{Index: bare}); !errors.Is(err, tc.want) {
					t.Fatalf("Check bare %d: %v, want %v", bare, err, tc.want)
				}
			}
			if _, err := h.Watch(ctx, "team:a", RV{Index: 35}); !errors.Is(err, tc.want) {
				t.Fatalf("watch from bare 35: %v, want %v", err, tc.want)
			}
			if _, err := h.Watch(ctx, "team:a", RV{Gen: tc.gen, Index: 35}); err != nil {
				t.Fatalf("the id's own version: %v", err)
			}
		})
	}
	t.Run("a cut seen later", func(t *testing.T) {
		// A resync of the same id that now reports a cut (the node held
		// none, then confirmed one whose walk crosses a restore).
		h := genHub(t, genA, 60)
		h.Apply(cluster.PlacementFeedEvent{View: true, Full: []cluster.Placement{row("sb1", "team:a", 60)}, Next: 60, Generation: genA, HistoryCut: true})
		if err := h.Check(RV{Index: 60}); !errors.Is(err, ErrExpired) {
			t.Fatalf("bare 60 after a view with a cut: %v", err)
		}
	})
	t.Run("not ready", func(t *testing.T) {
		if err := New(Options{}).Check(RV{Index: 1}); !errors.Is(err, ErrNotReady) {
			t.Fatalf("Check before a view: %v", err)
		}
	})
}

// A watch from ahead of the position waits for it. A restore that lands
// meanwhile ends the wait with ErrExpired: the version is of a history the
// hub no longer serves. Asked only before the wait, the new history
// passing 80 would end the wait instead, and the watch would resume from
// genB's 80 with nothing of 70..80.
func TestHubRestoreDuringATooNewWait(t *testing.T) {
	h := genHub(t, genA, 60)
	h.opts.TooNewWait = 5 * time.Second
	done := make(chan error, 1)
	go func() {
		_, err := h.Watch(context.Background(), "team:a", RV{Gen: genA, Index: 80})
		done <- err
	}()
	time.Sleep(50 * time.Millisecond)
	restore(h, genB, 70, row("sb1", "team:a", 70))
	time.Sleep(20 * time.Millisecond)
	h.Apply(cluster.PlacementFeedEvent{Changes: []cluster.PlacementChange{upsert(row("sb1", "team:a", 90), 90)}, Next: 90, Generation: genB})
	select {
	case err := <-done:
		if !errors.Is(err, ErrExpired) {
			t.Fatalf("the waiting watch: %v, want ErrExpired", err)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("the restore did not end the wait")
	}
}
