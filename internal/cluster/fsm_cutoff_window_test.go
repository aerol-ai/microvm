package cluster

import (
	"bytes"
	"encoding/gob"
	"fmt"
	"io"
	"reflect"
	"runtime"
	"testing"
	"time"

	"github.com/hashicorp/raft"

	"github.com/aerol-ai/microvm/pkg/models"
)

// TestCutoffTombstonesOnDelete: while the window is open, a delete writes
// a tombstone with the placement's tenant; a cancelled reservation, a
// stale delete and a delete while the window is closed write none; closing
// drops them.
func TestCutoffTombstonesOnDelete(t *testing.T) {
	h := newCSFSM(t)
	place := func(id, owner string) {
		t.Helper()
		if got := h.apply(command{Op: opPlace, SandboxID: id, OwnerNodeID: "w1", IncarnationID: "inc-" + id, OwnerRef: owner}); got != nil {
			t.Fatalf("place %s: %v", id, got)
		}
	}
	del := func(id, inc string) {
		t.Helper()
		if got := h.apply(command{Op: opDelete, SandboxID: id, ExpectedIncarnationID: inc}); got != nil {
			t.Fatalf("delete %s: %v", id, got)
		}
	}
	match := func(id, owner string) bool {
		h.f.mu.RLock()
		defer h.f.mu.RUnlock()
		return h.f.cutoffTombstoneMatchLocked(id, owner)
	}
	count := func() int { return len(h.ledger().window.tombstones) }

	place("sb-a", "team-a")
	del("sb-a", "inc-sb-a")
	if count() != 0 || match("sb-a", "team-a") {
		t.Fatal("a delete while the window is closed wrote a tombstone")
	}

	h.window(cutoffWindowOpen, cutoffOpenTermStart)
	place("sb-b", "team-a")
	place("sb-d", "team-a")
	del("sb-d", "inc-old") // stale: the row stays
	exp := time.Now().Add(time.Hour).Unix()
	if got := h.apply(command{Op: opReserve, SandboxID: "sb-c", OwnerNodeID: "w1", IncarnationID: "inc-sb-c", ExpiresUnix: exp,
		OwnerRef: "team-a", Spec: &models.CreateSandboxRequest{Image: "alpine"}}); got != nil {
		t.Fatalf("reserve: %v", got)
	}
	if got := h.apply(command{Op: opCancelReserve, SandboxID: "sb-c", ExpectedIncarnationID: "inc-sb-c"}); got != nil {
		t.Fatalf("cancel: %v", got)
	}
	if count() != 0 {
		t.Fatalf("a stale delete or a cancelled reservation wrote a tombstone: %+v", h.ledger().window.tombstones)
	}
	del("sb-b", "inc-sb-b")
	if tb := h.ledger().window.tombstones; len(tb) != 1 || tb[0] != (CutoffTombstone{SandboxID: "sb-b", OwnerRef: "team-a", DeletedIndex: h.index}) {
		t.Fatalf("tombstones = %+v", tb)
	}
	for _, c := range []struct {
		id, owner string
		want      bool
	}{
		{"sb-b", "team-a", true},
		{"sb-b", " team-a ", true},
		{"sb-b", "team-b", false},
		{"sb-b", "", true}, // a record with no tenant matches the id alone
		{"sb-x", "team-a", false},
	} {
		if got := match(c.id, c.owner); got != c.want {
			t.Fatalf("match(%q, %q) = %v, want %v", c.id, c.owner, got, c.want)
		}
	}
	// The same id deleted again under the same tenant adds nothing; under
	// another tenant, its tombstone matches the id alone.
	place("sb-b", "team-a")
	del("sb-b", "inc-sb-b")
	if count() != 1 {
		t.Fatalf("a second delete under one tenant = %d tombstones", count())
	}
	place("sb-b", "team-b")
	del("sb-b", "inc-sb-b")
	if count() != 2 || !match("sb-b", "team-c") {
		t.Fatalf("two tenants' deletes of one id: %+v", h.ledger().window.tombstones)
	}
	place("sb-e", "")
	del("sb-e", "inc-sb-e")
	if !match("sb-e", "team-z") {
		t.Fatal("a tombstone with no tenant does not match on the id")
	}
	if cutoffTombstonesExact.Value() != 3 {
		t.Fatalf("exact gauge = %d", cutoffTombstonesExact.Value())
	}
	h.window(cutoffWindowClose, "")
	if count() != 0 || match("sb-b", "") || cutoffTombstonesExact.Value() != 0 {
		t.Fatal("closing the window kept its tombstones")
	}
}

// csFillTombstones writes n tombstones, as opDelete does while the window
// is open, from index start.
func csFillTombstones(f *placementFSM, from, n int) {
	f.mu.Lock()
	defer f.mu.Unlock()
	for i := from; i < from+n; i++ {
		f.recordCutoffTombstoneLocked(fmt.Sprintf("sb-%016x", i), fmt.Sprintf("org-%028x", i%5000), uint64(i+10))
	}
}

// TestCutoffTombstoneFilter: past the exact set, tombstones go to the
// filter. Two replicas fed the same deletes build the same bits; a filter
// hit matches that id; an id not in it does not (but for the rare false
// positive); a snapshot keeps the bits even while the FSM adds more; and
// filter bits of the wrong size restore as "match every id".
func TestCutoffTombstoneFilter(t *testing.T) {
	const extra = 20_000
	open := func() *placementFSM {
		f := newPlacementFSM()
		f.mu.Lock()
		f.cutoff.window = cutoffWindow{open: true, sawCut: true, openedIndex: 1}
		f.mu.Unlock()
		return f
	}
	var before runtime.MemStats
	runtime.GC()
	runtime.ReadMemStats(&before)
	a := open()
	csFillTombstones(a, 0, cutoffTombstoneExactCap)
	var after runtime.MemStats
	runtime.GC()
	runtime.ReadMemStats(&after)
	t.Logf("heap for %d exact tombstones (ids of 19 bytes, as DeterministicSandboxID makes, tenants of 32): %.1f MiB", cutoffTombstoneExactCap,
		float64(after.HeapAlloc-before.HeapAlloc)/(1<<20))
	if a.cutoff.window.filter != nil {
		t.Fatal("the filter is in use before the exact set is full")
	}
	csFillTombstones(a, cutoffTombstoneExactCap, extra)
	w := a.cutoff.window
	if len(w.tombstones) != cutoffTombstoneExactCap || w.filter == nil || w.filter.count != extra {
		t.Fatalf("exact %d, filter %+v", len(w.tombstones), w.filter)
	}
	if cutoffTombstonesExact.Value() != cutoffTombstoneExactCap || cutoffTombstonesFilter.Value() != extra {
		t.Fatalf("gauges: exact %d, filter %d", cutoffTombstonesExact.Value(), cutoffTombstonesFilter.Value())
	}
	if st := a.cutoffWindowStatusLocked(); st.Tombstones != cutoffTombstoneExactCap || st.FilterTombstones != extra {
		t.Fatalf("status = %+v", st)
	}

	b := open()
	csFillTombstones(b, 0, cutoffTombstoneExactCap+extra)
	if !reflect.DeepEqual(a.cutoff.window.filter.bits, b.cutoff.window.filter.bits) {
		t.Fatal("two replicas fed the same deletes built different filter bits")
	}

	match := func(f *placementFSM, i int) bool {
		f.mu.RLock()
		defer f.mu.RUnlock()
		return f.cutoffTombstoneMatchLocked(fmt.Sprintf("sb-%016x", i), "org-other")
	}
	for i := cutoffTombstoneExactCap; i < cutoffTombstoneExactCap+extra; i++ {
		if !match(a, i) {
			t.Fatalf("id %d is in the filter but does not match", i)
		}
	}
	// An exact tombstone still checks the tenant; the filter does not.
	if match(a, 7) {
		t.Fatal("an exact tombstone matched another tenant")
	}
	falsePositives := 0
	for i := 10_000_000; i < 10_100_000; i++ {
		if match(a, i) {
			falsePositives++
		}
	}
	if falsePositives > 10 {
		t.Fatalf("%d false positives in 100,000 ids with %d in the filter", falsePositives, extra)
	}

	// A snapshot keeps the bits it read while the FSM goes on.
	snap, err := a.Snapshot()
	if err != nil {
		t.Fatal(err)
	}
	payload := snap.(*fsmSnapshot).cutoff
	kept := append([]uint64(nil), payload.Window.FilterBits...)
	var gobbed bytes.Buffer
	if err := gob.NewEncoder(&gobbed).Encode(payload.Window); err != nil {
		t.Fatal(err)
	}
	t.Logf("window in a snapshot: %.1f MiB (%d exact tombstones and the 8 MiB filter)", float64(gobbed.Len())/(1<<20), cutoffTombstoneExactCap)
	if gobbed.Len() > 40<<20 {
		t.Fatalf("the window in a snapshot is %d bytes", gobbed.Len())
	}
	csFillTombstones(a, 20_000_000, 1000)
	if !reflect.DeepEqual(payload.Window.FilterBits, kept) {
		t.Fatal("an add after the snapshot changed the snapshot's filter bits")
	}
	if len(payload.Window.Tombstones) != cutoffTombstoneExactCap {
		t.Fatal("the snapshot's tombstones changed")
	}
	restored := newPlacementFSM()
	if err := restored.Restore(io.NopCloser(persistFSMSnapshot(t, snap))); err != nil {
		t.Fatal(err)
	}
	snap.Release()
	if !reflect.DeepEqual(restored.cutoff.window.filter.bits, kept) || len(restored.cutoff.window.byID) != cutoffTombstoneExactCap ||
		!match(restored, cutoffTombstoneExactCap+5) || match(restored, 20_000_005) {
		t.Fatal("the restored window differs from the snapshot")
	}

	// Bits of another size match every id.
	odd := newPlacementFSM()
	odd.restoreCutoffWindowLocked(cutoffWindowSnapshot{Open: true, FilterBits: make([]uint64, 3), FilterCount: 3})
	if !match(odd, 42) {
		t.Fatal("a filter of the wrong size let an id through")
	}
	// A closed window in a snapshot restores closed and empty.
	odd.restoreCutoffWindowLocked(cutoffWindowSnapshot{Tombstones: []CutoffTombstone{{SandboxID: "sb"}}})
	if odd.cutoff.window.open || odd.cutoff.window.byID != nil || odd.cutoff.window.filter != nil {
		t.Fatalf("a closed window restored as %+v", odd.cutoff.window)
	}
}

// persistFSMSnapshot persists a snapshot already taken.
func persistFSMSnapshot(t *testing.T, snap raft.FSMSnapshot) *bytes.Buffer {
	t.Helper()
	sink := &fakeSnapshotSink{Buffer: &bytes.Buffer{}}
	if err := snap.Persist(sink); err != nil {
		t.Fatal(err)
	}
	return sink.Buffer
}
