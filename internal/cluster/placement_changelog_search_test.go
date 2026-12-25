package cluster

import (
	"fmt"
	"math"
	"testing"
)

// walkChangesAfter is the walk firstAfter replaced: the reference answer.
func walkChangesAfter(l *placementChangeLog, since uint64) int {
	first := 0
	for first < l.n && l.at(first).index <= since {
		first++
	}
	return first
}

// A poll's search reads O(log n) entries of the change ring, never the
// ring: at the default 65,536 entries, at most 17 reads for any cursor.
// The walk it replaced read every entry up to the cursor, so an
// up-to-date gateway's idle poll read all 65,536 under the FSM read lock.
// A step bound, not wall time.
func TestChangeLogSearchStepBound(t *testing.T) {
	const n = defaultPlacementChangeLogCap
	// Indexes 1..n with a multi-row group: entries n/2-2..n/2+2 share an index.
	idx := make([]uint64, n)
	for i := range idx {
		idx[i] = uint64(i + 1)
	}
	for i := n/2 - 2; i <= n/2+2; i++ {
		idx[i] = idx[n/2-2]
	}
	bound := int(math.Ceil(math.Log2(n + 1)))
	for _, since := range []uint64{0, 1, idx[n/2-2], idx[n/2+3] - 1, n - 1, n, n + 100, math.MaxUint64} {
		reads := 0
		got := searchChangesAfter(n, since, func(i int) uint64 { reads++; return idx[i] })
		want := 0
		for want < n && idx[want] <= since {
			want++
		}
		if got != want {
			t.Errorf("since=%d: position %d, want %d", since, got, want)
		}
		if reads > bound {
			t.Errorf("since=%d: read %d entries, want at most %d (a walk reads up to %d)", since, reads, bound, n)
		}
	}
}

// firstAfter gives the walk's answer on a real ring: wrapped (start > 0),
// with multi-row groups, for every edge a poll can bring.
func TestChangeLogFirstAfterMatchesTheWalk(t *testing.T) {
	wrapped := newPlacementChangeLog(8)
	// Indexes 3 3 4 5 5 5 6 7 after eviction: 13 records into 8 slots.
	for _, rec := range []uint64{1, 1, 2, 2, 2, 3, 3, 4, 5, 5, 5, 6, 7} {
		wrapped.record(rec, fmt.Sprintf("sb-%d", rec), false, nil)
	}
	if wrapped.start == 0 || wrapped.n != 8 {
		t.Fatalf("setup: start=%d n=%d, want a full ring that wrapped", wrapped.start, wrapped.n)
	}
	empty := newPlacementChangeLog(8)
	empty.reset(40)
	for _, tc := range []struct {
		name  string
		l     *placementChangeLog
		since uint64
		want  int
	}{
		{"cursor older than the floor", wrapped, 0, 0},
		{"cursor at the floor", wrapped, wrapped.floor, 0},
		{"cursor inside a multi-row group's index", wrapped, 3, 2},
		{"cursor at a group's index skips the whole group", wrapped, 5, 6},
		{"cursor at the newest entry", wrapped, 7, 8},
		{"cursor past the newest entry", wrapped, 99, 8},
		{"empty ring, cursor at its floor", empty, 40, 0},
		{"empty ring, cursor below its floor", empty, 2, 0},
		{"empty ring, cursor past its floor", empty, 41, 0},
	} {
		if got, walk := tc.l.firstAfter(tc.since), walkChangesAfter(tc.l, tc.since); got != tc.want || got != walk {
			t.Errorf("%s (since=%d): firstAfter=%d walk=%d, want %d", tc.name, tc.since, got, walk, tc.want)
		}
	}
	// Every cursor from below the floor to past the newest.
	for since := uint64(0); since <= 10; since++ {
		if got, walk := wrapped.firstAfter(since), walkChangesAfter(wrapped, since); got != walk {
			t.Errorf("since=%d: firstAfter=%d, walk=%d", since, got, walk)
		}
	}
}

// The serve path through changesSinceLocked, at the same edges: a cursor
// below the floor resnapshots; one at the newest entry gets no change and
// Next at the FSM's version; one past it (a cursor from a server further
// ahead) gets no change and keeps its own Next, never a step back; an
// empty ring answers from its floor.
func TestPlacementChangesAtTheRingEdges(t *testing.T) {
	f := newPlacementFSM()
	f.changes = newPlacementChangeLog(4)
	for i := uint64(1); i <= 6; i++ { // evicts 1 and 2: floor 2
		applyAt(t, f, i, place(fmt.Sprintf("sb%d", i), "w1"))
	}
	for _, tc := range []struct {
		name        string
		since       uint64
		resnapshot  bool
		wantPresent []string
		wantNext    uint64
	}{
		{name: "older than the floor", since: 1, resnapshot: true, wantNext: 6},
		{name: "at the floor", since: 2, wantPresent: []string{"sb3", "sb4", "sb5", "sb6"}, wantNext: 6},
		{name: "in the middle", since: 4, wantPresent: []string{"sb5", "sb6"}, wantNext: 6},
		{name: "at the newest entry", since: 6, wantNext: 6},
		{name: "past the newest entry", since: 9, wantNext: 9},
	} {
		resp := f.placementChanges(tc.since)
		present, deleted := changedIDs(resp)
		if resp.Resnapshot != tc.resnapshot || !equalStrings(present, tc.wantPresent) || len(deleted) != 0 || resp.Next != tc.wantNext {
			t.Errorf("%s (since=%d): resnapshot=%v present=%v deleted=%v next=%d; want %v %v [] %d",
				tc.name, tc.since, resp.Resnapshot, present, deleted, resp.Next, tc.resnapshot, tc.wantPresent, tc.wantNext)
		}
	}
	f.mu.Lock()
	f.resetPlacementChangesLocked(f.version)
	f.mu.Unlock()
	if resp := f.placementChanges(6); resp.Resnapshot || len(resp.Changes) != 0 || resp.Next != 6 {
		t.Fatalf("empty ring, up-to-date cursor: %+v, want no change and next 6", resp)
	}
	if resp := f.placementChanges(5); !resp.Resnapshot {
		t.Fatalf("empty ring, cursor below its floor: %+v, want resnapshot", resp)
	}
}

// The serve path uses the search, not a walk: an up-to-date poll never
// reads the oldest entry of a full ring. The oldest entry here is made
// out of order on purpose; a walk reads it first and sends it, the search
// never gets near it.
func TestUpToDatePollNeverReadsTheOldestEntry(t *testing.T) {
	f := newPlacementFSM()
	f.changes = newPlacementChangeLog(1024)
	f.mu.Lock()
	for i := 0; i < 1024; i++ {
		f.version++
		f.recordPlacementChangeLocked(fmt.Sprintf("sb-%d", i), false)
	}
	l := f.changes
	l.buf[l.start] = placementChangeEntry{index: math.MaxUint64, id: "read-the-oldest-entry"}
	f.mu.Unlock()
	if resp := f.placementChanges(f.currentVersion()); resp.Resnapshot || len(resp.Changes) != 0 {
		t.Fatalf("up-to-date poll on a full ring = %d changes (%+v), want none: the poll walked the ring", len(resp.Changes), resp.Changes)
	}
}
