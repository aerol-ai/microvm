package cluster

import (
	"bytes"
	"encoding/gob"
	"fmt"
	"io"
	"math"
	"math/bits"
	"math/rand/v2"
	"reflect"
	"testing"
	"time"

	"github.com/hashicorp/raft"

	"github.com/aerol-ai/microvm/pkg/models"
)

// TestCutoffTombstonesOnDelete: while the window is open, a delete writes
// a tombstone with the placement's tenant; a cancelled reservation, a
// deleted one (a failed reserved create's rollback, fenced or not), a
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
	exp := time.Now().Add(time.Hour).Unix()
	reserve := func(id string) {
		t.Helper()
		if got := h.apply(command{Op: opReserve, SandboxID: id, OwnerNodeID: "w1", IncarnationID: "inc-" + id, ExpiresUnix: exp,
			OwnerRef: "team-a", Spec: &models.CreateSandboxRequest{Image: "alpine"}}); got != nil {
			t.Fatalf("reserve %s: %v", id, got)
		}
	}
	// fence is the service's first step of a destroy, a failed create's
	// rollback included (DestroySandbox): opBeginDelete, then opDelete.
	fence := func(id string) {
		t.Helper()
		if got := h.apply(command{Op: opBeginDelete, SandboxID: id, ExpectedIncarnationID: "inc-" + id, ExpectedOwnerNodeID: "w1",
			ExpectedOwnerNodeIDSet: true, ExpiresUnix: exp}); got != nil {
			t.Fatalf("begin delete %s: %v", id, got)
		}
	}

	place("sb-a", "team-a")
	del("sb-a", "inc-sb-a")
	if count() != 0 || match("sb-a", "team-a") {
		t.Fatal("a delete while the window is closed wrote a tombstone")
	}
	// Fenced before the window opens, deleted after (below).
	reserve("sb-early")
	fence("sb-early")

	h.window(cutoffWindowOpen, cutoffOpenTermStart)
	place("sb-b", "team-a")
	place("sb-d", "team-a")
	del("sb-d", "inc-old") // stale: the row stays
	reserve("sb-c")
	if got := h.apply(command{Op: opCancelReserve, SandboxID: "sb-c", ExpectedIncarnationID: "inc-sb-c"}); got != nil {
		t.Fatalf("cancel: %v", got)
	}
	// A failed reserved create rolls back with a fence and a delete, or with
	// a delete alone. The fence's mark survives a snapshot and restore.
	reserve("sb-r1")
	fence("sb-r1")
	restored := newPlacementFSM()
	if err := restored.Restore(io.NopCloser(persistFSM(t, h.f))); err != nil {
		t.Fatal(err)
	}
	h.f = restored
	del("sb-r1", "inc-sb-r1")
	reserve("sb-r2")
	del("sb-r2", "inc-sb-r2")
	if count() != 0 {
		t.Fatalf("a stale delete, or a cancelled or deleted reservation, wrote a tombstone: %+v", h.ledger().window.tombstones)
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
	// A placed sandbox's destroy (fence, then delete) writes one, and so
	// does a reservation fenced before the window opened (it fails safe).
	place("sb-f", "team-a")
	fence("sb-f")
	del("sb-f", "inc-sb-f")
	del("sb-early", "inc-sb-early")
	if count() != 5 || !match("sb-f", "team-a") || !match("sb-early", "team-a") {
		t.Fatalf("a fenced sandbox's delete, or a reservation fenced before the window: %+v", h.ledger().window.tombstones)
	}
	if cutoffTombstonesExact.Value() != 5 {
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

// TestCutoffFilterPositionsAreFixed: the filter's bits go into snapshots,
// so where an id sets them is a stored format. A build that hashed
// differently (another domain, another probe rule) would restore old bits
// that no longer match the ids that set them, and miss deletes it should
// hold for an admin. These positions were recorded from this format; a
// change that moves them needs a new format and a way to read the old one.
func TestCutoffFilterPositionsAreFixed(t *testing.T) {
	for _, tc := range []struct {
		id   string
		want []uint64
	}{
		{"sb-0000000000000001", []uint64{0x2e25cb, 0x75baa4, 0x16b9ed8, 0x1b333b1, 0x1fac88a, 0x2f0acbe, 0x3384197}},
		{"sb-00000000000000ff", []uint64{0x7d59e, 0x90f830, 0xc95b61, 0x18ae124, 0x24c66e7, 0x30decaa, 0x3cf726d}},
		{"sb-1a2b3c4d5e6f7a8b", []uint64{0xe8ccd, 0xec9b2a, 0x17461b6, 0x1caa987, 0x2527013, 0x2a8b7e4, 0x3307e70}},
		{"sb-deadbeefcafef00d", []uint64{0x2173ba, 0xcf4c77, 0x17d2534, 0x22afdf1, 0x2d8d6ae, 0x3739afd, 0x386af6b}},
	} {
		fl := newCutoffFilter()
		fl.add(tc.id)
		var got []uint64
		for w, word := range fl.bits {
			for b := uint64(0); b < 64; b++ {
				if word&(1<<b) != 0 {
					got = append(got, uint64(w)*64+b)
				}
			}
		}
		if !reflect.DeepEqual(got, tc.want) {
			t.Errorf("%s sets bits %#v, want %#v", tc.id, got, tc.want)
		}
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
	before := csLiveHeap()
	a := open()
	csFillTombstones(a, 0, cutoffTombstoneExactCap)
	t.Logf("heap for %d exact tombstones (ids of 19 bytes, as DeterministicSandboxID makes, tenants of 32): %.1f MiB", cutoffTombstoneExactCap,
		float64(csLiveHeap()-before)/(1<<20))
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
	// The set-bit count is derived, not stored: a restore counts it again.
	if got, want := restored.cutoff.window.filter.set, csPopcount(kept); got != want {
		t.Fatalf("restored filter counts %d set bits, its bits hold %d", got, want)
	}

	// Bits of another size match every id, and say so on the gauge.
	odd := newPlacementFSM()
	odd.restoreCutoffWindowLocked(cutoffWindowSnapshot{Open: true, FilterBits: make([]uint64, 3), FilterCount: 3})
	if !match(odd, 42) {
		t.Fatal("a filter of the wrong size let an id through")
	}
	if got := odd.cutoff.window.filter.falsePositivePPM(); got != 1_000_000 {
		t.Fatalf("a filter of the wrong size reads %d ppm false positives, want 1,000,000", got)
	}
	// A closed window in a snapshot restores closed and empty.
	odd.restoreCutoffWindowLocked(cutoffWindowSnapshot{Tombstones: []CutoffTombstone{{SandboxID: "sb"}}})
	if odd.cutoff.window.open || odd.cutoff.window.byID != nil || odd.cutoff.window.filter != nil {
		t.Fatalf("a closed window restored as %+v", odd.cutoff.window)
	}
}

// csPopcount counts the bits set in a filter's words.
func csPopcount(words []uint64) int64 {
	var n int64
	for _, w := range words {
		n += int64(bits.OnesCount64(w))
	}
	return n
}

// cutoffFilterAlertPPM is where SandboxdCutoffTombstoneFilterFilling fires
// (setup/prometheus/sandboxd-alerts.yml): a 1 % false-positive rate.
const cutoffFilterAlertPPM = 10_000

// TestCutoffFilterFillGauge (#2111): the gauge reads the filter's
// false-positive rate from its fill, kept as each add sets bits.
//
//   - Adds count the bits they set: the count equals the bits' popcount,
//     and the gauge follows the textbook rate for that many ids.
//   - At the fill where the alert fires, the gauge reads 10,000 ppm, a bit
//     less reads under it, and ids that were never added really match
//     about 1 % of the time. So the alert fires when 1 in 100 cut-off
//     copies that register would be held for an admin by mistake.
func TestCutoffFilterFillGauge(t *testing.T) {
	m := float64(cutoffFilterBits)
	t.Run("adds count the bits they set", func(t *testing.T) {
		f := newPlacementFSM()
		f.mu.Lock()
		defer f.mu.Unlock()
		f.cutoff.window = cutoffWindow{open: true, sawCut: true, openedIndex: 1}
		if f.setCutoffWindowGaugesLocked(); cutoffFilterFalsePositivePPM.Value() != 0 {
			t.Fatalf("no filter reads %d ppm", cutoffFilterFalsePositivePPM.Value())
		}
		if got := (&cutoffFilter{}).falsePositivePPM(); got != 0 {
			t.Fatalf("a filter with no bits reads %d ppm", got)
		}
		fl := newCutoffFilter()
		f.cutoff.window.filter = fl
		const n = 3_000_000
		for i := 0; i < n; i++ {
			fl.add(fmt.Sprintf("sb-%016x", i))
		}
		fl.add("sb-0000000000000007") // a second add of an id sets no new bit
		if want := csPopcount(fl.bits); fl.set != want {
			t.Fatalf("the filter counts %d set bits, its bits hold %d", fl.set, want)
		}
		f.setCutoffWindowGaugesLocked()
		theory := math.Pow(1-math.Exp(-float64(cutoffFilterHashes)*n/m), cutoffFilterHashes) * 1e6
		if got := float64(cutoffFilterFalsePositivePPM.Value()); math.Abs(got-theory) > theory*0.05 {
			t.Fatalf("at %d ids the gauge reads %.0f ppm, the textbook rate is %.0f", n, got, theory)
		}
	})
	t.Run("the alert's fill", func(t *testing.T) {
		// The fewest set bits at which the gauge reads the alert's value.
		alertSet := int64(math.Ceil(m * math.Pow(float64(cutoffFilterAlertPPM-0.5)/1e6, 1.0/cutoffFilterHashes)))
		fl := newCutoffFilter()
		// Set alertSet distinct bits at random (a fixed seed, so every run
		// sets the same ones). Not an even stride: the filter probes
		// h1 + i*h2, and a strided fill lines up with those probes, so ids
		// never added matched 4.5 % of the time, not the 1 % a real fill
		// of this many bits gives.
		r := rand.New(rand.NewPCG(2111, 1))
		for n := int64(0); n < alertSet; {
			bit := r.Uint64N(cutoffFilterBits)
			if w, b := bit/64, uint64(1)<<(bit%64); fl.bits[w]&b == 0 {
				fl.bits[w] |= b
				n++
			}
		}
		fl.countSet()
		if fl.set != alertSet {
			t.Fatalf("set %d bits, want %d", fl.set, alertSet)
		}
		if got := fl.falsePositivePPM(); got != cutoffFilterAlertPPM {
			t.Fatalf("at the alert's fill the gauge reads %d ppm, want %d", got, cutoffFilterAlertPPM)
		}
		below := &cutoffFilter{bits: fl.bits, set: alertSet - 2000}
		if got := below.falsePositivePPM(); got >= cutoffFilterAlertPPM {
			t.Fatalf("2,000 bits under the alert's fill the gauge reads %d ppm", got)
		}
		const probes = 200_000
		hits := 0
		for i := 0; i < probes; i++ {
			if fl.has(fmt.Sprintf("never-added-%d", i)) {
				hits++
			}
		}
		if rate := float64(hits) / probes; rate < 0.008 || rate > 0.012 {
			t.Fatalf("at the alert's fill %d of %d ids never added match (%.2f %%), want about 1 %%", hits, probes, rate*100)
		}
		t.Logf("alert fill: %d of %d bits set (%.2f %%); %d of %d ids never added match", alertSet, cutoffFilterBits, float64(alertSet)*100/m, hits, probes)
	})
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
