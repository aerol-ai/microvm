package cluster

import (
	"context"
	"crypto/sha256"
	"encoding/binary"
	"expvar"
	"fmt"
	"math"
	"math/bits"
	"strings"
	"sync/atomic"
)

// The cut-off window (the cut-off design note, 9.3): one per cell, open
// while any cut-off create may exist that the cell does not know yet.
// While it is open, every delete of a placement writes a tombstone, so a
// cut-off copy of a sandbox the client deleted meanwhile does not come
// back when it registers (row 5b).
//
// opCutoffWindow is its only op besides the share ops that mark it, and
// apply reads only the command and the FSM:
//
//   - open (missed_sync, unsettled, term_start): opens a closed window. An
//     open on an open window changes nothing: an election during a cut must
//     not reset saw_cut or drop the tombstones its registrations need.
//   - mark_cut: something in this window could have made a journal row
//     (saw_cut). It opens a closed window. An ack with records and an
//     expiry do the same in their own apply.
//   - close: refused while anything is unsettled or unknown; the leader
//     also waits for its holders and workers (9.3's two rules) before it
//     proposes one. Closing drops the tombstones.
//
// Tombstones are an exact set up to cutoffTombstoneExactCap entries; past
// it, each new one goes into a fixed Bloom filter whose hash is a constant,
// filled in log order, so every replica builds the same bits. The filter
// matches on the id alone (any tenant), which only fails safe: a hit stops
// that one copy and keeps its disk for an admin.

const (
	cutoffWindowOpen    = "open"
	cutoffWindowMarkCut = "mark_cut"
	cutoffWindowClose   = "close"

	cutoffOpenMissedSync = "missed_sync" // a holder missed leader-answered syncs
	cutoffOpenUnsettled  = "unsettled"   // the ledger has unsettled or unknown entries
	cutoffOpenTermStart  = "term_start"  // a new term while a share is out

	cutoffRefusedWindowUnsettled = "unsettled" // close: unsettled or unknown entries remain

	// cutoffTombstoneExactCap is how many tombstones the exact set keeps.
	cutoffTombstoneExactCap = 250_000
	// cutoffFilterBits is the filter's size, 8 MiB. With 7 hashes it holds
	// about 7 million ids at a 1 % false-positive rate.
	cutoffFilterBits   = 1 << 26
	cutoffFilterHashes = 7
	cutoffFilterDomain = "aerolvm-cutoff-tombstone-v1\x00"
)

var (
	// cutoffWindowOpenGauge is aerolvm_cutoff_window_open{key=saw_cut|no_cut}:
	// 1 under the key that matches while the window is open.
	cutoffWindowOpenGauge = expvar.NewMap("aerolvm_cutoff_window_open")
	cutoffWindowSawCut    = new(expvar.Int)
	cutoffWindowNoCut     = new(expvar.Int)
	// cutoffTombstonesGauge is aerolvm_cutoff_tombstones{key=exact|filter}.
	cutoffTombstonesGauge  = expvar.NewMap("aerolvm_cutoff_tombstones")
	cutoffTombstonesExact  = new(expvar.Int)
	cutoffTombstonesFilter = new(expvar.Int)
	// cutoffFilterFalsePositivePPM is
	// aerolvm_cutoff_filter_false_positive_ppm: the filter's false-positive
	// rate, in parts per million, from its fill (#2111). The filter never
	// grows, so a long window under heavy churn fills it, and each false
	// positive holds one cut-off copy for an admin. Every server of the cell
	// applies the same deletes, so every server reports the same value.
	cutoffFilterFalsePositivePPM = expvar.NewInt("aerolvm_cutoff_filter_false_positive_ppm")
	// cutoffWindowCloses is aerolvm_cutoff_window_closes_total{key=no_cut|after_cut},
	// counted on the leader that proposed the close.
	cutoffWindowCloses = expvar.NewMap("aerolvm_cutoff_window_closes_total")
)

func init() {
	cutoffWindowOpenGauge.Set("saw_cut", cutoffWindowSawCut)
	cutoffWindowOpenGauge.Set("no_cut", cutoffWindowNoCut)
	cutoffTombstonesGauge.Set("exact", cutoffTombstonesExact)
	cutoffTombstonesGauge.Set("filter", cutoffTombstonesFilter)
}

// CutoffWindowCommand carries opCutoffWindow.
type CutoffWindowCommand struct {
	Action string `json:"action"`
	Reason string `json:"reason,omitempty"`
}

// CutoffTombstone is a delete while the window was open. OwnerRef is the
// placement's tenant, never its node; empty matches any tenant.
type CutoffTombstone struct {
	SandboxID    string
	OwnerRef     string
	DeletedIndex uint64
}

// cutoffWindow is the FSM's window. tombstones only grows while the window
// is open and is dropped whole when it closes, so a snapshot keeps a prefix
// of it with no copy. byID points at the latest tombstone of each id.
type cutoffWindow struct {
	open        bool
	sawCut      bool
	openedIndex uint64
	tombstones  []CutoffTombstone
	byID        map[string]int
	filter      *cutoffFilter
}

// cutoffFilter is the tombstones past the exact set. shared marks bits a
// snapshot still reads; the next add copies them first. It is atomic
// because Snapshot sets it under the read lock. set is how many bits are
// set: derived from bits (never in a snapshot), so the fill gauge reads one
// number after each add.
type cutoffFilter struct {
	bits   []uint64
	count  int64
	set    int64
	shared atomic.Bool
}

func newCutoffFilter() *cutoffFilter {
	return &cutoffFilter{bits: make([]uint64, cutoffFilterBits/64)}
}

// cutoffFilterHash is the filter's two base hashes for id (double hashing:
// probe i is h1 + i*h2). SHA-256 under a constant domain: no seed, so every
// replica and every restart gets the same positions.
func cutoffFilterHash(id string) (uint64, uint64) {
	sum := sha256.Sum256([]byte(cutoffFilterDomain + id))
	return binary.LittleEndian.Uint64(sum[0:8]), binary.LittleEndian.Uint64(sum[8:16]) | 1
}

func (fl *cutoffFilter) add(id string) {
	if fl.shared.Load() {
		fl.bits = append([]uint64(nil), fl.bits...)
		fl.shared.Store(false)
	}
	h1, h2 := cutoffFilterHash(id)
	for i := uint64(0); i < cutoffFilterHashes; i++ {
		bit := (h1 + i*h2) & (cutoffFilterBits - 1)
		if mask := uint64(1) << (bit % 64); fl.bits[bit/64]&mask == 0 {
			fl.bits[bit/64] |= mask
			fl.set++
		}
	}
	fl.count++
}

// countSet counts the bits set, for a filter loaded from a snapshot.
func (fl *cutoffFilter) countSet() {
	fl.set = 0
	for _, word := range fl.bits {
		fl.set += int64(bits.OnesCount64(word))
	}
}

// falsePositivePPM is the chance that an id not in the filter matches, in
// parts per million: each of the 7 probes lands on a set bit, so
// (set/bits)^7. It reads 10,000 (1 %) at about 7 million ids, the fill the
// SandboxdCutoffTombstoneFilterFilling alert fires at.
func (fl *cutoffFilter) falsePositivePPM() int64 {
	if len(fl.bits) == 0 {
		return 0
	}
	fill := float64(fl.set) / float64(len(fl.bits)*64)
	return int64(math.Round(math.Pow(fill, cutoffFilterHashes) * 1e6))
}

func (fl *cutoffFilter) has(id string) bool {
	h1, h2 := cutoffFilterHash(id)
	for i := uint64(0); i < cutoffFilterHashes; i++ {
		bit := (h1 + i*h2) & (cutoffFilterBits - 1)
		if fl.bits[bit/64]&(1<<(bit%64)) == 0 {
			return false
		}
	}
	return true
}

// cutoffWindowApplyResult is opCutoffWindow's FSM answer.
type cutoffWindowApplyResult struct {
	Changed        bool
	Refused        string
	ClosedAfterCut bool
	Window         CutoffWindowStatus
}

// CutoffWindowStatus is the window as GET /v1/cluster/create-control shows
// it.
type CutoffWindowStatus struct {
	Open             bool   `json:"open"`
	SawCut           bool   `json:"saw_cut"`
	OpenedIndex      uint64 `json:"opened_index,omitempty"`
	Tombstones       int    `json:"tombstones"`
	FilterTombstones int64  `json:"filter_tombstones,omitempty"`
}

func (f *placementFSM) cutoffWindowStatusLocked() CutoffWindowStatus {
	w := &f.cutoff.window
	st := CutoffWindowStatus{Open: w.open, SawCut: w.sawCut, OpenedIndex: w.openedIndex, Tombstones: len(w.tombstones)}
	if w.filter != nil {
		st.FilterTombstones = w.filter.count
	}
	return st
}

func (wc *CutoffWindowCommand) validate() error {
	if wc == nil {
		return fmt.Errorf("%w: no window change", ErrCutoffShareInvalid)
	}
	switch wc.Action {
	case cutoffWindowOpen:
		switch wc.Reason {
		case cutoffOpenMissedSync, cutoffOpenUnsettled, cutoffOpenTermStart:
			return nil
		}
		return fmt.Errorf("%w: a window open needs a known reason", ErrCutoffShareInvalid)
	case cutoffWindowMarkCut, cutoffWindowClose:
		if wc.Reason == "" {
			return nil
		}
	}
	return fmt.Errorf("%w: unknown window change %q", ErrCutoffShareInvalid, wc.Action)
}

func (f *placementFSM) applyCutoffWindowLocked(cmd command, index uint64) any {
	wc := cmd.CutoffWindow
	if err := wc.validate(); err != nil {
		return err
	}
	w := &f.cutoff.window
	var res cutoffWindowApplyResult
	switch wc.Action {
	case cutoffWindowOpen:
		if !w.open {
			// A term-start open is the leader's own caution: nothing says a
			// cut happened. The other reasons say one did.
			*w = cutoffWindow{open: true, sawCut: wc.Reason != cutoffOpenTermStart, openedIndex: index}
			res.Changed = true
		}
	case cutoffWindowMarkCut:
		res.Changed = f.cutoffSawCutLocked(index)
	default:
		switch {
		case !w.open:
		case len(f.cutoff.unsettled) > 0 || len(f.cutoff.unknown) > 0:
			res.Refused = cutoffRefusedWindowUnsettled
		default:
			res.Changed, res.ClosedAfterCut = true, w.sawCut
			*w = cutoffWindow{}
		}
	}
	if res.Changed {
		f.setCutoffWindowGaugesLocked()
	}
	res.Window = f.cutoffWindowStatusLocked()
	return res
}

// cutoffSawCutLocked records that a cut-off create may exist: it opens a
// closed window and sets saw_cut. It reports whether anything changed.
func (f *placementFSM) cutoffSawCutLocked(index uint64) bool {
	w := &f.cutoff.window
	if w.open && w.sawCut {
		return false
	}
	if !w.open {
		*w = cutoffWindow{open: true, openedIndex: index}
	}
	w.sawCut = true
	f.setCutoffWindowGaugesLocked()
	return true
}

// recordCutoffTombstoneLocked writes the tombstone of a placement deleted
// (opDelete) while the window is open. Only a sandbox's delete: a cancelled
// reservation, a dead node's dropped reservations and a deleted reservation
// (a failed reserved create's rollback, fenced or not; the opDelete caller
// skips it, see Placement.ReservedWhenFenced) are failed creates, and a
// tombstone for one would hold the client's only copy, made in the cut, for
// an admin. A reservation fenced before the window opened and deleted after
// still writes one (it fails safe). A second delete of an id under another
// tenant makes its tombstone match the id alone (it fails safe too).
func (f *placementFSM) recordCutoffTombstoneLocked(sandboxID, ownerRef string, index uint64) {
	w := &f.cutoff.window
	if !w.open {
		return
	}
	ownerRef = strings.TrimSpace(ownerRef)
	if i, ok := w.byID[sandboxID]; ok {
		if prev := w.tombstones[i].OwnerRef; prev == "" || prev == ownerRef {
			return
		}
		ownerRef = ""
	}
	if len(w.tombstones) >= cutoffTombstoneExactCap {
		if w.filter == nil {
			w.filter = newCutoffFilter()
		}
		w.filter.add(sandboxID)
	} else {
		if w.byID == nil {
			w.byID = make(map[string]int)
		}
		w.byID[sandboxID] = len(w.tombstones)
		w.tombstones = append(w.tombstones, CutoffTombstone{SandboxID: sandboxID, OwnerRef: ownerRef, DeletedIndex: index})
	}
	f.setCutoffWindowGaugesLocked()
}

// cutoffTombstoneMatchLocked is row 5b's window read: a tombstone for the
// id under the same tenant (an empty tenant on either side matches the id
// alone), in the exact set, or the id in the filter.
func (f *placementFSM) cutoffTombstoneMatchLocked(sandboxID, ownerRef string) bool {
	w := &f.cutoff.window
	if i, ok := w.byID[sandboxID]; ok {
		prev := w.tombstones[i].OwnerRef
		ownerRef = strings.TrimSpace(ownerRef)
		if prev == "" || ownerRef == "" || prev == ownerRef {
			return true
		}
	}
	return w.filter != nil && w.filter.has(sandboxID)
}

func (f *placementFSM) setCutoffWindowGaugesLocked() {
	w := &f.cutoff.window
	var sawCut, noCut int64
	if w.open && w.sawCut {
		sawCut = 1
	} else if w.open {
		noCut = 1
	}
	cutoffWindowSawCut.Set(sawCut)
	cutoffWindowNoCut.Set(noCut)
	cutoffTombstonesExact.Set(int64(len(w.tombstones)))
	var filtered, falsePositives int64
	if w.filter != nil {
		filtered, falsePositives = w.filter.count, w.filter.falsePositivePPM()
	}
	cutoffTombstonesFilter.Set(filtered)
	cutoffFilterFalsePositivePPM.Set(falsePositives)
}

// setCutoffWindow writes one window change on the leader and counts a
// close by its rule.
func (c *Cluster) setCutoffWindow(ctx context.Context, wc CutoffWindowCommand) (cutoffWindowApplyResult, error) {
	res, err := c.proposeCutoffOp(ctx, command{Op: opCutoffWindow, CutoffWindow: &wc})
	if err != nil {
		return cutoffWindowApplyResult{}, err
	}
	r, ok := res.(cutoffWindowApplyResult)
	if !ok {
		return cutoffWindowApplyResult{}, fmt.Errorf("cluster: cut-off window apply answered %T", res)
	}
	if r.Changed && wc.Action == cutoffWindowClose {
		key := "no_cut"
		if r.ClosedAfterCut {
			key = "after_cut"
		}
		cutoffWindowCloses.Add(key, 1)
	}
	return r, nil
}

// cutoffWindowSnapshot is the window in a snapshot. Tombstones is a prefix
// of the FSM's own slice, and FilterBits the FSM's bits, marked shared.
type cutoffWindowSnapshot struct {
	Open        bool
	SawCut      bool
	OpenedIndex uint64
	Tombstones  []CutoffTombstone
	FilterBits  []uint64
	FilterCount int64
}

// cutoffWindowSnapshotLocked is the window for a snapshot, and whether it
// holds anything: a closed window holds nothing.
func (f *placementFSM) cutoffWindowSnapshotLocked() (cutoffWindowSnapshot, bool) {
	w := &f.cutoff.window
	if !w.open {
		return cutoffWindowSnapshot{}, false
	}
	s := cutoffWindowSnapshot{Open: true, SawCut: w.sawCut, OpenedIndex: w.openedIndex,
		Tombstones: w.tombstones[:len(w.tombstones):len(w.tombstones)]}
	if w.filter != nil {
		w.filter.shared.Store(true)
		s.FilterBits, s.FilterCount = w.filter.bits, w.filter.count
	}
	return s, true
}

// restoreCutoffWindowLocked loads the window. Filter bits of the wrong
// size (not this build's) restore as a filter that matches every id, so a
// registration is held for an admin rather than let through.
func (f *placementFSM) restoreCutoffWindowLocked(s cutoffWindowSnapshot) {
	w := cutoffWindow{open: s.Open, sawCut: s.SawCut, openedIndex: s.OpenedIndex}
	if w.open && len(s.Tombstones) > 0 {
		w.tombstones = s.Tombstones
		w.byID = make(map[string]int, len(s.Tombstones))
		for i, t := range s.Tombstones {
			w.byID[t.SandboxID] = i
		}
	}
	if w.open && (len(s.FilterBits) > 0 || s.FilterCount > 0) {
		w.filter = &cutoffFilter{bits: s.FilterBits, count: s.FilterCount}
		if len(s.FilterBits) != cutoffFilterBits/64 {
			w.filter.bits = make([]uint64, cutoffFilterBits/64)
			for i := range w.filter.bits {
				w.filter.bits[i] = ^uint64(0)
			}
		}
		w.filter.countSet()
	}
	f.cutoff.window = w
}
