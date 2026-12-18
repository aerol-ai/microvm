package capacity

import (
	"cmp"
	"slices"
	"time"
)

// AdmittingReservation is one entry of Snapshot.Admitting: a reservation the
// snapshot's Reserved* totals include, that a create admitted recently, with
// the load it holds there. Only the fields a server's pending load sums.
type AdmittingReservation struct {
	ID       string  `json:"id"`
	CPU      float64 `json:"cpu,omitempty"`
	MemoryMB int     `json:"memory_mb,omitempty"`
	DiskGB   int     `json:"disk_gb,omitempty"`
	GPUs     int     `json:"gpus,omitempty"`
}

const (
	// AdmittingWindow is how long after its admission a create stays in
	// Snapshot.Admitting. A server counts a create twice only while it
	// holds the create's reservation or its promote, and the heartbeat it
	// stored was requested after the admission: from the admission to one
	// heartbeat after the promote. A create of a cached image takes well
	// under a second here, and heartbeats come every 5 s. A create that
	// runs longer than the window is counted twice for the rest of it, as
	// before the list: more than once, never less.
	AdmittingWindow = time.Minute
	// MaxAdmittingReported bounds the list, newest first: about 70 bytes an
	// entry, so at most about 4.5 KB a heartbeat. A worker takes far fewer
	// creates a minute in normal use (24 of 1 CPU fill an m7i.xlarge); one
	// that takes more lists its newest, the ones a server may still hold.
	MaxAdmittingReported = 64
)

// noteAdmittedLocked records that a create admitted sandboxID now. A warm
// slot (park:*) and a resize are not creates: no server holds a reservation
// for them. Caller holds a.mu.
func (a *Admitter) noteAdmittedLocked(sandboxID string) {
	if isParkReservation(sandboxID) {
		return
	}
	if a.admittedAt == nil {
		a.admittedAt = make(map[string]time.Time)
	}
	a.admittedAt[sandboxID] = a.clock()
}

func (a *Admitter) clock() time.Time {
	if a.now != nil {
		return a.now()
	}
	return time.Now()
}

// admittingLocked is Snapshot.Admitting: the reservations still held that a
// create admitted within AdmittingWindow, newest first, at their current
// size, so each entry is in the totals read under the same lock. Older
// marks are dropped here, which keeps the map to the last window's creates.
// A reclaimable reservation is left out: its load is also in Parked*, which
// placement takes back out of the totals, so a server that took it out once
// more would count it less than once. Only warm slots are reclaimable today,
// and they are never marked; the check keeps that true if it changes.
//
// It runs under the admitter lock on every snapshot, a placement's read of
// its own node included, and a busy worker may hold a few hundred marks: it
// keeps the newest MaxAdmittingReported in a heap as it walks them (siftDown), so each
// other mark costs one comparison, and sorts only those it keeps.
// Caller holds a.mu.
func (a *Admitter) admittingLocked() []AdmittingReservation {
	if len(a.admittedAt) == 0 {
		return nil
	}
	now := a.clock()
	kept := make([]admittedMark, 0, min(len(a.admittedAt), MaxAdmittingReported))
	for id, at := range a.admittedAt {
		if _, held := a.reservations[id]; !held || now.Sub(at) > AdmittingWindow {
			delete(a.admittedAt, id)
			continue
		}
		if _, parked := a.reclaimable[id]; parked {
			continue
		}
		m := admittedMark{id, at}
		switch {
		case len(kept) < MaxAdmittingReported:
			kept = append(kept, m)
			if len(kept) == MaxAdmittingReported {
				for i := len(kept)/2 - 1; i >= 0; i-- {
					siftDown(kept, i)
				}
			}
		case listedBefore(m, kept[0]):
			kept[0] = m
			siftDown(kept, 0)
		}
	}
	if len(kept) == 0 {
		return nil
	}
	slices.SortFunc(kept, listOrder)
	out := make([]AdmittingReservation, len(kept))
	for i, m := range kept {
		r := a.reservations[m.id]
		out[i] = AdmittingReservation{ID: m.id, CPU: r.CPU, MemoryMB: r.MemoryMB, DiskGB: r.DiskGB, GPUs: r.GPUs}
	}
	return out
}

type admittedMark struct {
	id string
	at time.Time
}

// listOrder is the list's order: newest first, the ID breaking a tie so the
// list is stable.
func listOrder(x, y admittedMark) int {
	if c := y.at.Compare(x.at); c != 0 {
		return c
	}
	return cmp.Compare(x.id, y.id)
}

func listedBefore(x, y admittedMark) bool { return listOrder(x, y) < 0 }

// siftDown restores, from i down, the heap admittingLocked keeps: each
// mark is listed after its children, so the root is the kept mark the list
// would put last, the first to give way to a newer one.
func siftDown(h []admittedMark, i int) {
	for {
		last := i
		for _, c := range [2]int{2*i + 1, 2*i + 2} {
			if c < len(h) && listedBefore(h[last], h[c]) {
				last = c
			}
		}
		if last == i {
			return
		}
		h[i], h[last] = h[last], h[i]
		i = last
	}
}
