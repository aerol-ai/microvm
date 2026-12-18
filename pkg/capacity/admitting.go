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
// Caller holds a.mu.
func (a *Admitter) admittingLocked() []AdmittingReservation {
	if len(a.admittedAt) == 0 {
		return nil
	}
	now := a.clock()
	type mark struct {
		id string
		at time.Time
	}
	recent := make([]mark, 0, len(a.admittedAt))
	for id, at := range a.admittedAt {
		if _, held := a.reservations[id]; !held || now.Sub(at) > AdmittingWindow {
			delete(a.admittedAt, id)
			continue
		}
		if _, parked := a.reclaimable[id]; parked {
			continue
		}
		recent = append(recent, mark{id, at})
	}
	if len(recent) == 0 {
		return nil
	}
	// Newest first; the ID breaks a tie so the list is stable.
	slices.SortFunc(recent, func(x, y mark) int {
		if c := y.at.Compare(x.at); c != 0 {
			return c
		}
		return cmp.Compare(x.id, y.id)
	})
	if len(recent) > MaxAdmittingReported {
		recent = recent[:MaxAdmittingReported]
	}
	out := make([]AdmittingReservation, len(recent))
	for i, m := range recent {
		r := a.reservations[m.id]
		out[i] = AdmittingReservation{ID: m.id, CPU: r.CPU, MemoryMB: r.MemoryMB, DiskGB: r.DiskGB, GPUs: r.GPUs}
	}
	return out
}
