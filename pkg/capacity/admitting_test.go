package capacity

import (
	"fmt"
	"testing"
	"time"
)

// Snapshot.Admitting lists the creates this node admitted within
// AdmittingWindow, at the size it holds now, so a server can count each of
// them once (internal/cluster capacity_admitting.go). Every entry must be
// in the same snapshot's totals: a server takes each entry out of its own
// count because the totals hold it.
func TestSnapshotListsRecentCreates(t *testing.T) {
	base := time.Unix(1_000_000, 0)
	one := Request{CPU: 1, MemoryMB: 512, Owner: "create:1"}
	tests := []struct {
		name string
		// run acts at base; advance moves the clock after it.
		run     func(a *Admitter) error
		advance time.Duration
		want    []AdmittingReservation
	}{
		{name: "a create is listed at its size", run: func(a *Admitter) error { return a.Admit("sb-1", one) },
			want: []AdmittingReservation{{ID: "sb-1", CPU: 1, MemoryMB: 512}}},
		{name: "AdmitOwned of a free ID is a create", run: func(a *Admitter) error { _, err := a.AdmitOwned("sb-1", one); return err },
			want: []AdmittingReservation{{ID: "sb-1", CPU: 1, MemoryMB: 512}}},
		{name: "still listed at the window's end", run: func(a *Admitter) error { return a.Admit("sb-1", one) }, advance: AdmittingWindow,
			want: []AdmittingReservation{{ID: "sb-1", CPU: 1, MemoryMB: 512}}},
		{name: "gone after the window", run: func(a *Admitter) error { return a.Admit("sb-1", one) }, advance: AdmittingWindow + time.Second},
		{name: "a released create is gone", run: func(a *Admitter) error {
			if err := a.Admit("sb-1", one); err != nil {
				return err
			}
			a.ReleaseFor("sb-1", "create:1")
			return nil
		}},
		{name: "a warm slot is no create", run: func(a *Admitter) error { return a.Admit(ParkReservationID("slot-1"), one) }},
		{name: "a reclaimable reservation is left out: placement takes it out of the totals", run: func(a *Admitter) error {
			if err := a.Admit("sb-1", one); err != nil {
				return err
			}
			// Only warm slots are reclaimable through the API today; this
			// is the guard for a change that widens it.
			a.reclaimable = map[string]struct{}{"sb-1": {}}
			return nil
		}},
		{name: "a replayed sandbox is no create", run: func(a *Admitter) error { a.Reserve("sb-1", one); return nil }},
		{name: "a resize of a replayed sandbox is no create", run: func(a *Admitter) error {
			a.Reserve("sb-1", Request{CPU: 1, Owner: "inc-1"})
			return a.Readmit("sb-1", Request{CPU: 2, Owner: "inc-1"})
		}},
		{name: "a resize of a recent create lists its new size", run: func(a *Admitter) error {
			if err := a.Admit("sb-1", Request{CPU: 1, Owner: "inc-1"}); err != nil {
				return err
			}
			return a.Readmit("sb-1", Request{CPU: 2, Owner: "inc-1"})
		}, want: []AdmittingReservation{{ID: "sb-1", CPU: 2}}},
		// The leader takes out at most one claim per listed entry and does
		// not look for repeats (internal/cluster capacity_admitting.go): an
		// ID is listed once however often it is admitted.
		{name: "an ID admitted again by another lifetime is listed once, at its new size", run: func(a *Admitter) error {
			if err := a.Admit("sb-1", Request{CPU: 1, Owner: "inc-1"}); err != nil {
				return err
			}
			return a.Admit("sb-1", Request{CPU: 2, Owner: "inc-2"})
		}, want: []AdmittingReservation{{ID: "sb-1", CPU: 2}}},
		{name: "a rebind keeps it listed", run: func(a *Admitter) error {
			if err := a.Admit("sb-1", one); err != nil {
				return err
			}
			a.Rebind("sb-1", "create:1", "inc-1")
			return nil
		}, want: []AdmittingReservation{{ID: "sb-1", CPU: 1, MemoryMB: 512}}},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			now := base
			a := New(HostInfo{CPUCores: 8, MemoryTotalMB: 16384}, Limits{CPUReservationRatio: 1, MemoryReservationRatio: 1}, nil)
			a.now = func() time.Time { return now }
			if err := tc.run(a); err != nil {
				t.Fatal(err)
			}
			now = now.Add(tc.advance)
			snap := a.Snapshot()
			if fmt.Sprint(snap.Admitting) != fmt.Sprint(tc.want) {
				t.Fatalf("Admitting = %+v, want %+v", snap.Admitting, tc.want)
			}
			var cpu float64
			for _, r := range snap.Admitting {
				cpu += r.CPU
			}
			if cpu > snap.ReservedCPU {
				t.Fatalf("listed %v CPU, more than the %v the totals hold", cpu, snap.ReservedCPU)
			}
		})
	}
}

// The list is bounded and newest first; marks past the window or for a
// released ID are dropped, so the map keeps only the window's creates.
func TestSnapshotAdmittingIsBoundedNewestFirst(t *testing.T) {
	now := time.Unix(1_000_000, 0)
	a := New(HostInfo{CPUCores: 200, MemoryTotalMB: 1 << 20}, Limits{CPUReservationRatio: 1, MemoryReservationRatio: 1}, nil)
	a.now = func() time.Time { return now }
	const n = MaxAdmittingReported + 6
	for i := range n {
		if err := a.Admit(fmt.Sprintf("sb-%03d", i), Request{CPU: 1, MemoryMB: 64}); err != nil {
			t.Fatal(err)
		}
		now = now.Add(time.Millisecond)
	}
	got := a.Snapshot().Admitting
	if len(got) != MaxAdmittingReported {
		t.Fatalf("listed %d, want the cap %d", len(got), MaxAdmittingReported)
	}
	for i, r := range got {
		if want := fmt.Sprintf("sb-%03d", n-1-i); r.ID != want {
			t.Fatalf("entry %d = %s, want %s: the newest %d, newest first", i, r.ID, want, MaxAdmittingReported)
		}
	}
	// More than the cap admitted at one instant: the lowest IDs, in order.
	same := New(HostInfo{CPUCores: 200, MemoryTotalMB: 1 << 20}, Limits{CPUReservationRatio: 1, MemoryReservationRatio: 1}, nil)
	same.now = func() time.Time { return now }
	for i := range n {
		if err := same.Admit(fmt.Sprintf("sb-%03d", n-1-i), Request{CPU: 1}); err != nil {
			t.Fatal(err)
		}
	}
	for i, r := range same.Snapshot().Admitting {
		if want := fmt.Sprintf("sb-%03d", i); r.ID != want {
			t.Fatalf("same-instant entry %d = %s, want %s", i, r.ID, want)
		}
	}
	// Two admitted at the same instant: the ID orders them.
	b := New(HostInfo{CPUCores: 8, MemoryTotalMB: 16384}, Limits{CPUReservationRatio: 1, MemoryReservationRatio: 1}, nil)
	b.now = func() time.Time { return now }
	for _, id := range []string{"sb-b", "sb-a"} {
		if err := b.Admit(id, Request{CPU: 1}); err != nil {
			t.Fatal(err)
		}
	}
	if l := b.Snapshot().Admitting; len(l) != 2 || l[0].ID != "sb-a" || l[1].ID != "sb-b" {
		t.Fatalf("same-instant order = %+v, want sb-a then sb-b", l)
	}

	a.Release("sb-000")
	now = now.Add(AdmittingWindow + time.Second)
	if l := a.Snapshot().Admitting; l != nil {
		t.Fatalf("listed %d past the window, want none", len(l))
	}
	a.mu.Lock()
	left := len(a.admittedAt)
	a.mu.Unlock()
	if left != 0 {
		t.Fatalf("%d admission marks kept past the window, want 0", left)
	}
	var zero Admitter
	if zero.clock().IsZero() {
		t.Fatal("an admitter with no clock set must read time.Now")
	}
}
