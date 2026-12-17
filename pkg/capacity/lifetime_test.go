package capacity

import (
	"errors"
	"testing"
)

// A reservation belongs to one lifetime of its sandbox ID (Request.Owner).
// Each call below acts on its own lifetime's reservation, or one that names
// none, and leaves another lifetime's untouched (#1881). prior is what the
// ID holds before the call; nil holds nothing.
func TestLifetimeOwnedReservations(t *testing.T) {
	old := Request{CPU: 1, MemoryMB: 512, Owner: "inc-old"}
	newer := Request{CPU: 3, MemoryMB: 2048, Owner: "inc-new"}
	unnamed := Request{CPU: 2, MemoryMB: 1024}
	tests := []struct {
		name      string
		prior     *Request
		call      func(a *Admitter) error
		wantErr   error
		wantCount int
		wantCPU   float64
		wantOwner string
	}{
		{name: "Reserve: an empty id is taken", call: func(a *Admitter) error { a.Reserve("sb-1", old); return nil }, wantCount: 1, wantCPU: 1, wantOwner: "inc-old"},
		{name: "Reserve: its own lifetime's is replaced", prior: &old, call: func(a *Admitter) error { a.Reserve("sb-1", Request{CPU: 2, Owner: "inc-old"}); return nil }, wantCount: 1, wantCPU: 2, wantOwner: "inc-old"},
		{name: "Reserve: another lifetime's is kept", prior: &newer, call: func(a *Admitter) error { a.Reserve("sb-1", old); return nil }, wantCount: 1, wantCPU: 3, wantOwner: "inc-new"},
		{name: "Reserve: one that names none is replaced", prior: &unnamed, call: func(a *Admitter) error { a.Reserve("sb-1", old); return nil }, wantCount: 1, wantCPU: 1, wantOwner: "inc-old"},
		{name: "Reserve: naming none keeps a named one", prior: &newer, call: func(a *Admitter) error { a.Reserve("sb-1", unnamed); return nil }, wantCount: 1, wantCPU: 3, wantOwner: "inc-new"},
		{name: "ReleaseFor: its own lifetime's goes", prior: &old, call: func(a *Admitter) error { a.ReleaseFor("sb-1", "inc-old"); return nil }},
		{name: "ReleaseFor: another lifetime's stays", prior: &newer, call: func(a *Admitter) error { a.ReleaseFor("sb-1", "inc-old"); return nil }, wantCount: 1, wantCPU: 3, wantOwner: "inc-new"},
		{name: "ReleaseFor: one that names none goes", prior: &unnamed, call: func(a *Admitter) error { a.ReleaseFor("sb-1", "inc-old"); return nil }},
		{name: "ReleaseFor: an empty id is a no-op", call: func(a *Admitter) error { a.ReleaseFor("sb-1", "inc-old"); return nil }},
		{name: "Release: any lifetime's goes", prior: &newer, call: func(a *Admitter) error { a.Release("sb-1"); return nil }},
		{name: "Readmit: its own lifetime's is resized", prior: &old, call: func(a *Admitter) error { return a.Readmit("sb-1", Request{CPU: 2, Owner: "inc-old"}) }, wantCount: 1, wantCPU: 2, wantOwner: "inc-old"},
		{name: "Readmit: an empty id is admitted", call: func(a *Admitter) error { return a.Readmit("sb-1", old) }, wantCount: 1, wantCPU: 1, wantOwner: "inc-old"},
		{name: "Readmit: another lifetime's is refused and kept", prior: &newer, call: func(a *Admitter) error { return a.Readmit("sb-1", Request{CPU: 2, Owner: "inc-old"}) }, wantErr: ErrHeldByAnotherLifetime, wantCount: 1, wantCPU: 3, wantOwner: "inc-new"},
		{name: "Readmit: over budget is refused", prior: &old, call: func(a *Admitter) error { return a.Readmit("sb-1", Request{CPU: 64, Owner: "inc-old"}) }, wantErr: ErrCapacityExceeded, wantCount: 1, wantCPU: 1, wantOwner: "inc-old"},
		{name: "Admit: another lifetime's is taken over", prior: &old, call: func(a *Admitter) error { return a.Admit("sb-1", newer) }, wantCount: 1, wantCPU: 3, wantOwner: "inc-new"},
		{name: "Rebind: from the holder", prior: &Request{CPU: 1, Owner: "create:1"}, call: func(a *Admitter) error { a.Rebind("sb-1", "create:1", "inc-new"); return nil }, wantCount: 1, wantCPU: 1, wantOwner: "inc-new"},
		{name: "Rebind: from another is a no-op", prior: &newer, call: func(a *Admitter) error { a.Rebind("sb-1", "create:1", "inc-x"); return nil }, wantCount: 1, wantCPU: 3, wantOwner: "inc-new"},
		{name: "Rebind: an empty id is a no-op", call: func(a *Admitter) error { a.Rebind("sb-1", "create:1", "inc-x"); return nil }},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			a := New(HostInfo{CPUCores: 8, MemoryTotalMB: 16384}, Limits{CPUReservationRatio: 1, MemoryReservationRatio: 1}, nil)
			if tt.prior != nil {
				a.Reserve("sb-1", *tt.prior)
			}
			if err := tt.call(a); !errors.Is(err, tt.wantErr) {
				t.Fatalf("err = %v, want %v", err, tt.wantErr)
			}
			snap := a.Snapshot()
			if snap.SandboxesActive != tt.wantCount || snap.ReservedCPU != tt.wantCPU {
				t.Fatalf("snapshot active=%d cpu=%v, want %d, %v", snap.SandboxesActive, snap.ReservedCPU, tt.wantCount, tt.wantCPU)
			}
			a.mu.Lock()
			got := a.reservations["sb-1"].Owner
			a.mu.Unlock()
			if got != tt.wantOwner {
				t.Fatalf("owner = %q, want %q", got, tt.wantOwner)
			}
		})
	}
}

// The disk floor holds a new lifetime to it even when it takes over a slot
// an older lifetime of its ID left, and spares a resize of its own.
func TestDiskFloorMeetsANewLifetimeOfAHeldID(t *testing.T) {
	disk := newFakeDisk(100*gib, 50*gib)
	a := New(HostInfo{CPUCores: 8, MemoryTotalMB: 16384}, Limits{DiskFloorRatio: 0.10}, nil)
	a.SetDiskProbe(disk)
	if err := a.Admit("sb-1", Request{CPU: 1, Owner: "inc-old"}); err != nil {
		t.Fatal(err)
	}
	disk.free.Store(1 * gib)
	if err := a.Readmit("sb-1", Request{CPU: 2, Owner: "inc-old"}); err != nil {
		t.Fatalf("resize under the floor: %v", err)
	}
	if err := a.Admit("sb-1", Request{CPU: 1, Owner: "create:1"}); err == nil {
		t.Fatal("a new lifetime was admitted under the floor")
	}
	if snap := a.Snapshot(); snap.ReservedCPU != 2 {
		t.Fatalf("a refused take-over changed the slot: cpu=%v", snap.ReservedCPU)
	}
}
