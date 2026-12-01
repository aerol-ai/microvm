package store

import (
	"context"
	"fmt"
	"slices"
	"testing"
	"time"
)

// The Nitro parked pool frees its TAP slots at boot by owner prefix
// ("nitro-parked:<vm>"). Only owners with that exact prefix lose their slot:
// a sandbox's slot (even one whose ID starts with the same letters), a
// template's CID reservation and a free slot are left as they were. A
// prefix a sandbox ID could start with is refused before any write.
func TestReleaseFirecrackerTapSlotsByOwnerPrefix(t *testing.T) {
	ctx := context.Background()
	now := time.Unix(300, 0).UTC()
	for _, tc := range []struct {
		name      string
		owners    []string // one slot each, in seed order
		prefix    string
		wantFreed []string // tap names freed
		wantKept  []string // owners that still hold a slot
		wantErr   bool
	}{
		{name: "parked slots freed, every other owner kept",
			owners:    []string{"nitro-parked:nitropark-a", "sb-1", "nitro-parked:nitropark-b", "template:t1", "nitropark-c"},
			prefix:    "nitro-parked:",
			wantFreed: []string{"tap0", "tap2"},
			wantKept:  []string{"sb-1", "template:t1", "nitropark-c"}},
		{name: "nothing parked", owners: []string{"sb-1"}, prefix: "nitro-parked:", wantKept: []string{"sb-1"}},
		{name: "a prefix a sandbox ID could have", owners: []string{"sb-1"}, prefix: "sb-", wantKept: []string{"sb-1"}, wantErr: true},
		{name: "the empty prefix", owners: []string{"sb-1"}, prefix: "", wantKept: []string{"sb-1"}, wantErr: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			st := newTestStore(t)
			for i := range len(tc.owners) + 1 { // one free slot past the owners
				if err := st.SeedFirecrackerTapSlot(ctx, FirecrackerTapSlot{
					TapName: fmt.Sprintf("tap%d", i), CIDR: fmt.Sprintf("10.201.0.%d/30", i*4),
					HostIP: fmt.Sprintf("10.201.0.%d", i*4+1), GuestIP: fmt.Sprintf("10.201.0.%d", i*4+2), VsockCID: uint32(3 + i),
				}, now); err != nil {
					t.Fatalf("seed: %v", err)
				}
			}
			for _, owner := range tc.owners {
				if _, err := st.AllocateFirecrackerTapSlot(ctx, owner, now); err != nil {
					t.Fatalf("allocate %s: %v", owner, err)
				}
			}
			before, _ := st.GetFirecrackerTapPoolStats(ctx)
			freed, err := st.ReleaseFirecrackerTapSlotsByOwnerPrefix(ctx, tc.prefix)
			if (err != nil) != tc.wantErr {
				t.Fatalf("err = %v, want error %v", err, tc.wantErr)
			}
			var names []string
			for _, s := range freed {
				names = append(names, s.TapName)
				if s.GuestIP == "" || s.VsockCID < 3 {
					t.Fatalf("freed slot %+v lacks its address or CID", s)
				}
			}
			slices.Sort(names)
			if !slices.Equal(names, tc.wantFreed) {
				t.Fatalf("freed %v, want %v", names, tc.wantFreed)
			}
			for _, owner := range tc.wantKept {
				if slot, err := st.GetFirecrackerTapSlotBySandbox(ctx, owner); err != nil || slot == nil {
					t.Fatalf("%s lost its slot (%v, %v)", owner, slot, err)
				}
			}
			after, _ := st.GetFirecrackerTapPoolStats(ctx)
			if after.Free != before.Free+len(tc.wantFreed) {
				t.Fatalf("free slots %d -> %d, want +%d", before.Free, after.Free, len(tc.wantFreed))
			}
			// A second sweep finds nothing: it is safe to run at every boot.
			if !tc.wantErr {
				again, err := st.ReleaseFirecrackerTapSlotsByOwnerPrefix(ctx, tc.prefix)
				if err != nil || len(again) != 0 {
					t.Fatalf("second sweep freed %v (err %v), want nothing", again, err)
				}
			}
		})
	}
}
