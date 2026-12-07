package store

import (
	"context"
	"fmt"
	"slices"
	"testing"
	"time"
)

// The Nitro parked pool lists its TAP slots at boot by owner prefix
// ("nitro-parked:<vm>") and frees them one by one. Only owners with that
// exact prefix are listed, each with its owner: a sandbox's slot (even one
// whose ID starts with the same letters), a template's CID reservation and
// a free slot are not. The list changes nothing. A prefix a sandbox ID
// could start with is refused.
func TestListFirecrackerTapSlotsByOwnerPrefix(t *testing.T) {
	ctx := context.Background()
	now := time.Unix(300, 0).UTC()
	for _, tc := range []struct {
		name       string
		owners     []string // one slot each, in seed order
		prefix     string
		wantListed []string // owners listed, sorted
		wantErr    bool
	}{
		{name: "parked slots listed, no other owner",
			owners:     []string{"nitro-parked:nitropark-a", "sb-1", "nitro-parked:nitropark-b", "template:t1", "nitropark-c"},
			prefix:     "nitro-parked:",
			wantListed: []string{"nitro-parked:nitropark-a", "nitro-parked:nitropark-b"}},
		{name: "nothing parked", owners: []string{"sb-1"}, prefix: "nitro-parked:"},
		{name: "a prefix a sandbox ID could have", owners: []string{"sb-1"}, prefix: "sb-", wantErr: true},
		{name: "the empty prefix", owners: []string{"sb-1"}, prefix: "", wantErr: true},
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
			listed, err := st.ListFirecrackerTapSlotsByOwnerPrefix(ctx, tc.prefix)
			if (err != nil) != tc.wantErr {
				t.Fatalf("err = %v, want error %v", err, tc.wantErr)
			}
			var owners []string
			for _, s := range listed {
				owners = append(owners, s.SandboxID)
				if s.GuestIP == "" || s.VsockCID < 3 || s.TapName == "" {
					t.Fatalf("listed slot %+v lacks its address, CID or TAP", s)
				}
			}
			slices.Sort(owners)
			if !slices.Equal(owners, tc.wantListed) {
				t.Fatalf("listed %v, want %v", owners, tc.wantListed)
			}
			for _, owner := range tc.owners {
				if slot, err := st.GetFirecrackerTapSlotBySandbox(ctx, owner); err != nil || slot == nil {
					t.Fatalf("%s lost its slot (%v, %v)", owner, slot, err)
				}
			}
			if after, _ := st.GetFirecrackerTapPoolStats(ctx); after != before {
				t.Fatalf("pool %+v -> %+v; a list must change nothing", before, after)
			}
			// The sweep frees listed slots one by one, by owner, on the
			// writer; the next list (read pool) sees each free at once.
			for i, owner := range tc.wantListed {
				if err := st.ReleaseFirecrackerTapSlot(ctx, owner); err != nil {
					t.Fatal(err)
				}
				left, err := st.ListFirecrackerTapSlotsByOwnerPrefix(ctx, tc.prefix)
				if err != nil || len(left) != len(tc.wantListed)-i-1 {
					t.Fatalf("after freeing %s, listed %d (%v), want %d", owner, len(left), err, len(tc.wantListed)-i-1)
				}
			}
		})
	}
}
