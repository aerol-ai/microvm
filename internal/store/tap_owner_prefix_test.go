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

// The boot sweep frees a listed slot only while its owner still holds it
// under the TAP it was listed with: a slot that moved to a sandbox, or an
// owner that now holds another TAP, is left alone and reported as not
// freed. A second free of the same slot changes nothing.
func TestReleaseFirecrackerTapSlotIfOwned(t *testing.T) {
	ctx := context.Background()
	now := time.Unix(300, 0).UTC()
	const parked = "nitro-parked:nitropark-a"
	for _, tc := range []struct {
		name      string
		move      func(t *testing.T, st *Store) // runs between the list and the free
		owner     string
		tap       string
		wantFreed bool
		wantOwner map[string]string // tap -> owner after the free ("" = free)
		wantErr   bool
	}{
		{name: "still owned", owner: parked, tap: "tap0", wantFreed: true,
			wantOwner: map[string]string{"tap0": "", "tap1": "sb-1"}},
		{name: "moved to a sandbox", owner: parked, tap: "tap0",
			move: func(t *testing.T, st *Store) {
				if _, err := st.TransferFirecrackerTapSlot(ctx, parked, "sb-x", now); err != nil {
					t.Fatal(err)
				}
			},
			wantOwner: map[string]string{"tap0": "sb-x", "tap1": "sb-1"}},
		{name: "owner holds another TAP", owner: parked, tap: "tap1",
			wantOwner: map[string]string{"tap0": parked, "tap1": "sb-1"}},
		{name: "already free", owner: parked, tap: "tap0",
			move: func(t *testing.T, st *Store) {
				if err := st.ReleaseFirecrackerTapSlot(ctx, parked); err != nil {
					t.Fatal(err)
				}
			},
			wantOwner: map[string]string{"tap0": "", "tap1": "sb-1"}},
		{name: "no owner", owner: "", tap: "tap0", wantErr: true,
			wantOwner: map[string]string{"tap0": parked, "tap1": "sb-1"}},
		{name: "no TAP", owner: parked, tap: "", wantErr: true,
			wantOwner: map[string]string{"tap0": parked, "tap1": "sb-1"}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			st := newTestStore(t)
			for i := range 3 {
				if err := st.SeedFirecrackerTapSlot(ctx, FirecrackerTapSlot{
					TapName: fmt.Sprintf("tap%d", i), CIDR: fmt.Sprintf("10.201.0.%d/30", i*4),
					HostIP: fmt.Sprintf("10.201.0.%d", i*4+1), GuestIP: fmt.Sprintf("10.201.0.%d", i*4+2), VsockCID: uint32(3 + i),
				}, now); err != nil {
					t.Fatalf("seed: %v", err)
				}
			}
			for _, owner := range []string{parked, "sb-1"} { // tap0, tap1
				if _, err := st.AllocateFirecrackerTapSlot(ctx, owner, now); err != nil {
					t.Fatalf("allocate %s: %v", owner, err)
				}
			}
			if tc.move != nil {
				tc.move(t, st)
			}
			freed, err := st.ReleaseFirecrackerTapSlotIfOwned(ctx, tc.owner, tc.tap)
			if (err != nil) != tc.wantErr || freed != tc.wantFreed {
				t.Fatalf("freed=%v err=%v, want freed=%v error=%v", freed, err, tc.wantFreed, tc.wantErr)
			}
			for _, owner := range []string{parked, "sb-x", "sb-1"} {
				slot, err := st.GetFirecrackerTapSlotBySandbox(ctx, owner)
				if err != nil {
					t.Fatal(err)
				}
				want := ""
				for tap, o := range tc.wantOwner {
					if o == owner {
						want = tap
					}
				}
				got := ""
				if slot != nil {
					got = slot.TapName
				}
				if got != want {
					t.Fatalf("%s holds %q, want %q", owner, got, want)
				}
			}
			if again, err := st.ReleaseFirecrackerTapSlotIfOwned(ctx, parked, "tap0"); tc.wantFreed && (again || err != nil) {
				t.Fatalf("a second free reported freed=%v err=%v; it must change nothing", again, err)
			}
		})
	}
}

// A store that cannot answer fails the sweep's list and free with an error,
// never with an empty list or a "not freed": the sweep then keeps every
// slot as it is.
func TestTapOwnerPrefixCallsOnAClosedStore(t *testing.T) {
	ctx := context.Background()
	st := newTestStore(t)
	if err := st.Close(); err != nil {
		t.Fatal(err)
	}
	if _, err := st.ListFirecrackerTapSlotsByOwnerPrefix(ctx, "nitro-parked:"); err == nil {
		t.Fatal("list on a closed store: no error")
	}
	if freed, err := st.ReleaseFirecrackerTapSlotIfOwned(ctx, "nitro-parked:nitropark-a", "tap0"); err == nil || freed {
		t.Fatalf("free on a closed store: freed=%v err=%v, want an error", freed, err)
	}
}
