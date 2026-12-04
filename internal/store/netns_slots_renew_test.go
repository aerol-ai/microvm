package store

import (
	"context"
	"errors"
	"testing"
	"time"
)

// RenewContainerNetnsSlot writes a held slot's new build, and nothing
// else: only the row named by its id and its holder, only while it is held
// (realized or adopted), and its state is kept. A caller that has lost the
// slot gets ErrNotFound and changes nothing.
func TestRenewContainerNetnsSlot(t *testing.T) {
	ctx := context.Background()
	now := time.Unix(10, 0).UTC()
	later := time.Unix(20, 0).UTC()
	held := func(t *testing.T, adopt bool) (*Store, *ContainerNetnsSlot) {
		t.Helper()
		st := newTestStore(t)
		for _, id := range []string{"aerol-netns-0", "aerol-netns-1"} {
			if err := st.SeedContainerNetnsSlot(ctx, id, now); err != nil {
				t.Fatal(err)
			}
		}
		if _, err := st.ReserveContainerNetnsSlot(ctx, "sb-1", now); err != nil {
			t.Fatal(err)
		}
		slot, err := st.MarkContainerNetnsSlotRealized(ctx, "sb-1", "/run/netns/aerol-netns-0", "10.88.0.2", now)
		if err != nil {
			t.Fatal(err)
		}
		if adopt {
			if slot, err = st.AdoptContainerNetnsSlot(ctx, "sb-1", now); err != nil {
				t.Fatal(err)
			}
		}
		return st, slot
	}

	for _, c := range []struct {
		name  string
		adopt bool
		ip    string
	}{
		{"realized, a new address", false, "10.88.0.9"},
		{"adopted, a new address", true, "10.88.0.9"},
		{"adopted, the build failed: no address", true, ""},
	} {
		t.Run(c.name, func(t *testing.T) {
			st, slot := held(t, c.adopt)
			if err := st.RenewContainerNetnsSlot(ctx, slot.SlotID, "sb-1", slot.NetnsPath, c.ip, later); err != nil {
				t.Fatal(err)
			}
			got, err := st.GetContainerNetnsSlotBySandbox(ctx, "sb-1")
			if err != nil || got == nil {
				t.Fatalf("slot=%+v err=%v", got, err)
			}
			if got.SlotID != slot.SlotID || got.State != slot.State || got.ContainerIP != c.ip || got.NetnsPath != slot.NetnsPath || !got.UpdatedAt.Equal(later) {
				t.Fatalf("after renew: %+v, want %s %s %q at %v", got, slot.SlotID, slot.State, c.ip, later)
			}
			// The other slot is untouched.
			free, _ := st.ListContainerNetnsSlotsByState(ctx, NetnsSlotStateFree)
			if len(free) != 1 || free[0].ContainerIP != "" {
				t.Fatalf("free slots: %+v", free)
			}
			// Again with the same values: the same row, no error.
			if err := st.RenewContainerNetnsSlot(ctx, slot.SlotID, "sb-1", slot.NetnsPath, c.ip, later); err != nil {
				t.Fatalf("a second renew: %v", err)
			}
		})
	}

	t.Run("a caller that lost the slot changes nothing", func(t *testing.T) {
		st, slot := held(t, true)
		for _, c := range []struct{ slotID, sandboxID string }{
			{slot.SlotID, "sb-other"},
			{"aerol-netns-1", "sb-1"},
			{"aerol-netns-9", "sb-1"},
		} {
			if err := st.RenewContainerNetnsSlot(ctx, c.slotID, c.sandboxID, "/run/netns/x", "10.88.0.9", later); !errors.Is(err, ErrNotFound) {
				t.Fatalf("%s/%s: %v, want ErrNotFound", c.slotID, c.sandboxID, err)
			}
		}
		// Released (the sandbox was destroyed meanwhile): not held any more.
		if err := st.ReleaseContainerNetnsSlot(ctx, "sb-1", later); err != nil {
			t.Fatal(err)
		}
		if err := st.RenewContainerNetnsSlot(ctx, slot.SlotID, "sb-1", slot.NetnsPath, "10.88.0.9", later); !errors.Is(err, ErrNotFound) {
			t.Fatalf("after release: %v, want ErrNotFound", err)
		}
		rows, _ := st.ListContainerNetnsSlotsByState(ctx, NetnsSlotStateFree)
		for _, r := range rows {
			if r.ContainerIP == "10.88.0.9" {
				t.Fatalf("a renew wrote a row it does not hold: %+v", r)
			}
		}
	})

	t.Run("bad input", func(t *testing.T) {
		st, slot := held(t, false)
		for _, args := range [][3]string{{"", "sb-1", "/n"}, {slot.SlotID, "", "/n"}, {slot.SlotID, "sb-1", " "}} {
			if err := st.RenewContainerNetnsSlot(ctx, args[0], args[1], args[2], "10.88.0.9", later); err == nil || errors.Is(err, ErrNotFound) {
				t.Fatalf("%q: %v, want a validation error", args, err)
			}
		}
	})
}
