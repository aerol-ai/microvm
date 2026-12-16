package netns

import (
	"context"
	"strings"
	"testing"
	"time"
)

func TestNetnsNameUsesRecordedPath(t *testing.T) {
	// Callers outside the pool (the root helper) name a namespace by the
	// recorded path, not the sandbox that later claimed the slot.
	got := Slot{NetnsPath: "/run/netns/sb-1", SandboxID: "other", SlotID: "aerol-netns-0"}.NetnsName()
	if got != "sb-1" {
		t.Fatalf("NetnsName = %q", got)
	}
}

func TestSeedStoreError(t *testing.T) {
	st := openTestStore(t)
	p := New(st)
	if err := st.Close(); err != nil {
		t.Fatal(err)
	}
	err := p.Seed(context.Background(), SeedConfig{PoolSize: 1}, time.Now())
	if err == nil || !strings.Contains(err.Error(), "seed slot") {
		t.Fatalf("Seed = %v", err)
	}
}

func TestTopUpNilGuards(t *testing.T) {
	ctx := context.Background()
	(*Refiller)(nil).topUp(ctx)
	(&Refiller{}).topUp(ctx)
	(&Refiller{pool: New(openTestStore(t))}).topUp(ctx)
}

func TestAddressLookupsStoreError(t *testing.T) {
	st := openTestStore(t)
	h := NewRuntimeHandoff(New(st), nil)
	if err := st.Close(); err != nil {
		t.Fatal(err)
	}
	ctx := context.Background()
	if _, err := h.AddressInPool(ctx, "10.88.0.2"); err == nil {
		t.Fatal("want AddressInPool store error")
	}
	if _, _, err := h.AddressHolder(ctx, "10.88.0.2"); err == nil {
		t.Fatal("want AddressHolder store error")
	}
}

// With no host, ReleaseOwned only frees the row. The host teardown is the
// caller's, and there is nothing here to remove.
func TestReleaseOwnedWithoutHost(t *testing.T) {
	p := testPool(t, 1)
	ctx := context.Background()
	now := time.Unix(1, 0).UTC()
	if _, err := p.Reserve(ctx, "sb-1", now); err != nil {
		t.Fatal(err)
	}
	if _, err := NewRuntimeHandoff(p, nil).ReleaseOwned(ctx, "sb-1", "", nil); err != nil {
		t.Fatal(err)
	}
	if s, err := p.Get(ctx, "sb-1"); err != nil || s != nil {
		t.Fatalf("slot after release = %+v, %v", s, err)
	}
}

// The second read is under the slot lock. Closing the store in the test
// hook is the only way that read fails after the first one succeeded.
func TestReleaseOwnedSecondReadStoreError(t *testing.T) {
	st := openTestStore(t)
	p := New(st)
	ctx := context.Background()
	now := time.Unix(2, 0).UTC()
	if err := p.Seed(ctx, SeedConfig{PoolSize: 1}, now); err != nil {
		t.Fatal(err)
	}
	if _, err := p.Reserve(ctx, "sb-1", now); err != nil {
		t.Fatal(err)
	}
	prev := releaseAfterGet
	t.Cleanup(func() { releaseAfterGet = prev })
	releaseAfterGet = func(string) { _ = st.Close() }
	if _, err := NewRuntimeHandoff(p, NewFakeHost()).ReleaseOwned(ctx, "sb-1", "", nil); err == nil {
		t.Fatal("want store error on the locked re-read")
	}
}

// Build re-reads the reservation under the slot lock. Releasing it while
// that lock is held is the concurrent-create window the re-read exists for.
func TestBuildSeesReservationReleasedUnderLock(t *testing.T) {
	p := testPool(t, 1)
	ctx := context.Background()
	now := time.Unix(3, 0).UTC()
	unlock := p.lockSlot("aerol-netns-0")
	unlocked := false
	defer func() {
		if !unlocked {
			unlock()
		}
	}()
	errCh := make(chan error, 1)
	go func() {
		_, err := NewBuilder(p, NewFakeHost()).Build(ctx, "sb-lock")
		errCh <- err
	}()
	deadline := time.Now().Add(2 * time.Second)
	for {
		s, err := p.Get(ctx, "sb-lock")
		if err == nil && s != nil && s.SlotID == "aerol-netns-0" {
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("build did not reserve")
		}
		time.Sleep(5 * time.Millisecond)
	}
	if err := p.Release(ctx, "sb-lock", now); err != nil {
		t.Fatal(err)
	}
	unlocked = true
	unlock()
	select {
	case err := <-errCh:
		if err == nil || !strings.Contains(err.Error(), "released concurrently") {
			t.Fatalf("Build = %v", err)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("build did not finish")
	}
}

// Same window, but the store is gone, so the re-read errors instead of
// finding the reservation missing.
func TestBuildRereadStoreError(t *testing.T) {
	st := openTestStore(t)
	p := New(st)
	ctx := context.Background()
	now := time.Unix(4, 0).UTC()
	if err := p.Seed(ctx, SeedConfig{PoolSize: 1}, now); err != nil {
		t.Fatal(err)
	}
	unlock := p.lockSlot("aerol-netns-0")
	unlocked := false
	defer func() {
		if !unlocked {
			unlock()
		}
	}()
	errCh := make(chan error, 1)
	go func() {
		_, err := NewBuilder(p, NewFakeHost()).Build(ctx, "sb-lock")
		errCh <- err
	}()
	deadline := time.Now().Add(2 * time.Second)
	for {
		s, err := p.Get(ctx, "sb-lock")
		if err == nil && s != nil {
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("build did not reserve")
		}
		time.Sleep(5 * time.Millisecond)
	}
	if err := st.Close(); err != nil {
		t.Fatal(err)
	}
	unlocked = true
	unlock()
	select {
	case err := <-errCh:
		if err == nil {
			t.Fatal("want store error on the locked re-read")
		}
	case <-time.After(3 * time.Second):
		t.Fatal("build did not finish")
	}
}
