package store

import (
	"context"
	"reflect"
	"testing"
	"time"
)

// TestCellCommandGateLatches (#2691): a latch is kept per cell and gate,
// once: a second latch keeps the first time. It reads back for any of the
// node's cells, survives a reopen of the database, and only a lower takes
// it away, for the cells named.
func TestCellCommandGateLatches(t *testing.T) {
	path := t.TempDir() + "/state.db"
	s, err := Open(path)
	if err != nil {
		t.Fatal(err)
	}
	ctx := context.Background()
	t0 := time.Date(2026, 12, 30, 10, 0, 0, 0, time.UTC)
	if got, err := s.CellCommandGateLatches(ctx, nil); err != nil || got != nil {
		t.Fatalf("no cells = %v, %v", got, err)
	}
	if err := s.LatchCellCommandGate(ctx, nil, "CommandCallsStamped", 53, t0); err == nil {
		t.Fatal("a latch with no cell was kept")
	}
	if err := s.LatchCellCommandGate(ctx, []string{"sha256:a"}, " ", 53, t0); err == nil {
		t.Fatal("a latch with no gate was kept")
	}
	if err := s.LatchCellCommandGate(ctx, []string{"sha256:a", "sha256:b"}, "CommandCallsStamped", 53, t0); err != nil {
		t.Fatal(err)
	}
	if err := s.LatchCellCommandGate(ctx, []string{"sha256:a"}, "CommandCallsStamped", 53, t0.Add(time.Hour)); err != nil {
		t.Fatal(err)
	}
	if err := s.LatchCellCommandGate(ctx, []string{"sha256:a"}, "CommandCallsTimed", 55, t0.Add(time.Minute)); err != nil {
		t.Fatal(err)
	}
	if err := s.LatchCellCommandGate(ctx, []string{"sha256:other"}, "CommandCallsTimed", 55, t0); err != nil {
		t.Fatal(err)
	}
	if err := s.Close(); err != nil {
		t.Fatal(err)
	}
	s, err = Open(path)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = s.Close() })
	got, err := s.CellCommandGateLatches(ctx, []string{"sha256:a", "sha256:b"})
	want := []CellCommandGateLatch{
		{Cell: "sha256:a", Gate: "CommandCallsStamped", Version: 53, LatchedAt: time.UnixMilli(t0.UnixMilli())},
		{Cell: "sha256:a", Gate: "CommandCallsTimed", Version: 55, LatchedAt: time.UnixMilli(t0.Add(time.Minute).UnixMilli())},
		{Cell: "sha256:b", Gate: "CommandCallsStamped", Version: 53, LatchedAt: time.UnixMilli(t0.UnixMilli())},
	}
	if err != nil || !reflect.DeepEqual(got, want) {
		t.Fatalf("after a reopen = %+v, %v; want %+v (another cell's row not read, the first time kept)", got, err, want)
	}
	if n, err := s.LowerCellCommandGate(ctx, nil, "CommandCallsStamped"); err != nil || n != 0 {
		t.Fatalf("lower with no cells = %d, %v", n, err)
	}
	if n, err := s.LowerCellCommandGate(ctx, []string{"sha256:a", "sha256:b"}, "CommandCallsStamped"); err != nil || n != 2 {
		t.Fatalf("lower = %d, %v; want 2 rows", n, err)
	}
	got, err = s.CellCommandGateLatches(ctx, []string{"sha256:a", "sha256:b", "sha256:other"})
	if err != nil || len(got) != 2 || got[0].Gate != "CommandCallsTimed" || got[1].Cell != "sha256:other" {
		t.Fatalf("after the lower = %+v, %v; want only the timed latches", got, err)
	}
}

// A closed database answers every latch call with an error, never with
// "no latch".
func TestCellCommandGateLatchesOnAClosedStore(t *testing.T) {
	s, err := Open(t.TempDir() + "/state.db")
	if err != nil {
		t.Fatal(err)
	}
	_ = s.Close()
	ctx := context.Background()
	cells := []string{"sha256:a"}
	if _, err := s.CellCommandGateLatches(ctx, cells); err == nil {
		t.Fatal("a read of a closed store did not fail")
	}
	if err := s.LatchCellCommandGate(ctx, cells, "CommandCallsStamped", 53, time.Now()); err == nil {
		t.Fatal("a latch on a closed store did not fail")
	}
	if _, err := s.LowerCellCommandGate(ctx, cells, "CommandCallsStamped"); err == nil {
		t.Fatal("a lowering on a closed store did not fail")
	}
}
