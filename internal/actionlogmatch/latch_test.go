package actionlogmatch

import (
	"context"
	"errors"
	"expvar"
	"fmt"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/aerol-ai/microvm/internal/store"
)

// latchStore is the node's store with failures to switch on.
type latchStore struct {
	*store.Store
	readErr, writeErr, lowerErr error
}

func (s *latchStore) CellCommandGateLatches(ctx context.Context, cells []string) ([]store.CellCommandGateLatch, error) {
	if s.readErr != nil {
		return nil, s.readErr
	}
	return s.Store.CellCommandGateLatches(ctx, cells)
}

func (s *latchStore) LatchCellCommandGate(ctx context.Context, cells []string, gate string, version int, at time.Time) error {
	if s.writeErr != nil {
		return s.writeErr
	}
	return s.Store.LatchCellCommandGate(ctx, cells, gate, version, at)
}

func (s *latchStore) LowerCellCommandGate(ctx context.Context, cells []string, gate string) (int64, error) {
	if s.lowerErr != nil {
		return 0, s.lowerErr
	}
	return s.Store.LowerCellCommandGate(ctx, cells, gate)
}

// warnings collects the latch's warnings.
type warnings struct{ lines []string }

func (w *warnings) warn(msg string, args ...any) {
	w.lines = append(w.lines, fmt.Sprintln(append([]any{msg}, args...)...))
}

func (w *warnings) count(sub string) int {
	n := 0
	for _, l := range w.lines {
		if strings.Contains(l, sub) {
			n++
		}
	}
	return n
}

func heldCount(gate string) int64 {
	if v, ok := gateHeldTotal.Get(gate).(*expvar.Int); ok {
		return v.Value()
	}
	return 0
}

func openLatchStore(t *testing.T, path string) *latchStore {
	t.Helper()
	st, err := store.Open(path)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = st.Close() })
	return &latchStore{Store: st}
}

// The latch (#2691): a gate seen on stays on when the cell reports it off,
// counted per command and warned once per drop; a gate never seen on is
// as the cell reports it. It survives a restart of the node (a new latch
// over the same store), carries over a CA rotation, and stays behind when
// the node moves to another cell. Only a lowering takes it away.
func TestGateLatch(t *testing.T) {
	path := filepath.Join(t.TempDir(), "state.db")
	st := openLatchStore(t, path)
	cells := []string{"sha256:cell-a"}
	floor := 55
	w := &warnings{}
	l := NewGateLatch(st, func() []string { return cells }, func() int { return floor }, w.warn)
	t0 := time.Date(2026, 12, 31, 9, 0, 0, 0, time.UTC)
	l.now = func() time.Time { return t0 }
	held0 := heldCount(GateStamped)

	if l.Check(GateTimed, 55, false) {
		t.Fatal("a gate never seen on is on")
	}
	if !l.Check(GateStamped, 53, true) {
		t.Fatal("a gate seen on is off")
	}
	floor = 52
	for i := 0; i < 3; i++ {
		if !l.Check(GateStamped, 53, false) {
			t.Fatal("a latched gate turned off when the cell reported an older version")
		}
	}
	if got := heldCount(GateStamped) - held0; got != 3 {
		t.Fatalf("held count %d, want one per command", got)
	}
	if n := w.count("reported versions went down"); n != 1 || !strings.Contains(w.lines[0], "cell_versions_from 52") || !strings.Contains(w.lines[0], "sha256:cell-a") {
		t.Fatalf("warnings %q, want one naming the gate, the cell and its versions", w.lines)
	}
	if !l.Check(GateStamped, 53, true) || w.count("reports the gate on again") != 1 {
		t.Fatalf("back on: warnings %q", w.lines)
	}
	if !l.Check(GateStamped, 53, false) || w.count("reported versions went down") != 2 {
		t.Fatalf("a second drop is warned again: %q", w.lines)
	}

	// A restart: a new latch over the same store keeps the gate on.
	restarted := NewGateLatch(openLatchStore(t, path), func() []string { return cells }, func() int { return 0 }, w.warn)
	if !restarted.Check(GateStamped, 53, false) {
		t.Fatal("a restart forgot the latch")
	}
	_, state, err := restarted.State(context.Background())
	if err != nil || !state[GateStamped].Latched || !state[GateStamped].LatchedAt.Equal(t0) || !state[GateStamped].Held || state[GateTimed].Latched {
		t.Fatalf("state %+v, %v", state, err)
	}

	// A CA rotation lists both ids: the latch is written for the new one,
	// so it holds once the rotation ends and only the new id is left.
	cells = []string{"sha256:cell-a", "sha256:cell-a2"}
	if !l.Check(GateStamped, 53, false) {
		t.Fatal("the rotation dropped the latch")
	}
	cells = []string{"sha256:cell-a2"}
	if !l.Check(GateStamped, 53, false) {
		t.Fatal("the end of the rotation dropped the latch")
	}

	// A node moved to another cell does not carry it.
	cells = []string{"sha256:cell-b"}
	if l.Check(GateStamped, 53, false) {
		t.Fatal("another cell's latch carried over")
	}

	// Only a lowering takes it away, for the node's cells: from the store
	// and from the latch's memory.
	cells = []string{"sha256:cell-a2"}
	if !l.Check(GateStamped, 53, false) {
		t.Fatal("back in the cell, the latch is gone")
	}
	got, n, err := l.Lower(context.Background(), GateStamped)
	if err != nil || n != 1 || len(got) != 1 {
		t.Fatalf("lower = %v, %d, %v", got, n, err)
	}
	if l.Check(GateStamped, 53, false) {
		t.Fatal("a lowered gate stayed on")
	}
	if !l.Check(GateStamped, 53, true) || !l.Check(GateStamped, 53, false) {
		t.Fatal("a lowered gate seen on again did not latch again")
	}
}

// The latch fails open to the gate as the cell reports it only where it
// cannot know: no store, no cell id, latches that cannot be read. A latch
// whose write failed still holds in memory, and is written on the next
// read of the gate on.
func TestGateLatchFailures(t *testing.T) {
	var none *GateLatch
	if none.Check(GateStamped, 53, false) || !none.Check(GateStamped, 53, true) {
		t.Fatal("a nil latch changed the gate")
	}
	if NewGateLatch(nil, func() []string { return []string{"c"} }, func() int { return 0 }, (&warnings{}).warn).Check(GateStamped, 53, false) {
		t.Fatal("a latch with no store held a gate")
	}
	st := openLatchStore(t, filepath.Join(t.TempDir(), "state.db"))
	w := &warnings{}
	var cells []string
	l := NewGateLatch(st, func() []string { return cells }, func() int { return 0 }, w.warn)
	if l.Check(GateStamped, 53, false) || !l.Check(GateStamped, 53, true) {
		t.Fatal("with no cell id the gate is not as reported")
	}
	if got, state, err := l.State(context.Background()); got != nil || len(state) != 0 || err != nil {
		t.Fatalf("state with no cell = %v, %v, %v", got, state, err)
	}
	if got, n, err := l.Lower(context.Background(), GateStamped); got != nil || n != 0 || err != nil {
		t.Fatalf("lower with no cell = %v, %d, %v", got, n, err)
	}

	cells = []string{"sha256:cell-a"}
	st.readErr = errors.New("disk")
	if l.Check(GateStamped, 53, false) || w.count("not read") != 1 {
		t.Fatalf("an unreadable latch: warnings %q", w.lines)
	}
	if _, _, err := l.State(context.Background()); err == nil {
		t.Fatal("State hid a read error")
	}
	st.readErr, st.writeErr = nil, errors.New("disk full")
	if !l.Check(GateStamped, 53, true) || w.count("not stored") != 1 {
		t.Fatalf("an unstored latch: warnings %q", w.lines)
	}
	if !l.Check(GateStamped, 53, false) {
		t.Fatal("an unstored latch did not hold in memory")
	}
	st.writeErr = nil
	l.Check(GateStamped, 53, true)
	if rows, err := st.Store.CellCommandGateLatches(context.Background(), cells); err != nil || len(rows) != 1 {
		t.Fatalf("the next read of the gate on did not write the latch: %v, %v", rows, err)
	}
	st.lowerErr = errors.New("disk")
	if _, _, err := l.Lower(context.Background(), GateStamped); err == nil {
		t.Fatal("Lower hid a store error")
	}
	if !l.Check(GateStamped, 53, false) {
		t.Fatal("a failed lowering dropped the latch")
	}

	// A rotation whose copy cannot be written keeps the latch and writes
	// it on the next read of the gate on.
	st.lowerErr, st.writeErr = nil, errors.New("disk full")
	cells = []string{"sha256:cell-a", "sha256:cell-a2"}
	if !l.Check(GateStamped, 53, false) {
		t.Fatal("the rotation dropped the latch")
	}
	st.writeErr = nil
	l.Check(GateStamped, 53, true)
	if rows, _ := st.Store.CellCommandGateLatches(context.Background(), []string{"sha256:cell-a2"}); len(rows) != 1 {
		t.Fatalf("the rotation's copy was not written again: %v", rows)
	}
}
