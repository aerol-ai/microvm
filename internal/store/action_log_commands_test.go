package store

import (
	"context"
	"testing"
	"time"
)

// TestCellCommandRecords: a command is kept pending, read back oldest
// first up to a time, decided once, and pruned only once matched or
// unverified: an unlogged record is the evidence and stays.
func TestCellCommandRecords(t *testing.T) {
	s := newTestStore(t)
	ctx := context.Background()
	t0 := time.Date(2026, 12, 29, 10, 0, 0, 0, time.UTC)
	if _, err := s.RecordCellCommand(ctx, CellCommandRecord{ReceivedAt: t0}); err == nil {
		t.Fatal("a record with no route was kept")
	}
	if _, err := s.RecordCellCommand(ctx, CellCommandRecord{Route: "POST /v1/cluster/nodes/{id}/move"}); err == nil {
		t.Fatal("a record with no time was kept")
	}
	var ids []int64
	for i, call := range []string{"call-a", "", "call-c"} {
		id, err := s.RecordCellCommand(ctx, CellCommandRecord{CallID: call, Route: "POST /v1/cluster/nodes/{id}/move",
			Target: "/v1/cluster/nodes/w-1/move", ReceivedAt: t0.Add(time.Duration(i) * time.Minute), ExpectCall: i != 1})
		if err != nil {
			t.Fatal(err)
		}
		ids = append(ids, id)
	}
	got, err := s.PendingCellCommands(ctx, t0.Add(time.Minute), 10)
	if err != nil || len(got) != 2 || got[0].ID != ids[0] || got[1].ID != ids[1] {
		t.Fatalf("pending by t0+1m = %+v, %v", got, err)
	}
	if r := got[0]; r.CallID != "call-a" || !r.ExpectCall || r.State != CellCommandPending || !r.ReceivedAt.Equal(t0) ||
		r.Target != "/v1/cluster/nodes/w-1/move" || !r.DecidedAt.IsZero() {
		t.Fatalf("record = %+v", r)
	}
	if got[1].ExpectCall {
		t.Fatal("expect_call did not read back false")
	}
	if got, _ := s.PendingCellCommands(ctx, t0.Add(time.Hour), 1); len(got) != 1 || got[0].ID != ids[0] {
		t.Fatalf("limit 1 = %+v", got)
	}
	if n, err := s.PendingCellCommandCount(ctx); err != nil || n != 3 {
		t.Fatalf("pending count = %d, %v", n, err)
	}

	decided := t0.Add(2 * time.Hour)
	if _, err := s.DecideCellCommand(ctx, ids[0], CellCommandPending, 0, decided); err == nil {
		t.Fatal("a record moved back to pending")
	}
	for _, d := range []struct {
		id    int64
		state string
		seq   uint64
	}{{ids[0], CellCommandMatched, 7}, {ids[1], CellCommandUnlogged, 0}, {ids[2], CellCommandUnverified, 0}} {
		if ok, err := s.DecideCellCommand(ctx, d.id, d.state, d.seq, decided); !ok || err != nil {
			t.Fatalf("decide %d %s = %v, %v", d.id, d.state, ok, err)
		}
	}
	if ok, err := s.DecideCellCommand(ctx, ids[0], CellCommandUnlogged, 0, decided); ok || err != nil {
		t.Fatalf("a second decision = %v, %v", ok, err)
	}
	if n, _ := s.PendingCellCommandCount(ctx); n != 0 {
		t.Fatalf("pending after the decisions = %d", n)
	}
	if n, err := s.PruneCellCommands(ctx, decided); err != nil || n != 0 {
		t.Fatalf("prune before the decisions = %d, %v", n, err)
	}
	if n, err := s.PruneCellCommands(ctx, decided.Add(time.Second)); err != nil || n != 2 {
		t.Fatalf("prune after = %d, %v", n, err)
	}
	var left string
	if err := s.db.QueryRowContext(ctx, `SELECT state FROM cell_command_records`).Scan(&left); err != nil || left != CellCommandUnlogged {
		t.Fatalf("the row left = %q, %v", left, err)
	}
}

// TestActionLogCallIndex: a pass adds its call ids (the first event of a
// call stays), the first pass starts the coverage, a pass that read the
// cell to its end moves CaughtUpAt forward only, and a prune moves the
// coverage up to its cutoff.
func TestActionLogCallIndex(t *testing.T) {
	s := newTestStore(t)
	ctx := context.Background()
	t0 := time.Date(2026, 12, 29, 10, 0, 0, 0, time.UTC)
	if _, ok, err := s.ActionLogIndexStateNow(ctx); ok || err != nil {
		t.Fatalf("state before any pass = %v, %v", ok, err)
	}
	if err := s.IndexActionLogCalls(ctx, ActionLogIndexPass{Started: t0}); err == nil {
		t.Fatal("a pass with no cell was kept")
	}
	if err := s.IndexActionLogCalls(ctx, ActionLogIndexPass{Cell: "cell-a"}); err == nil {
		t.Fatal("a pass with no start was kept")
	}
	if err := s.IndexActionLogCalls(ctx, ActionLogIndexPass{Cell: "cell-a", Started: t0, Now: t0,
		Entries: []ActionLogCallIndexEntry{{CallID: "call-a", Route: "POST /a", Seq: 1}, {CallID: "", Seq: 2}, {CallID: "call-a", Route: "POST /other", Seq: 3}}}); err != nil {
		t.Fatal(err)
	}
	st, ok, err := s.ActionLogIndexStateNow(ctx)
	if !ok || err != nil || st.Cell != "cell-a" || !st.CoveredSince.Equal(t0) || !st.CaughtUpAt.IsZero() {
		t.Fatalf("state after the first pass = %+v, %v, %v", st, ok, err)
	}
	if err := s.IndexActionLogCalls(ctx, ActionLogIndexPass{Cell: "cell-a", Started: t0.Add(time.Minute), CaughtUp: true, Now: t0.Add(time.Minute),
		Entries: []ActionLogCallIndexEntry{{CallID: "call-b", Seq: 4}}}); err != nil {
		t.Fatal(err)
	}
	// An older pass that caught up does not move CaughtUpAt back.
	if err := s.IndexActionLogCalls(ctx, ActionLogIndexPass{Cell: "cell-a", Started: t0.Add(30 * time.Second), CaughtUp: true, Now: t0.Add(2 * time.Minute)}); err != nil {
		t.Fatal(err)
	}
	st, _, _ = s.ActionLogIndexStateNow(ctx)
	if !st.CoveredSince.Equal(t0) || !st.CaughtUpAt.Equal(t0.Add(time.Minute)) {
		t.Fatalf("state after the caught-up pass = %+v", st)
	}
	// A call id keeps its first event, route and number.
	got, err := s.ActionLogCallsIndexed(ctx, []string{"call-a", "call-b", "call-x"})
	if err != nil || len(got) != 2 || got["call-a"] != (ActionLogCallIndexEntry{CallID: "call-a", Route: "POST /a", Seq: 1}) ||
		got["call-b"] != (ActionLogCallIndexEntry{CallID: "call-b", Seq: 4}) {
		t.Fatalf("indexed = %v, %v", got, err)
	}
	if n, err := s.PruneActionLogCallIndex(ctx, t0.Add(30*time.Second)); err != nil || n != 1 {
		t.Fatalf("prune = %d, %v", n, err)
	}
	st, _, _ = s.ActionLogIndexStateNow(ctx)
	if !st.CoveredSince.Equal(t0.Add(30 * time.Second)) {
		t.Fatalf("coverage after the prune = %v", st.CoveredSince)
	}
	if got, _ := s.ActionLogCallsIndexed(ctx, []string{"call-a", "call-b"}); len(got) != 1 || got["call-b"].Seq != 4 {
		t.Fatalf("indexed after the prune = %v", got)
	}

	// A pass that may have passed events it did not index starts the
	// coverage again, and never moves it back.
	if err := s.IndexActionLogCalls(ctx, ActionLogIndexPass{Cell: "cell-a", Started: t0.Add(3 * time.Minute), Restart: true, Now: t0.Add(3 * time.Minute)}); err != nil {
		t.Fatal(err)
	}
	if err := s.IndexActionLogCalls(ctx, ActionLogIndexPass{Cell: "cell-a", Started: t0.Add(2 * time.Minute), Restart: true, Now: t0.Add(3 * time.Minute)}); err != nil {
		t.Fatal(err)
	}
	st, _, _ = s.ActionLogIndexStateNow(ctx)
	if !st.CoveredSince.Equal(t0.Add(3*time.Minute)) || !st.CaughtUpAt.Equal(t0.Add(time.Minute)) {
		t.Fatalf("state after the restarts = %+v", st)
	}
	// Another cell's stream starts the coverage, and the old cell's end is
	// not this one's.
	if err := s.IndexActionLogCalls(ctx, ActionLogIndexPass{Cell: "cell-b", Started: t0.Add(4 * time.Minute), Now: t0.Add(4 * time.Minute)}); err != nil {
		t.Fatal(err)
	}
	st, _, _ = s.ActionLogIndexStateNow(ctx)
	if st.Cell != "cell-b" || !st.CoveredSince.Equal(t0.Add(4*time.Minute)) || !st.CaughtUpAt.IsZero() {
		t.Fatalf("state after the change of cell = %+v", st)
	}
}

// TestActionLogCommandStoreErrors: each method reports a closed store.
func TestActionLogCommandStoreErrors(t *testing.T) {
	s := newTestStore(t)
	ctx := context.Background()
	now := time.Now()
	_ = s.Close()
	if _, err := s.RecordCellCommand(ctx, CellCommandRecord{Route: "r", ReceivedAt: now}); err == nil {
		t.Error("record on a closed store")
	}
	if _, err := s.PendingCellCommands(ctx, now, 1); err == nil {
		t.Error("pending on a closed store")
	}
	if _, err := s.DecideCellCommand(ctx, 1, CellCommandMatched, 1, now); err == nil {
		t.Error("decide on a closed store")
	}
	if _, err := s.PendingCellCommandCount(ctx); err == nil {
		t.Error("count on a closed store")
	}
	if _, err := s.PruneCellCommands(ctx, now); err == nil {
		t.Error("prune on a closed store")
	}
	if err := s.IndexActionLogCalls(ctx, ActionLogIndexPass{Cell: "c", Started: now, CaughtUp: true, Now: now}); err == nil {
		t.Error("index on a closed store")
	}
	if _, err := s.ActionLogCallsIndexed(ctx, []string{"c"}); err == nil {
		t.Error("indexed on a closed store")
	}
	if _, _, err := s.ActionLogIndexStateNow(ctx); err == nil {
		t.Error("state on a closed store")
	}
	if _, err := s.PruneActionLogCallIndex(ctx, now); err == nil {
		t.Error("prune index on a closed store")
	}
}
