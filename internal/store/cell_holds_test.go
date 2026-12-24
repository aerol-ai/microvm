package store

import (
	"context"
	"errors"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// The cell holds' layer 2 (the cut-off design note, 9.6): an open journal
// row holds its id, every store delete of a held id is refused without the
// act token, and with it the row delete closes the id's open rows as
// deleted in its own transaction.

func TestCellHeldFollowsOpenJournalStates(t *testing.T) {
	ctx := context.Background()
	st := newTestStore(t)
	for _, tc := range []struct {
		state string
		held  bool
	}{
		{CutoffJournalPending, true},
		{CutoffJournalHeld, true},
		{CutoffJournalLost, true},
		{CutoffJournalRegistered, false},
		{CutoffJournalDeleted, false},
		{CutoffJournalClosed, false},
	} {
		t.Run(tc.state, func(t *testing.T) {
			id := "sb-" + tc.state
			if err := st.InsertCutoffJournalRow(ctx, CutoffJournalRow{SandboxID: id, IncarnationID: "inc-1", State: tc.state}); err != nil {
				t.Fatal(err)
			}
			if got := st.CellHeld(id); got != tc.held {
				t.Fatalf("CellHeld(%s) = %v, want %v", id, got, tc.held)
			}
		})
	}
	if st.CellHeld("sb-none") {
		t.Fatal("an id with no journal row is held")
	}
	if err := st.InsertCutoffJournalRow(ctx, CutoffJournalRow{SandboxID: "sb-x", IncarnationID: "inc-1", State: "made-up"}); err == nil {
		t.Fatal("an unknown state was written")
	}
	if err := st.InsertCutoffJournalRow(ctx, CutoffJournalRow{SandboxID: "", IncarnationID: "inc-1", State: CutoffJournalPending}); err == nil {
		t.Fatal("a row with no sandbox id was written")
	}
}

// A failed insert (here a duplicate key) must not leave the guard's
// counter raised, or every later delete on the node would pay a probe.
func TestCellHoldsCounterSurvivesAFailedInsert(t *testing.T) {
	ctx := context.Background()
	st := newTestStore(t)
	row := CutoffJournalRow{SandboxID: "sb-dup", IncarnationID: "inc-1", State: CutoffJournalPending}
	if err := st.InsertCutoffJournalRow(ctx, row); err != nil {
		t.Fatal(err)
	}
	if err := st.InsertCutoffJournalRow(ctx, row); err == nil {
		t.Fatal("a duplicate (id, incarnation) was written")
	}
	if got := st.holds.maybe.Load(); got != 1 {
		t.Fatalf("open-row counter = %d after one row and one failed insert, want 1", got)
	}
}

func TestDeleteLifetimeRefusesAHeldIDWithoutTheToken(t *testing.T) {
	ctx := context.Background()
	st := newTestStore(t)
	sb := sampleSandbox("sb-held")
	sb.AuditIncarnationID = "inc-1"
	if err := st.Create(ctx, sb); err != nil {
		t.Fatal(err)
	}
	if err := st.InsertCutoffJournalRow(ctx, CutoffJournalRow{SandboxID: "sb-held", IncarnationID: "inc-1", State: CutoffJournalPending}); err != nil {
		t.Fatal(err)
	}

	removed, err := st.DeleteLifetime(ctx, "sb-held", "inc-1")
	if !errors.Is(err, ErrCellHeld) || removed {
		t.Fatalf("DeleteLifetime without the token = %v, %v; want false, ErrCellHeld", removed, err)
	}
	if _, err := st.Get(ctx, "sb-held"); err != nil {
		t.Fatalf("the held sandbox's row is gone after a refused delete: %v", err)
	}
	if !st.CellHeld("sb-held") {
		t.Fatal("a refused delete released the hold")
	}

	removed, err = st.DeleteLifetime(WithCellLocalDecision(ctx, "user_delete"), "sb-held", "inc-1")
	if err != nil || !removed {
		t.Fatalf("DeleteLifetime with the token = %v, %v; want true, nil", removed, err)
	}
	if st.CellHeld("sb-held") {
		t.Fatal("the hold outlived the row delete that closed it")
	}
	rows, err := st.CutoffJournalRowsFor(ctx, "sb-held")
	if err != nil {
		t.Fatal(err)
	}
	if len(rows) != 1 || rows[0].State != CutoffJournalDeleted || rows[0].Reason != "user_delete" {
		t.Fatalf("journal after the local delete = %+v, want one deleted row with reason user_delete", rows)
	}
	if got := st.holds.maybe.Load(); got != 0 {
		t.Fatalf("open-row counter = %d after the only open row closed, want 0", got)
	}
}

// A delete that matches no row (a stale lifetime) must not close the
// journal rows: its transaction rolls back with the close in it.
func TestDeleteLifetimeThatMissesKeepsTheJournalOpen(t *testing.T) {
	ctx := context.Background()
	st := newTestStore(t)
	sb := sampleSandbox("sb-miss")
	sb.AuditIncarnationID = "inc-new"
	if err := st.Create(ctx, sb); err != nil {
		t.Fatal(err)
	}
	if err := st.InsertCutoffJournalRow(ctx, CutoffJournalRow{SandboxID: "sb-miss", IncarnationID: "inc-new", State: CutoffJournalPending}); err != nil {
		t.Fatal(err)
	}
	removed, err := st.DeleteLifetime(WithCellLocalDecision(ctx, "user_delete"), "sb-miss", "inc-old")
	if err != nil || removed {
		t.Fatalf("stale DeleteLifetime = %v, %v; want false, nil", removed, err)
	}
	if !st.CellHeld("sb-miss") {
		t.Fatal("a delete that removed nothing released the hold")
	}
	rows, err := st.CutoffJournalRowsFor(ctx, "sb-miss")
	if err != nil {
		t.Fatal(err)
	}
	if len(rows) != 1 || rows[0].State != CutoffJournalPending {
		t.Fatalf("journal after a missed delete = %+v, want the pending row", rows)
	}
}

// While one id is held the guard probes every delete, and must let an id
// with no open row go without the token.
func TestCellGuardLetsAnUnheldIDGoWhileAnotherIsHeld(t *testing.T) {
	ctx := context.Background()
	st := newTestStore(t)
	if err := st.InsertCutoffJournalRow(ctx, CutoffJournalRow{SandboxID: "sb-held", IncarnationID: "inc-1", State: CutoffJournalPending}); err != nil {
		t.Fatal(err)
	}
	sb := sampleSandbox("sb-free")
	sb.AuditIncarnationID = "inc-1"
	if err := st.Create(ctx, sb); err != nil {
		t.Fatal(err)
	}
	removed, err := st.DeleteLifetime(ctx, "sb-free", "inc-1")
	if err != nil || !removed {
		t.Fatalf("DeleteLifetime of an id that is not held = %v, %v; want true, nil", removed, err)
	}
	if !st.CellHeld("sb-held") || st.holds.maybe.Load() != 1 {
		t.Fatalf("another id's delete changed the hold: held=%v counter=%d", st.CellHeld("sb-held"), st.holds.maybe.Load())
	}
}

// The audit binding reads the incarnation of a held id's open row: the
// newest when there were two, none for an id that is not held, none for a
// row closed since memory said held, and a read error as an error.
func TestOpenCutoffJournalIncarnation(t *testing.T) {
	ctx := context.Background()
	st := newTestStore(t)
	if inc, held, err := st.OpenCutoffJournalIncarnation(ctx, "sb-none"); err != nil || held || inc != "" {
		t.Fatalf("an id with no row = %q, %v, %v; want not held", inc, held, err)
	}
	old := time.Now().UTC().Add(-time.Minute)
	for _, row := range []CutoffJournalRow{
		{SandboxID: "sb-two", IncarnationID: "inc-old", State: CutoffJournalHeld, CreatedAt: old},
		{SandboxID: "sb-two", IncarnationID: "inc-new", State: CutoffJournalPending, CreatedAt: old.Add(time.Second)},
		{SandboxID: "sb-gone", IncarnationID: "inc-1", State: CutoffJournalPending},
	} {
		if err := st.InsertCutoffJournalRow(ctx, row); err != nil {
			t.Fatal(err)
		}
	}
	if inc, held, err := st.OpenCutoffJournalIncarnation(ctx, " sb-two "); err != nil || !held || inc != "inc-new" {
		t.Fatalf("two open rows = %q, %v, %v; want inc-new, held", inc, held, err)
	}
	// Closed in the table behind memory's back: the read wins.
	if _, err := st.db.ExecContext(ctx, `UPDATE cutoff_journal SET state = ? WHERE sandbox_id = ?`, CutoffJournalRegistered, "sb-gone"); err != nil {
		t.Fatal(err)
	}
	if inc, held, err := st.OpenCutoffJournalIncarnation(ctx, "sb-gone"); err != nil || held || inc != "" {
		t.Fatalf("a row closed since = %q, %v, %v; want not held", inc, held, err)
	}
	cancelled, cancel := context.WithCancel(ctx)
	cancel()
	if _, held, err := st.OpenCutoffJournalIncarnation(cancelled, "sb-two"); err == nil || held {
		t.Fatalf("a failed read = held %v, err %v; want an error", held, err)
	}
}

// The secrets steps run before the row delete: they refuse a held id
// without the token, and with it leave the journal for the row delete.
func TestClusterSecretDeletesRefuseAHeldIDWithoutTheToken(t *testing.T) {
	ctx := context.Background()
	st := newTestStore(t)
	if err := st.InsertCutoffJournalRow(ctx, CutoffJournalRow{SandboxID: "sb-sec", IncarnationID: "inc-1", State: CutoffJournalHeld}); err != nil {
		t.Fatal(err)
	}
	steps := map[string]func(context.Context) error{
		"DeleteClusterSecretRowsForIncarnation": func(ctx context.Context) error {
			return st.DeleteClusterSecretRowsForIncarnation(ctx, "sb-sec", "inc-1")
		},
		"DeleteClusterSecretsOriginatorWithOutbox": func(ctx context.Context) error {
			_, err := st.DeleteClusterSecretsOriginatorWithOutbox(ctx, "sb-sec", "inc-1", nil)
			return err
		},
	}
	for name, step := range steps {
		t.Run(name, func(t *testing.T) {
			if err := step(ctx); !errors.Is(err, ErrCellHeld) {
				t.Fatalf("without the token: %v, want ErrCellHeld", err)
			}
			if err := step(WithCellLocalDecision(ctx, "runtime_gone")); err != nil {
				t.Fatalf("with the token: %v", err)
			}
			if !st.CellHeld("sb-sec") {
				t.Fatal("a secrets step closed the hold; only the row delete may")
			}
		})
	}
	if err := st.DeleteClusterSecretRowsForIncarnation(ctx, "sb-free", "inc-1"); err != nil {
		t.Fatalf("an id that is not held: %v", err)
	}
}

// The holds are durable: a reopened store loads every open row, and the
// guard refuses again at once.
func TestCellHoldsSurviveAReopen(t *testing.T) {
	ctx := context.Background()
	path := filepath.Join(t.TempDir(), "state.db")
	st, err := Open(path)
	if err != nil {
		t.Fatal(err)
	}
	sb := sampleSandbox("sb-boot")
	sb.AuditIncarnationID = "inc-1"
	if err := st.Create(ctx, sb); err != nil {
		t.Fatal(err)
	}
	for _, row := range []CutoffJournalRow{
		{SandboxID: "sb-boot", IncarnationID: "inc-1", State: CutoffJournalPending},
		{SandboxID: "sb-done", IncarnationID: "inc-1", State: CutoffJournalRegistered},
	} {
		if err := st.InsertCutoffJournalRow(ctx, row); err != nil {
			t.Fatal(err)
		}
	}
	if err := st.Close(); err != nil {
		t.Fatal(err)
	}

	st, err = Open(path)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = st.Close() })
	if !st.CellHeld("sb-boot") || st.CellHeld("sb-done") {
		t.Fatalf("after reopen: held(sb-boot) = %v, held(sb-done) = %v; want true, false", st.CellHeld("sb-boot"), st.CellHeld("sb-done"))
	}
	if _, err := st.DeleteLifetime(ctx, "sb-boot", "inc-1"); !errors.Is(err, ErrCellHeld) {
		t.Fatalf("DeleteLifetime after reopen: %v, want ErrCellHeld", err)
	}
}

// The open-time load and the guard's probe read only open rows, through
// the partial index: never a scan of every row the journal ever held.
func TestCellHoldQueriesUseTheOpenIndex(t *testing.T) {
	st := newTestStore(t)
	for name, q := range map[string]struct {
		sql  string
		args []any
	}{
		"load":  {cellHoldsLoadSQL, nil},
		"probe": {cellHoldProbeSQL, []any{"sb-1"}},
	} {
		plan := queryPlan(t, st, q.sql, q.args)
		if !strings.Contains(plan, "idx_cutoff_journal_open") {
			t.Fatalf("%s plan = %q, want idx_cutoff_journal_open", name, plan)
		}
	}
}

func TestCellLocalDecisionToken(t *testing.T) {
	if _, ok := CellLocalDecision(context.Background()); ok {
		t.Fatal("a bare ctx carries the token")
	}
	if reason, ok := CellLocalDecision(WithCellLocalDecision(context.Background(), " auto_delete ")); !ok || reason != "auto_delete" {
		t.Fatalf("token = %q, %v; want auto_delete, true", reason, ok)
	}
	if reason, _ := CellLocalDecision(WithCellLocalDecision(context.Background(), "")); reason != "local" {
		t.Fatalf("empty reason = %q, want local", reason)
	}
	var nilCtx context.Context
	if _, ok := CellLocalDecision(nilCtx); ok {
		t.Fatal("a nil ctx carries the token")
	}
	var nilStore *Store
	if nilStore.CellHeld("sb") {
		t.Fatal("a nil store holds an id")
	}
}
