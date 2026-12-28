package store

import (
	"context"
	"errors"
	"fmt"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/aerol-ai/microvm/pkg/models"
)

// Restore holds (plans/cell-generation-id.md, section 11): a reset's
// confirm holds every live local row in the id's own transaction, and the
// holds go through the same set, guard and act token as the cut-off
// journal's.

func restoreHoldStore(t *testing.T) *Store {
	t.Helper()
	ctx := context.Background()
	st := newTestStore(t)
	for _, id := range []string{"sb-live", "sb-gone", "sb-undo"} {
		sb := sampleSandbox(id)
		sb.AuditIncarnationID = "inc-" + id
		if id == "sb-gone" {
			sb.Status = models.SandboxStatusDestroyed
		}
		if err := st.Create(ctx, sb); err != nil {
			t.Fatal(err)
		}
	}
	if err := st.MarkSandboxRollbackPending(ctx, "sb-undo"); err != nil {
		t.Fatal(err)
	}
	if _, err := st.ConfirmCellGeneration(ctx, "gen-a", "none", time.Now()); err != nil {
		t.Fatal(err)
	}
	return st
}

func TestConfirmCellGenerationResetHoldsLiveRows(t *testing.T) {
	ctx := context.Background()
	st := restoreHoldStore(t)

	// An adopt holds nothing.
	if _, err := st.ConfirmCellGenerationReset(ctx, "gen-a2", "none", time.Now(), CellGenerationReset{}); err != nil {
		t.Fatal(err)
	}
	if st.CellHeld("sb-live") {
		t.Fatal("a confirm with no hold held a row")
	}
	if ever, err := st.RestoreHoldsUnder(ctx, "gen-b"); ever || err != nil {
		t.Fatalf("held under gen-b before its reset: %v %v", ever, err)
	}

	g, err := st.ConfirmCellGenerationReset(ctx, "gen-b", "7", time.Now(), CellGenerationReset{Hold: true})
	if err != nil || g.ID != "gen-b" {
		t.Fatalf("reset confirm = %+v, %v", g, err)
	}
	if !st.CellHeld("sb-live") {
		t.Fatal("a live row is not held after the reset")
	}
	if st.CellHeld("sb-gone") || st.CellHeld("sb-undo") {
		t.Fatal("a destroyed or rollback-pending row was held")
	}
	if ever, err := st.RestoreHoldsUnder(ctx, "gen-b"); !ever || err != nil {
		t.Fatalf("held under gen-b = %v %v", ever, err)
	}
	if ever, _ := st.RestoreHoldsUnder(ctx, "gen-x"); ever {
		t.Fatal("held under an id with no reset")
	}
	h, ok, err := st.RestoreHoldFor(ctx, "sb-live")
	if err != nil || !ok {
		t.Fatalf("hold row: %v %v", ok, err)
	}
	if h.GenerationFrom != "gen-a2" || h.GenerationTo != "gen-b" || h.IncarnationID != "inc-sb-live" || h.Reason != RestoreHoldPending || h.State != RestoreHoldOpen {
		t.Fatalf("hold = %+v", h)
	}
	if got := st.holds.maybe.Load(); got != 1 {
		t.Fatalf("open-row counter = %d, want 1", got)
	}
	// The same confirm again (a retry after a crash): one hold, one count.
	if _, err := st.ConfirmCellGenerationReset(ctx, "gen-b", "7", time.Now(), CellGenerationReset{Hold: true}); err != nil {
		t.Fatal(err)
	}
	if got := st.holds.maybe.Load(); got != 1 {
		t.Fatalf("open-row counter after a repeated confirm = %d, want 1", got)
	}
}

func TestRestoreHoldsAcrossTwoResets(t *testing.T) {
	ctx := context.Background()
	st := restoreHoldStore(t)
	first := time.Now().Add(-time.Hour)
	if _, err := st.ConfirmCellGenerationReset(ctx, "gen-b", "7", first, CellGenerationReset{Hold: true}); err != nil {
		t.Fatal(err)
	}
	if err := st.SetRestoreHoldReasons(ctx, "gen-b", map[string]string{"sb-live": RestoreHoldUnplaced}); err != nil {
		t.Fatal(err)
	}
	// A second reset before the first hold ended: the hold keeps its first
	// generation and time, and must be proved again under the new id.
	if _, err := st.ConfirmCellGenerationReset(ctx, "gen-c", "9", time.Now(), CellGenerationReset{Hold: true}); err != nil {
		t.Fatal(err)
	}
	h, _, _ := st.RestoreHoldFor(ctx, "sb-live")
	if h.GenerationFrom != "gen-a" || h.GenerationTo != "gen-c" || h.Reason != RestoreHoldPending || !h.HeldAt.Equal(first.UTC()) {
		t.Fatalf("hold after a second reset = %+v", h)
	}
	// A reason read under the old id leaves the new id's hold pending: a
	// pass under B that raced the reset to C must not decide C's hold.
	if err := st.SetRestoreHoldReasons(ctx, "gen-b", map[string]string{"sb-live": RestoreHoldUnplaced}); err != nil {
		t.Fatal(err)
	}
	if h, _, _ := st.RestoreHoldFor(ctx, "sb-live"); h.Reason != RestoreHoldPending {
		t.Fatalf("a reason under the old id was written on the new hold: %+v", h)
	}
	// A proof read under the old id releases nothing.
	if n, err := st.ReleaseRestoreHolds(ctx, "gen-b", map[string]string{"sb-live": RestoreHoldReleasedPlaced}); err != nil || n != 0 {
		t.Fatalf("release under the old id = %d, %v", n, err)
	}
	if n, err := st.ReleaseRestoreHolds(ctx, "gen-c", map[string]string{"sb-live": RestoreHoldReleasedPlaced, "sb-none": RestoreHoldReleasedPlaced}); err != nil || n != 1 {
		t.Fatalf("release = %d, %v", n, err)
	}
	if st.CellHeld("sb-live") || st.holds.maybe.Load() != 0 {
		t.Fatalf("after the release: held=%v counter=%d", st.CellHeld("sb-live"), st.holds.maybe.Load())
	}
	h, _, _ = st.RestoreHoldFor(ctx, "sb-live")
	if h.State != RestoreHoldReleased || h.CloseReason != RestoreHoldReleasedPlaced || h.ClosedAt.IsZero() {
		t.Fatalf("released hold = %+v", h)
	}
	// A third reset holds the released row again, from the new history.
	if _, err := st.ConfirmCellGenerationReset(ctx, "gen-d", "11", time.Now(), CellGenerationReset{Hold: true}); err != nil {
		t.Fatal(err)
	}
	h, _, _ = st.RestoreHoldFor(ctx, "sb-live")
	if h.State != RestoreHoldOpen || h.GenerationFrom != "gen-c" || h.CloseReason != "" || !h.ClosedAt.IsZero() || !st.CellHeld("sb-live") {
		t.Fatalf("hold opened again = %+v", h)
	}
	counts, err := st.RestoreHoldCounts(ctx)
	if err != nil || counts[RestoreHoldPending] != 1 || len(counts) != 1 {
		t.Fatalf("counts = %v, %v", counts, err)
	}
	open, err := st.OpenRestoreHolds(ctx)
	if err != nil || len(open) != 1 || open[0].SandboxID != "sb-live" {
		t.Fatalf("open holds = %+v, %v", open, err)
	}
	for _, f := range []func() error{
		func() error { _, err := st.ReleaseRestoreHolds(ctx, "gen-d", nil); return err },
		func() error { return st.SetRestoreHoldReasons(ctx, "gen-d", nil) },
	} {
		if err := f(); err != nil {
			t.Fatalf("an empty call: %v", err)
		}
	}
	if _, ok, err := st.RestoreHoldFor(ctx, "sb-none"); ok || err != nil {
		t.Fatalf("a row never held: %v, %v", ok, err)
	}
}

// The guard covers restore holds as it covers journal rows: refused without
// the act token, closed with its reason with it, in the row delete's own
// transaction. Both sources on one id close together.
func TestDeleteLifetimeClosesARestoreHold(t *testing.T) {
	ctx := context.Background()
	st := restoreHoldStore(t)
	if _, err := st.ConfirmCellGenerationReset(ctx, "gen-b", "7", time.Now(), CellGenerationReset{Hold: true}); err != nil {
		t.Fatal(err)
	}
	if err := st.InsertCutoffJournalRow(ctx, CutoffJournalRow{SandboxID: "sb-live", IncarnationID: "inc-sb-live", State: CutoffJournalPending}); err != nil {
		t.Fatal(err)
	}
	if removed, err := st.DeleteLifetime(ctx, "sb-live", "inc-sb-live"); !errors.Is(err, ErrCellHeld) || removed {
		t.Fatalf("delete without the token = %v, %v", removed, err)
	}
	if err := st.DeleteClusterSecretRowsForIncarnation(ctx, "sb-live", "inc-sb-live"); !errors.Is(err, ErrCellHeld) {
		t.Fatalf("secrets delete without the token: %v", err)
	}
	if removed, err := st.DeleteLifetime(WithCellLocalDecision(ctx, "timer"), "sb-live", "inc-sb-live"); err != nil || !removed {
		t.Fatalf("delete with the token = %v, %v", removed, err)
	}
	h, _, _ := st.RestoreHoldFor(ctx, "sb-live")
	if h.State != RestoreHoldClosed || h.CloseReason != "timer" {
		t.Fatalf("hold after the local delete = %+v", h)
	}
	if st.CellHeld("sb-live") || st.holds.maybe.Load() != 0 {
		t.Fatalf("after the delete: held=%v counter=%d", st.CellHeld("sb-live"), st.holds.maybe.Load())
	}
}

// A create in flight when the reset ran is held; its promote then fails,
// and the mark that records its undo closes the hold in the same write
// (plan 11.1: a rollback-pending row is not held). Left open, the hold
// stopped the undo for good. A row never held and a missing row are as
// before, and a hold that cannot close fails the mark whole.
func TestMarkRollbackPendingClosesARestoreHold(t *testing.T) {
	ctx := context.Background()
	st := restoreHoldStore(t)
	if _, err := st.ConfirmCellGenerationReset(ctx, "gen-b", "7", time.Now(), CellGenerationReset{Hold: true}); err != nil {
		t.Fatal(err)
	}
	if !st.CellHeld("sb-live") {
		t.Fatal("the reset did not hold the create in flight")
	}
	if err := st.MarkSandboxRollbackPending(ctx, "sb-live"); err != nil {
		t.Fatal(err)
	}
	h, _, _ := st.RestoreHoldFor(ctx, "sb-live")
	if h.State != RestoreHoldClosed || h.CloseReason != RestoreHoldClosedCreateUndo {
		t.Fatalf("hold after the mark = %+v", h)
	}
	if st.CellHeld("sb-live") || st.holds.maybe.Load() != 0 {
		t.Fatalf("after the mark: held=%v counter=%d", st.CellHeld("sb-live"), st.holds.maybe.Load())
	}
	// The undo now runs: a destroy needs no act token.
	if removed, err := st.DeleteLifetime(ctx, "sb-live", "inc-sb-live"); err != nil || !removed {
		t.Fatalf("the undo's delete = %v, %v", removed, err)
	}
	// A second mark of a row never held, and a missing row.
	if err := st.MarkSandboxRollbackPending(ctx, "sb-undo"); err != nil {
		t.Fatal(err)
	}
	if err := st.MarkSandboxRollbackPending(ctx, "sb-none"); !errors.Is(err, ErrNotFound) {
		t.Fatalf("a missing row = %v", err)
	}

	t.Run("a close that fails", func(t *testing.T) {
		st := restoreHoldStore(t)
		if _, err := st.ConfirmCellGenerationReset(ctx, "gen-b", "7", time.Now(), CellGenerationReset{Hold: true}); err != nil {
			t.Fatal(err)
		}
		if _, err := st.db.ExecContext(ctx, `CREATE TRIGGER planted_close BEFORE UPDATE ON restore_holds BEGIN SELECT RAISE(ABORT, 'planted'); END`); err != nil {
			t.Fatal(err)
		}
		if err := st.MarkSandboxRollbackPending(ctx, "sb-live"); err == nil || !strings.Contains(err.Error(), "close restore hold") {
			t.Fatalf("a mark whose hold cannot close = %v", err)
		}
		sb, err := st.Get(ctx, "sb-live")
		if err != nil || sb.RollbackPending || !st.CellHeld("sb-live") {
			t.Fatalf("a failed mark left the row marked or the hold gone: %+v %v held=%v", sb, err, st.CellHeld("sb-live"))
		}
	})
	t.Run("no table", func(t *testing.T) {
		st := restoreHoldStore(t)
		st.restoreHoldsTable = false
		if err := st.MarkSandboxRollbackPending(ctx, "sb-live"); err != nil {
			t.Fatal(err)
		}
	})
}

// A restore hold alone (no cut-off journal row) stops the secrets steps,
// which run before the row delete, and they leave the hold open for it.
func TestClusterSecretDeletesRefuseARestoreHeldID(t *testing.T) {
	ctx := context.Background()
	st := restoreHoldStore(t)
	if _, err := st.ConfirmCellGenerationReset(ctx, "gen-b", "7", time.Now(), CellGenerationReset{Hold: true}); err != nil {
		t.Fatal(err)
	}
	steps := map[string]func(context.Context) error{
		"DeleteClusterSecretRowsForIncarnation": func(ctx context.Context) error {
			return st.DeleteClusterSecretRowsForIncarnation(ctx, "sb-live", "inc-sb-live")
		},
		"DeleteClusterSecretsOriginatorWithOutbox": func(ctx context.Context) error {
			_, err := st.DeleteClusterSecretsOriginatorWithOutbox(ctx, "sb-live", "inc-sb-live", nil)
			return err
		},
	}
	for name, step := range steps {
		t.Run(name, func(t *testing.T) {
			if err := step(ctx); !errors.Is(err, ErrCellHeld) {
				t.Fatalf("without the token: %v, want ErrCellHeld", err)
			}
			if err := step(WithCellLocalDecision(ctx, "timer")); err != nil {
				t.Fatalf("with the token: %v", err)
			}
			if h, _, _ := st.RestoreHoldFor(ctx, "sb-live"); h.State != RestoreHoldOpen || !st.CellHeld("sb-live") {
				t.Fatalf("a secrets step closed the hold (%+v); only the row delete may", h)
			}
		})
	}
}

// The holds and the id are one transaction: a holds write that fails
// leaves the old id, so the node sees the mismatch and confirms again.
func TestRestoreHoldsAndIDCommitTogether(t *testing.T) {
	ctx := context.Background()
	st := restoreHoldStore(t)
	if _, err := st.db.ExecContext(ctx, `DROP TABLE restore_holds`); err != nil {
		t.Fatal(err)
	}
	if _, err := st.ConfirmCellGenerationReset(ctx, "gen-b", "7", time.Now(), CellGenerationReset{Hold: true}); err == nil {
		t.Fatal("a confirm whose holds failed went ahead")
	}
	if g, _, _ := st.CellGeneration(ctx); g.ID != "gen-a" {
		t.Fatalf("the id moved without its holds: %q", g.ID)
	}
	if got := st.holds.maybe.Load(); got != 0 {
		t.Fatalf("a failed confirm left the counter at %d", got)
	}
	if _, err := st.ConfirmCellGenerationReset(ctx, "gen-b", "7", time.Now(), CellGenerationReset{Hold: true, CarryBase: &CellGenerationCarryBase{}}); err == nil {
		t.Fatal("a carry base with no cut was stored")
	}
}

// The holds fail closed: a reset whose carry base cannot be written
// confirms nothing and holds nothing; a hold row the store never writes
// fails the reads and the open; a guard that cannot probe or close a hold
// refuses the delete; and the set ignores an empty add.
func TestRestoreHoldStoreErrors(t *testing.T) {
	ctx := context.Background()
	now := time.Now()
	planted := func(t *testing.T, st *Store, table, when string) {
		t.Helper()
		if _, err := st.db.ExecContext(ctx, `CREATE TRIGGER planted_`+table+` BEFORE `+when+` ON `+table+` BEGIN SELECT RAISE(ABORT, 'planted'); END`); err != nil {
			t.Fatal(err)
		}
	}
	t.Run("the carry base in a reset", func(t *testing.T) {
		st := restoreHoldStore(t)
		planted(t, st, "cell_generation_carry_base", "INSERT")
		if _, err := st.ConfirmCellGenerationReset(ctx, "gen-b", "7", now, CellGenerationReset{Hold: true, CarryBase: &CellGenerationCarryBase{Cut: "3"}}); err == nil {
			t.Fatal("a reset with a failed base write went ahead")
		}
		if g, _, _ := st.CellGeneration(ctx); g.ID != "gen-a" {
			t.Fatalf("a failed reset confirmed %q", g.ID)
		}
		if holds, err := st.OpenRestoreHolds(ctx); err != nil || len(holds) != 0 || st.CellHeld("sb-live") {
			t.Fatalf("a failed reset left holds: %+v, %v", holds, err)
		}
	})
	t.Run("a row with no id", func(t *testing.T) {
		path := filepath.Join(t.TempDir(), "state.db")
		st, err := Open(path)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := st.db.ExecContext(ctx, `INSERT INTO restore_holds (sandbox_id, generation_to, held_at) VALUES (NULL, 'gen-b', ?)`, now.UTC()); err != nil {
			t.Fatal(err)
		}
		if _, err := st.OpenRestoreHolds(ctx); err == nil {
			t.Fatal("a hold with no id read as fine")
		}
		_ = st.Close()
		if st, err := Open(path); err == nil || !strings.Contains(err.Error(), "load restore holds") {
			if st != nil {
				_ = st.Close()
			}
			t.Fatalf("an open over a hold with no id = %v", err)
		}
	})
	t.Run("a guard with no table", func(t *testing.T) {
		st := restoreHoldStore(t)
		if _, err := st.ConfirmCellGenerationReset(ctx, "gen-b", "7", now, CellGenerationReset{Hold: true}); err != nil {
			t.Fatal(err)
		}
		if _, err := st.db.ExecContext(ctx, `DROP TABLE restore_holds`); err != nil {
			t.Fatal(err)
		}
		if _, err := st.DeleteLifetime(WithCellLocalDecision(ctx, "timer"), "sb-live", "inc-sb-live"); err == nil || !strings.Contains(err.Error(), "check restore holds") {
			t.Fatalf("a delete the guard cannot probe = %v", err)
		}
		if err := st.DeleteClusterSecretRowsForIncarnation(ctx, "sb-live", "inc-sb-live"); err == nil || !strings.Contains(err.Error(), "check restore holds") {
			t.Fatalf("a secrets step the guard cannot probe = %v", err)
		}
	})
	t.Run("a close that fails", func(t *testing.T) {
		st := restoreHoldStore(t)
		if _, err := st.ConfirmCellGenerationReset(ctx, "gen-b", "7", now, CellGenerationReset{Hold: true}); err != nil {
			t.Fatal(err)
		}
		planted(t, st, "restore_holds", "UPDATE")
		if removed, err := st.DeleteLifetime(WithCellLocalDecision(ctx, "timer"), "sb-live", "inc-sb-live"); err == nil || removed || !strings.Contains(err.Error(), "close restore hold") {
			t.Fatalf("a delete whose hold cannot close = %v, %v", removed, err)
		}
		if !st.CellHeld("sb-live") {
			t.Fatal("a failed close let the hold go")
		}
	})
	t.Run("an empty add", func(t *testing.T) {
		var h cellHolds
		h.add("sb-x", cellHoldCutoff, 0)
		if h.held("sb-x") {
			t.Fatal("an add of 0 held the id")
		}
	})
}

func TestRestoreHoldsSurviveAReopen(t *testing.T) {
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
	if _, err := st.ConfirmCellGenerationReset(ctx, "gen-b", "7", time.Now(), CellGenerationReset{Hold: true, CarryBase: &CellGenerationCarryBase{Cut: "7"}}); err != nil {
		t.Fatal(err)
	}
	if _, ok, err := st.CellGenerationCarryBase(ctx, "gen-b"); err != nil || !ok {
		t.Fatalf("the carry base did not commit with the holds: %v %v", ok, err)
	}
	if err := st.Close(); err != nil {
		t.Fatal(err)
	}
	st, err = Open(path)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = st.Close() })
	if !st.CellHeld("sb-boot") {
		t.Fatal("a restore hold did not survive a reopen")
	}
	if _, err := st.DeleteLifetime(ctx, "sb-boot", "inc-1"); !errors.Is(err, ErrCellHeld) {
		t.Fatalf("delete after reopen: %v, want ErrCellHeld", err)
	}
}

// A store opened with a migration list that stops before 24 (only tests do
// that) has no holds and never probes the missing table.
// An unproven copy (N1 point 1): the replay holds a row the remote cell
// has no placement and no delete record for. The hold goes through the
// same set, guard and act token as a reset's, carries its own reason,
// opens once, and never lands on a row that is gone or of another
// lifetime.
func TestHoldUnprovenCopy(t *testing.T) {
	ctx := context.Background()
	st := restoreHoldStore(t)
	now := time.Now()

	for _, tc := range []struct{ name, id, inc string }{
		{"another lifetime", "sb-live", "inc-old"},
		{"a destroyed row", "sb-gone", "inc-sb-gone"},
		{"a create being undone", "sb-undo", "inc-sb-undo"},
		{"no row", "sb-none", "inc-sb-none"},
	} {
		if opened, err := st.HoldUnprovenCopy(ctx, tc.id, tc.inc, "gen-a", now); opened || err != nil {
			t.Fatalf("%s: opened=%v err=%v", tc.name, opened, err)
		}
	}
	if st.holds.maybe.Load() != 0 || st.CellHeld("sb-live") {
		t.Fatalf("a refused hold left the counter at %d", st.holds.maybe.Load())
	}
	for _, bad := range [][3]string{{"", "inc-sb-live", "gen-a"}, {"sb-live", " ", "gen-a"}, {"sb-live", "inc-sb-live", ""}} {
		if _, err := st.HoldUnprovenCopy(ctx, bad[0], bad[1], bad[2], now); err == nil {
			t.Fatalf("%q: no error", bad)
		}
	}

	if opened, err := st.HoldUnprovenCopy(ctx, " sb-live ", "inc-sb-live", "gen-a", now); !opened || err != nil {
		t.Fatalf("hold = %v, %v", opened, err)
	}
	h, ok, err := st.RestoreHoldFor(ctx, "sb-live")
	if err != nil || !ok || h.Reason != RestoreHoldUnproven || h.State != RestoreHoldOpen || h.GenerationTo != "gen-a" ||
		h.GenerationFrom != "" || h.IncarnationID != "inc-sb-live" {
		t.Fatalf("hold row = %+v %v %v", h, ok, err)
	}
	if !st.CellHeld("sb-live") || st.holds.maybe.Load() != 1 {
		t.Fatalf("held=%v counter=%d", st.CellHeld("sb-live"), st.holds.maybe.Load())
	}
	// Again, as the next replay pass would if it ran: one hold, one count,
	// and the first hold's time kept.
	if opened, err := st.HoldUnprovenCopy(ctx, "sb-live", "inc-sb-live", "gen-a", now.Add(time.Hour)); opened || err != nil {
		t.Fatalf("a second hold = %v, %v", opened, err)
	}
	if again, _, _ := st.RestoreHoldFor(ctx, "sb-live"); !again.HeldAt.Equal(h.HeldAt) || st.holds.maybe.Load() != 1 {
		t.Fatalf("after a second hold: %+v counter=%d", again, st.holds.maybe.Load())
	}
	// The release pass decides only pending holds; the list counts this one
	// under its own reason.
	if counts, err := st.RestoreHoldCounts(ctx); err != nil || counts[RestoreHoldUnproven] != 1 {
		t.Fatalf("counts = %v, %v", counts, err)
	}
	// Only a local decision ends it.
	if removed, err := st.DeleteLifetime(ctx, "sb-live", "inc-sb-live"); !errors.Is(err, ErrCellHeld) || removed {
		t.Fatalf("delete without the token = %v, %v", removed, err)
	}
	if removed, err := st.DeleteLifetime(WithCellLocalDecision(ctx, "admin_delete"), "sb-live", "inc-sb-live"); err != nil || !removed {
		t.Fatalf("delete with the token = %v, %v", removed, err)
	}
	if st.CellHeld("sb-live") || st.holds.maybe.Load() != 0 {
		t.Fatalf("after the delete: held=%v counter=%d", st.CellHeld("sb-live"), st.holds.maybe.Load())
	}

	// A closed hold opens again for a new copy of the same id.
	sb := sampleSandbox("sb-live")
	sb.AuditIncarnationID = "inc-2"
	if err := st.Create(ctx, sb); err != nil {
		t.Fatal(err)
	}
	if opened, err := st.HoldUnprovenCopy(ctx, "sb-live", "inc-2", "gen-a", now); !opened || err != nil {
		t.Fatalf("hold of a new lifetime = %v, %v", opened, err)
	}
	if h, _, _ := st.RestoreHoldFor(ctx, "sb-live"); h.State != RestoreHoldOpen || h.CloseReason != "" || h.IncarnationID != "inc-2" {
		t.Fatalf("reopened hold = %+v", h)
	}

	// Without the table nothing is held; a closed store fails the write.
	st.restoreHoldsTable = false
	if opened, err := st.HoldUnprovenCopy(ctx, "sb-live", "inc-2", "gen-a", now); opened || err != nil {
		t.Fatalf("without the table = %v, %v", opened, err)
	}
	st.restoreHoldsTable = true
	before := st.holds.maybe.Load()
	_ = st.Close()
	if _, err := st.HoldUnprovenCopy(ctx, "sb-live", "inc-2", "gen-a", now); err == nil {
		t.Fatal("a closed store held a copy")
	}
	if st.holds.maybe.Load() != before {
		t.Fatalf("a failed write moved the counter: %d, want %d", st.holds.maybe.Load(), before)
	}
}

// setHoldReason writes id's reason, whatever it is now. The release
// pass's write takes only a pending hold (SetRestoreHoldReasons, #2324),
// and sandboxd never confirms the cell id it holds again (#2345), so no
// path in sandboxd changes an open hold's reason under the same cell id.
// A test that needs that writes it here.
func setHoldReason(t *testing.T, st *Store, id, reason string) {
	t.Helper()
	if _, err := st.db.ExecContext(context.Background(), `UPDATE restore_holds SET reason = ? WHERE sandbox_id = ?`, reason, id); err != nil {
		t.Fatal(err)
	}
}

// ReleaseRestoreHoldsHeldAs (#2296) ends a hold only while it carries the
// reason the caller read: a reason written since (here by setHoldReason;
// in sandboxd no path does, so the match is a backstop) leaves the hold
// open, held, with its new reason.
// ReleaseRestoreHolds, the release pass's and the admin keep's, still ends
// a hold whatever its reason.
func TestReleaseRestoreHoldsHeldAs(t *testing.T) {
	ctx := context.Background()
	st := restoreHoldStore(t)
	if opened, err := st.HoldUnprovenCopy(ctx, "sb-live", "inc-sb-live", "gen-a", time.Now()); !opened || err != nil {
		t.Fatalf("hold = %v, %v", opened, err)
	}
	placed := map[string]string{"sb-live": RestoreHoldReleasedPlaced}
	requireOpen := func(t *testing.T, reason string) {
		t.Helper()
		h, found, err := st.RestoreHoldFor(ctx, "sb-live")
		if err != nil || !found || h.State != RestoreHoldOpen || h.Reason != reason || h.CloseReason != "" || !st.CellHeld("sb-live") || st.holds.maybe.Load() != 1 {
			t.Fatalf("hold = %+v found=%v err=%v held=%v counter=%d; want open as %s", h, found, err, st.CellHeld("sb-live"), st.holds.maybe.Load(), reason)
		}
	}

	for _, bad := range []string{"", "  "} {
		if n, err := st.ReleaseRestoreHoldsHeldAs(ctx, "gen-a", bad, placed); err == nil || n != 0 {
			t.Fatalf("held as %q = %d, %v; want an error", bad, n, err)
		}
	}
	if n, err := st.ReleaseRestoreHoldsHeldAs(ctx, "gen-a", RestoreHoldUnproven, nil); err != nil || n != 0 {
		t.Fatalf("an empty release = %d, %v", n, err)
	}
	// The reason changed after the caller read it: nothing ends.
	setHoldReason(t, st, "sb-live", RestoreHoldPending)
	if n, err := st.ReleaseRestoreHoldsHeldAs(ctx, "gen-a", RestoreHoldUnproven, placed); err != nil || n != 0 {
		t.Fatalf("a release of a hold that is now pending = %d, %v", n, err)
	}
	requireOpen(t, RestoreHoldPending)
	// The reason matches, but the cell id does not: still nothing.
	setHoldReason(t, st, "sb-live", RestoreHoldUnproven)
	if n, err := st.ReleaseRestoreHoldsHeldAs(ctx, "gen-b", RestoreHoldUnproven, placed); err != nil || n != 0 {
		t.Fatalf("a release under another cell id = %d, %v", n, err)
	}
	requireOpen(t, RestoreHoldUnproven)
	// The reason and the cell id match: the hold ends, as a release does.
	if n, err := st.ReleaseRestoreHoldsHeldAs(ctx, "gen-a", RestoreHoldUnproven, map[string]string{" sb-live ": RestoreHoldReleasedPlaced, "sb-none": RestoreHoldReleasedPlaced}); err != nil || n != 1 {
		t.Fatalf("the release = %d, %v", n, err)
	}
	h, found, err := st.RestoreHoldFor(ctx, "sb-live")
	if err != nil || !found || h.State != RestoreHoldReleased || h.CloseReason != RestoreHoldReleasedPlaced || h.ClosedAt.IsZero() ||
		st.CellHeld("sb-live") || st.holds.maybe.Load() != 0 {
		t.Fatalf("released hold = %+v found=%v err=%v held=%v counter=%d", h, found, err, st.CellHeld("sb-live"), st.holds.maybe.Load())
	}

	// ReleaseRestoreHolds ends a hold whatever its reason.
	sb := sampleSandbox("sb-other")
	sb.AuditIncarnationID = "inc-sb-other"
	if err := st.Create(ctx, sb); err != nil {
		t.Fatal(err)
	}
	if opened, err := st.HoldUnprovenCopy(ctx, "sb-other", "inc-sb-other", "gen-a", time.Now()); !opened || err != nil {
		t.Fatalf("hold = %v, %v", opened, err)
	}
	setHoldReason(t, st, "sb-other", RestoreHoldUnplaced)
	if n, err := st.ReleaseRestoreHolds(ctx, "gen-a", map[string]string{"sb-other": RestoreHoldReleasedAdminKeep}); err != nil || n != 1 {
		t.Fatalf("a release of an unplaced hold = %d, %v", n, err)
	}
	if h, _, _ := st.RestoreHoldFor(ctx, "sb-other"); h.State != RestoreHoldReleased || h.CloseReason != RestoreHoldReleasedAdminKeep {
		t.Fatalf("released hold = %+v", h)
	}
}

// TestSetRestoreHoldReasonsRacesAReopen is #2324: the release pass writes
// reasons for the holds it read as pending, with no lifecycle lock. Its
// write lands only on a hold still open and pending under its cell id. A
// hold the admin's keep ended keeps its reason. A hold HoldUnprovenCopy
// opened again as unproven under the same id stays unproven, so the
// unproven-hold recheck still ends it, and it does not wait for the admin.
func TestSetRestoreHoldReasonsRacesAReopen(t *testing.T) {
	ctx := context.Background()
	st := restoreHoldStore(t)
	two := sampleSandbox("sb-two")
	two.AuditIncarnationID = "inc-sb-two"
	if err := st.Create(ctx, two); err != nil {
		t.Fatal(err)
	}
	if _, err := st.ConfirmCellGenerationReset(ctx, "gen-b", "7", time.Now(), CellGenerationReset{Hold: true}); err != nil {
		t.Fatal(err)
	}
	requireHold := func(id, state, reason string) {
		t.Helper()
		h, found, err := st.RestoreHoldFor(ctx, id)
		if err != nil || !found || h.State != state || h.Reason != reason {
			t.Fatalf("hold of %s = %+v found=%v err=%v; want %s as %s", id, h, found, err, state, reason)
		}
	}
	// The pass reads both holds as pending. The admin's keep then ends
	// sb-live's before the pass writes its reasons.
	if n, err := st.ReleaseRestoreHolds(ctx, "gen-b", map[string]string{"sb-live": RestoreHoldReleasedAdminKeep}); err != nil || n != 1 {
		t.Fatalf("the keep = %d, %v", n, err)
	}
	if err := st.SetRestoreHoldReasons(ctx, "gen-b", map[string]string{"sb-live": RestoreHoldUnplaced, " sb-two ": RestoreHoldUnplaced}); err != nil {
		t.Fatal(err)
	}
	requireHold("sb-two", RestoreHoldOpen, RestoreHoldUnplaced)
	requireHold("sb-live", RestoreHoldReleased, RestoreHoldPending)
	// The recheck's replay finds sb-live with nothing to prove it live or
	// deleted, and holds it again, as unproven, under the same cell id.
	if opened, err := st.HoldUnprovenCopy(ctx, "sb-live", "inc-sb-live", "gen-b", time.Now()); !opened || err != nil {
		t.Fatalf("the reopen = %v, %v", opened, err)
	}
	// A pass that read sb-live as pending before the keep writes now.
	if err := st.SetRestoreHoldReasons(ctx, "gen-b", map[string]string{"sb-live": RestoreHoldPlacedElsewhere}); err != nil {
		t.Fatal(err)
	}
	requireHold("sb-live", RestoreHoldOpen, RestoreHoldUnproven)
	if !st.CellHeld("sb-live") {
		t.Fatal("the reopened hold does not hold the row")
	}
	// The recheck: the cell places this copy here, and the hold ends.
	if n, err := st.ReleaseRestoreHoldsHeldAs(ctx, "gen-b", RestoreHoldUnproven, map[string]string{"sb-live": RestoreHoldReleasedPlaced}); err != nil || n != 1 {
		t.Fatalf("the recheck's release = %d, %v", n, err)
	}
	if h, _, _ := st.RestoreHoldFor(ctx, "sb-live"); h.State != RestoreHoldReleased || h.CloseReason != RestoreHoldReleasedPlaced || st.CellHeld("sb-live") {
		t.Fatalf("after the recheck: %+v held=%v", h, st.CellHeld("sb-live"))
	}
	requireHold("sb-two", RestoreHoldOpen, RestoreHoldUnplaced)
}

func TestRestoreHoldsWithoutTheTable(t *testing.T) {
	ctx := context.Background()
	st := restoreHoldStore(t)
	st.restoreHoldsTable = false
	if open, err := st.OpenRestoreHolds(ctx); err != nil || open != nil {
		t.Fatalf("open holds = %v, %v", open, err)
	}
	if counts, err := st.RestoreHoldCounts(ctx); err != nil || len(counts) != 0 {
		t.Fatalf("counts = %v, %v", counts, err)
	}
	if ever, err := st.RestoreHoldsUnder(ctx, "gen-a"); ever || err != nil {
		t.Fatalf("held under = %v, %v", ever, err)
	}
	if _, ok, err := st.RestoreHoldFor(ctx, "sb-live"); ok || err != nil {
		t.Fatalf("hold row = %v, %v", ok, err)
	}
	if err := st.InsertCutoffJournalRow(ctx, CutoffJournalRow{SandboxID: "sb-live", IncarnationID: "inc-sb-live", State: CutoffJournalPending}); err != nil {
		t.Fatal(err)
	}
	if _, err := st.DeleteLifetime(ctx, "sb-live", "inc-sb-live"); !errors.Is(err, ErrCellHeld) {
		t.Fatalf("the journal hold still refuses: %v", err)
	}
}

// TestHeldSandboxes: the held list's read returns the asked rows only,
// with the three columns it shows, and leaves out an id with no row
// (#2213). A full list of ids (the list's row cap) fits in one query.
func TestHeldSandboxes(t *testing.T) {
	ctx := context.Background()
	st := restoreHoldStore(t)
	owned := sampleSandbox("sb-owned")
	owned.OwnerRef = "acct-1"
	owned.CreatedAt = time.Date(2026, 12, 1, 8, 0, 0, 0, time.UTC)
	if err := st.Create(ctx, owned); err != nil {
		t.Fatal(err)
	}
	if got, err := st.HeldSandboxes(ctx, nil); err != nil || len(got) != 0 {
		t.Fatalf("no ids = %v, %v", got, err)
	}
	got, err := st.HeldSandboxes(ctx, []string{"sb-owned", "sb-gone", "sb-missing"})
	if err != nil {
		t.Fatal(err)
	}
	if len(got) != 2 {
		t.Fatalf("rows = %v, want sb-owned and sb-gone only", got)
	}
	if sb := got["sb-owned"]; sb.OwnerRef != "acct-1" || !sb.CreatedAt.Equal(owned.CreatedAt) || sb.Status != models.SandboxStatusStarted {
		t.Fatalf("sb-owned = %+v", sb)
	}
	if sb := got["sb-gone"]; sb.OwnerRef != "" || sb.Status != models.SandboxStatusDestroyed {
		t.Fatalf("sb-gone = %+v", sb)
	}
	ids := []string{"sb-live"}
	for i := range 999 {
		ids = append(ids, fmt.Sprintf("sb-none-%d", i))
	}
	if got, err := st.HeldSandboxes(ctx, ids); err != nil || len(got) != 1 {
		t.Fatalf("%d ids = %d rows, %v", len(ids), len(got), err)
	}
	// A row the read cannot scan fails the read, not the caller.
	if _, err := st.db.ExecContext(ctx, `UPDATE sandboxes SET created_at = X'00' WHERE id = 'sb-owned'`); err != nil {
		t.Fatal(err)
	}
	if _, err := st.HeldSandboxes(ctx, []string{"sb-owned"}); err == nil {
		t.Fatal("a row with a bad time scanned")
	}
}

func TestRestoreHoldReadErrors(t *testing.T) {
	ctx := context.Background()
	st := restoreHoldStore(t)
	_ = st.Close()
	if _, err := st.OpenRestoreHolds(ctx); err == nil {
		t.Fatal("a closed store listed holds")
	}
	if _, err := st.RestoreHoldCounts(ctx); err == nil {
		t.Fatal("a closed store counted holds")
	}
	if _, err := st.RestoreHoldsUnder(ctx, "gen-b"); err == nil {
		t.Fatal("a closed store read whether it held")
	}
	if _, _, err := st.RestoreHoldFor(ctx, "sb-live"); err == nil {
		t.Fatal("a closed store read a hold")
	}
	if _, err := st.HeldSandboxes(ctx, []string{"sb-live"}); err == nil {
		t.Fatal("a closed store read held sandboxes")
	}
	if _, err := st.ReleaseRestoreHolds(ctx, "gen-b", map[string]string{"sb-live": RestoreHoldReleasedPlaced}); err == nil {
		t.Fatal("a closed store released a hold")
	}
	if _, err := st.ReleaseRestoreHoldsHeldAs(ctx, "gen-b", RestoreHoldUnproven, map[string]string{"sb-live": RestoreHoldReleasedPlaced}); err == nil {
		t.Fatal("a closed store released a hold held as unproven")
	}
	if err := st.SetRestoreHoldReasons(ctx, "gen-b", map[string]string{"sb-live": RestoreHoldUnplaced}); err == nil {
		t.Fatal("a closed store set a reason")
	}
	if err := st.loadRestoreHolds(ctx); err == nil {
		t.Fatal("a closed store loaded holds")
	}
}
