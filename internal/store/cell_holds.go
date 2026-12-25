package store

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

// Cell holds: sandboxes whose fate the cell has not decided yet, so no
// cell-side path may destroy them (the cut-off design note, 9.6). PR A
// has one source, the cut-off journal: a worker that made a sandbox while
// its cell link was cut keeps a journal row until the cell registers it.
// A restored cell's restore holds are the second source (the feed-reset
// lane adds them here); both go through the same set, the same guard and
// the same act token.

// Cut-off journal row states. pending, held and lost are open: the cell has
// not decided, so the id is held. registered, deleted and closed are not.
const (
	CutoffJournalPending    = "pending"
	CutoffJournalHeld       = "held"
	CutoffJournalLost       = "lost"
	CutoffJournalRegistered = "registered"
	CutoffJournalDeleted    = "deleted"
	CutoffJournalClosed     = "closed"
)

// openCutoffJournalStates is the SQL list of open states, in the same
// order as the partial index idx_cutoff_journal_open, so a probe uses it.
const openCutoffJournalStates = `('pending', 'held', 'lost')`

// The two reads the guard runs. Both repeat the index's condition word for
// word, so SQLite can use the partial index (TestCellHoldQueriesUseTheOpenIndex).
const (
	cellHoldsLoadSQL  = `SELECT sandbox_id, COUNT(1) FROM cutoff_journal WHERE state IN ` + openCutoffJournalStates + ` GROUP BY sandbox_id`
	cellHoldProbeSQL  = `SELECT COUNT(1) FROM cutoff_journal WHERE sandbox_id = ? AND state IN ` + openCutoffJournalStates
	cellHoldsCloseSQL = `UPDATE cutoff_journal SET state = ?, reason = ?, updated_at = ? WHERE sandbox_id = ? AND state IN ` + openCutoffJournalStates
)

// ErrCellHeld is a destroy refused because the cell has not decided the
// sandbox's fate. Only cell-side paths can see it: every local decision
// (a user delete, a TTL, a runtime that is gone) carries the act token.
var ErrCellHeld = errors.New("sandbox is held until the cell decides it")

// CutoffJournalRow is one sandbox a worker made while cut off.
type CutoffJournalRow struct {
	SandboxID     string
	IncarnationID string
	// Record is the gateway-signed placement record the create carried.
	Record []byte
	// Generation is the cell generation id the record was signed under.
	Generation string
	State      string
	Outcome    string
	// Reason says why a row was closed by a local decision
	// (WithCellLocalDecision).
	Reason    string
	CreatedAt time.Time
	UpdatedAt time.Time
}

func cutoffJournalStateOpen(state string) bool {
	switch state {
	case CutoffJournalPending, CutoffJournalHeld, CutoffJournalLost:
		return true
	}
	return false
}

func validCutoffJournalState(state string) bool {
	switch state {
	case CutoffJournalPending, CutoffJournalHeld, CutoffJournalLost,
		CutoffJournalRegistered, CutoffJournalDeleted, CutoffJournalClosed:
		return true
	}
	return false
}

type cellHoldSource uint8

const cellHoldCutoff cellHoldSource = 1

// cellHolds is the in-memory copy of the open rows, loaded at open.
//
// maybe counts open rows pessimistically: it goes up before an insert
// begins and down only after a close commits. Every write shares the one
// writer connection, so a guard running in a transaction that reads zero
// knows no open row has committed, and skips its probe. That keeps the
// guard free on every node that never cuts off. ids can lag a commit by a
// moment; cellHeld readers (layers 1 and 3) tolerate that, because the
// store guard reads the table itself.
type cellHolds struct {
	mu    sync.RWMutex
	ids   map[string]map[cellHoldSource]int
	maybe atomic.Int64
}

func (h *cellHolds) held(id string) bool {
	if h.maybe.Load() == 0 {
		return false
	}
	h.mu.RLock()
	defer h.mu.RUnlock()
	return len(h.ids[id]) > 0
}

func (h *cellHolds) add(id string, src cellHoldSource, n int) {
	if n <= 0 {
		return
	}
	h.mu.Lock()
	defer h.mu.Unlock()
	if h.ids == nil {
		h.ids = map[string]map[cellHoldSource]int{}
	}
	if h.ids[id] == nil {
		h.ids[id] = map[cellHoldSource]int{}
	}
	h.ids[id][src] += n
}

// addOnce adds id to src once: a source with one row per id (a restore
// hold) counts it at most once, so a hold opened again stays one entry.
func (h *cellHolds) addOnce(id string, src cellHoldSource) {
	h.mu.Lock()
	defer h.mu.Unlock()
	if h.ids == nil {
		h.ids = map[string]map[cellHoldSource]int{}
	}
	if h.ids[id] == nil {
		h.ids[id] = map[cellHoldSource]int{}
	}
	h.ids[id][src] = 1
}

// release forgets n closed rows of id from src, after their close committed.
func (h *cellHolds) release(id string, src cellHoldSource, n int) {
	if n <= 0 {
		return
	}
	h.mu.Lock()
	if m := h.ids[id]; m != nil {
		m[src] -= n
		if m[src] <= 0 {
			delete(m, src)
		}
		if len(m) == 0 {
			delete(h.ids, id)
		}
	}
	h.mu.Unlock()
	h.maybe.Add(-int64(n))
}

// CellHeld reports whether the cell has not decided id yet. It reads memory
// only, so path skips can call it per row.
func (s *Store) CellHeld(id string) bool {
	if s == nil {
		return false
	}
	return s.holds.held(strings.TrimSpace(id))
}

func (s *Store) loadCellHolds(ctx context.Context) error {
	// Migration 21 makes the table; only a test that opens with its own
	// migration list lacks it. Then nothing can be held: an insert fails
	// without the table, so the counter stays zero and the guard never
	// reads it.
	var tables int
	if err := s.db.QueryRowContext(ctx, `SELECT COUNT(1) FROM sqlite_master WHERE type = 'table' AND name = 'cutoff_journal'`).Scan(&tables); err != nil {
		return fmt.Errorf("load cut-off journal holds: %w", err)
	}
	if tables == 0 {
		return s.loadRestoreHolds(ctx)
	}
	rows, err := s.db.QueryContext(ctx, cellHoldsLoadSQL)
	if err != nil {
		return fmt.Errorf("load cut-off journal holds: %w", err)
	}
	defer rows.Close()
	for rows.Next() {
		var id string
		var n int
		if err := rows.Scan(&id, &n); err != nil {
			return fmt.Errorf("load cut-off journal holds: %w", err)
		}
		s.holds.maybe.Add(int64(n))
		s.holds.add(id, cellHoldCutoff, n)
	}
	if err := rows.Err(); err != nil {
		return err
	}
	return s.loadRestoreHolds(ctx)
}

// InsertCutoffJournalRow writes one journal row. The worker's cut-off
// create writes it in the sandbox row's transaction (a later PR); this
// form serves tests and the journal's own repair paths.
func (s *Store) InsertCutoffJournalRow(ctx context.Context, row CutoffJournalRow) error {
	row.SandboxID, row.IncarnationID = strings.TrimSpace(row.SandboxID), strings.TrimSpace(row.IncarnationID)
	if row.SandboxID == "" || row.IncarnationID == "" {
		return errors.New("insert cut-off journal row: sandbox_id and incarnation_id are required")
	}
	if !validCutoffJournalState(row.State) {
		return fmt.Errorf("insert cut-off journal row: unknown state %q", row.State)
	}
	now := time.Now().UTC()
	if row.CreatedAt.IsZero() {
		row.CreatedAt = now
	}
	if row.UpdatedAt.IsZero() {
		row.UpdatedAt = row.CreatedAt
	}
	open := cutoffJournalStateOpen(row.State)
	if open {
		// Before the write, so no guard can read zero after it commits.
		s.holds.maybe.Add(1)
	}
	if row.Record == nil {
		row.Record = []byte{}
	}
	_, err := s.db.ExecContext(ctx, `INSERT INTO cutoff_journal
		(sandbox_id, incarnation_id, record, generation, state, outcome, reason, created_at, updated_at)
		VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)`,
		row.SandboxID, row.IncarnationID, row.Record, row.Generation, row.State, row.Outcome, row.Reason,
		row.CreatedAt.UTC(), row.UpdatedAt.UTC())
	if err != nil {
		if open {
			s.holds.maybe.Add(-1)
		}
		return fmt.Errorf("insert cut-off journal row: %w", err)
	}
	if open {
		s.holds.add(row.SandboxID, cellHoldCutoff, 1)
	}
	return nil
}

// CutoffJournalRowsFor returns id's journal rows, oldest first.
func (s *Store) CutoffJournalRowsFor(ctx context.Context, id string) ([]CutoffJournalRow, error) {
	rows, err := s.rdb.QueryContext(ctx, `SELECT sandbox_id, incarnation_id, record, generation, state, outcome, reason, created_at, updated_at
		FROM cutoff_journal WHERE sandbox_id = ? ORDER BY created_at, incarnation_id`, strings.TrimSpace(id))
	if err != nil {
		return nil, fmt.Errorf("read cut-off journal: %w", err)
	}
	defer rows.Close()
	var out []CutoffJournalRow
	for rows.Next() {
		var r CutoffJournalRow
		if err := rows.Scan(&r.SandboxID, &r.IncarnationID, &r.Record, &r.Generation, &r.State, &r.Outcome, &r.Reason, &r.CreatedAt, &r.UpdatedAt); err != nil {
			return nil, fmt.Errorf("read cut-off journal: %w", err)
		}
		out = append(out, r)
	}
	return out, rows.Err()
}

// OpenCutoffJournalIncarnation returns the incarnation of id's open journal
// row, the newest if there were ever two. It reads the table only when the
// in-memory set holds id, so a hot path can call it per event.
func (s *Store) OpenCutoffJournalIncarnation(ctx context.Context, id string) (string, bool, error) {
	id = strings.TrimSpace(id)
	if !s.CellHeld(id) {
		return "", false, nil
	}
	var inc string
	err := s.rdb.QueryRowContext(ctx, `SELECT incarnation_id FROM cutoff_journal WHERE sandbox_id = ? AND state IN `+openCutoffJournalStates+`
		ORDER BY created_at DESC, incarnation_id DESC LIMIT 1`, id).Scan(&inc)
	if errors.Is(err, sql.ErrNoRows) {
		// Closed since the set was read.
		return "", false, nil
	}
	if err != nil {
		return "", false, fmt.Errorf("read open cut-off journal row: %w", err)
	}
	return inc, true, nil
}

type cellActKey struct{}

// cellAct is the act token: a destroy of a held id may go ahead, and the
// id's open rows close as deleted, with Reason, in the destroy's own
// transaction.
type cellAct struct{ reason string }

// WithCellLocalDecision marks ctx as a local decision to destroy: a user
// delete, a TTL auto-delete, a runtime that is gone or was removed, or the
// journal's own outcome path. Callers set it when they START, whether the
// id is held then or not: a hold written while the destroy is in flight
// must not refuse its row delete after the runtime is already gone (the
// cut-off design note 9.6, review P3-9). Cell-side paths never set it.
func WithCellLocalDecision(ctx context.Context, reason string) context.Context {
	reason = strings.TrimSpace(reason)
	if reason == "" {
		reason = "local"
	}
	return context.WithValue(ctx, cellActKey{}, cellAct{reason: reason})
}

// CellLocalDecision reports the act token's reason, if ctx carries one.
func CellLocalDecision(ctx context.Context) (string, bool) {
	if ctx == nil {
		return "", false
	}
	act, ok := ctx.Value(cellActKey{}).(cellAct)
	return act.reason, ok
}

// cellHoldsClosed counts the open rows a guard closed, per source.
type cellHoldsClosed struct{ cutoff, restore int }

// cellHoldCounts probes both sources for id in tx.
func (s *Store) cellHoldCounts(ctx context.Context, tx *sql.Tx, id string) (cutoff, restore int, err error) {
	if err := tx.QueryRowContext(ctx, cellHoldProbeSQL, id).Scan(&cutoff); err != nil {
		return 0, 0, fmt.Errorf("check cut-off journal: %w", err)
	}
	if s.restoreHoldsTable {
		if err := tx.QueryRowContext(ctx, restoreHoldProbeSQL, id).Scan(&restore); err != nil {
			return 0, 0, fmt.Errorf("check restore holds: %w", err)
		}
	}
	return cutoff, restore, nil
}

// cellGuardTx is the store guard (layer 2), run first inside a destroying
// transaction. Without the act token a held id is refused with
// ErrCellHeld. With it, every open row of the id is closed in tx: a
// journal row as deleted, a restore hold as closed, each with the token's
// reason. The caller hands the returned counts to releaseCellHolds after
// the commit.
func (s *Store) cellGuardTx(ctx context.Context, tx *sql.Tx, id string) (closed cellHoldsClosed, err error) {
	if s.holds.maybe.Load() == 0 {
		return cellHoldsClosed{}, nil
	}
	cutoff, restore, err := s.cellHoldCounts(ctx, tx, id)
	if err != nil || cutoff+restore == 0 {
		return cellHoldsClosed{}, err
	}
	reason, ok := CellLocalDecision(ctx)
	if !ok {
		return cellHoldsClosed{}, fmt.Errorf("%w: %s", ErrCellHeld, id)
	}
	now := time.Now().UTC()
	if cutoff > 0 {
		res, err := tx.ExecContext(ctx, cellHoldsCloseSQL, CutoffJournalDeleted, reason, now, id)
		if err != nil {
			return cellHoldsClosed{}, fmt.Errorf("close cut-off journal rows: %w", err)
		}
		affected, err := res.RowsAffected()
		if err != nil {
			return cellHoldsClosed{}, fmt.Errorf("close cut-off journal rows: %w", err)
		}
		closed.cutoff = int(affected)
	}
	if restore > 0 {
		res, err := tx.ExecContext(ctx, restoreHoldCloseSQL, reason, now, id)
		if err != nil {
			return cellHoldsClosed{}, fmt.Errorf("close restore hold: %w", err)
		}
		affected, err := res.RowsAffected()
		if err != nil {
			return cellHoldsClosed{}, fmt.Errorf("close restore hold: %w", err)
		}
		closed.restore = int(affected)
	}
	return closed, nil
}

// cellRefuseTx is the store guard for a destroy step that comes before the
// row delete (a sandbox's sealed secrets): it refuses a held id without
// the act token, and with it leaves the journal rows for the row delete to
// close. Closing them here could leave a closed row behind a sandbox whose
// row delete then failed.
func (s *Store) cellRefuseTx(ctx context.Context, tx *sql.Tx, id string) error {
	if s.holds.maybe.Load() == 0 {
		return nil
	}
	if _, ok := CellLocalDecision(ctx); ok {
		return nil
	}
	cutoff, restore, err := s.cellHoldCounts(ctx, tx, id)
	if err != nil {
		return err
	}
	if cutoff+restore > 0 {
		return fmt.Errorf("%w: %s", ErrCellHeld, id)
	}
	return nil
}

// releaseCellHolds forgets rows cellGuardTx closed, once their transaction
// committed.
func (s *Store) releaseCellHolds(id string, closed cellHoldsClosed) {
	s.holds.release(id, cellHoldCutoff, closed.cutoff)
	s.holds.release(id, cellHoldRestore, closed.restore)
}
