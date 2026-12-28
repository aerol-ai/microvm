package store

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"slices"
	"strings"
	"time"

	"github.com/aerol-ai/microvm/pkg/models"
)

// Restore holds (plans/cell-generation-id.md, section 11): the second
// source of the cell holds. When this node confirms a reset of the cell's
// generation (a restore, or recover-quorum), the restored cell may have
// forgotten sandboxes made or moved after its backup. Every live local row
// is then held in the same transaction as the new id, so no cell-side path
// destroys, stops or hands off what the cell forgot. A hold ends only with
// proof that nothing changed (the release pass) or a local decision (the
// act token), never by the cell's word or a timeout.

// Hold states. Only open holds an id.
const (
	RestoreHoldOpen     = "open"
	RestoreHoldReleased = "released"
	RestoreHoldClosed   = "closed"
)

// Reasons an open hold carries: pending until the release pass reads the
// cell, then why the hold stays.
const (
	RestoreHoldPending          = "pending"
	RestoreHoldUnplaced         = "unplaced"
	RestoreHoldPlacedElsewhere  = "placed_elsewhere"
	RestoreHoldOtherIncarnation = "other_incarnation"
	// RestoreHoldUnknownIncarnation: the cell places the row here, but the
	// hold or the cell's row has no incarnation id, so there is nothing to
	// compare: neither this copy nor another.
	RestoreHoldUnknownIncarnation = "unknown_incarnation"
	// RestoreHoldUnproven: no reset held this row. In a remote cell the
	// ownership replay found it with no placement and no delete record,
	// older than the grace, so nothing proves it deleted or live, and the
	// node holds it for the admin instead of destroying it
	// (HoldUnprovenCopy). A flat cluster destroys such a row.
	RestoreHoldUnproven = "unproven"
)

// Release reasons: the release pass's proofs that nothing changed.
const (
	RestoreHoldReleasedPlaced       = "placed_same_incarnation"
	RestoreHoldReleasedDeleteRecord = "delete_record"
	// RestoreHoldReleasedAdminKeep: the admin kept this copy, and a strict
	// read showed the cell places it here (11.5).
	RestoreHoldReleasedAdminKeep = "admin_keep"
)

// RestoreHoldClosedCreateUndo closes the hold of a row whose create failed
// after the reset held it (MarkSandboxRollbackPending): its undo is the
// node's own.
const RestoreHoldClosedCreateUndo = "create_undo"

const cellHoldRestore cellHoldSource = 2

// The guard's reads. The table's primary key is the sandbox id, so a probe
// is one index lookup.
const (
	restoreHoldProbeSQL = `SELECT COUNT(1) FROM restore_holds WHERE sandbox_id = ? AND state = 'open'`
	restoreHoldCloseSQL = `UPDATE restore_holds SET state = 'closed', close_reason = ?, closed_at = ? WHERE sandbox_id = ? AND state = 'open'`
)

// RestoreHold is one held sandbox.
type RestoreHold struct {
	SandboxID     string
	IncarnationID string
	// GenerationFrom is the id this node had confirmed before the reset
	// ("" for none); GenerationTo the id the reset confirmed.
	GenerationFrom string
	GenerationTo   string
	HeldAt         time.Time
	Reason         string
	State          string
	// CloseReason and ClosedAt say how a hold that is no longer open
	// ended: a release proof or a local decision's reason.
	CloseReason string
	ClosedAt    time.Time
}

// CellGenerationReset is what a reset's confirm writes in the id's own
// transaction: the token carry base (PR B, nil for none) and, with Hold,
// a restore hold for every live local row.
type CellGenerationReset struct {
	CarryBase *CellGenerationCarryBase
	Hold      bool
}

// ConfirmCellGenerationReset confirms id after a reset. The holds and the
// id commit together: a crash leaves both or neither, and with neither the
// node still holds the old id, sees the mismatch again and confirms again.
// The writes are idempotent by sandbox id.
//
// A row is held when it is not destroyed and not rollback-pending (a
// create the client was told failed is the node's own to undo). A hold
// still open from an earlier reset keeps its first generation and time,
// and goes back to pending: the release pass must prove it again under
// the new id.
func (s *Store) ConfirmCellGenerationReset(ctx context.Context, id, rootCut string, now time.Time, r CellGenerationReset) (CellGeneration, error) {
	if r.CarryBase != nil && strings.TrimSpace(r.CarryBase.Cut) == "" {
		return CellGeneration{}, errors.New("confirm cell generation: a carry base needs a cut")
	}
	if !r.Hold {
		return s.ConfirmCellGenerationWithCarryBase(ctx, id, rootCut, now, r.CarryBase)
	}
	// Up before the transaction, so no guard that runs after the commit
	// and before the set update reads zero and skips its probe.
	s.holds.maybe.Add(1)
	defer s.holds.maybe.Add(-1)
	var opened []string
	g, err := s.confirmCellGeneration(ctx, id, rootCut, now, func(tx *sql.Tx, prev string) error {
		if r.CarryBase != nil {
			if err := writeCarryBase(ctx, tx, strings.TrimSpace(id), *r.CarryBase, now); err != nil {
				return err
			}
		}
		var err error
		opened, err = writeRestoreHolds(ctx, tx, prev, strings.TrimSpace(id), now)
		return err
	})
	if err != nil {
		return CellGeneration{}, err
	}
	for _, sb := range opened {
		s.holds.maybe.Add(1)
		s.holds.addOnce(sb, cellHoldRestore)
	}
	return g, nil
}

// HoldUnprovenCopy opens a hold, reason RestoreHoldUnproven, on id's live
// row of incarnationID, under generation (the cell id the node answers to
// now, so its held list carries the row). It reports whether it opened
// one: false when the row is gone, of another lifetime, destroyed or being
// rolled back, or already held. The row check and the insert are one
// statement on the writer, so a delete that commits first leaves no hold
// on a row that is gone, and a hold that is open stays as it was.
//
// generation_from is "": no reset is behind this hold. A later reset
// writes it again as pending, and the release pass then decides it as it
// does every other row.
func (s *Store) HoldUnprovenCopy(ctx context.Context, id, incarnationID, generation string, now time.Time) (bool, error) {
	id, incarnationID, generation = strings.TrimSpace(id), strings.TrimSpace(incarnationID), strings.TrimSpace(generation)
	if id == "" || incarnationID == "" || generation == "" {
		return false, errors.New("hold unproven copy: a sandbox id, its incarnation and the cell id are required")
	}
	if !s.restoreHoldsTable {
		return false, nil
	}
	// Up before the write, as for a reset's holds: a guard that runs
	// after the commit and before the set update must not read zero.
	s.holds.maybe.Add(1)
	res, err := s.db.ExecContext(ctx, `
		INSERT INTO restore_holds (sandbox_id, incarnation_id, generation_from, generation_to, held_at, reason, state, close_reason, closed_at)
		SELECT id, audit_incarnation_id, '', ?, ?, ?, 'open', '', NULL
		FROM sandboxes WHERE id = ? AND audit_incarnation_id = ? AND status <> 'destroyed' AND rollback_pending = 0
		ON CONFLICT(sandbox_id) DO UPDATE SET
			incarnation_id = excluded.incarnation_id,
			generation_from = excluded.generation_from,
			generation_to = excluded.generation_to,
			held_at = excluded.held_at,
			reason = excluded.reason,
			state = 'open',
			close_reason = '',
			closed_at = NULL
		WHERE restore_holds.state <> 'open'`,
		generation, now.UTC(), RestoreHoldUnproven, id, incarnationID)
	var n int64
	if err == nil {
		n, err = res.RowsAffected()
	}
	if err != nil || n == 0 {
		s.holds.maybe.Add(-1)
		if err != nil {
			return false, fmt.Errorf("hold unproven copy: %w", err)
		}
		return false, nil
	}
	s.holds.addOnce(id, cellHoldRestore)
	return true, nil
}

// closeRestoreHoldTx closes id's open restore hold in tx with reason and
// returns how many it closed (0 or 1), for holds.release after the commit.
func (s *Store) closeRestoreHoldTx(ctx context.Context, tx *sql.Tx, id, reason string, now time.Time) (int, error) {
	if !s.restoreHoldsTable {
		return 0, nil
	}
	res, err := tx.ExecContext(ctx, restoreHoldCloseSQL, reason, now, id)
	if err != nil {
		return 0, fmt.Errorf("close restore hold: %w", err)
	}
	n, err := res.RowsAffected()
	if err != nil {
		return 0, fmt.Errorf("close restore hold: %w", err)
	}
	return int(n), nil
}

// writeRestoreHolds holds every live local row in tx and returns the ids
// whose hold this write opened (not those already open).
func writeRestoreHolds(ctx context.Context, tx *sql.Tx, from, to string, now time.Time) ([]string, error) {
	before, err := openRestoreHoldIDs(ctx, tx)
	if err != nil {
		return nil, err
	}
	if _, err := tx.ExecContext(ctx, `
		INSERT INTO restore_holds (sandbox_id, incarnation_id, generation_from, generation_to, held_at, reason, state, close_reason, closed_at)
		SELECT id, audit_incarnation_id, ?, ?, ?, 'pending', 'open', '', NULL
		FROM sandboxes WHERE status <> 'destroyed' AND rollback_pending = 0
		ON CONFLICT(sandbox_id) DO UPDATE SET
			incarnation_id = excluded.incarnation_id,
			generation_from = CASE WHEN restore_holds.state = 'open' THEN restore_holds.generation_from ELSE excluded.generation_from END,
			held_at = CASE WHEN restore_holds.state = 'open' THEN restore_holds.held_at ELSE excluded.held_at END,
			generation_to = excluded.generation_to,
			reason = 'pending',
			state = 'open',
			close_reason = '',
			closed_at = NULL`,
		from, to, now.UTC()); err != nil {
		return nil, fmt.Errorf("write restore holds: %w", err)
	}
	after, err := openRestoreHoldIDs(ctx, tx)
	if err != nil {
		return nil, err
	}
	var opened []string
	for id := range after {
		if _, ok := before[id]; !ok {
			opened = append(opened, id)
		}
	}
	slices.Sort(opened)
	return opened, nil
}

func openRestoreHoldIDs(ctx context.Context, tx *sql.Tx) (map[string]struct{}, error) {
	ids, err := queryStrings(ctx, tx, `SELECT sandbox_id FROM restore_holds WHERE state = 'open' ORDER BY sandbox_id`)
	if err != nil {
		return nil, fmt.Errorf("read restore holds: %w", err)
	}
	out := make(map[string]struct{}, len(ids))
	for _, id := range ids {
		out[id] = struct{}{}
	}
	return out, nil
}

type stringQuerier interface {
	QueryContext(ctx context.Context, query string, args ...any) (*sql.Rows, error)
}

func queryStrings(ctx context.Context, q stringQuerier, query string, args ...any) ([]string, error) {
	rows, err := q.QueryContext(ctx, query, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []string
	for rows.Next() {
		var v string
		if err := rows.Scan(&v); err != nil {
			return nil, err
		}
		out = append(out, v)
	}
	return out, rows.Err()
}

// The release of one hold. ReleaseRestoreHoldsHeldAs adds the reason the
// hold must still carry.
const (
	restoreHoldReleaseSQL       = `UPDATE restore_holds SET state = 'released', close_reason = ?, closed_at = ? WHERE sandbox_id = ? AND state = 'open' AND generation_to = ?`
	restoreHoldReleaseHeldAsSQL = restoreHoldReleaseSQL + ` AND reason = ?`
)

// ReleaseRestoreHolds ends the holds the release pass proved, id to its
// release reason. Only a hold opened for generation is released: a proof
// read under one id never ends a hold a later reset opened again. It
// returns how many it released.
//
// It ends a hold whatever its reason. The release pass decides holds it
// read as pending, and the admin's keep ends a hold whatever it is held
// for: its proof is the admin's decision and a strict read that the cell
// places this copy here, not why the hold is open.
func (s *Store) ReleaseRestoreHolds(ctx context.Context, generation string, release map[string]string) (int, error) {
	return s.releaseRestoreHolds(ctx, generation, "", release)
}

// ReleaseRestoreHoldsHeldAs is ReleaseRestoreHolds for holds that still
// carry the reason heldAs (#2296). It is for a caller whose proof rests on
// that reason: the unproven-hold recheck ends only an unproven hold. If a
// hold's reason changed after the caller read it, the release ends
// nothing. In sandboxd nothing changes an open hold's reason under the
// same generation: SetRestoreHoldReasons writes only on pending holds
// (#2324), and the cluster never confirms the id it holds again. So this
// match is a backstop. ConfirmCellGenerationReset called again with the
// same id, as the tests do, is the one way to reach it.
func (s *Store) ReleaseRestoreHoldsHeldAs(ctx context.Context, generation, heldAs string, release map[string]string) (int, error) {
	if strings.TrimSpace(heldAs) == "" {
		return 0, errors.New("release restore holds: the reason the holds must carry is required")
	}
	return s.releaseRestoreHolds(ctx, generation, heldAs, release)
}

// releaseRestoreHolds releases each hold in release that is open under
// generation, and also carries heldAs when heldAs is not "".
func (s *Store) releaseRestoreHolds(ctx context.Context, generation, heldAs string, release map[string]string) (int, error) {
	if len(release) == 0 {
		return 0, nil
	}
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return 0, fmt.Errorf("release restore holds: %w", err)
	}
	defer tx.Rollback()
	now := time.Now().UTC()
	var done []string
	for id, reason := range release {
		query, args := restoreHoldReleaseSQL, []any{reason, now, strings.TrimSpace(id), generation}
		if heldAs != "" {
			query, args = restoreHoldReleaseHeldAsSQL, append(args, heldAs)
		}
		res, err := tx.ExecContext(ctx, query, args...)
		if err != nil {
			return 0, fmt.Errorf("release restore holds: %w", err)
		}
		if n, err := res.RowsAffected(); err != nil {
			return 0, fmt.Errorf("release restore holds: %w", err)
		} else if n > 0 {
			done = append(done, strings.TrimSpace(id))
		}
	}
	if err := tx.Commit(); err != nil {
		return 0, fmt.Errorf("release restore holds: %w", err)
	}
	for _, id := range done {
		s.holds.release(id, cellHoldRestore, 1)
	}
	return len(done), nil
}

// restoreHoldReasonSQL is the release pass's reason write: a claim on a
// hold still open and pending under the pass's cell id, in one statement
// with no read before it.
const restoreHoldReasonSQL = `UPDATE restore_holds SET reason = ? WHERE sandbox_id = ? AND generation_to = ? AND state = 'open' AND reason = 'pending'`

// SetRestoreHoldReasons records why each hold stays, for holds opened for
// generation that are still pending: the release pass decides only the
// holds it read as pending. A hold that has changed since the pass read
// it keeps what it has now (#2324). The admin's keep or a local decision
// may have closed it and HoldUnprovenCopy opened it again as unproven
// under the same id, and the unproven-hold recheck owns that hold. A
// reason written on it would stop the recheck's release
// (ReleaseRestoreHoldsHeldAs) from ever ending it, and it would wait for
// the admin or the next reset.
func (s *Store) SetRestoreHoldReasons(ctx context.Context, generation string, reasons map[string]string) error {
	if len(reasons) == 0 {
		return nil
	}
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return fmt.Errorf("set restore hold reasons: %w", err)
	}
	defer tx.Rollback()
	for id, reason := range reasons {
		if _, err := tx.ExecContext(ctx, restoreHoldReasonSQL, reason, strings.TrimSpace(id), generation); err != nil {
			return fmt.Errorf("set restore hold reasons: %w", err)
		}
	}
	return tx.Commit()
}

// OpenRestoreHolds returns every open hold, by sandbox id.
func (s *Store) OpenRestoreHolds(ctx context.Context) ([]RestoreHold, error) {
	if !s.restoreHoldsTable {
		return nil, nil
	}
	rows, err := s.rdb.QueryContext(ctx, `SELECT sandbox_id, incarnation_id, generation_from, generation_to, held_at, reason, state
		FROM restore_holds WHERE state = 'open' ORDER BY sandbox_id`)
	if err != nil {
		return nil, fmt.Errorf("read restore holds: %w", err)
	}
	defer rows.Close()
	var out []RestoreHold
	for rows.Next() {
		var h RestoreHold
		if err := rows.Scan(&h.SandboxID, &h.IncarnationID, &h.GenerationFrom, &h.GenerationTo, &h.HeldAt, &h.Reason, &h.State); err != nil {
			return nil, fmt.Errorf("read restore holds: %w", err)
		}
		out = append(out, h)
	}
	return out, rows.Err()
}

// HeldSandbox is what the held list shows of a held sandbox (the
// service's restoreHoldReport): its owner, when it was made, and its
// status.
type HeldSandbox struct {
	OwnerRef  string
	CreatedAt time.Time
	Status    models.SandboxStatus
}

// HeldSandboxes reads those three columns for the sandboxes in ids only,
// in one query on the read pool. An id with no sandbox row is absent. The
// held list's sender asks every tick while any hold is open, so it must
// not read the whole table: List reads and decodes every sandbox on the
// node, with its ports and domains (#2213).
func (s *Store) HeldSandboxes(ctx context.Context, ids []string) (map[string]HeldSandbox, error) {
	out := make(map[string]HeldSandbox, len(ids))
	if len(ids) == 0 {
		return out, nil
	}
	placeholders, args := inClause(ids)
	rows, err := s.rdb.QueryContext(ctx, `SELECT id, owner_ref, created_at, status FROM sandboxes WHERE id IN (`+placeholders+`)`, args...)
	if err != nil {
		return nil, fmt.Errorf("read held sandboxes: %w", err)
	}
	defer rows.Close()
	for rows.Next() {
		var id string
		var sb HeldSandbox
		if err := rows.Scan(&id, &sb.OwnerRef, &sb.CreatedAt, &sb.Status); err != nil {
			return nil, fmt.Errorf("read held sandboxes: %w", err)
		}
		out[id] = sb
	}
	return out, rows.Err()
}

// RestoreHoldFor returns id's hold row, open or not.
func (s *Store) RestoreHoldFor(ctx context.Context, id string) (RestoreHold, bool, error) {
	if !s.restoreHoldsTable {
		return RestoreHold{}, false, nil
	}
	var h RestoreHold
	var closedAt sql.NullTime
	err := s.rdb.QueryRowContext(ctx, `SELECT sandbox_id, incarnation_id, generation_from, generation_to, held_at, reason, state, close_reason, closed_at
		FROM restore_holds WHERE sandbox_id = ?`, strings.TrimSpace(id)).Scan(
		&h.SandboxID, &h.IncarnationID, &h.GenerationFrom, &h.GenerationTo, &h.HeldAt, &h.Reason, &h.State, &h.CloseReason, &closedAt)
	if errors.Is(err, sql.ErrNoRows) {
		return RestoreHold{}, false, nil
	}
	if err != nil {
		return RestoreHold{}, false, fmt.Errorf("read restore hold: %w", err)
	}
	if closedAt.Valid {
		h.ClosedAt = closedAt.Time
	}
	return h, true, nil
}

// RestoreHoldsUnder reports whether this node ever held a row under
// generation, open or not. Hold rows are closed, never deleted, so a node
// that sent the cell a list under generation still has them.
func (s *Store) RestoreHoldsUnder(ctx context.Context, generation string) (bool, error) {
	if !s.restoreHoldsTable {
		return false, nil
	}
	// EXISTS stops at the first row; a COUNT would read every hold.
	var ever bool
	if err := s.rdb.QueryRowContext(ctx, `SELECT EXISTS (SELECT 1 FROM restore_holds WHERE generation_to = ?)`, generation).Scan(&ever); err != nil {
		return false, fmt.Errorf("read restore holds: %w", err)
	}
	return ever, nil
}

// RestoreHoldCounts counts the open holds by reason.
func (s *Store) RestoreHoldCounts(ctx context.Context) (map[string]int, error) {
	out := map[string]int{}
	if !s.restoreHoldsTable {
		return out, nil
	}
	rows, err := s.rdb.QueryContext(ctx, `SELECT reason, COUNT(1) FROM restore_holds WHERE state = 'open' GROUP BY reason`)
	if err != nil {
		return nil, fmt.Errorf("count restore holds: %w", err)
	}
	defer rows.Close()
	for rows.Next() {
		var reason string
		var n int
		if err := rows.Scan(&reason, &n); err != nil {
			return nil, fmt.Errorf("count restore holds: %w", err)
		}
		out[reason] = n
	}
	return out, rows.Err()
}

// loadRestoreHolds puts the open holds in the set at open, before the
// first Reconcile or replay pass can ask it.
func (s *Store) loadRestoreHolds(ctx context.Context) error {
	var tables int
	if err := s.db.QueryRowContext(ctx, `SELECT COUNT(1) FROM sqlite_master WHERE type = 'table' AND name = 'restore_holds'`).Scan(&tables); err != nil {
		return fmt.Errorf("load restore holds: %w", err)
	}
	if tables == 0 {
		return nil
	}
	s.restoreHoldsTable = true
	ids, err := queryStrings(ctx, s.db, `SELECT sandbox_id FROM restore_holds WHERE state = 'open'`)
	if err != nil {
		return fmt.Errorf("load restore holds: %w", err)
	}
	for _, id := range ids {
		s.holds.maybe.Add(1)
		s.holds.addOnce(id, cellHoldRestore)
	}
	return nil
}

// createRestoreHoldsTable is migration 24. A new table the previous
// release never reads, so it runs at open (n1Safe). One row per sandbox
// ever held: a later reset opens the same row again.
func createRestoreHoldsTable(ctx context.Context, tx *sql.Tx) error {
	_, err := tx.ExecContext(ctx, `CREATE TABLE IF NOT EXISTS restore_holds (
		sandbox_id TEXT PRIMARY KEY,
		incarnation_id TEXT NOT NULL DEFAULT '',
		generation_from TEXT NOT NULL DEFAULT '',
		generation_to TEXT NOT NULL,
		held_at DATETIME NOT NULL,
		reason TEXT NOT NULL DEFAULT 'pending',
		state TEXT NOT NULL DEFAULT 'open',
		close_reason TEXT NOT NULL DEFAULT '',
		closed_at DATETIME,
		reported_at DATETIME
	);`)
	return err
}
