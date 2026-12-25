package store

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"slices"
	"strconv"
	"strings"
	"time"
)

// The token carry of a cell generation reset (plans/cell-generation-id.md,
// section 2.4). After a restore a node keeps refusing the tokens it saw
// revoked after the backup, which the restored list holds again. Both
// halves live in the database, beside the confirmed id, so a node that
// restarts in the reset window still refuses them:
//   - the base: the old copy's token ids, its cursor H and the carry cut,
//     written in the confirm transaction, because the old copy is in
//     memory and the walk that needs it ends later;
//   - the carry: the ids the walk found revoked, written with the base's
//     removal in one transaction, so a crash in between recomputes the
//     carry at restart and never loses a carried revoke.

// MaxCellGenerationCarry bounds the carried ids (section 2.4: at most
// 100,000 [estimated]). Past it the first ones are kept and the rest
// counted: a revoke is forever, so holding the ones it keeps is never
// wrong, and the restore runbook's re-apply step covers the rest.
const MaxCellGenerationCarry = 100000

// maxCellGenerationCarry is MaxCellGenerationCarry, lowered by tests.
var maxCellGenerationCarry = MaxCellGenerationCarry

// CarryCutUnknown is the carry cut when no cut is known: the base is kept,
// and the walk carries nothing.
const CarryCutUnknown = "unknown"

// CellGenerationCarryBase is what the carry is computed from.
type CellGenerationCarryBase struct {
	// GenerationID is the id confirmed with this base.
	GenerationID string
	// Cursor is H, the old copy's cursor.
	Cursor uint64
	// Cut is the carry cut: a Raft index, or CarryCutUnknown.
	Cut string
	// TokenIDs are the old copy's token ids.
	TokenIDs  []string
	CreatedAt time.Time
}

// ConfirmCellGenerationWithCarryBase is ConfirmCellGeneration that also
// stores base in the same transaction (nil stores none). A base already
// stored is a reset whose walk has not landed: its copy is the older one
// and still the node's copy, so it keeps its ids and cursor, and takes the
// smaller cut of the two (unknown wins). That carries no less than either
// reset alone would.
func (s *Store) ConfirmCellGenerationWithCarryBase(ctx context.Context, id, rootCut string, now time.Time, base *CellGenerationCarryBase) (CellGeneration, error) {
	if base != nil && strings.TrimSpace(base.Cut) == "" {
		return CellGeneration{}, errors.New("confirm cell generation: a carry base needs a cut")
	}
	return s.confirmCellGeneration(ctx, id, rootCut, now, func(tx *sql.Tx) error {
		if base == nil {
			return nil
		}
		return writeCarryBase(ctx, tx, strings.TrimSpace(id), *base, now)
	})
}

func writeCarryBase(ctx context.Context, tx *sql.Tx, id string, base CellGenerationCarryBase, now time.Time) error {
	cur, ok, err := readCarryBase(ctx, tx)
	if err != nil {
		return err
	}
	cut := strings.TrimSpace(base.Cut)
	if ok {
		base.Cursor, base.TokenIDs = cur.Cursor, cur.TokenIDs
		cut = minCarryCut(cur.Cut, cut)
	}
	ids := slices.Clone(base.TokenIDs)
	slices.Sort(ids)
	_, err = tx.ExecContext(ctx, `
		INSERT INTO cell_generation_carry_base (singleton, generation_id, cursor, cut, token_ids, created_at) VALUES (1, ?, ?, ?, ?, ?)
		ON CONFLICT(singleton) DO UPDATE SET generation_id = excluded.generation_id, cursor = excluded.cursor,
			cut = excluded.cut, token_ids = excluded.token_ids, created_at = excluded.created_at`,
		id, int64(base.Cursor), cut, strings.Join(ids, "\n"), now.UTC())
	if err != nil {
		return fmt.Errorf("confirm cell generation: carry base: %w", err)
	}
	return nil
}

// minCarryCut is the smaller of two carry cuts; unknown (or anything that
// is not an index) wins, since no carry can be computed past it.
func minCarryCut(a, b string) string {
	x, errA := strconv.ParseUint(strings.TrimSpace(a), 10, 64)
	y, errB := strconv.ParseUint(strings.TrimSpace(b), 10, 64)
	if errA != nil || errB != nil {
		return CarryCutUnknown
	}
	return strconv.FormatUint(min(x, y), 10)
}

// CellGenerationCarryBase returns the stored base; ok is false with none.
func (s *Store) CellGenerationCarryBase(ctx context.Context) (CellGenerationCarryBase, bool, error) {
	return readCarryBase(ctx, s.rdb)
}

func readCarryBase(ctx context.Context, q rowQuerier) (CellGenerationCarryBase, bool, error) {
	var b CellGenerationCarryBase
	var cursor int64
	var ids string
	err := q.QueryRowContext(ctx, `SELECT generation_id, cursor, cut, token_ids, created_at FROM cell_generation_carry_base WHERE singleton = 1`).
		Scan(&b.GenerationID, &cursor, &b.Cut, &ids, &b.CreatedAt)
	if errors.Is(err, sql.ErrNoRows) {
		return CellGenerationCarryBase{}, false, nil
	}
	if err != nil {
		return CellGenerationCarryBase{}, false, fmt.Errorf("read cell generation carry base: %w", err)
	}
	b.Cursor = uint64(cursor)
	if ids != "" {
		b.TokenIDs = strings.Split(ids, "\n")
	}
	return b, true, nil
}

// CommitCellGenerationCarry adds ids to the carry and drops the base of
// generationID, in one transaction. A base of another id (a newer reset
// confirmed while this walk ran) is kept for its own walk. Past
// MaxCellGenerationCarry the first ids are kept; skipped is how many were
// not.
func (s *Store) CommitCellGenerationCarry(ctx context.Context, generationID string, ids []string, now time.Time) (skipped int, err error) {
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return 0, fmt.Errorf("commit cell generation carry: %w", err)
	}
	defer tx.Rollback()
	var held int
	if err := tx.QueryRowContext(ctx, `SELECT COUNT(*) FROM cell_generation_carry`).Scan(&held); err != nil {
		return 0, fmt.Errorf("commit cell generation carry: %w", err)
	}
	for _, id := range ids {
		id = strings.TrimSpace(id)
		if id == "" {
			continue
		}
		if held >= maxCellGenerationCarry {
			skipped++
			continue
		}
		res, err := tx.ExecContext(ctx, `INSERT INTO cell_generation_carry (token_id, generation_id, added_at) VALUES (?, ?, ?) ON CONFLICT(token_id) DO NOTHING`,
			id, generationID, now.UTC())
		if err != nil {
			return 0, fmt.Errorf("commit cell generation carry: %w", err)
		}
		if n, _ := res.RowsAffected(); n > 0 {
			held++
		}
	}
	if _, err := tx.ExecContext(ctx, `DELETE FROM cell_generation_carry_base WHERE singleton = 1 AND generation_id = ?`, generationID); err != nil {
		return 0, fmt.Errorf("commit cell generation carry: %w", err)
	}
	if err := tx.Commit(); err != nil {
		return 0, fmt.Errorf("commit cell generation carry: %w", err)
	}
	return skipped, nil
}

// CellGenerationCarry returns every carried token id, in order.
func (s *Store) CellGenerationCarry(ctx context.Context) ([]string, error) {
	rows, err := s.rdb.QueryContext(ctx, `SELECT token_id FROM cell_generation_carry ORDER BY token_id`)
	if err != nil {
		return nil, fmt.Errorf("read cell generation carry: %w", err)
	}
	defer rows.Close()
	var out []string
	for rows.Next() {
		var id string
		if err := rows.Scan(&id); err != nil {
			return nil, fmt.Errorf("read cell generation carry: %w", err)
		}
		out = append(out, id)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("read cell generation carry: %w", err)
	}
	return out, nil
}

// ReleaseCellGenerationCarry drops ids from the carry; all drops every id.
// A token leaves the carry when the admin releases it (aerolvm token
// uncarry), or when it has left the list (its revoke was applied again),
// where the list refuses it anyway.
func (s *Store) ReleaseCellGenerationCarry(ctx context.Context, ids []string, all bool) error {
	if all {
		if _, err := s.db.ExecContext(ctx, `DELETE FROM cell_generation_carry`); err != nil {
			return fmt.Errorf("release cell generation carry: %w", err)
		}
		return nil
	}
	if len(ids) == 0 {
		return nil
	}
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return fmt.Errorf("release cell generation carry: %w", err)
	}
	defer tx.Rollback()
	for _, id := range ids {
		if _, err := tx.ExecContext(ctx, `DELETE FROM cell_generation_carry WHERE token_id = ?`, strings.TrimSpace(id)); err != nil {
			return fmt.Errorf("release cell generation carry: %w", err)
		}
	}
	if err := tx.Commit(); err != nil {
		return fmt.Errorf("release cell generation carry: %w", err)
	}
	return nil
}

// createCellGenerationCarryTables is migration 23: the carry and its base.
// New tables the previous release ignores, so it runs at open (n1Safe).
// The base is one row: its ids are one newline-joined text, about 1.6 MB
// at 100,000 tokens [estimated], read once per reset.
func createCellGenerationCarryTables(ctx context.Context, tx *sql.Tx) error {
	for _, stmt := range []string{
		`CREATE TABLE IF NOT EXISTS cell_generation_carry (
			token_id TEXT PRIMARY KEY,
			generation_id TEXT NOT NULL,
			added_at DATETIME NOT NULL
		);`,
		`CREATE TABLE IF NOT EXISTS cell_generation_carry_base (
			singleton INTEGER PRIMARY KEY CHECK (singleton = 1),
			generation_id TEXT NOT NULL,
			cursor INTEGER NOT NULL,
			cut TEXT NOT NULL,
			token_ids TEXT NOT NULL DEFAULT '',
			created_at DATETIME NOT NULL
		);`,
	} {
		if _, err := tx.ExecContext(ctx, stmt); err != nil {
			return err
		}
	}
	return nil
}
