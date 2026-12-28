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
//   - the carry: the ids the walk found revoked, committed only while the
//     base of the walk's generation is still stored. The base goes once
//     the walk lands, so a crash in between recomputes the same carry at
//     restart and never loses a carried revoke.
//
// The base is keyed by the cell generation it was confirmed with. A newer
// reset's confirm moves it to its own id in the confirm's transaction, so
// a walk of the older generation finds none, commits nothing and drops
// nothing (review P2-A on #2117).
//
// The drop after the walk is cleanup only. The confirm knows from the copy
// it is given whether a stored base's walk landed: the copy names the
// generation of the walk that made it, and a copy made under the stored
// base's own id is newer than that base. A base whose drop failed is then
// replaced, never kept (review P2-C on #2117).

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
	// CutOnly is a reset on a node that held no copy (it restarted before
	// its walk landed): the confirm only moves a base already stored to
	// the new id, with the smaller cut, and writes none when none is
	// stored. Without it the stored base would stay under the old id,
	// which no walk reads any more.
	CutOnly bool
	// CopyGeneration is the cell generation id of the walk that made the
	// copy given to a confirm (not stored). When it is the stored base's
	// id, that base's walk landed: its carry is committed and the given
	// copy is newer, so the confirm replaces the base, cut and all.
	CopyGeneration string
}

// ErrCarryBaseGone is a carry commit for a generation whose base is no
// longer stored: a newer reset moved it, or its walk already landed.
var ErrCarryBaseGone = errors.New("store: the carry base of this cell generation is gone")

// ConfirmCellGenerationWithCarryBase is ConfirmCellGeneration that also
// stores base in the same transaction (nil stores none). A base already
// stored is a reset whose walk has not landed, unless the given copy was
// made under its id (CopyGeneration): its copy is the older one and still
// the node's copy, so it keeps its ids and cursor, and takes the smaller
// cut of the two (unknown wins). That carries no less than either reset
// alone would. A stored base whose walk landed is replaced.
func (s *Store) ConfirmCellGenerationWithCarryBase(ctx context.Context, id, rootCut string, now time.Time, base *CellGenerationCarryBase) (CellGeneration, error) {
	if base != nil && strings.TrimSpace(base.Cut) == "" {
		return CellGeneration{}, errors.New("confirm cell generation: a carry base needs a cut")
	}
	return s.confirmCellGeneration(ctx, id, rootCut, now, func(tx *sql.Tx, _ string) error {
		if base == nil {
			return nil
		}
		return writeCarryBase(ctx, tx, strings.TrimSpace(id), *base, now)
	})
}

func writeCarryBase(ctx context.Context, tx *sql.Tx, id string, base CellGenerationCarryBase, now time.Time) error {
	cur, ok, err := readCarryBase(ctx, tx, "")
	if err != nil {
		return err
	}
	// The walk of the stored base landed (its drop failed, or has not run
	// yet): the given copy is newer, and the base is replaced.
	if ok && !base.CutOnly && base.CopyGeneration != "" && base.CopyGeneration == cur.GenerationID {
		ok = false
	}
	if base.CutOnly && !ok {
		return nil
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

// CellGenerationCarryBase returns the base the reset to generationID
// stored; ok is false with none, or when the stored base is another id's.
func (s *Store) CellGenerationCarryBase(ctx context.Context, generationID string) (CellGenerationCarryBase, bool, error) {
	if strings.TrimSpace(generationID) == "" {
		return CellGenerationCarryBase{}, false, nil
	}
	return readCarryBase(ctx, s.rdb, strings.TrimSpace(generationID))
}

// readCarryBase reads the stored base: the one of generationID, or any
// with "".
func readCarryBase(ctx context.Context, q rowQuerier, generationID string) (CellGenerationCarryBase, bool, error) {
	var b CellGenerationCarryBase
	var cursor int64
	var ids string
	err := q.QueryRowContext(ctx, `SELECT generation_id, cursor, cut, token_ids, created_at FROM cell_generation_carry_base WHERE singleton = 1 AND (? = '' OR generation_id = ?)`,
		generationID, generationID).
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

// CommitCellGenerationCarry adds ids to the carry while the base of
// generationID is still stored, in one transaction, and keeps the base
// (DropCellGenerationCarryBase drops it once the walk landed). A base of
// another id (a newer reset confirmed while this walk ran) is
// ErrCarryBaseGone, and nothing is committed. Past MaxCellGenerationCarry
// the first ids are kept; skipped is how many were not.
//
// held, when set, says which carried ids the walk's list still holds.
// Each carried id it reports false for is dropped first, in the same
// transaction, so it does not count against the bound (#2122): its revoke
// was applied again, and the list refuses it anyway.
func (s *Store) CommitCellGenerationCarry(ctx context.Context, generationID string, ids []string, held func(id string) bool, now time.Time) (skipped int, err error) {
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return 0, fmt.Errorf("commit cell generation carry: %w", err)
	}
	defer tx.Rollback()
	generationID = strings.TrimSpace(generationID)
	if _, ok, err := readCarryBase(ctx, tx, generationID); err != nil {
		return 0, fmt.Errorf("commit cell generation carry: %w", err)
	} else if !ok || generationID == "" {
		return 0, ErrCarryBaseGone
	}
	if held != nil {
		if err := dropUnheldCarry(ctx, tx, held); err != nil {
			return 0, fmt.Errorf("commit cell generation carry: %w", err)
		}
	}
	var count int
	if err := tx.QueryRowContext(ctx, `SELECT COUNT(*) FROM cell_generation_carry`).Scan(&count); err != nil {
		return 0, fmt.Errorf("commit cell generation carry: %w", err)
	}
	for _, id := range ids {
		id = strings.TrimSpace(id)
		if id == "" {
			continue
		}
		if count >= maxCellGenerationCarry {
			skipped++
			continue
		}
		res, err := tx.ExecContext(ctx, `INSERT INTO cell_generation_carry (token_id, generation_id, added_at) VALUES (?, ?, ?) ON CONFLICT(token_id) DO NOTHING`,
			id, generationID, now.UTC())
		if err != nil {
			return 0, fmt.Errorf("commit cell generation carry: %w", err)
		}
		if n, _ := res.RowsAffected(); n > 0 {
			count++
		}
	}
	if err := tx.Commit(); err != nil {
		return 0, fmt.Errorf("commit cell generation carry: %w", err)
	}
	return skipped, nil
}

// dropUnheldCarry deletes, in tx, each carried id held reports false for.
// It reads the carry (at most maxCellGenerationCarry ids, once per reset)
// before it deletes, so the read is done before the first write.
func dropUnheldCarry(ctx context.Context, tx *sql.Tx, held func(string) bool) error {
	rows, err := tx.QueryContext(ctx, `SELECT token_id FROM cell_generation_carry`)
	if err != nil {
		return err
	}
	var gone []string
	for rows.Next() {
		var id string
		if err := rows.Scan(&id); err != nil {
			rows.Close()
			return err
		}
		if !held(id) {
			gone = append(gone, id)
		}
	}
	err = rows.Err()
	if cerr := rows.Close(); err == nil {
		err = cerr
	}
	if err != nil {
		return err
	}
	for _, id := range gone {
		if _, err := tx.ExecContext(ctx, `DELETE FROM cell_generation_carry WHERE token_id = ?`, id); err != nil {
			return err
		}
	}
	return nil
}

// DropCellGenerationCarryBase drops the base of generationID once its walk
// landed. A base of another id is kept for its own walk.
func (s *Store) DropCellGenerationCarryBase(ctx context.Context, generationID string) error {
	if _, err := s.db.ExecContext(ctx, `DELETE FROM cell_generation_carry_base WHERE singleton = 1 AND generation_id = ?`, strings.TrimSpace(generationID)); err != nil {
		return fmt.Errorf("drop cell generation carry base: %w", err)
	}
	return nil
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
	return out, rows.Err()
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
	return tx.Commit()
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
