package store

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"time"
)

// CellGeneration is the cell generation id this node last confirmed
// (internal/cluster/fsm_cell_generation.go, design note 2.3). It lives in
// the database, not beside it, so a backup and restore of the node keeps
// the id with the rows it describes: a node put back from a backup holds
// the id its rows came from, and the cell's next answer tells it whether
// they are still current.
type CellGeneration struct {
	ID string
	// Recent are the ids this node confirmed before ID, newest first, at
	// most MaxRecentCellGenerations. An answer stamped with one of them
	// comes from a server still on an older history (a split cell): the
	// node refuses it.
	Recent []string
	// RootCut is the smallest cut on ID's walk to the root, in the wire
	// form ("none", "unknown" or a Raft index). A later reset whose seen id
	// has left the cell's history falls back to it.
	RootCut   string
	UpdatedAt time.Time
}

// MaxRecentCellGenerations bounds CellGeneration.Recent.
const MaxRecentCellGenerations = 4

// CellGeneration returns the confirmed id; ok is false while the node has
// confirmed none.
func (s *Store) CellGeneration(ctx context.Context) (CellGeneration, bool, error) {
	return readCellGeneration(ctx, s.rdb)
}

type rowQuerier interface {
	QueryRowContext(ctx context.Context, query string, args ...any) *sql.Row
}

func readCellGeneration(ctx context.Context, q rowQuerier) (CellGeneration, bool, error) {
	var g CellGeneration
	var recent string
	err := q.QueryRowContext(ctx, `SELECT id, recent_json, root_cut, updated_at FROM cell_generation WHERE singleton = 1`).
		Scan(&g.ID, &recent, &g.RootCut, &g.UpdatedAt)
	if errors.Is(err, sql.ErrNoRows) {
		return CellGeneration{}, false, nil
	}
	if err != nil {
		return CellGeneration{}, false, fmt.Errorf("read cell generation: %w", err)
	}
	if recent != "" {
		if err := json.Unmarshal([]byte(recent), &g.Recent); err != nil {
			return CellGeneration{}, false, fmt.Errorf("read cell generation: recent ids: %w", err)
		}
	}
	return g, true, nil
}

// ConfirmCellGeneration records id as confirmed, with its root cut, in one
// transaction: the id it replaces moves to the front of Recent (a repeat of
// the same id only updates the root cut), and an id never sits in Recent
// beside itself. It returns the record as written.
func (s *Store) ConfirmCellGeneration(ctx context.Context, id, rootCut string, now time.Time) (CellGeneration, error) {
	return s.confirmCellGeneration(ctx, id, rootCut, now, nil)
}

// confirmCellGeneration is ConfirmCellGeneration; also, when set, runs in
// the same transaction before the commit (the carry base).
func (s *Store) confirmCellGeneration(ctx context.Context, id, rootCut string, now time.Time, also func(tx *sql.Tx, prev string) error) (CellGeneration, error) {
	id, rootCut = strings.TrimSpace(id), strings.TrimSpace(rootCut)
	if id == "" || rootCut == "" {
		return CellGeneration{}, errors.New("confirm cell generation: id and root cut are required")
	}
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return CellGeneration{}, fmt.Errorf("confirm cell generation: %w", err)
	}
	defer tx.Rollback()
	cur, ok, err := readCellGeneration(ctx, tx)
	if err != nil {
		return CellGeneration{}, err
	}
	next := CellGeneration{ID: id, RootCut: rootCut, UpdatedAt: now.UTC()}
	if ok && cur.ID != id {
		next.Recent = append(next.Recent, cur.ID)
	}
	for _, r := range cur.Recent {
		if r != id && len(next.Recent) < MaxRecentCellGenerations {
			next.Recent = append(next.Recent, r)
		}
	}
	recent, err := json.Marshal(next.Recent)
	if err != nil {
		return CellGeneration{}, err
	}
	if _, err := tx.ExecContext(ctx, `
		INSERT INTO cell_generation (singleton, id, recent_json, root_cut, updated_at) VALUES (1, ?, ?, ?, ?)
		ON CONFLICT(singleton) DO UPDATE SET id = excluded.id, recent_json = excluded.recent_json,
			root_cut = excluded.root_cut, updated_at = excluded.updated_at`,
		next.ID, string(recent), next.RootCut, next.UpdatedAt); err != nil {
		return CellGeneration{}, fmt.Errorf("confirm cell generation: %w", err)
	}
	if also != nil {
		if err := also(tx, cur.ID); err != nil {
			return CellGeneration{}, err
		}
	}
	if err := tx.Commit(); err != nil {
		return CellGeneration{}, fmt.Errorf("confirm cell generation: %w", err)
	}
	return next, nil
}

// createCellGenerationTable is migration 22: one row, the node's confirmed
// cell generation id. A new table the previous release ignores, so it runs
// at open (n1Safe).
func createCellGenerationTable(ctx context.Context, tx *sql.Tx) error {
	_, err := tx.ExecContext(ctx, `CREATE TABLE IF NOT EXISTS cell_generation (
		singleton INTEGER PRIMARY KEY CHECK (singleton = 1),
		id TEXT NOT NULL,
		recent_json TEXT NOT NULL DEFAULT '',
		root_cut TEXT NOT NULL DEFAULT 'none',
		updated_at DATETIME NOT NULL
	);`)
	return err
}
