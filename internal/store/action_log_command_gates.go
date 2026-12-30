package store

import (
	"context"
	"database/sql"
	"fmt"
	"strings"
	"time"
)

// The command-call gates a remote cell's node has seen on for its cell
// (#2691). A customer node decides how strict to be with each command the
// cell sends from two gates that read the versions the cell's own servers
// report (internal/actionlogmatch). A changed cell could report an older
// version to turn a gate off, and so turn a page into a warning. Once the
// node has seen a gate on, it keeps a row here, and keeps the gate on
// until its own operator lowers it (`sandboxd action-log-gate lower`).
//
// One row per cell and gate. The cell is the node's own CA pin
// (cluster.ClusterTLS.CellIDs), never a name the cell sends, so a node
// moved to another cell does not carry the old cell's rows.

// CellCommandGateLatch is one gate a node has seen on for one cell.
type CellCommandGateLatch struct {
	Cell string
	Gate string
	// Version is the cluster version that turns the gate on.
	Version   int
	LatchedAt time.Time
}

// createCellCommandGateLatchTable is migration 27.
func createCellCommandGateLatchTable(ctx context.Context, tx *sql.Tx) error {
	_, err := tx.ExecContext(ctx, `CREATE TABLE IF NOT EXISTS cell_command_gate_latches (
		cell TEXT NOT NULL,
		gate TEXT NOT NULL,
		version INTEGER NOT NULL,
		latched_at INTEGER NOT NULL,
		PRIMARY KEY (cell, gate)
	);`)
	return err
}

// CellCommandGateLatches returns the latches stored for any of cells, by
// cell and gate.
func (s *Store) CellCommandGateLatches(ctx context.Context, cells []string) ([]CellCommandGateLatch, error) {
	if len(cells) == 0 {
		return nil, nil
	}
	args := make([]any, len(cells))
	for i, c := range cells {
		args[i] = c
	}
	rows, err := s.rdb.QueryContext(ctx, `SELECT cell, gate, version, latched_at FROM cell_command_gate_latches
		WHERE cell IN (?`+strings.Repeat(",?", len(cells)-1)+`) ORDER BY cell, gate`, args...)
	if err != nil {
		return nil, fmt.Errorf("read cell command gate latches: %w", err)
	}
	defer rows.Close()
	var out []CellCommandGateLatch
	for rows.Next() {
		var l CellCommandGateLatch
		var at int64
		if err := rows.Scan(&l.Cell, &l.Gate, &l.Version, &at); err != nil {
			return nil, fmt.Errorf("read cell command gate latches: %w", err)
		}
		l.LatchedAt = time.UnixMilli(at)
		out = append(out, l)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("read cell command gate latches: %w", err)
	}
	return out, nil
}

// LatchCellCommandGate stores gate's latch for each of cells, in one
// transaction. A latch already stored stays as it is, so its time is the
// first time the node saw the gate on for that cell.
func (s *Store) LatchCellCommandGate(ctx context.Context, cells []string, gate string, version int, at time.Time) error {
	if len(cells) == 0 || strings.TrimSpace(gate) == "" {
		return fmt.Errorf("latch cell command gate: a cell and a gate are required")
	}
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return fmt.Errorf("latch cell command gate: %w", err)
	}
	defer func() { _ = tx.Rollback() }()
	for _, cell := range cells {
		if _, err := tx.ExecContext(ctx, `INSERT OR IGNORE INTO cell_command_gate_latches (cell, gate, version, latched_at) VALUES (?, ?, ?, ?)`,
			cell, gate, version, at.UnixMilli()); err != nil {
			return fmt.Errorf("latch cell command gate: %w", err)
		}
	}
	if err := tx.Commit(); err != nil {
		return fmt.Errorf("latch cell command gate: %w", err)
	}
	return nil
}

// LowerCellCommandGate deletes gate's latch for each of cells and returns
// how many rows went. Only the node's operator lowers a latch.
func (s *Store) LowerCellCommandGate(ctx context.Context, cells []string, gate string) (int64, error) {
	if len(cells) == 0 {
		return 0, nil
	}
	args := make([]any, 0, len(cells)+1)
	args = append(args, gate)
	for _, c := range cells {
		args = append(args, c)
	}
	res, err := s.db.ExecContext(ctx, `DELETE FROM cell_command_gate_latches WHERE gate = ? AND cell IN (?`+strings.Repeat(",?", len(cells)-1)+`)`, args...)
	if err != nil {
		return 0, fmt.Errorf("lower cell command gate: %w", err)
	}
	return res.RowsAffected()
}
