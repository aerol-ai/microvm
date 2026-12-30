package store

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"strings"
	"time"
)

// The second record of Aerol's action log (managed plane Phase 4g, O2,
// gap row R2b). A remote cell writes the log, so a changed cell could leave
// an event out. Each customer node therefore keeps its own record of every
// command the cell made it run (cell_command_records), and each gateway
// keeps the call ids of the events its exporter wrote
// (action_log_call_index). A node's record that no event matches after a
// grace time is a gap in what the cell admits to (internal/actionlogmatch).

// Command record states. Only pending is still to be checked.
const (
	// CellCommandPending: not checked yet, or no gateway could say.
	CellCommandPending = "pending"
	// CellCommandMatched: an action-log event carries the call id.
	CellCommandMatched = "matched"
	// CellCommandUnlogged: a gateway that saw every event since well before
	// the command found none for it, or the command named no call though
	// every server sends one. The alert.
	CellCommandUnlogged = "unlogged"
	// CellCommandUnverified: nothing can check it: the command came from a
	// cell that sends no call, or no gateway could say for 30 days.
	CellCommandUnverified = "unverified"
)

// CellCommandRecord is one command the cell made this node run.
type CellCommandRecord struct {
	ID int64
	// CallID is the admin call the command named (X-Cluster-Action-Call),
	// "" for none.
	CallID string
	// Route is the command's route pattern, Target its path.
	Route, Target string
	ReceivedAt    time.Time
	// ExpectCall: every server of the cell sent calls when it came, so a
	// command with no call is a gap, not an older cell.
	ExpectCall bool
	// ExpectTimedCall: every server of the cell made call ids with their
	// start time when it came, so a rollout step whose call has none is
	// made up, not an older edge's.
	ExpectTimedCall bool
	State           string
	// Seq is the matching event's number, once matched.
	Seq       uint64
	DecidedAt time.Time
}

// ActionLogCallIndexEntry is one call id a gateway's exporter wrote, with
// its event's route (the kind of admin call) and number.
type ActionLogCallIndexEntry struct {
	CallID string
	Route  string
	Seq    uint64
}

// ActionLogIndexState is how far a gateway's index reaches.
type ActionLogIndexState struct {
	// Cell is the cell the index reads.
	Cell string
	// CoveredSince: every event the cell appended after this time is in the
	// index (the first indexing pass's start, raised by a restart, a change
	// of cell and a prune).
	CoveredSince time.Time
	// CaughtUpAt: the start of the last pass that read the cell to its end.
	// An event appended before it is in the index.
	CaughtUpAt time.Time
	// StartedAt is CoveredSince with no restart counted: the first pass's
	// start, raised only by a change of cell and by the prune. An event
	// appended after it and before CoveredSince was lost to a restart.
	StartedAt time.Time
}

// MaxCellCommandRecords bounds a node's command records. A changed cell
// could send commands without end to fill the node's disk; past the bound
// a command still runs, and its record is dropped and counted. Unlogged
// records are never pruned (they are the evidence), so they count too.
const MaxCellCommandRecords = 100_000

// ErrCellCommandRecordsFull is a record refused at MaxCellCommandRecords.
var ErrCellCommandRecordsFull = errors.New("record cell command: the node holds the most records it keeps")

func createActionLogCommandTables(ctx context.Context, tx *sql.Tx) error {
	for _, stmt := range []string{
		`CREATE TABLE IF NOT EXISTS cell_command_records (
			id INTEGER PRIMARY KEY AUTOINCREMENT,
			call_id TEXT NOT NULL DEFAULT '',
			route TEXT NOT NULL,
			target TEXT NOT NULL DEFAULT '',
			received_at INTEGER NOT NULL,
			expect_call INTEGER NOT NULL DEFAULT 0,
			expect_timed_call INTEGER NOT NULL DEFAULT 0,
			state TEXT NOT NULL DEFAULT 'pending',
			seq INTEGER NOT NULL DEFAULT 0,
			decided_at INTEGER NOT NULL DEFAULT 0
		);`,
		// The checker reads only pending rows: zero or a few in the steady
		// state, so each pass is one small index walk.
		`CREATE INDEX IF NOT EXISTS idx_cell_command_records_pending ON cell_command_records(id) WHERE state = 'pending';`,
		// Every event of one admin call names the same route (the edge
		// sets it once per call), so the first event's route is the call's.
		`CREATE TABLE IF NOT EXISTS action_log_call_index (
			call_id TEXT PRIMARY KEY,
			route TEXT NOT NULL DEFAULT '',
			seq INTEGER NOT NULL,
			indexed_at INTEGER NOT NULL
		);`,
		`CREATE TABLE IF NOT EXISTS action_log_index_state (
			singleton INTEGER PRIMARY KEY CHECK (singleton = 1),
			cell TEXT NOT NULL,
			covered_since INTEGER NOT NULL,
			caught_up_at INTEGER NOT NULL DEFAULT 0,
			started_at INTEGER NOT NULL DEFAULT 0
		);`,
	} {
		if _, err := tx.ExecContext(ctx, stmt); err != nil {
			return err
		}
	}
	return nil
}

// RecordCellCommand keeps r as pending and returns its id. At
// MaxCellCommandRecords it keeps nothing: ErrCellCommandRecordsFull. The
// count and the insert are one statement on the one writer, so two
// records at once cannot both take the last place.
func (s *Store) RecordCellCommand(ctx context.Context, r CellCommandRecord) (int64, error) {
	if strings.TrimSpace(r.Route) == "" || r.ReceivedAt.IsZero() {
		return 0, errors.New("record cell command: route and time are required")
	}
	res, err := s.db.ExecContext(ctx, `INSERT INTO cell_command_records (call_id, route, target, received_at, expect_call, expect_timed_call)
		SELECT ?, ?, ?, ?, ?, ? WHERE (SELECT COUNT(1) FROM cell_command_records) < ?`,
		r.CallID, r.Route, r.Target, r.ReceivedAt.UnixMilli(), boolToInt(r.ExpectCall), boolToInt(r.ExpectTimedCall), cellCommandRecordsMax)
	if err != nil {
		return 0, fmt.Errorf("record cell command: %w", err)
	}
	n, err := res.RowsAffected()
	if err != nil {
		return 0, fmt.Errorf("record cell command: %w", err)
	}
	if n == 0 {
		return 0, ErrCellCommandRecordsFull
	}
	return res.LastInsertId()
}

// cellCommandRecordsMax is MaxCellCommandRecords; a test lowers it.
var cellCommandRecordsMax = MaxCellCommandRecords

// PendingCellCommands is up to limit pending records received at or
// before receivedBy whose id is above afterID, in id order (oldest first).
// A checker that pages with afterID reaches every record, so the records
// a gateway cannot answer for yet never hold back the ones after them.
func (s *Store) PendingCellCommands(ctx context.Context, receivedBy time.Time, afterID int64, limit int) ([]CellCommandRecord, error) {
	rows, err := s.rdb.QueryContext(ctx, `SELECT id, call_id, route, target, received_at, expect_call, expect_timed_call, state, seq, decided_at
		FROM cell_command_records WHERE state = 'pending' AND id > ? AND received_at <= ? ORDER BY id LIMIT ?`, afterID, receivedBy.UnixMilli(), limit)
	if err != nil {
		return nil, fmt.Errorf("pending cell commands: %w", err)
	}
	defer rows.Close()
	var out []CellCommandRecord
	for rows.Next() {
		var r CellCommandRecord
		var received, decided int64
		var expect, expectTimed int
		if err := rows.Scan(&r.ID, &r.CallID, &r.Route, &r.Target, &received, &expect, &expectTimed, &r.State, &r.Seq, &decided); err != nil {
			return nil, fmt.Errorf("pending cell commands: %w", err)
		}
		r.ReceivedAt, r.ExpectCall, r.ExpectTimedCall = time.UnixMilli(received), expect != 0, expectTimed != 0
		if decided != 0 {
			r.DecidedAt = time.UnixMilli(decided)
		}
		out = append(out, r)
	}
	return out, rows.Err()
}

// DecideCellCommand moves pending record id to state. A record already
// decided stays as it is: false.
func (s *Store) DecideCellCommand(ctx context.Context, id int64, state string, seq uint64, at time.Time) (bool, error) {
	switch state {
	case CellCommandMatched, CellCommandUnlogged, CellCommandUnverified:
	default:
		return false, fmt.Errorf("decide cell command: state %q", state)
	}
	res, err := s.db.ExecContext(ctx, `UPDATE cell_command_records SET state = ?, seq = ?, decided_at = ? WHERE id = ? AND state = 'pending'`,
		state, seq, at.UnixMilli(), id)
	if err != nil {
		return false, fmt.Errorf("decide cell command: %w", err)
	}
	n, err := res.RowsAffected()
	return n == 1, err
}

// PendingCellCommandStats is how many records are still pending, and when
// the oldest of them came (zero with none).
func (s *Store) PendingCellCommandStats(ctx context.Context) (int, time.Time, error) {
	var n int
	var oldest sql.NullInt64
	if err := s.rdb.QueryRowContext(ctx, `SELECT COUNT(1), MIN(received_at) FROM cell_command_records WHERE state = 'pending'`).Scan(&n, &oldest); err != nil {
		return 0, time.Time{}, fmt.Errorf("count pending cell commands: %w", err)
	}
	if !oldest.Valid {
		return n, time.Time{}, nil
	}
	return n, time.UnixMilli(oldest.Int64), nil
}

// PruneCellCommands deletes the matched and unverified records decided
// before cutoff. Unlogged ones stay: they are the evidence.
func (s *Store) PruneCellCommands(ctx context.Context, cutoff time.Time) (int64, error) {
	res, err := s.db.ExecContext(ctx, `DELETE FROM cell_command_records WHERE state IN ('matched', 'unverified') AND decided_at < ?`, cutoff.UnixMilli())
	if err != nil {
		return 0, fmt.Errorf("prune cell commands: %w", err)
	}
	return res.RowsAffected()
}

// ActionLogIndexPass is what one exporter pass adds to the index.
type ActionLogIndexPass struct {
	// Cell is the cell whose stream the pass read.
	Cell    string
	Entries []ActionLogCallIndexEntry
	// Started is when the pass began, on the gateway's clock.
	Started time.Time
	// CaughtUp: the pass read the cell to its end.
	CaughtUp bool
	// Restart: the pass may have passed events it did not index (a gap,
	// or a jump of its cursor it could not fill from the stream).
	Restart bool
	Now     time.Time
}

// IndexActionLogCalls adds one exporter pass to the index, in one
// transaction with the index's state. A call id keeps its first event.
// The first pass, a pass of another cell, and a pass that restarts start
// the coverage at the pass's start (never earlier than it was); a pass of
// another cell also forgets when the old cell was read to its end. A pass
// that read the cell to its end moves CaughtUpAt to its start.
func (s *Store) IndexActionLogCalls(ctx context.Context, p ActionLogIndexPass) error {
	if strings.TrimSpace(p.Cell) == "" || p.Started.IsZero() {
		return errors.New("index action-log calls: cell and start are required")
	}
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return fmt.Errorf("index action-log calls: %w", err)
	}
	defer func() { _ = tx.Rollback() }()
	for _, e := range p.Entries {
		if e.CallID == "" {
			continue
		}
		if _, err := tx.ExecContext(ctx, `INSERT OR IGNORE INTO action_log_call_index (call_id, route, seq, indexed_at) VALUES (?, ?, ?, ?)`,
			e.CallID, e.Route, e.Seq, p.Now.UnixMilli()); err != nil {
			return fmt.Errorf("index action-log calls: %w", err)
		}
	}
	started := p.Started.UnixMilli()
	var cell string
	err = tx.QueryRowContext(ctx, `SELECT cell FROM action_log_index_state WHERE singleton = 1`).Scan(&cell)
	switch {
	case errors.Is(err, sql.ErrNoRows):
		_, err = tx.ExecContext(ctx, `INSERT INTO action_log_index_state (singleton, cell, covered_since, started_at) VALUES (1, ?, ?, ?)`, p.Cell, started, started)
	case err != nil:
	case cell != p.Cell:
		_, err = tx.ExecContext(ctx, `UPDATE action_log_index_state SET cell = ?, covered_since = MAX(covered_since, ?), started_at = MAX(covered_since, ?), caught_up_at = 0 WHERE singleton = 1`, p.Cell, started, started)
	case p.Restart:
		_, err = tx.ExecContext(ctx, `UPDATE action_log_index_state SET covered_since = MAX(covered_since, ?) WHERE singleton = 1`, started)
	}
	if err == nil && p.CaughtUp {
		_, err = tx.ExecContext(ctx, `UPDATE action_log_index_state SET caught_up_at = MAX(caught_up_at, ?) WHERE singleton = 1`, started)
	}
	if err != nil {
		return fmt.Errorf("index action-log calls: state: %w", err)
	}
	if err := tx.Commit(); err != nil {
		return fmt.Errorf("index action-log calls: %w", err)
	}
	return nil
}

// ActionLogCallsIndexed is the index's entry for each of callIDs it holds.
func (s *Store) ActionLogCallsIndexed(ctx context.Context, callIDs []string) (map[string]ActionLogCallIndexEntry, error) {
	out := make(map[string]ActionLogCallIndexEntry, len(callIDs))
	for _, id := range callIDs {
		e := ActionLogCallIndexEntry{CallID: id}
		err := s.rdb.QueryRowContext(ctx, `SELECT route, seq FROM action_log_call_index WHERE call_id = ?`, id).Scan(&e.Route, &e.Seq)
		if errors.Is(err, sql.ErrNoRows) {
			continue
		}
		if err != nil {
			return nil, fmt.Errorf("read action-log call index: %w", err)
		}
		out[id] = e
	}
	return out, nil
}

// ActionLogIndexStateNow is the index's reach; false before the first
// pass indexed anything.
func (s *Store) ActionLogIndexStateNow(ctx context.Context) (ActionLogIndexState, bool, error) {
	var covered, caught, started int64
	var cell string
	err := s.rdb.QueryRowContext(ctx, `SELECT cell, covered_since, caught_up_at, started_at FROM action_log_index_state WHERE singleton = 1`).Scan(&cell, &covered, &caught, &started)
	if errors.Is(err, sql.ErrNoRows) {
		return ActionLogIndexState{}, false, nil
	}
	if err != nil {
		return ActionLogIndexState{}, false, fmt.Errorf("read action-log index state: %w", err)
	}
	st := ActionLogIndexState{Cell: cell, CoveredSince: time.UnixMilli(covered), StartedAt: time.UnixMilli(started)}
	if caught != 0 {
		st.CaughtUpAt = time.UnixMilli(caught)
	}
	return st, true, nil
}

// PruneActionLogCallIndex deletes the call ids indexed before cutoff, and
// moves the coverage up to cutoff: an event appended before it may be
// gone from the index now.
func (s *Store) PruneActionLogCallIndex(ctx context.Context, cutoff time.Time) (int64, error) {
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return 0, fmt.Errorf("prune action-log call index: %w", err)
	}
	defer func() { _ = tx.Rollback() }()
	res, err := tx.ExecContext(ctx, `DELETE FROM action_log_call_index WHERE indexed_at < ?`, cutoff.UnixMilli())
	if err != nil {
		return 0, fmt.Errorf("prune action-log call index: %w", err)
	}
	if _, err := tx.ExecContext(ctx, `UPDATE action_log_index_state SET covered_since = MAX(covered_since, ?), started_at = MAX(started_at, ?) WHERE singleton = 1`,
		cutoff.UnixMilli(), cutoff.UnixMilli()); err != nil {
		return 0, fmt.Errorf("prune action-log call index: state: %w", err)
	}
	n, _ := res.RowsAffected()
	return n, tx.Commit()
}
