package actionlogmatch

import (
	"context"
	"expvar"
	"strings"
	"sync"
	"time"

	"github.com/aerol-ai/microvm/internal/store"
)

// The command-call gates' latch (#2691). A customer node is strict with a
// command record when every server of its cell sends the admin call
// (GateStamped, cluster version 53) or makes call ids that carry their
// start time (GateTimed, 55). Both gates read the versions the cell's own
// servers report, so a changed cell could report an older version and turn
// a page into a warning. Once this node has seen a gate on for its cell, it
// keeps the gate on: when the cell's reported versions go down, the node
// keeps the stricter check, logs a warning and counts each command it
// checked that way (aerolvm_action_log_command_gate_held_total, warning
// SandboxdActionLogCellVersionsDown). The latch is a row in the node's own
// store per cell and gate (store.CellCommandGateLatch), so it survives a
// restart, and a node moved to another cell does not carry it. Only the
// node's operator lowers it, for a rollback of the cell on purpose
// (`sandboxd action-log-gate lower`, audited).
//
// Node-local: no FSM, no Raft entry and no snapshot change.

// The gates the latch keeps, by the cluster agent's gate names.
const (
	GateStamped = "CommandCallsStamped"
	GateTimed   = "CommandCallsTimed"
)

// gateHeldTotal counts the commands a gate the cell reported off was
// checked under because the latch kept it on, by gate.
var gateHeldTotal = expvar.NewMap("aerolvm_action_log_command_gate_held_total")

// latchTimeout bounds one store call of the latch: it runs on a cell
// command's record, which must not wait long on the store.
const latchTimeout = 5 * time.Second

// GateStore keeps a node's gate latches (store.Store).
type GateStore interface {
	CellCommandGateLatches(ctx context.Context, cells []string) ([]store.CellCommandGateLatch, error)
	LatchCellCommandGate(ctx context.Context, cells []string, gate string, version int, at time.Time) error
	LowerCellCommandGate(ctx context.Context, cells []string, gate string) (int64, error)
}

// GateLatch keeps each command-call gate on once this node has seen it on
// for its cell.
type GateLatch struct {
	store GateStore
	// cells are the node's cell ids, from its own CA pin: the first is the
	// one the cluster goes by, and a CA rotation lists two. A latch is
	// kept for every one, so it carries over when the rotation ends.
	cells func() []string
	// floor is the lowest version the cell's servers report now, for the
	// warning; 0 unknown.
	floor func() int
	now   func() time.Time
	warn  func(msg string, args ...any)

	mu sync.Mutex
	// loaded is the cell set the latches below were read for; "" none.
	loaded  string
	latched map[string]time.Time
	// unsaved are latches kept in memory whose store write failed; the
	// next read of the gate on writes them again.
	unsaved map[string]bool
	// held are the gates the latch keeps on while the cell reports them
	// off: the warning is logged once per drop.
	held map[string]bool
}

// NewGateLatch is a latch over st for the cells cells names.
func NewGateLatch(st GateStore, cells func() []string, floor func() int, warn func(msg string, args ...any)) *GateLatch {
	return &GateLatch{store: st, cells: cells, floor: floor, now: time.Now, warn: warn}
}

// Check is gate's value for a command record, given on, the gate as the
// cell's reported versions read it now, and version, the cluster version
// that turns it on. Seen on, the gate is latched. Read off once latched,
// it stays on. With no cell id, or latches that cannot be read, it is on
// as read.
func (l *GateLatch) Check(gate string, version int, on bool) bool {
	if l == nil || l.store == nil {
		return on
	}
	cells := l.cells()
	if len(cells) == 0 {
		return on
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	if !l.loadLocked(cells) {
		return on
	}
	if on {
		if _, ok := l.latched[gate]; !ok || l.unsaved[gate] {
			l.latchLocked(cells, gate, version)
		}
		if l.held[gate] {
			delete(l.held, gate)
			l.warn("action-log match: the cell reports the gate on again", "gate", gate, "cell", cells[0])
		}
		return true
	}
	since, ok := l.latched[gate]
	if !ok {
		return false
	}
	gateHeldTotal.Add(gate, 1)
	if !l.held[gate] {
		l.held[gate] = true
		l.warn("action-log match: the cell's reported versions went down; this node keeps the stricter check until its operator lowers the gate (sandboxd action-log-gate)",
			"gate", gate, "gate_version", version, "cell_versions_from", l.floor(), "cell", cells[0], "latched_at", since.UTC().Format(time.RFC3339))
	}
	return true
}

// loadLocked reads the latches for cells, once per cell set. A latch
// stored for some of the cells only (a CA rotation that began) is written
// for the others, so it carries over when the rotation ends. It reports
// whether the latches are known. The caller holds l.mu.
func (l *GateLatch) loadLocked(cells []string) bool {
	key := strings.Join(cells, ",")
	if l.loaded == key {
		return true
	}
	ctx, cancel := context.WithTimeout(context.Background(), latchTimeout)
	defer cancel()
	rows, err := l.store.CellCommandGateLatches(ctx, cells)
	if err != nil {
		l.warn("action-log match: the node's gate latches are not read; the gates stay as the cell reports them", "err", err)
		return false
	}
	l.loaded, l.latched, l.unsaved, l.held = key, map[string]time.Time{}, map[string]bool{}, map[string]bool{}
	type kept struct {
		cells   map[string]bool
		version int
	}
	byGate := map[string]*kept{}
	for _, r := range rows {
		k := byGate[r.Gate]
		if k == nil {
			k = &kept{cells: map[string]bool{}}
			byGate[r.Gate] = k
		}
		k.cells[r.Cell] = true
		k.version = max(k.version, r.Version)
		if at, ok := l.latched[r.Gate]; !ok || r.LatchedAt.Before(at) {
			l.latched[r.Gate] = r.LatchedAt
		}
	}
	for gate, k := range byGate {
		if len(k.cells) < len(cells) {
			if err := l.store.LatchCellCommandGate(ctx, cells, gate, k.version, l.latched[gate]); err != nil {
				l.unsaved[gate] = true
			}
		}
	}
	return true
}

// latchLocked stores gate's latch for cells, and keeps it in memory even
// when the write fails: the gate is on now, and the next read of it on
// writes it again. The caller holds l.mu.
func (l *GateLatch) latchLocked(cells []string, gate string, version int) {
	at, ok := l.latched[gate]
	if !ok {
		at = l.now()
		l.latched[gate] = at
	}
	ctx, cancel := context.WithTimeout(context.Background(), latchTimeout)
	defer cancel()
	if err := l.store.LatchCellCommandGate(ctx, cells, gate, version, at); err != nil {
		l.unsaved[gate] = true
		l.warn("action-log match: the gate's latch is not stored; it holds until this node restarts", "gate", gate, "err", err)
		return
	}
	delete(l.unsaved, gate)
}

// GateLatchState is one gate's latch for the operator's view.
type GateLatchState struct {
	Latched   bool
	LatchedAt time.Time
	// Held: the latch keeps the gate on while the cell reports it off.
	Held bool
}

// State is the node's cell ids and each gate's latch, read from the store.
func (l *GateLatch) State(ctx context.Context) ([]string, map[string]GateLatchState, error) {
	cells := l.cells()
	out := map[string]GateLatchState{}
	if len(cells) == 0 {
		return nil, out, nil
	}
	rows, err := l.store.CellCommandGateLatches(ctx, cells)
	if err != nil {
		return cells, nil, err
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	for _, r := range rows {
		st := out[r.Gate]
		if !st.Latched || r.LatchedAt.Before(st.LatchedAt) {
			st.Latched, st.LatchedAt = true, r.LatchedAt
		}
		st.Held = l.held[r.Gate]
		out[r.Gate] = st
	}
	return cells, out, nil
}

// Lower deletes gate's latch for the node's cells and forgets it: the
// gate is again as the cell reports it, until the node reads it on again.
// It returns how many rows went. Only the node's operator calls it.
func (l *GateLatch) Lower(ctx context.Context, gate string) ([]string, int64, error) {
	cells := l.cells()
	if len(cells) == 0 {
		return nil, 0, nil
	}
	n, err := l.store.LowerCellCommandGate(ctx, cells, gate)
	if err != nil {
		return cells, 0, err
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	delete(l.latched, gate)
	delete(l.unsaved, gate)
	delete(l.held, gate)
	return cells, n, nil
}
