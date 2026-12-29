// Package actionlogexport is a remote cell's gateway side of the Aerol
// action log's delivery (plans/managed-sandbox-plane.md Phase 4g,
// "Delivery"). The cell keeps the log in an outbox in its FSM
// (internal/cluster fsm_action_log.go). Every gateway of the cell runs one
// Exporter: it pulls the events after its saved cursor, checks the hash
// chain, writes each event to the customer's audit export as its own
// object keyed by the cell's sequence number (pkg/auditexport
// actionlog.go), and confirms the last one written, with its hash, so the
// outbox drops what the export holds.
//
// Any gateway may write any event: a second write of the same event finds
// it and changes nothing, so a gateway scale-down or a leader change loses
// nothing and doubles nothing. Any one gateway's confirm trims the outbox
// for all (Q7).
//
// What it does when the cell's history is not the one it exported:
//
//   - The cell's numbers went back (its last event is below this
//     gateway's cursor on two pulls in a row: one can be a follower a
//     moment behind), or the first event after the cursor does not
//     chain to the event this gateway exported there, while the cell has
//     not confirmed it: the cell was put back from an older backup. The
//     gateway goes back to what the cell says the export holds and pulls
//     again from there (a rewind). Its writes then find the events of the
//     old history under the same numbers.
//   - A write finds another event under the key: a fork. The object
//     already there stays, and this event goes under a fork key that
//     names the cell generation, so a fork never loses an event (4g
//     decision 2). A run of them counts one fork, so a restore raises one
//     alert, not one per event.
//   - An event that does not chain where nothing explains it counts a
//     chain break, and is exported all the same: the export is the
//     customer's record, and leaving an event out would hide it.
//
// A gap marker (the outbox dropped events past its cap before any gateway
// confirmed them) is exported like any event. Its hash is the one through
// the last event it stands for, so the chain goes on from it; its own
// content cannot be checked.
package actionlogexport

import (
	"context"
	"encoding/json"
	"errors"
	"expvar"
	"fmt"
	"log/slog"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"time"

	"github.com/aerol-ai/microvm/internal/cluster"
	"github.com/aerol-ai/microvm/pkg/auditexport"
)

const (
	// DefaultEvery is how often a gateway pulls. Admin calls are rare, so
	// a pull mostly answers "nothing new"; a full page pulls again at once.
	DefaultEvery = 5 * time.Second
	// DefaultConfirmEvery spaces a gateway's confirms (design note 4: at
	// most one write per 10 s or per 1,000 events): each one is a Raft
	// write on the cell, and every gateway of the cell sends them.
	DefaultConfirmEvery = 10 * time.Second
	// confirmBatch confirms at once when this many events wait.
	confirmBatch = 1_000
	// unknownHistory names a fork's history when the gateway has not
	// confirmed a cell generation.
	unknownHistory = "unknown"
)

var (
	// The gateway's own export gauges. The outbox's gauges (held events,
	// bytes, exporting, warning, gap and fork totals) come from each pull
	// too, under the cell's own names (cluster FetchActionLog).
	cursorGauge = expvar.NewInt("aerolvm_action_log_export_cursor")
	lagGauge    = expvar.NewInt("aerolvm_action_log_export_lag_events")
	// runningGauge is 1 while this node runs an exporter: every node
	// registers these metrics, and only a remote cell's gateway with an
	// audit export runs one. SandboxdActionLogExportStalled reads it.
	runningGauge = expvar.NewInt("aerolvm_action_log_export_running")
	// lastPassGauge is when the last pass that did all its work ended: its
	// writes, its cursor and any confirm it owed. Run's start counts as
	// one, so the stall alert counts from there on a new gateway.
	lastPassGauge    = expvar.NewInt("aerolvm_action_log_export_last_pass_unix")
	writtenTotal     = expvar.NewInt("aerolvm_action_log_export_events_total")
	failuresTotal    = expvar.NewInt("aerolvm_action_log_export_failures_total")
	forksTotal       = expvar.NewInt("aerolvm_action_log_export_forks_total")
	chainBreaksTotal = expvar.NewInt("aerolvm_action_log_export_chain_breaks_total")
	rewindsTotal     = expvar.NewInt("aerolvm_action_log_export_rewinds_total")
)

// Source is the cell's action log as a gateway reads it (cluster.Agent).
type Source interface {
	FetchActionLog(ctx context.Context, since uint64, limit int) (cluster.ActionLogPage, error)
	ConfirmActionLog(ctx context.Context, through uint64, head string) (cluster.ActionLogConfirmAnswer, error)
	CellIDs() []string
	CellGeneration() string
}

// Config builds an Exporter.
type Config struct {
	Source Source
	Stream auditexport.ActionLogStream
	// CursorPath is where the gateway keeps its cursor across restarts.
	CursorPath   string
	Logger       *slog.Logger
	Every        time.Duration
	ConfirmEvery time.Duration
	// Now is the clock; time.Now when nil.
	Now func() time.Time
}

// Object is one exported event: the object the stream holds under the
// event's key. Seq is the key's number; it is Event.Seq, except for a gap
// marker that starts inside what the export already holds, which sits at
// the first number the export does not hold. PrevHash is the hash of the
// event before it, when this gateway knew it, so a reader can check the
// object alone; Hash is Event.Hash.
type Object struct {
	Cell       string                 `json:"cell"`
	Generation string                 `json:"generation,omitempty"`
	Seq        uint64                 `json:"seq"`
	Hash       string                 `json:"hash"`
	PrevHash   string                 `json:"prev_hash,omitempty"`
	Event      cluster.ActionLogEvent `json:"event"`
}

// cursor is the gateway's place in the cell's log: the export holds every
// event through Seq, and Hash is the chain hash through it ("" when the
// gateway does not know it: after a rewind).
type cursor struct {
	Cell string `json:"cell"`
	Seq  uint64 `json:"seq"`
	Hash string `json:"hash,omitempty"`
}

// Exporter is one gateway's puller.
type Exporter struct {
	src          Source
	stream       auditexport.ActionLogStream
	path         string
	logger       *slog.Logger
	every        time.Duration
	confirmEvery time.Duration
	now          func() time.Time

	cur   cursor
	saved cursor
	// inFork is true while a run of writes keeps finding other events.
	inFork bool
	// behind is true after a pull whose last event was below the cursor.
	behind      bool
	lastConfirm time.Time
	lastErr     string
}

// New builds an Exporter and reads its saved cursor. A cursor file that
// cannot be read starts the gateway from nothing: the writes then find
// every event the export already holds, so that costs reads, never a lost
// or doubled event.
func New(cfg Config) (*Exporter, error) {
	if cfg.Source == nil || cfg.Stream == nil || strings.TrimSpace(cfg.CursorPath) == "" {
		return nil, errors.New("action-log export: needs a source, a stream and a cursor path")
	}
	x := &Exporter{src: cfg.Source, stream: cfg.Stream, path: cfg.CursorPath, logger: cfg.Logger,
		every: cfg.Every, confirmEvery: cfg.ConfirmEvery, now: cfg.Now}
	if x.logger == nil {
		x.logger = slog.New(slog.DiscardHandler)
	}
	if x.every <= 0 {
		x.every = DefaultEvery
	}
	if x.confirmEvery <= 0 {
		x.confirmEvery = DefaultConfirmEvery
	}
	if x.now == nil {
		x.now = time.Now
	}
	raw, err := os.ReadFile(x.path)
	switch {
	case errors.Is(err, os.ErrNotExist):
	case err != nil:
		return nil, fmt.Errorf("action-log export: read the cursor: %w", err)
	default:
		if jerr := json.Unmarshal(raw, &x.cur); jerr != nil {
			x.logger.Warn("action-log export: the saved cursor is not readable; starting from the cell's oldest event", "path", x.path, "err", jerr)
			x.cur = cursor{}
		}
	}
	x.saved = x.cur
	cursorGauge.Set(int64(x.cur.Seq))
	return x, nil
}

// Run pulls until ctx ends: every Every, at once after a full page or a
// rewind.
func (x *Exporter) Run(ctx context.Context) {
	runningGauge.Set(1)
	defer runningGauge.Set(0)
	lastPassGauge.Set(x.now().Unix())
	t := time.NewTimer(0)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
		}
		more, err := x.Pass(ctx)
		next := x.every
		switch {
		case err != nil:
			if ctx.Err() != nil {
				return
			}
			x.noteErr(err)
		case more:
			next = 0
		}
		t.Reset(next)
	}
}

// noteErr counts a failed pass, and logs it when it is not the last one's
// error again, so a cell that stays down is one line, not one a pass.
func (x *Exporter) noteErr(err error) {
	failuresTotal.Add(1)
	msg := err.Error()
	if msg == x.lastErr {
		x.logger.Debug("action-log export: pass failed", "err", err)
		return
	}
	x.lastErr = msg
	if errors.Is(err, cluster.ErrActionLogOff) {
		x.logger.Info("action-log export: the cell writes no action log (yet); this gateway checks again", "err", err)
		return
	}
	x.logger.Warn("action-log export: pass failed; nothing is lost, the next pass goes on from the cursor", "err", err)
}

// Pass is one pull, its writes and maybe a confirm. more is true when the
// cell holds more to pull now.
func (x *Exporter) Pass(ctx context.Context) (more bool, err error) {
	defer func() {
		if serr := x.save(); err == nil && serr != nil {
			err = serr
		}
	}()
	if err := x.pickCell(); err != nil {
		return false, err
	}
	page, err := x.src.FetchActionLog(ctx, x.cur.Seq, cluster.ActionLogPageMax)
	if errors.Is(err, cluster.ErrActionLogOff) {
		// The cell's servers run a build from before the pull (a rollout
		// that has not reached them): nothing is waiting for this gateway,
		// so this is no stall.
		lastPassGauge.Set(x.now().Unix())
	}
	if err != nil {
		return false, fmt.Errorf("action-log export: pull after %d: %w", x.cur.Seq, err)
	}
	if page.Last < x.cur.Seq {
		// Any server answers a pull, and a follower's copy can trail the
		// leader's by a moment, so one such page is no proof the cell went
		// back. A cell put back from a backup is still below on the next
		// pull, one Every later.
		if !x.behind {
			x.behind = true
			x.logger.Debug("action-log export: the cell's last event is below this gateway's cursor; checking again next pass", "last", page.Last, "cursor", x.cur.Seq)
			return false, nil
		}
		x.behind = false
		x.rewind(page, fmt.Sprintf("the cell's last event is %d, below this gateway's %d on two pulls", page.Last, x.cur.Seq))
		return true, nil
	}
	x.behind = false
	first := true
	for _, e := range page.Events {
		if e.End() <= x.cur.Seq {
			continue
		}
		seq := max(e.Seq, x.cur.Seq+1)
		// A gap marker's content cannot be checked, so it costs no read.
		prev, known := "", false
		if e.Phase != cluster.ActionLogPhaseGap {
			prev, known = x.prevHash(ctx, seq)
		}
		if known && !cluster.ActionLogEventChains(prev, e) {
			if first && seq == x.cur.Seq+1 && x.cur.Seq > page.Confirmed {
				// What this gateway exported and the cell has not
				// confirmed is not the cell's history any more.
				x.rewind(page, fmt.Sprintf("event %d does not chain to the event this gateway exported at %d", e.Seq, x.cur.Seq))
				return true, nil
			}
			chainBreaksTotal.Add(1)
			x.logger.Error("action-log export: an event does not chain to the one before it; exporting it all the same",
				"cell", x.cur.Cell, "seq", e.Seq, "hash", e.Hash, "prev_hash", prev)
		}
		if !known {
			prev = ""
		}
		if err := x.write(ctx, seq, prev, e); err != nil {
			return false, err
		}
		x.cur.Seq, x.cur.Hash = e.End(), e.Hash
		first = false
	}
	cursorGauge.Set(int64(x.cur.Seq))
	// What the export does not hold yet, as far as the cell knows: another
	// gateway's confirm counts, so a quiet gateway behind a busy one does
	// not read as lag.
	lagGauge.Set(int64(page.Last - min(page.Last, max(x.cur.Seq, page.Confirmed))))
	if err := x.maybeConfirm(ctx, page); err != nil {
		return false, err
	}
	lastPassGauge.Set(x.now().Unix())
	x.lastErr = ""
	return len(page.Events) >= cluster.ActionLogPageMax, nil
}

// pickCell names the stream: the cell id the cursor began with while this
// node's CA pin still names it (CellIDs holds both during a CA rotation),
// else the cell's current id, from nothing. A gateway moved to another
// cell starts that cell's stream; it never writes one cell's events into
// another's.
func (x *Exporter) pickCell() error {
	ids := x.src.CellIDs()
	if len(ids) == 0 {
		return errors.New("action-log export: this node holds no cell CA yet")
	}
	if x.cur.Cell != "" && slices.Contains(ids, x.cur.Cell) {
		return nil
	}
	if x.cur.Cell != "" {
		x.logger.Warn("action-log export: this node's cell is not the cursor's; starting the new cell's stream", "was", x.cur.Cell, "now", ids[0])
	}
	x.cur = cursor{Cell: ids[0]}
	return nil
}

// prevHash is the hash of the event before seq, and whether it is known:
// "" for the first event, the cursor's when seq follows it, else what the
// export holds at seq-1, when the stream can read it back. After a rewind
// the cursor's hash is not known, and the export is not asked: it may
// hold the old history there.
func (x *Exporter) prevHash(ctx context.Context, seq uint64) (string, bool) {
	switch {
	case seq == 1:
		return "", true
	case seq == x.cur.Seq+1:
		return x.cur.Hash, x.cur.Hash != ""
	}
	// The events before seq are not this gateway's to write: another
	// gateway exported and confirmed them, or they rolled off before any
	// gateway confirmed (the outbox's no-exporter rule).
	hash, ok, err := x.stream.ActionLogHash(ctx, x.cur.Cell, seq-1)
	if err != nil {
		if !errors.Is(err, auditexport.ErrNotImplemented) {
			x.logger.Debug("action-log export: could not read the event before; not checking this one", "seq", seq, "err", err)
		}
		return "", false
	}
	return hash, ok
}

// write puts the event at seq, and its fork copy when another event stands
// there.
func (x *Exporter) write(ctx context.Context, seq uint64, prev string, e cluster.ActionLogEvent) error {
	gen := x.src.CellGeneration()
	body, err := json.Marshal(Object{Cell: x.cur.Cell, Generation: gen, Seq: seq, Hash: e.Hash, PrevHash: prev, Event: e})
	if err != nil {
		return fmt.Errorf("action-log export: encode event %d: %w", e.Seq, err)
	}
	obj := auditexport.ActionLogObject{Cell: x.cur.Cell, Seq: seq, Hash: e.Hash, Body: body}
	put, err := x.stream.PutActionLog(ctx, obj)
	if err != nil {
		return fmt.Errorf("action-log export: write event %d: %w", seq, err)
	}
	switch put {
	case auditexport.ActionLogPutWritten:
		writtenTotal.Add(1)
		x.inFork = false
		return nil
	case auditexport.ActionLogPutSame:
		x.inFork = false
		return nil
	}
	obj.Fork = gen
	if obj.Fork == "" {
		obj.Fork = unknownHistory
	}
	if _, err := x.stream.PutActionLog(ctx, obj); err != nil {
		return fmt.Errorf("action-log export: write the fork copy of event %d: %w", seq, err)
	}
	writtenTotal.Add(1)
	if !x.inFork {
		forksTotal.Add(1)
		x.logger.Error("action-log export: the export holds another event under this number; kept both (a fork, e.g. after a restore from an older backup)",
			"cell", x.cur.Cell, "seq", seq, "hash", e.Hash, "fork_key", auditexport.ActionLogForkKey("", obj.Cell, obj.Fork, seq, e.Hash))
	}
	x.inFork = true
	return nil
}

// rewind goes back to what the cell says the export holds. The hash there
// is not known: the old history may stand at that number in the export.
func (x *Exporter) rewind(page cluster.ActionLogPage, why string) {
	rewindsTotal.Add(1)
	x.logger.Warn("action-log export: the cell's history is not the one this gateway exported; pulling again from the cell's confirmed event",
		"cell", x.cur.Cell, "why", why, "from", x.cur.Seq, "to", page.Confirmed)
	// Never above the cell's last event: a page that said otherwise would
	// rewind again on every pull, with no wait between them.
	x.cur = cursor{Cell: x.cur.Cell, Seq: min(page.Confirmed, page.Last)}
	cursorGauge.Set(int64(x.cur.Seq))
}

// maybeConfirm sends the cursor once DefaultConfirmEvery has passed, or at
// once when confirmBatch events wait. A 409 (ErrActionLogConfirm) is
// another gateway's confirm past it, or a cell that went back: the next
// pull says which.
func (x *Exporter) maybeConfirm(ctx context.Context, page cluster.ActionLogPage) error {
	if x.cur.Seq <= page.Confirmed || x.cur.Hash == "" {
		return nil
	}
	now := x.now()
	if now.Sub(x.lastConfirm) < x.confirmEvery && x.cur.Seq-page.Confirmed < confirmBatch {
		return nil
	}
	ans, err := x.src.ConfirmActionLog(ctx, x.cur.Seq, x.cur.Hash)
	switch {
	case errors.Is(err, cluster.ErrActionLogConfirm):
		x.lastConfirm = now
		return nil
	case err != nil:
		return fmt.Errorf("action-log export: confirm %d: %w", x.cur.Seq, err)
	}
	x.lastConfirm = now
	if ans.Fork {
		// The cell's hash at the cursor is not the one exported: its
		// history moved between the pull and the confirm. The next pull
		// finds it and rewinds.
		x.logger.Warn("action-log export: the cell's hash at this gateway's cursor is not the one it exported", "cell", x.cur.Cell, "seq", x.cur.Seq)
	}
	return nil
}

// save writes the cursor when it moved: a file of its own next to the
// node's audit files, replaced whole, so a crash leaves the old one or the
// new one.
func (x *Exporter) save() error {
	if x.cur == x.saved {
		return nil
	}
	// Two strings and a number: the encode cannot fail.
	raw, _ := json.Marshal(x.cur)
	dir := filepath.Dir(x.path)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return fmt.Errorf("action-log export: save the cursor: %w", err)
	}
	tmp, err := os.CreateTemp(dir, ".action-log-cursor-*")
	if err != nil {
		return fmt.Errorf("action-log export: save the cursor: %w", err)
	}
	defer os.Remove(tmp.Name())
	_, werr := tmp.Write(append(raw, '\n'))
	if werr == nil {
		werr = tmp.Sync()
	}
	if cerr := tmp.Close(); werr == nil {
		werr = cerr
	}
	if werr == nil {
		werr = os.Rename(tmp.Name(), x.path)
	}
	if werr != nil {
		return fmt.Errorf("action-log export: save the cursor: %w", werr)
	}
	x.saved = x.cur
	return nil
}
