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
// The gateway does not trust the cell. It keeps the number and hash of the
// last event it exported in its cursor file, so it checks every event
// against the one before it, on every backend, with no read of the
// export. The cell may leave numbers out only where the gateway can see
// why:
//
//   - another gateway confirmed them (the number before the event is at or
//     below the cell's confirm), or
//   - this gateway starts fresh on a cell that has never exported (the
//     outbox rolls its oldest events off with no marker until the first
//     confirm), or
//   - a gap marker stands for them (the outbox dropped them at its cap
//     after an export began).
//
// What it does when the cell's history is not the one it exported:
//
//   - The cell's numbers went back (its last event is below this
//     gateway's cursor on two pulls in a row: one can be a follower a
//     moment behind), or the first event after the cursor does not
//     chain to the event this gateway exported there, while the cell has
//     not confirmed it: the cell was put back from an older backup. The
//     gateway goes back to the cell's confirm and pulls again from there
//     (a rewind), checking the first event against the hash it knows at
//     that number. Its writes then find the events of the old history
//     under the same numbers.
//   - A write finds another event under the key: a fork. The object
//     already there stays, and this event goes under a fork key that
//     names the cell generation, so a fork never loses an event (4g
//     decision 2). A run of them counts one fork, so a restore raises one
//     alert, not one per event.
//
// Two kinds of trouble hold the gateway's confirm, so the cell keeps
// every event from there on, and its pass never counts as finished, so
// SandboxdActionLogExportStalled fires as well as the chain-break alert:
//
//   - An event that does not chain where nothing explains it, or the first
//     event after a rewind to a number whose hash the gateway cannot
//     learn. The gateway still writes it, and the events after it: the
//     export is the customer's record, and leaving an event out would hide
//     it.
//   - A hole no rule above explains, or an event the gateway refuses: a
//     normal event with a gap_to, a gap marker that ends before it starts,
//     a field past the FSM's bounds, or an object over 1 MiB. The gateway
//     writes nothing from there on.
//
// The hold stays across restarts, in the cursor file, until a person
// releases it by writing its number to the release file next to the
// cursor (<cursor>.release). A released hole gets a gap object the
// gateway writes itself; a released refusal gets a stub that names it.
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
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/aerol-ai/microvm/internal/cluster"
	"github.com/aerol-ai/microvm/internal/store"
	"github.com/aerol-ai/microvm/pkg/auditexport"
)

const (
	// DefaultEvery is how often a gateway pulls. Admin calls are rare, so
	// a pull mostly answers "nothing new".
	DefaultEvery = 5 * time.Second
	// DefaultConfirmEvery spaces a gateway's confirms (design note 4: at
	// most one write per 10 s or per 1,000 events): each one is a Raft
	// write on the cell, and every gateway of the cell sends them.
	DefaultConfirmEvery = 10 * time.Second
	// confirmBatch confirms at once when this many events wait.
	confirmBatch = 1_000
	// fullPageWait is the wait after a full page: short, so a backlog
	// drains in minutes, but never a tight loop against the cell.
	fullPageWait = 200 * time.Millisecond
	// offGrace bounds how long a 404 from every server (a cell on a build
	// from before the pull) counts as a finished pass, for a gateway that
	// never had a page from the cell. After a page, a 404 is a stall at
	// once.
	offGrace = 24 * time.Hour
	// unknownHistory names a fork's history when the gateway has not
	// confirmed a cell generation.
	unknownHistory = "unknown"
	// ReleaseSuffix names the release file: the cursor path plus it.
	ReleaseSuffix = ".release"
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
	// one, so the stall alert counts from there on a new gateway. A held
	// gateway never sets it.
	lastPassGauge = expvar.NewInt("aerolvm_action_log_export_last_pass_unix")
	// heldGauge is 1 while the gateway holds its confirm.
	heldGauge        = expvar.NewInt("aerolvm_action_log_export_held")
	writtenTotal     = expvar.NewInt("aerolvm_action_log_export_events_total")
	failuresTotal    = expvar.NewInt("aerolvm_action_log_export_failures_total")
	forksTotal       = expvar.NewInt("aerolvm_action_log_export_forks_total")
	chainBreaksTotal = expvar.NewInt("aerolvm_action_log_export_chain_breaks_total")
	rewindsTotal     = expvar.NewInt("aerolvm_action_log_export_rewinds_total")
	// gapEventsTotal is the numbers this gateway found no event for: those
	// gap markers stand for, and those of each hole it finds. The gateway
	// counts them itself, so the customer's alert never leans on the
	// cell's own count alone.
	gapEventsTotal = expvar.NewInt("aerolvm_action_log_export_gap_events_total")
	// cursorMissingTotal counts starts with no cursor on a cell that
	// already exports (#2652 review P3-4): a new gateway, or one whose
	// state was lost, as a pod replaced on an emptyDir loses it. key is
	// the export's kind (its backend's name); key2 is whether the export
	// reads back ("yes" or "no", readsBack). A hold lives in the cursor
	// file. On an export that reads back, a lost hold forms again by
	// itself when the export still holds the events: an S3 bucket, or a
	// file export whose disk outlived the pod (one on the lost disk has
	// nothing to read). On one that cannot (a webhook, a bus, stdout, an
	// S3 client with no read) it may not, so
	// SandboxdActionLogExportCursorLost warns on key2="no".
	cursorMissingTotal = expvar.NewMap("aerolvm_action_log_export_cursor_missing_total")
	// cursorMissingMu makes the inner map's get-or-create one step.
	cursorMissingMu sync.Mutex
)

// exportKind names stream's backend (auditexport Backend.Name), for the
// cursor-missing counter: "unknown" for a stream with no name.
func exportKind(stream auditexport.ActionLogStream) string {
	if n, ok := stream.(interface{ Name() string }); ok && n.Name() != "" {
		return n.Name()
	}
	return "unknown"
}

// readsBack asks the export for the event at seq, as the chain check
// does (hashAt), and reports "no" only when the backend cannot read back
// at all (auditexport.ErrNotImplemented): a webhook, a bus, stdout, or an
// S3 client with no read. Any other answer, a miss or a failed read
// included, is "yes": the backend reads back, and a failed read is not
// the alert's case.
func readsBack(ctx context.Context, stream auditexport.ActionLogStream, cell string, seq uint64) string {
	if _, _, err := stream.ActionLogHash(ctx, cell, max(seq, 1)); errors.Is(err, auditexport.ErrNotImplemented) {
		return "no"
	}
	return "yes"
}

// countCursorMissing adds one start with no cursor under kind, then
// readback.
func countCursorMissing(kind, readback string) {
	cursorMissingMu.Lock()
	defer cursorMissingMu.Unlock()
	inner, _ := cursorMissingTotal.Get(kind).(*expvar.Map)
	if inner == nil {
		inner = new(expvar.Map).Init()
		cursorMissingTotal.Set(kind, inner)
	}
	inner.Add(readback, 1)
}

// errHeld is a pass that did its work under a hold: not a finished pass.
var errHeld = errors.New("action-log export: the gateway holds its confirm")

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
	// Index, when set, keeps the call id and route of each event this
	// gateway writes, so a node can check its record of the cell's
	// commands against the log (internal/actionlogmatch).
	Index Indexer
}

// Indexer is the gateway's index of the calls it exported (store
// action_log_commands.go).
type Indexer interface {
	IndexActionLogCalls(ctx context.Context, p store.ActionLogIndexPass) error
	PruneActionLogCallIndex(ctx context.Context, cutoff time.Time) (int64, error)
}

const (
	// indexIdleWrite is how often a pass that saw no call still records
	// that it read the cell to its end: well inside the match's Slack,
	// and an idle gateway does not write every 5 s.
	indexIdleWrite = time.Minute
	// indexKeep is how long a call stays in the index: a node asks about a
	// command for up to 30 days, and the command's event can be 7 days
	// older than the command (a rollout's start).
	indexKeep = 40 * 24 * time.Hour
	// indexFillMax is the most events a pass reads back from the stream to
	// fill a jump of its cursor. A bigger jump starts the index's coverage
	// again instead.
	indexFillMax = 1000
)

// Object is one exported event: the object the stream holds under the
// event's key. Seq is the key's number; it is Event.Seq, except for a gap
// marker that starts inside what the export already holds, which sits at
// the first number the export does not hold. PrevHash is the hash of the
// event before it, when this gateway knew it, so a reader can check the
// object alone; Hash is Event.Hash. Note says why the gateway wrote an
// object of its own (a released hold).
type Object struct {
	Cell       string                 `json:"cell"`
	Generation string                 `json:"generation,omitempty"`
	Seq        uint64                 `json:"seq"`
	Hash       string                 `json:"hash"`
	PrevHash   string                 `json:"prev_hash,omitempty"`
	Event      cluster.ActionLogEvent `json:"event"`
	Note       string                 `json:"note,omitempty"`
}

// mark is a number in the cell's log and the chain hash through it.
type mark struct {
	Seq  uint64 `json:"seq"`
	Hash string `json:"hash"`
}

// hold is the first number the gateway does not vouch for, and why. Stop
// is a hold that writes nothing from Seq (a hole, or an event refused):
// its release lets the gateway take what stands there, once. Any other
// hold has written on, and its release only lets the confirm go again.
type hold struct {
	Seq   uint64 `json:"seq"`
	Why   string `json:"why"`
	Since int64  `json:"since_unix"`
	Stop  bool   `json:"stop,omitempty"`
}

// cursor is the gateway's place in the cell's log: the export holds every
// event through Seq, and Hash is the chain hash through it ("" when the
// gateway does not know it: after a rewind it could not check, which
// holds the gateway).
type cursor struct {
	Cell string `json:"cell"`
	Seq  uint64 `json:"seq"`
	Hash string `json:"hash,omitempty"`
	// Pulled is true once the gateway had a page from this cell: a 404
	// from every server after that is a stall, not an older build.
	Pulled bool `json:"pulled,omitempty"`
	// OffSince is when every server first answered 404, before any page:
	// the grace counts from it, across restarts.
	OffSince int64 `json:"off_since_unix,omitempty"`
	// Next is the cell's new id while a CA rotation pins both: when Cell
	// leaves the pin, the stream goes on under Next from this place.
	Next string `json:"next,omitempty"`
	// Confirmed is the last confirm the cell took from this gateway, so a
	// rewind to it checks the next event with no read of the export.
	Confirmed mark `json:"confirmed,omitzero"`
	// Held stops the confirm until a person releases it.
	Held hold `json:"held,omitzero"`
	// Released is the number a person released: the gateway takes the
	// event it refused there, once.
	Released uint64 `json:"released,omitempty"`
	// IndexRestart: an index write failed, so the next one starts the
	// index's coverage again (index.go). Kept here because this cursor
	// may already be past the calls that write lost.
	IndexRestart bool `json:"index_restart,omitempty"`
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
	behind bool
	// refused is the number of the last refusal this process counted:
	// the same event comes back on every pass until a person acts.
	refused  uint64
	conflict uint64
	// noCursor is true from a start with no cursor to the first pull,
	// which says whether the cell already exports.
	noCursor    bool
	lastConfirm time.Time
	lastErr     string
	lastRelease string

	index Indexer
	// ix is the running pass's index work; nil outside a pass.
	ix *indexPass
	// indexWrote is true once this process wrote to the index.
	indexWrote bool
	// lastIndexed is the start of the last pass that told the index it
	// read the cell to its end; lastPruned the index's last prune.
	lastIndexed, lastPruned time.Time
}

// New builds an Exporter and reads its saved cursor. A cursor file that
// cannot be parsed starts the gateway from nothing: it then checks the
// first event against what the export holds before it, where it can.
func New(cfg Config) (*Exporter, error) {
	if cfg.Source == nil || cfg.Stream == nil || strings.TrimSpace(cfg.CursorPath) == "" {
		return nil, errors.New("action-log export: needs a source, a stream and a cursor path")
	}
	x := &Exporter{src: cfg.Source, stream: cfg.Stream, path: cfg.CursorPath, logger: cfg.Logger,
		every: cfg.Every, confirmEvery: cfg.ConfirmEvery, now: cfg.Now, index: cfg.Index}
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
	// No file, one that cannot be read, or one a failed first pull wrote:
	// this gateway holds nothing from the cell.
	x.noCursor = x.cur.Seq == 0 && !x.cur.Pulled
	x.saved = x.cur
	cursorGauge.Set(int64(x.cur.Seq))
	heldGauge.Set(boolInt(x.cur.Held.Seq != 0))
	return x, nil
}

// Run pulls until ctx ends: every Every, sooner after a full page or a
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
		if err != nil {
			if ctx.Err() != nil {
				return
			}
			x.noteErr(err)
		}
		if more {
			next = fullPageWait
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
	switch {
	case errors.Is(err, errHeld):
		x.logger.Error("action-log export: holding the confirm until a person releases it", "err", err,
			"release_file", x.path+ReleaseSuffix)
	case errors.Is(err, cluster.ErrActionLogOff) && !x.cur.Pulled:
		x.logger.Info("action-log export: the cell writes no action log (yet); this gateway checks again", "err", err)
	default:
		x.logger.Warn("action-log export: pass failed; nothing is lost, the next pass goes on from the cursor", "err", err)
	}
}

// Pass is one pull, its writes and maybe a confirm. more is true when the
// cell holds more to pull now.
func (x *Exporter) Pass(ctx context.Context) (more bool, err error) {
	defer func() {
		heldGauge.Set(boolInt(x.cur.Held.Seq != 0))
		if serr := x.save(); err == nil && serr != nil {
			err = serr
		}
	}()
	if err := x.pickCell(); err != nil {
		return false, err
	}
	x.checkRelease()
	// The calls this pass writes go to the index before the cursor is
	// saved: here at the end of a pass that stops early, before the
	// confirm otherwise.
	x.ix = x.startIndexPass()
	defer func() {
		if ierr := x.ix.flush(ctx); err == nil && ierr != nil {
			err = ierr
		}
	}()
	page, err := x.src.FetchActionLog(ctx, x.cur.Seq, cluster.ActionLogPageMax)
	if errors.Is(err, cluster.ErrActionLogOff) && !x.cur.Pulled {
		// Every server runs a build from before the pull (a rollout that
		// has not reached them), and this gateway never had a page from
		// the cell: nothing is waiting for it, so this is no stall, for a
		// while. A cell that stays like that past the grace stalls.
		now := x.now()
		if x.cur.OffSince == 0 {
			x.cur.OffSince = now.Unix()
		}
		if now.Sub(time.Unix(x.cur.OffSince, 0)) < offGrace {
			lastPassGauge.Set(now.Unix())
		}
	}
	if err != nil {
		return false, fmt.Errorf("action-log export: pull after %d: %w", x.cur.Seq, err)
	}
	x.cur.Pulled, x.cur.OffSince = true, 0
	if x.noCursor {
		x.noCursor = false
		if page.Exporting {
			kind := exportKind(x.stream)
			readback := readsBack(ctx, x.stream, x.cur.Cell, page.Confirmed)
			countCursorMissing(kind, readback)
			x.logger.Warn("action-log export: this gateway starts with no cursor, and the cell already exports; a new gateway, or one whose state was lost (a pod replaced on an emptyDir). A hold it had is gone with its cursor: check the export for one",
				"cell", x.cur.Cell, "cell_confirmed", page.Confirmed, "export", kind, "reads_back", readback, "path", x.path)
		}
	}
	if x.conflict != 0 && page.Confirmed >= x.conflict {
		// Another gateway's confirm went past the one the cell refused.
		x.conflict = 0
	}
	if page.Last < x.cur.Seq {
		// Any server answers a pull, and a follower's copy can trail the
		// leader's by a moment, so one such page is no proof the cell went
		// back. A cell put back from a backup is still below on the next
		// pull, one Every later.
		if !x.behind {
			x.behind = true
			x.logger.Debug("action-log export: the cell's last event is below this gateway's cursor; checking again next pass", "last", page.Last, "cursor", x.cur.Seq)
			return false, x.heldErr()
		}
		x.behind = false
		if err := x.rewind(ctx, page, fmt.Sprintf("the cell's last event is %d, below this gateway's %d on two pulls", page.Last, x.cur.Seq)); err != nil {
			return false, err
		}
		return true, x.heldErr()
	}
	x.behind = false
	events := page.Events
	if len(events) > cluster.ActionLogPageMax {
		// More than the pull asked for: the rest waits for the next pull.
		events = events[:cluster.ActionLogPageMax]
	}
	first := true
	for _, e := range events {
		if e.End() <= x.cur.Seq {
			continue
		}
		next, err := x.take(ctx, page, e, first)
		if err != nil {
			return false, err
		}
		switch next {
		case stopPass:
			return false, x.heldErr()
		case rewound:
			return true, x.heldErr()
		}
		first = false
	}
	cursorGauge.Set(int64(x.cur.Seq))
	// What the export does not hold yet, as far as the cell knows: another
	// gateway's confirm counts, so a quiet gateway behind a busy one does
	// not read as lag.
	lagGauge.Set(int64(page.Last - min(page.Last, max(x.cur.Seq, page.Confirmed))))
	if x.ix != nil {
		x.ix.caughtUp = len(events) < cluster.ActionLogPageMax && x.cur.Seq >= page.Last
	}
	if err := x.ix.flush(ctx); err != nil {
		return false, err
	}
	if err := x.maybeConfirm(ctx, page); err != nil {
		return false, err
	}
	more = len(events) >= cluster.ActionLogPageMax
	if err := x.heldErr(); err != nil {
		return more, err
	}
	if x.conflict != 0 {
		// A refused confirm that no pull has explained yet: the pass did
		// its work, but the cell may refuse every confirm, so it does not
		// count as done (#2652 review P3-1). The next pull that shows
		// another gateway's confirm past it, or a rewind, clears it.
		return more, nil
	}
	lastPassGauge.Set(x.now().Unix())
	x.lastErr = ""
	return more, nil
}

// step is what the pass does after an event.
type step int

const (
	goOn step = iota
	stopPass
	rewound
)

// take checks e and writes it, or holds the gateway.
func (x *Exporter) take(ctx context.Context, page cluster.ActionLogPage, e cluster.ActionLogEvent, first bool) (step, error) {
	why := refusal(e, page.Last)
	gap := why == "" && e.Phase == cluster.ActionLogPhaseGap
	// The number the event's object goes under: its own, or for a gap
	// marker that starts inside what the export holds, the first number
	// the export does not hold.
	seq := max(e.Seq, x.cur.Seq+1)
	if !gap {
		seq = e.Seq
	}
	prev, known := x.cur.Hash, x.cur.Hash != "" || x.cur.Seq == 0
	if seq > x.cur.Seq+1 {
		// A jump: numbers the cell does not send. Only another gateway's
		// confirm, or a fresh start on a cell that never exported,
		// explains it. This trusts page.Confirmed, the cell's word (#2652
		// review P3-3): a changed cell could claim a confirm no gateway
		// made, and skip events no export holds. The check for that is
		// each node's record of the cell's commands (#2671,
		// internal/actionlogmatch): a command whose call's events were
		// skipped is matched by no gateway, and pages.
		fresh := x.cur.Seq == 0 && !page.Exporting
		if seq-1 > page.Confirmed && !fresh {
			if x.cur.Released != x.cur.Seq+1 {
				return x.stopAt(x.cur.Seq+1, seq-x.cur.Seq-1,
					fmt.Sprintf("the cell sent no event for %d-%d and no gap marker, and no gateway confirmed them", x.cur.Seq+1, seq-1))
			}
			if err := x.writeReleasedGap(ctx, seq-1); err != nil {
				return stopPass, err
			}
			prev, known = "", false
		} else {
			var err error
			if prev, known, err = x.hashAt(ctx, seq-1); err != nil {
				return stopPass, err
			}
			x.ix.jump(ctx, x.cur.Seq+1, seq-1)
		}
	}
	if why != "" {
		return x.refuse(ctx, e, why)
	}
	if gap {
		// A gap marker's content cannot be checked; the event after it
		// chains to its hash.
		known = false
	}
	if known && !cluster.ActionLogEventChains(prev, e) {
		if first && seq == x.cur.Seq+1 && x.cur.Seq > page.Confirmed && x.cur.Hash != "" {
			// What this gateway exported and the cell has not confirmed is
			// not the cell's history any more.
			if err := x.rewind(ctx, page, fmt.Sprintf("event %d does not chain to the event this gateway exported at %d", e.Seq, x.cur.Seq)); err != nil {
				return stopPass, err
			}
			return rewound, nil
		}
		chainBreaksTotal.Add(1)
		x.holdAt(seq, fmt.Sprintf("event %d does not chain to the event before it", e.Seq), false)
		x.logger.Error("action-log export: an event does not chain to the one before it; exporting it, and holding the confirm",
			"cell", x.cur.Cell, "seq", e.Seq, "hash", e.Hash, "prev_hash", prev)
	}
	if !known {
		prev = ""
	}
	switch err := x.write(ctx, seq, prev, e, ""); {
	case errors.Is(err, errTooBig):
		return x.refuse(ctx, e, err.Error())
	case err != nil:
		return stopPass, err
	}
	x.ix.saw(e)
	if gap {
		// Counted here, by the gateway, not only by the cell.
		gapEventsTotal.Add(gapCount(e.End() - seq + 1))
		x.logger.Error("action-log export: the cell dropped events before any export held them; a gap marker stands for them",
			"cell", x.cur.Cell, "from", seq, "to", e.End())
	}
	x.cur.Seq, x.cur.Hash = e.End(), e.Hash
	return goOn, nil
}

// refusal is why the gateway refuses e, from a page whose last event is
// last, or "": an event the cell's FSM never writes. A gap marker stands
// for events the outbox dropped, so it never ends past the cell's last
// event (#2652 review P3-2): one that did would move the cursor past
// events the cell has not written yet, and they would never be exported.
func refusal(e cluster.ActionLogEvent, last uint64) string {
	switch {
	case e.Seq == 0:
		return "an event numbered 0"
	case e.Phase != cluster.ActionLogPhaseGap && e.GapTo != 0:
		return fmt.Sprintf("event %d is not a gap marker but names gap_to %d", e.Seq, e.GapTo)
	case e.Phase == cluster.ActionLogPhaseGap && e.GapTo < e.Seq:
		return fmt.Sprintf("the gap marker at %d ends at %d, before it starts", e.Seq, e.GapTo)
	case e.Phase == cluster.ActionLogPhaseGap && e.GapTo > last:
		return fmt.Sprintf("the gap marker at %d ends at %d, past the cell's last event %d", e.Seq, e.GapTo, last)
	case !cluster.ActionLogEventFits(e):
		return fmt.Sprintf("event %d has a field past the bounds the cell's FSM keeps", e.Seq)
	case !isChainHash(e.Hash):
		return fmt.Sprintf("event %d's hash is not a SHA-256 in hex", e.Seq)
	}
	return ""
}

// isChainHash is the form of every hash the cell's FSM writes: SHA-256 in
// lower-case hex. It also bounds the hash, the one field the FSM does not
// clip, and the key part made from it.
func isChainHash(h string) bool {
	if len(h) != 64 {
		return false
	}
	for _, c := range h {
		if (c < '0' || c > '9') && (c < 'a' || c > 'f') {
			return false
		}
	}
	return true
}

// refuse holds the gateway at the refused event's number and stops the
// pass there: nothing past an event it cannot take is written, until a
// person releases the hold. Then the event is taken once, as a stub that
// names it, with the cell's hash, so the event after it is checked. take
// has dealt with any jump before it.
func (x *Exporter) refuse(ctx context.Context, e cluster.ActionLogEvent, why string) (step, error) {
	n := max(e.Seq, x.cur.Seq+1)
	if x.cur.Released != n {
		return x.stopAt(n, 0, why)
	}
	stub := cluster.ActionLogEvent{Seq: n, V: e.V, At: x.now().UTC(), Phase: "refused", Action: "action_log.refused",
		Actor: "gateway", ActorKind: cluster.ActionLogActorGateway, Hash: e.Hash}
	if err := x.write(ctx, n, "", stub, "the gateway refused the cell's event here ("+why+"), and a person released it: this stub stands for it"); err != nil {
		return stopPass, err
	}
	// The refused event's call is not known.
	x.ix.lost()
	x.cur.Seq, x.cur.Hash, x.cur.Released = n, e.Hash, 0
	return goOn, nil
}

// maxGapCount bounds what one gap adds to
// aerolvm_action_log_export_gap_events_total. The numbers come from the
// cell: a gap to the largest uint64 would wrap the int64 counter below 0
// (#2652 review P3-2), and the alert reads a rise. No outbox drops more
// than this between two pulls.
const maxGapCount = 1 << 31

// gapCount is n, at most maxGapCount, for the gap counter.
func gapCount(n uint64) int64 { return int64(min(n, maxGapCount)) }

// stopAt holds the gateway at at and stops the pass. It counts a chain
// break, and missing numbers as gap events, once per process: the same
// event comes back on every pass until a person acts.
func (x *Exporter) stopAt(at, missing uint64, why string) (step, error) {
	if x.refused != at {
		x.refused = at
		chainBreaksTotal.Add(1)
		gapEventsTotal.Add(gapCount(missing))
		x.logger.Error("action-log export: stopping; nothing from here is written until a person releases the hold",
			"cell", x.cur.Cell, "at", at, "why", why, "release_file", x.path+ReleaseSuffix)
	}
	x.holdAt(at, why, true)
	return stopPass, nil
}

// writeReleasedGap writes the gateway's own gap object for the hole a
// person released: the numbers after the cursor through to.
func (x *Exporter) writeReleasedGap(ctx context.Context, to uint64) error {
	from := x.cur.Seq + 1
	marker := cluster.ActionLogEvent{Seq: from, GapTo: to, V: 1, At: x.now().UTC(), Phase: cluster.ActionLogPhaseGap,
		Action: cluster.ActionLogGap, Actor: "gateway", ActorKind: cluster.ActionLogActorGateway,
		Hash: fmt.Sprintf("gateway-gap-%d-%d", from, to)}
	if err := x.write(ctx, from, x.cur.Hash, marker, "the cell sent no event for these numbers and no gap marker; a person released the hold, and the gateway wrote this marker"); err != nil {
		return err
	}
	// Nobody knows the calls of the events the marker stands for.
	x.ix.lost()
	x.cur.Seq, x.cur.Hash, x.cur.Released = to, "", 0
	return nil
}

// holdAt holds the confirm below seq, unless a hold already stands at or
// below it: that one is released first, and a stop comes back on the next
// pass by itself.
func (x *Exporter) holdAt(seq uint64, why string, stop bool) {
	if x.cur.Held.Seq == seq && stop && !x.cur.Held.Stop {
		// The event the gateway wrote on past is refused after all: its
		// release must let the gateway take it.
		x.cur.Held.Stop, x.cur.Held.Why = true, x.cur.Held.Why+"; "+why
	}
	if x.cur.Held.Seq != 0 && x.cur.Held.Seq <= seq {
		return
	}
	x.cur.Held = hold{Seq: seq, Why: why, Since: x.now().Unix(), Stop: stop}
}

// heldErr is errHeld with the hold, or nil.
func (x *Exporter) heldErr() error {
	if x.cur.Held.Seq == 0 {
		return nil
	}
	return fmt.Errorf("%w from %d since %s: %s", errHeld, x.cur.Held.Seq,
		time.Unix(x.cur.Held.Since, 0).UTC().Format(time.RFC3339), x.cur.Held.Why)
}

// checkRelease reads the release file while the gateway holds: the held
// number there releases it.
func (x *Exporter) checkRelease() {
	h := x.cur.Held
	if h.Seq == 0 {
		return
	}
	path := x.path + ReleaseSuffix
	raw, err := os.ReadFile(path)
	if err != nil {
		return
	}
	got := strings.TrimSpace(string(raw))
	if n, perr := strconv.ParseUint(got, 10, 64); perr != nil || n != h.Seq {
		if got != x.lastRelease {
			x.lastRelease = got
			x.logger.Warn("action-log export: the release file does not name the held number; ignoring it",
				"release_file", path, "names", got, "held", h.Seq)
		}
		return
	}
	if err := os.Remove(path); err != nil {
		x.logger.Warn("action-log export: could not remove the release file; still holding", "release_file", path, "err", err)
		return
	}
	x.logger.Warn("action-log export: a person released the hold", "cell", x.cur.Cell, "seq", h.Seq, "why", h.Why)
	x.cur.Held, x.cur.Released, x.refused = hold{}, 0, 0
	if h.Stop {
		x.cur.Released = h.Seq
	}
}

// pickCell names the stream: the cell id the cursor began with while this
// node's CA pin still names it (CellIDs holds both during a CA rotation),
// else the cell's current id. When a CA rotation ends, the stream goes on
// under the new id from the same place, with the same hash, so the chain
// is checked across the new cell= folder. A gateway moved to another cell
// starts that cell's stream from nothing; it never writes one cell's
// events into another's.
func (x *Exporter) pickCell() error {
	ids := x.src.CellIDs()
	if len(ids) == 0 {
		return errors.New("action-log export: this node holds no cell CA yet")
	}
	switch {
	case x.cur.Cell != "" && slices.Contains(ids, x.cur.Cell):
	case x.cur.Cell != "" && x.cur.Next != "" && slices.Contains(ids, x.cur.Next):
		x.logger.Info("action-log export: the cell's CA rotation ended; the stream goes on under its new id", "was", x.cur.Cell, "now", x.cur.Next, "seq", x.cur.Seq)
		x.cur.Cell = x.cur.Next
	default:
		if x.cur.Cell != "" {
			x.logger.Warn("action-log export: this node's cell is not the cursor's; starting the new cell's stream", "was", x.cur.Cell, "now", ids[0])
		}
		x.cur = cursor{Cell: ids[0]}
	}
	x.cur.Next = ""
	for _, id := range ids {
		if id != x.cur.Cell {
			x.cur.Next = id
			break
		}
	}
	return nil
}

// hashAt is the chain hash through seq, and whether the gateway knows it:
// "" for 0, the last confirm the cell took from this gateway, else what
// the export holds there, on a stream that can read back. A read that
// fails fails the pass: the gateway never skips a check it could make.
func (x *Exporter) hashAt(ctx context.Context, seq uint64) (string, bool, error) {
	switch {
	case seq == 0:
		return "", true, nil
	case seq == x.cur.Confirmed.Seq && x.cur.Confirmed.Hash != "":
		return x.cur.Confirmed.Hash, true, nil
	}
	hash, ok, err := x.stream.ActionLogHash(ctx, x.cur.Cell, seq)
	switch {
	case errors.Is(err, auditexport.ErrNotImplemented):
		return "", false, nil
	case err != nil:
		return "", false, fmt.Errorf("action-log export: read event %d back from the export: %w", seq, err)
	}
	// Not found: another gateway's export on its own disk, or one this
	// gateway does not share. The confirm vouches for it.
	return hash, ok, nil
}

var (
	// errTooBig is an object over the stream's bound.
	errTooBig = errors.New("the event's object is over the export's 1 MiB bound")
	// objectMax is that bound. An event within the FSM's bounds is far
	// below it; tests lower it to reach the refusal.
	objectMax = auditexport.ActionLogObjectMax
)

// write puts the event at seq, and its fork copy when another event stands
// there.
func (x *Exporter) write(ctx context.Context, seq uint64, prev string, e cluster.ActionLogEvent, note string) error {
	gen := x.src.CellGeneration()
	body, err := json.Marshal(Object{Cell: x.cur.Cell, Generation: gen, Seq: seq, Hash: e.Hash, PrevHash: prev, Event: e, Note: note})
	if err != nil {
		return fmt.Errorf("action-log export: encode event %d: %w", e.Seq, err)
	}
	if len(body) > objectMax {
		return errTooBig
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
	switch put, err := x.stream.PutActionLog(ctx, obj); {
	case err != nil:
		return fmt.Errorf("action-log export: write the fork copy of event %d: %w", seq, err)
	case put == auditexport.ActionLogPutOther:
		// The fork key names the hash, so only something other than this
		// stream's object can stand there.
		return fmt.Errorf("action-log export: the fork key of event %d holds another object", seq)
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

// rewind goes back to the cell's confirm. The gateway checks the next
// event against the hash it knows there (its own last confirm, or the
// export's object); when it knows none, it holds its confirm, so a cell
// cannot make the gateway take a history unchecked by claiming to have
// gone back. A read of the export that fails fails the pass, before
// anything moves.
func (x *Exporter) rewind(ctx context.Context, page cluster.ActionLogPage, why string) error {
	// Never above the cell's last event: a page that said otherwise would
	// rewind again on every pull, with no wait between them.
	to := min(page.Confirmed, page.Last)
	hash, known, err := x.hashAt(ctx, to)
	if err != nil {
		return err
	}
	rewindsTotal.Add(1)
	x.logger.Warn("action-log export: the cell's history is not the one this gateway exported; pulling again from the cell's confirmed event",
		"cell", x.cur.Cell, "why", why, "from", x.cur.Seq, "to", to)
	x.cur.Seq, x.cur.Hash = to, ""
	if known {
		x.cur.Hash = hash
	} else {
		chainBreaksTotal.Add(1)
		x.holdAt(to+1, fmt.Sprintf("rewound to %d (%s), and this gateway cannot learn the hash there to check the next event", to, why), false)
	}
	x.inFork = false
	// A refused confirm was above the cursor it went back from: the next
	// confirm is a new one.
	x.conflict = 0
	cursorGauge.Set(int64(x.cur.Seq))
	return nil
}

// maybeConfirm sends the cursor once DefaultConfirmEvery has passed, or at
// once when confirmBatch events wait. The cursor is on disk before the
// confirm goes, so a crash between the two never leaves the cell trimmed
// past what the gateway can account for. A held gateway confirms nothing.
// A 409 (ErrActionLogConfirm) is another gateway's confirm past it, or a
// cell that went back, and the next pull says which. Until a pull shows a
// confirm past the refused one, or the gateway rewinds, no pass counts as
// done (aerolvm_action_log_export_last_pass_unix stays), and a second 409
// fails the pass. So a cell that refuses every confirm stalls the
// gateway, and never looks done between its confirms.
func (x *Exporter) maybeConfirm(ctx context.Context, page cluster.ActionLogPage) error {
	if x.cur.Held.Seq != 0 || x.cur.Seq <= page.Confirmed || x.cur.Hash == "" {
		return nil
	}
	now := x.now()
	if now.Sub(x.lastConfirm) < x.confirmEvery && x.cur.Seq-page.Confirmed < confirmBatch {
		return nil
	}
	if err := x.save(); err != nil {
		return err
	}
	through, head := x.cur.Seq, x.cur.Hash
	ans, err := x.src.ConfirmActionLog(ctx, through, head)
	switch {
	case errors.Is(err, cluster.ErrActionLogConfirm):
		x.lastConfirm = now
		if x.conflict != 0 {
			return fmt.Errorf("action-log export: confirm %d: the cell refused a confirm again (it refused %d), and no pull showed a confirm past it: %w", through, x.conflict, err)
		}
		x.conflict = through
		return nil
	case err != nil:
		return fmt.Errorf("action-log export: confirm %d: %w", through, err)
	}
	x.lastConfirm, x.conflict = now, 0
	if ans.Fork {
		// The cell's hash at the cursor is not the one exported: its
		// history moved between the pull and the confirm. The next pull
		// finds it and rewinds.
		x.logger.Warn("action-log export: the cell's hash at this gateway's cursor is not the one it exported", "cell", x.cur.Cell, "seq", through)
		return nil
	}
	x.cur.Confirmed = mark{Seq: through, Hash: head}
	return nil
}

// save writes the cursor when it moved: a file of its own next to the
// node's audit files, replaced whole, so a crash leaves the old one or the
// new one.
func (x *Exporter) save() error {
	if x.cur == x.saved {
		return nil
	}
	// Strings and numbers: the encode cannot fail.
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

func boolInt(b bool) int64 {
	if b {
		return 1
	}
	return 0
}
