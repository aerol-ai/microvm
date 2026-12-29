package actionlogexport

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/aerol-ai/microvm/internal/cluster"
	"github.com/aerol-ai/microvm/pkg/auditexport"
)

var t0 = time.Date(2026, 12, 29, 9, 0, 0, 0, time.UTC)

// chain is events from..from+len(actions)-1 of one history, each hashed
// after the one before it (prev is the hash before the first).
func chain(prev string, from uint64, actions ...string) []cluster.ActionLogEvent {
	out := make([]cluster.ActionLogEvent, 0, len(actions))
	for i, a := range actions {
		e := cluster.ActionLogEvent{Seq: from + uint64(i), V: 1, At: t0.Add(time.Duration(i) * time.Second),
			Phase: cluster.ActionLogPhaseOutcome, Action: a, Actor: "fleet", ActorKind: "fleet_ticket"}
		e.Hash = cluster.ActionLogChainHash(prev, e)
		prev = e.Hash
		out = append(out, e)
	}
	return out
}

func names(prefix string, n int) []string {
	out := make([]string, n)
	for i := range out {
		out[i] = fmt.Sprintf("%s%d", prefix, i+1)
	}
	return out
}

// fakeCell is a cell's outbox as a gateway reads it: it holds the events
// after its confirm, trims on a confirm whose hash is its own, answers a
// fork otherwise, and ErrActionLogConfirm for a number no event ends at.
type fakeCell struct {
	mu         sync.Mutex
	history    []cluster.ActionLogEvent
	confirmed  uint64
	ids        []string
	gen        string
	pullErr    error
	confirmErr error
	confirmAns *cluster.ActionLogConfirmAnswer
	confirms   []uint64
	// onPull runs at each pull, before its answer.
	onPull func()
	// ignoreSince answers every held event, as no real server does.
	ignoreSince bool
}

func newFakeCell(events ...cluster.ActionLogEvent) *fakeCell {
	return &fakeCell{history: events, ids: []string{"cell-a"}, gen: "gen-1"}
}

func (c *fakeCell) add(actions ...string) {
	c.mu.Lock()
	defer c.mu.Unlock()
	last := c.history[len(c.history)-1]
	c.history = append(c.history, chain(last.Hash, last.End()+1, actions...)...)
}

func (c *fakeCell) FetchActionLog(_ context.Context, since uint64, limit int) (cluster.ActionLogPage, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.onPull != nil {
		c.onPull()
	}
	if c.ignoreSince {
		since = 0
	}
	if c.pullErr != nil {
		return cluster.ActionLogPage{}, c.pullErr
	}
	p := cluster.ActionLogPage{Confirmed: c.confirmed, Exporting: c.confirmed > 0}
	if n := len(c.history); n > 0 {
		p.Last, p.Head = c.history[n-1].End(), c.history[n-1].Hash
	}
	for _, e := range c.history {
		if e.End() <= c.confirmed {
			continue
		}
		p.Held++
		if e.End() > since && len(p.Events) < limit {
			p.Events = append(p.Events, e)
		}
	}
	return p, nil
}

func (c *fakeCell) ConfirmActionLog(_ context.Context, through uint64, head string) (cluster.ActionLogConfirmAnswer, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.confirms = append(c.confirms, through)
	if c.confirmErr != nil {
		return cluster.ActionLogConfirmAnswer{}, c.confirmErr
	}
	if c.confirmAns != nil {
		return *c.confirmAns, nil
	}
	if through <= c.confirmed {
		return cluster.ActionLogConfirmAnswer{}, nil
	}
	for _, e := range c.history {
		if e.End() != through {
			continue
		}
		if e.Hash != head {
			return cluster.ActionLogConfirmAnswer{Fork: true}, nil
		}
		n := 0
		for _, h := range c.history {
			if h.End() > c.confirmed && h.End() <= through {
				n++
			}
		}
		c.confirmed = through
		return cluster.ActionLogConfirmAnswer{Trimmed: n}, nil
	}
	return cluster.ActionLogConfirmAnswer{}, fmt.Errorf("%w: %d", cluster.ErrActionLogConfirm, through)
}

func (c *fakeCell) CellIDs() []string      { return c.ids }
func (c *fakeCell) CellGeneration() string { return c.gen }

func (c *fakeCell) confirmCalls() []uint64 {
	c.mu.Lock()
	defer c.mu.Unlock()
	return append([]uint64(nil), c.confirms...)
}

// fakeStream is the customer's export: one object per key, never
// replaced. noRead is a stream that cannot read back (webhook, bus).
type fakeStream struct {
	mu       sync.Mutex
	objects  map[string]auditexport.ActionLogObject
	writes   []string
	reads    int
	noRead   bool
	putErr   error
	failFork bool
	readErr  error
}

func newFakeStream() *fakeStream {
	return &fakeStream{objects: map[string]auditexport.ActionLogObject{}}
}

func streamKey(o auditexport.ActionLogObject) string {
	if o.Fork != "" {
		return auditexport.ActionLogForkKey("", o.Cell, o.Fork, o.Seq, o.Hash)
	}
	return auditexport.ActionLogKey("", o.Cell, o.Seq)
}

func (s *fakeStream) PutActionLog(_ context.Context, o auditexport.ActionLogObject) (auditexport.ActionLogPut, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.putErr != nil || (s.failFork && o.Fork != "") {
		return 0, errors.New("bucket unreachable")
	}
	k := streamKey(o)
	if have, ok := s.objects[k]; ok {
		if have.Hash == o.Hash {
			return auditexport.ActionLogPutSame, nil
		}
		return auditexport.ActionLogPutOther, nil
	}
	s.objects[k] = o
	s.writes = append(s.writes, k)
	return auditexport.ActionLogPutWritten, nil
}

func (s *fakeStream) ActionLogHash(_ context.Context, cell string, seq uint64) (string, bool, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.noRead {
		return "", false, auditexport.ErrNotImplemented
	}
	if s.readErr != nil {
		return "", false, s.readErr
	}
	s.reads++
	o, ok := s.objects[auditexport.ActionLogKey("", cell, seq)]
	return o.Hash, ok, nil
}

// hold puts events into the export as another gateway, or an older
// history, wrote them.
func (s *fakeStream) hold(cell string, events ...cluster.ActionLogEvent) {
	s.mu.Lock()
	defer s.mu.Unlock()
	for _, e := range events {
		s.objects[auditexport.ActionLogKey("", cell, e.Seq)] = auditexport.ActionLogObject{Cell: cell, Seq: e.Seq, Hash: e.Hash}
	}
}

func (s *fakeStream) object(t *testing.T, key string) Object {
	t.Helper()
	s.mu.Lock()
	defer s.mu.Unlock()
	o, ok := s.objects[key]
	if !ok {
		t.Fatalf("the export holds nothing at %s", key)
	}
	var out Object
	if err := json.Unmarshal(o.Body, &out); err != nil {
		t.Fatalf("object %s: %v", key, err)
	}
	return out
}

func (s *fakeStream) hashAt(key string) string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.objects[key].Hash
}

func (s *fakeStream) written() []string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return append([]string(nil), s.writes...)
}

// syncBuffer is a log sink a test reads while Run writes to it.
type syncBuffer struct {
	mu sync.Mutex
	b  bytes.Buffer
}

func (b *syncBuffer) Write(p []byte) (int, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.b.Write(p)
}

func (b *syncBuffer) String() string {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.b.String()
}

type harness struct {
	x     *Exporter
	cell  *fakeCell
	st    *fakeStream
	clock *time.Time
	path  string
	logs  *syncBuffer
}

// newHarness builds an exporter over cell and st, with cursor (when not
// nil) already saved.
func newHarness(t *testing.T, cell *fakeCell, st *fakeStream, saved *cursor) *harness {
	t.Helper()
	h := &harness{cell: cell, st: st, path: filepath.Join(t.TempDir(), "audit", actionLogCursorName), logs: &syncBuffer{}}
	clock := t0
	h.clock = &clock
	if saved != nil {
		raw, _ := json.Marshal(saved)
		if err := os.MkdirAll(filepath.Dir(h.path), 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(h.path, raw, 0o600); err != nil {
			t.Fatal(err)
		}
	}
	h.x = h.build(t)
	return h
}

const actionLogCursorName = "action_log_export.json"

func (h *harness) build(t *testing.T) *Exporter {
	t.Helper()
	x, err := New(Config{Source: h.cell, Stream: h.st, CursorPath: h.path, Every: 5 * time.Millisecond,
		Logger: slog.New(slog.NewTextHandler(h.logs, &slog.HandlerOptions{Level: slog.LevelDebug})),
		Now:    func() time.Time { return *h.clock }})
	if err != nil {
		t.Fatal(err)
	}
	return x
}

func (h *harness) pass(t *testing.T) bool {
	t.Helper()
	more, err := h.x.Pass(context.Background())
	if err != nil {
		t.Fatalf("pass: %v", err)
	}
	return more
}

func (h *harness) saved(t *testing.T) cursor {
	t.Helper()
	raw, err := os.ReadFile(h.path)
	if err != nil {
		t.Fatal(err)
	}
	var c cursor
	if err := json.Unmarshal(raw, &c); err != nil {
		t.Fatal(err)
	}
	return c
}

func key(seq uint64) string { return auditexport.ActionLogKey("", "cell-a", seq) }

func forkKey(seq uint64, hash string) string {
	return auditexport.ActionLogForkKey("", "cell-a", "gen-1", seq, hash)
}

// From nothing: every event goes to its own key with its chain, the
// gateway confirms what it wrote with its hash, the cell trims, and the
// cursor survives on disk. After that a confirm waits DefaultConfirmEvery
// unless confirmBatch events wait.
func TestExportWritesAndConfirms(t *testing.T) {
	events := chain("", 1, "started", "cordon", "drain")
	h := newHarness(t, newFakeCell(events...), newFakeStream(), nil)
	written := writtenTotal.Value()
	if more := h.pass(t); more {
		t.Fatal("a short page asked for another pull")
	}
	if got := h.st.written(); len(got) != 3 || got[0] != key(1) || got[2] != key(3) || writtenTotal.Value()-written != 3 {
		t.Fatalf("writes = %v", got)
	}
	obj := h.st.object(t, key(2))
	if obj.Cell != "cell-a" || obj.Generation != "gen-1" || obj.Seq != 2 || obj.Hash != events[1].Hash ||
		obj.PrevHash != events[0].Hash || obj.Event.Action != "cordon" || !cluster.ActionLogEventChains(obj.PrevHash, obj.Event) {
		t.Fatalf("object 2 = %+v", obj)
	}
	if first := h.st.object(t, key(1)); first.PrevHash != "" {
		t.Fatalf("the first event names a hash before it: %q", first.PrevHash)
	}
	if c := h.cell.confirmCalls(); len(c) != 1 || c[0] != 3 || h.cell.confirmed != 3 {
		t.Fatalf("confirms %v, cell confirmed %d; want one confirm of 3", c, h.cell.confirmed)
	}
	if got := h.saved(t); got != (cursor{Cell: "cell-a", Seq: 3, Hash: events[2].Hash}) {
		t.Fatalf("saved cursor = %+v", got)
	}
	if cursorGauge.Value() != 3 || lagGauge.Value() != 0 || lastPassGauge.Value() != t0.Unix() {
		t.Fatalf("gauges cursor %d lag %d last pass %d", cursorGauge.Value(), lagGauge.Value(), lastPassGauge.Value())
	}

	h.pass(t)
	if c := h.cell.confirmCalls(); len(c) != 1 {
		t.Fatalf("a pass with nothing new confirmed again: %v", c)
	}
	h.cell.add("uncordon", "delete")
	h.pass(t)
	if c := h.cell.confirmCalls(); len(c) != 1 || len(h.st.written()) != 5 {
		t.Fatalf("within %v of the last confirm: confirms %v, %d writes; want the writes and no confirm", DefaultConfirmEvery, c, len(h.st.written()))
	}
	*h.clock = h.clock.Add(DefaultConfirmEvery)
	h.pass(t)
	if c := h.cell.confirmCalls(); len(c) != 2 || c[1] != 5 || h.cell.confirmed != 5 {
		t.Fatalf("after %v: confirms %v", DefaultConfirmEvery, c)
	}
}

// A full page pulls again at once, and confirmBatch waiting events confirm
// with no wait.
func TestExportConfirmsABatchAtOnce(t *testing.T) {
	h := newHarness(t, newFakeCell(chain("", 1, "started")...), newFakeStream(), nil)
	h.pass(t)
	h.cell.add(names("call-", cluster.ActionLogPageMax)...)
	if more := h.pass(t); !more {
		t.Fatal("a full page did not ask for another pull")
	}
	if c := h.cell.confirmCalls(); len(c) != 2 || c[1] != uint64(cluster.ActionLogPageMax)+1 {
		t.Fatalf("confirms = %v, want the batch confirmed with no wait", c)
	}
}

// A restarted gateway goes on from its saved cursor; one whose cursor
// file is not readable starts from nothing, and its writes find the
// events already exported, so it writes none twice.
func TestExportResumesFromItsCursor(t *testing.T) {
	events := chain("", 1, "started", "cordon", "drain")
	st := newFakeStream()
	st.hold("cell-a", events[:2]...)
	h := newHarness(t, newFakeCell(events...), st, &cursor{Cell: "cell-a", Seq: 2, Hash: events[1].Hash})
	h.pass(t)
	if got := h.st.written(); len(got) != 1 || got[0] != key(3) || h.st.reads != 0 {
		t.Fatalf("writes %v, %d reads; want event 3 alone and no read", got, h.st.reads)
	}
	if obj := h.st.object(t, key(3)); obj.PrevHash != events[1].Hash {
		t.Fatalf("event 3's prev hash %q, want the saved cursor's", obj.PrevHash)
	}

	st = newFakeStream()
	st.hold("cell-a", events...)
	h = newHarness(t, newFakeCell(events...), st, &cursor{})
	if err := os.WriteFile(h.path, []byte("{"), 0o600); err != nil {
		t.Fatal(err)
	}
	h.x = h.build(t)
	written := writtenTotal.Value()
	h.pass(t)
	if len(h.st.written()) != 0 || writtenTotal.Value() != written || h.saved(t).Seq != 3 {
		t.Fatalf("a gateway with a bad cursor wrote %v; want no write and cursor 3", h.st.written())
	}
	if !strings.Contains(h.logs.String(), "saved cursor is not readable") {
		t.Fatal("a bad cursor file was not logged")
	}
}

// The stream is the cell's: a cursor of a cell this node no longer
// belongs to starts the new cell's stream from nothing; a CA rotation
// (the node trusts both ids) keeps the stream; a node with no cell CA
// waits.
func TestExportPicksTheCell(t *testing.T) {
	events := chain("", 1, "started")
	h := newHarness(t, newFakeCell(events...), newFakeStream(), &cursor{Cell: "cell-old", Seq: 9, Hash: "h9"})
	h.pass(t)
	if got := h.saved(t); got.Cell != "cell-a" || got.Seq != 1 || !strings.Contains(h.logs.String(), "starting the new cell's stream") {
		t.Fatalf("cursor after a cell change = %+v", got)
	}

	cell := newFakeCell(events...)
	cell.ids = []string{"cell-new", "cell-a"}
	h = newHarness(t, cell, newFakeStream(), &cursor{Cell: "cell-a"})
	h.pass(t)
	if got := h.saved(t); got.Cell != "cell-a" {
		t.Fatalf("a CA rotation moved the stream to %q", got.Cell)
	}

	cell = newFakeCell(events...)
	cell.ids = nil
	h = newHarness(t, cell, newFakeStream(), nil)
	if _, err := h.x.Pass(context.Background()); err == nil || !strings.Contains(err.Error(), "no cell CA") {
		t.Fatalf("a node with no cell CA = %v", err)
	}
}

// The cell was put back from an older backup, so its numbers went below
// this gateway's cursor. The gateway goes back to the cell's confirm and
// pulls again; each event of the new history whose number the old one
// holds goes to a fork key, the old object stays, and the run counts one
// fork. Past the old history's end the writes are plain again.
func TestExportRewindsWhenTheCellWentBack(t *testing.T) {
	old := chain("", 1, "a1", "a2", "a3", "a4", "a5", "a6")
	restored := append(append([]cluster.ActionLogEvent{}, old[:3]...), chain(old[2].Hash, 4, "b4", "b5")...)
	cell := newFakeCell(restored...)
	cell.confirmed = 3
	st := newFakeStream()
	st.hold("cell-a", old...)
	h := newHarness(t, cell, st, &cursor{Cell: "cell-a", Seq: 6, Hash: old[5].Hash})
	rewinds, forks := rewindsTotal.Value(), forksTotal.Value()

	if more := h.pass(t); more || rewindsTotal.Value() != rewinds || h.saved(t).Seq != 6 {
		t.Fatalf("the first page below the cursor: more %v, %d rewinds, cursor %+v; want a wait", more, rewindsTotal.Value()-rewinds, h.saved(t))
	}
	if more := h.pass(t); !more || rewindsTotal.Value()-rewinds != 1 || h.saved(t) != (cursor{Cell: "cell-a", Seq: 3}) {
		t.Fatalf("pass on a cell that went back: more %v, %d rewinds, cursor %+v", more, rewindsTotal.Value()-rewinds, h.saved(t))
	}
	h.pass(t)
	if st.hashAt(key(4)) != old[3].Hash || st.hashAt(key(5)) != old[4].Hash {
		t.Fatal("the new history overwrote the old one's objects")
	}
	if st.hashAt(forkKey(4, restored[3].Hash)) != restored[3].Hash || st.hashAt(forkKey(5, restored[4].Hash)) != restored[4].Hash {
		t.Fatalf("the new history's events are not under fork keys: %v", st.written())
	}
	if forksTotal.Value()-forks != 1 {
		t.Fatalf("a run of forks counted %d, want 1", forksTotal.Value()-forks)
	}
	if c := cell.confirmCalls(); len(c) != 1 || c[0] != 5 || cell.confirmed != 5 {
		t.Fatalf("confirms %v, want 5 with the new history's hash", c)
	}
	if !strings.Contains(h.logs.String(), "a fork") {
		t.Fatal("the fork was not logged")
	}

	cell.add("b6")
	h.pass(t)
	cell.add("b7")
	h.pass(t)
	if forksTotal.Value()-forks != 1 || st.hashAt(key(7)) == "" || st.hashAt(forkKey(6, cell.history[5].Hash)) == "" {
		t.Fatalf("the fork's run: %d forks, writes %v", forksTotal.Value()-forks, st.written())
	}
	cell.add("b8")
	st.hold("cell-a", chain("x", 9, "other")...)
	cell.add("b9")
	h.pass(t)
	if forksTotal.Value()-forks != 2 {
		t.Fatalf("a second fork after plain writes counted %d forks in all, want 2", forksTotal.Value()-forks)
	}
}

// A pull answered by a follower a moment behind the leader reads as a cell
// that went back, once. The next pull, from a server that caught up, goes
// on from the cursor: no rewind, nothing written twice.
func TestExportWaitsOutALaggingServer(t *testing.T) {
	events := chain("", 1, "e1", "e2", "e3", "e4", "e5")
	cell := newFakeCell(events...)
	h := newHarness(t, cell, newFakeStream(), nil)
	h.pass(t)
	rewinds, breaks := rewindsTotal.Value(), chainBreaksTotal.Value()
	cell.history = events[:3]
	if more := h.pass(t); more || h.saved(t).Seq != 5 {
		t.Fatalf("a lagging page: more %v, cursor %+v; want a wait at 5", more, h.saved(t))
	}
	cell.history = events
	cell.add("e6")
	h.pass(t)
	if rewindsTotal.Value() != rewinds || chainBreaksTotal.Value() != breaks || len(h.st.written()) != 6 || h.saved(t).Seq != 6 {
		t.Fatalf("after the lagging page: %d rewinds, %d breaks, writes %v", rewindsTotal.Value()-rewinds, chainBreaksTotal.Value()-breaks, h.st.written())
	}
	// A caught-up page in between starts the count again.
	full := cell.history
	cell.history = events[:3]
	h.pass(t)
	cell.history = full
	h.pass(t)
	cell.history = events[:3]
	h.pass(t)
	if rewindsTotal.Value() != rewinds {
		t.Fatalf("two lagging pages with a good one between them rewound")
	}
}

// The cell went back and wrote past this gateway's cursor before the
// pull: the first event after the cursor does not chain to the one this
// gateway exported, and the cell never confirmed that one. That is a
// rewind too, not a chain break.
func TestExportRewindsWhenTheNextEventDoesNotChain(t *testing.T) {
	old := chain("", 1, "a1", "a2", "a3", "a4", "a5")
	restored := append(append([]cluster.ActionLogEvent{}, old[:3]...), chain(old[2].Hash, 4, "b4", "b5", "b6", "b7")...)
	cell := newFakeCell(restored...)
	cell.confirmed = 3
	st := newFakeStream()
	st.hold("cell-a", old...)
	h := newHarness(t, cell, st, &cursor{Cell: "cell-a", Seq: 5, Hash: old[4].Hash})
	rewinds, breaks := rewindsTotal.Value(), chainBreaksTotal.Value()
	h.pass(t)
	h.pass(t)
	if rewindsTotal.Value()-rewinds != 1 || chainBreaksTotal.Value() != breaks {
		t.Fatalf("%d rewinds, %d chain breaks; want one rewind and no break", rewindsTotal.Value()-rewinds, chainBreaksTotal.Value()-breaks)
	}
	if st.hashAt(key(6)) != restored[5].Hash || st.hashAt(forkKey(4, restored[3].Hash)) == "" || cell.confirmed != 7 {
		t.Fatalf("writes %v, confirmed %d", st.written(), cell.confirmed)
	}
}

// An event that does not chain where nothing explains it counts a chain
// break and is exported all the same; so is one after a confirmed cursor.
func TestExportCountsAChainBreak(t *testing.T) {
	events := chain("", 1, "e1", "e2", "e3", "e4")
	events[2].Reason = "changed after it was hashed"
	h := newHarness(t, newFakeCell(events...), newFakeStream(), nil)
	breaks := chainBreaksTotal.Value()
	h.pass(t)
	if chainBreaksTotal.Value()-breaks != 1 || len(h.st.written()) != 4 || h.cell.confirmed != 4 {
		t.Fatalf("%d breaks, writes %v, confirmed %d", chainBreaksTotal.Value()-breaks, h.st.written(), h.cell.confirmed)
	}
	if !strings.Contains(h.logs.String(), "does not chain") {
		t.Fatal("the chain break was not logged")
	}

	h.cell.add("e5")
	h.cell.history[4].Action = "changed too"
	h.pass(t)
	if chainBreaksTotal.Value()-breaks != 2 || h.saved(t).Seq != 5 {
		t.Fatalf("a break after a confirmed cursor: %d breaks, cursor %+v", chainBreaksTotal.Value()-breaks, h.saved(t))
	}
}

// Another gateway exported and confirmed the events before this one's
// first: the gateway checks its first event against what the export holds
// before it, when the stream can read it back.
func TestExportChecksAJumpAgainstTheExport(t *testing.T) {
	events := chain("", 1, "e1", "e2", "e3", "e4", "e5", "e6", "e7")
	for _, tc := range []struct {
		name   string
		anchor string
		noRead bool
		breaks int64
		prev   string
	}{
		{"the export holds the event before", events[4].Hash, false, 0, events[4].Hash},
		{"the export holds another event there", "other", false, 1, "other"},
		{"the stream cannot read back", events[4].Hash, true, 0, ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			cell := newFakeCell(events...)
			cell.confirmed = 5
			st := newFakeStream()
			st.noRead = tc.noRead
			st.hold("cell-a", events[:4]...)
			st.hold("cell-a", cluster.ActionLogEvent{Seq: 5, Hash: tc.anchor})
			h := newHarness(t, cell, st, nil)
			breaks := chainBreaksTotal.Value()
			h.pass(t)
			if chainBreaksTotal.Value()-breaks != tc.breaks {
				t.Fatalf("%d chain breaks, want %d", chainBreaksTotal.Value()-breaks, tc.breaks)
			}
			if obj := st.object(t, key(6)); obj.PrevHash != tc.prev {
				t.Fatalf("event 6's prev hash %q, want %q", obj.PrevHash, tc.prev)
			}
			if got := st.written(); len(got) != 2 || cell.confirmed != 7 {
				t.Fatalf("writes %v confirmed %d", got, cell.confirmed)
			}
		})
	}
	t.Run("a failed read checks nothing", func(t *testing.T) {
		cell := newFakeCell(events...)
		cell.confirmed = 5
		st := newFakeStream()
		st.readErr = errors.New("throttled")
		h := newHarness(t, cell, st, nil)
		h.pass(t)
		if obj := st.object(t, key(6)); obj.PrevHash != "" || !strings.Contains(h.logs.String(), "could not read the event before") {
			t.Fatalf("event 6 after a failed read: %+v", obj)
		}
	})
}

// A gap marker stands for events the outbox dropped before any export
// held them. It is exported under its first number, or under the first
// number the export does not hold when it starts inside what this gateway
// wrote; the event after it chains to its hash.
func TestExportGapMarkers(t *testing.T) {
	full := chain("", 1, "e1", "e2", "e3", "e4", "e5", "e6", "e7")
	gap := cluster.ActionLogEvent{Seq: 3, GapTo: 6, V: 1, At: full[2].At, Phase: cluster.ActionLogPhaseGap,
		Action: "action_log.gap", Actor: "system", Hash: full[5].Hash}
	withGap := []cluster.ActionLogEvent{full[0], full[1], gap, full[6]}

	h := newHarness(t, newFakeCell(withGap...), newFakeStream(), nil)
	breaks := chainBreaksTotal.Value()
	h.pass(t)
	obj := h.st.object(t, key(3))
	if obj.Seq != 3 || obj.Event.GapTo != 6 || obj.PrevHash != "" || h.st.hashAt(key(7)) != full[6].Hash {
		t.Fatalf("gap object %+v, writes %v", obj, h.st.written())
	}
	if after := h.st.object(t, key(7)); after.PrevHash != full[5].Hash || chainBreaksTotal.Value() != breaks || h.cell.confirmed != 7 {
		t.Fatalf("the event after the gap: prev %q, %d breaks, confirmed %d", after.PrevHash, chainBreaksTotal.Value()-breaks, h.cell.confirmed)
	}

	cell := newFakeCell(withGap...)
	cell.confirmed = 2
	st := newFakeStream()
	st.hold("cell-a", full[:4]...)
	h = newHarness(t, cell, st, &cursor{Cell: "cell-a", Seq: 4, Hash: full[3].Hash})
	h.pass(t)
	obj = st.object(t, key(5))
	if obj.Seq != 5 || obj.Event.Seq != 3 || obj.Event.GapTo != 6 || st.reads != 0 {
		t.Fatalf("a gap that starts inside the export: object %+v, %d reads", obj, st.reads)
	}
	if got := st.written(); len(got) != 2 || got[1] != key(7) || chainBreaksTotal.Value() != breaks {
		t.Fatalf("writes %v, %d breaks", got, chainBreaksTotal.Value()-breaks)
	}
}

// What a pass does when a step fails: nothing moves past the last event
// the export holds, and the cursor on disk says so.
func TestExportFailures(t *testing.T) {
	ctx := context.Background()
	events := chain("", 1, "e1", "e2", "e3")

	// A cell whose servers have no pull yet leaves nothing to export: the
	// pass counts as done for the stall alert. Any other failed pull does
	// not.
	cell := newFakeCell(events...)
	cell.pullErr = cluster.ErrActionLogOff
	h := newHarness(t, cell, newFakeStream(), nil)
	*h.clock = t0.Add(time.Hour)
	if _, err := h.x.Pass(ctx); !errors.Is(err, cluster.ErrActionLogOff) || lastPassGauge.Value() != h.clock.Unix() {
		t.Fatalf("a pull from an old server = %v, last pass %d", err, lastPassGauge.Value())
	}
	cell.pullErr = errors.New("no server reached")
	*h.clock = t0.Add(2 * time.Hour)
	if _, err := h.x.Pass(ctx); err == nil || lastPassGauge.Value() == h.clock.Unix() {
		t.Fatalf("a pull that failed = %v, and it moved the last pass", err)
	}

	st := newFakeStream()
	st.putErr = errors.New("down")
	h = newHarness(t, newFakeCell(events...), st, nil)
	if _, err := h.x.Pass(ctx); err == nil || !strings.Contains(err.Error(), "write event 1") {
		t.Fatalf("a failed write = %v", err)
	}
	if got := h.saved(t); got != (cursor{Cell: "cell-a"}) {
		t.Fatalf("cursor after a pass that wrote nothing = %+v, want the cell at 0", got)
	}

	st = newFakeStream()
	st.failFork = true
	st.hold("cell-a", chain("x", 2, "other")...)
	h = newHarness(t, newFakeCell(events...), st, nil)
	if _, err := h.x.Pass(ctx); err == nil || !strings.Contains(err.Error(), "fork copy of event 2") {
		t.Fatalf("a failed fork copy = %v", err)
	}
	if got := h.saved(t); got.Seq != 1 || got.Hash != events[0].Hash {
		t.Fatalf("cursor after a failed write = %+v, want event 1", got)
	}

	cell = newFakeCell(events...)
	cell.confirmErr = fmt.Errorf("%w: 3", cluster.ErrActionLogConfirm)
	h = newHarness(t, cell, newFakeStream(), nil)
	h.pass(t)
	h.pass(t)
	if c := cell.confirmCalls(); len(c) != 1 {
		t.Fatalf("a 409 confirm was retried at once: %v", c)
	}

	cell = newFakeCell(events...)
	cell.confirmErr = errors.New("no leader")
	h = newHarness(t, cell, newFakeStream(), nil)
	if _, err := h.x.Pass(ctx); err == nil || !strings.Contains(err.Error(), "confirm 3") {
		t.Fatalf("a failed confirm = %v", err)
	}
	if h.saved(t).Seq != 3 {
		t.Fatal("a failed confirm lost the cursor")
	}
	cell.confirmErr = nil
	h.pass(t)
	if cell.confirmed != 3 {
		t.Fatal("the confirm was not sent again on the next pass")
	}

	cell = newFakeCell(events...)
	cell.confirmAns = &cluster.ActionLogConfirmAnswer{Fork: true}
	h = newHarness(t, cell, newFakeStream(), nil)
	h.pass(t)
	if !strings.Contains(h.logs.String(), "hash at this gateway's cursor is not the one it exported") {
		t.Fatal("a fork answer to a confirm was not logged")
	}

	h = newHarness(t, newFakeCell(events...), newFakeStream(), nil)
	h.x.path = filepath.Join(h.path, "under-a-file")
	if err := os.MkdirAll(filepath.Dir(h.path), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(h.path, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := h.x.Pass(ctx); err == nil || !strings.Contains(err.Error(), "save the cursor") {
		t.Fatalf("a cursor that cannot be saved = %v", err)
	}
}

func TestNew(t *testing.T) {
	cell, st := newFakeCell(), newFakeStream()
	for _, cfg := range []Config{
		{Stream: st, CursorPath: "/x"},
		{Source: cell, CursorPath: "/x"},
		{Source: cell, Stream: st, CursorPath: " "},
	} {
		if _, err := New(cfg); err == nil {
			t.Fatalf("New(%+v) took a config with a part missing", cfg)
		}
	}
	if _, err := New(Config{Source: cell, Stream: st, CursorPath: t.TempDir()}); err == nil {
		t.Fatal("New took a cursor path it cannot read")
	}
	x, err := New(Config{Source: cell, Stream: st, CursorPath: filepath.Join(t.TempDir(), "c.json")})
	if err != nil || x.every != DefaultEvery || x.confirmEvery != DefaultConfirmEvery || x.now == nil || x.logger == nil {
		t.Fatalf("defaults: %+v, %v", x, err)
	}
}

// Run pulls at once, keeps pulling, and stops with its context. A cell
// that stays off logs once, not once a pass.
func TestRun(t *testing.T) {
	h := newHarness(t, newFakeCell(chain("", 1, "e1", "e2")...), newFakeStream(), nil)
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() { h.x.Run(ctx); close(done) }()
	deadline := time.Now().Add(5 * time.Second)
	for len(h.st.written()) < 3 {
		if len(h.st.written()) == 2 {
			h.cell.add("e3")
		}
		if time.Now().After(deadline) {
			t.Fatalf("Run wrote %v", h.st.written())
		}
		time.Sleep(5 * time.Millisecond)
	}
	if runningGauge.Value() != 1 {
		t.Fatal("the running gauge is not 1 while Run runs")
	}
	cancel()
	<-done
	if runningGauge.Value() != 0 {
		t.Fatal("the running gauge stayed 1 after Run ended")
	}

	cell := newFakeCell(chain("", 1, "e1")...)
	cell.pullErr = cluster.ErrActionLogOff
	h = newHarness(t, cell, newFakeStream(), nil)
	failures := failuresTotal.Value()
	ctx, cancel = context.WithCancel(context.Background())
	done = make(chan struct{})
	go func() { h.x.Run(ctx); close(done) }()
	for failuresTotal.Value()-failures < 3 {
		time.Sleep(5 * time.Millisecond)
	}
	cancel()
	<-done
	if n := strings.Count(h.logs.String(), "level=INFO"); n != 1 || strings.Contains(h.logs.String(), "level=WARN") {
		t.Fatalf("a cell that stays off logged %d times, want 1", n)
	}
}

// Run pulls a full page's next page at once, with no wait; and a pass that
// fails because Run's context ended stops Run.
func TestRunPullsAFullPageAtOnce(t *testing.T) {
	n := cluster.ActionLogPageMax + 5
	h := newHarness(t, newFakeCell(chain("", 1, names("e", n)...)...), newFakeStream(), nil)
	h.x.every = time.Hour
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() { h.x.Run(ctx); close(done) }()
	deadline := time.Now().Add(10 * time.Second)
	for len(h.st.written()) < n {
		if time.Now().After(deadline) {
			t.Fatalf("Run wrote %d of %d events with an hour between pulls; a full page did not pull again at once", len(h.st.written()), n)
		}
		time.Sleep(5 * time.Millisecond)
	}
	cancel()
	<-done

	cell := newFakeCell(chain("", 1, "e1")...)
	ctx, cancel = context.WithCancel(context.Background())
	cell.onPull = cancel
	cell.pullErr = context.Canceled
	h = newHarness(t, cell, newFakeStream(), nil)
	failures := failuresTotal.Value()
	h.x.Run(ctx)
	if failuresTotal.Value() != failures || h.logs.String() != "" {
		t.Fatalf("a pass cut short by the end of Run counted a failure or logged: %q", h.logs.String())
	}
}

// What a server never answers, and an event the export cannot hold, still
// go right: events at or below the cursor are skipped, an event whose time
// JSON cannot carry fails its write, and a fork with no known generation
// goes under "unknown".
func TestExportOddPages(t *testing.T) {
	events := chain("", 1, "e1", "e2", "e3", "e4")
	cell := newFakeCell(events...)
	cell.ignoreSince = true
	st := newFakeStream()
	st.hold("cell-a", events[:2]...)
	h := newHarness(t, cell, st, &cursor{Cell: "cell-a", Seq: 2, Hash: events[1].Hash})
	h.pass(t)
	if got := st.written(); len(got) != 2 || got[0] != key(3) {
		t.Fatalf("writes %v, want 3 and 4 only", got)
	}

	odd := chain("", 1, "e1")
	odd[0].At = time.Date(10000, 1, 1, 0, 0, 0, 0, time.UTC)
	h = newHarness(t, newFakeCell(odd...), newFakeStream(), nil)
	if _, err := h.x.Pass(context.Background()); err == nil || !strings.Contains(err.Error(), "encode event 1") {
		t.Fatalf("an event JSON cannot carry = %v", err)
	}

	cell = newFakeCell(events...)
	cell.gen = ""
	st = newFakeStream()
	st.hold("cell-a", chain("x", 1, "other")...)
	h = newHarness(t, cell, st, nil)
	h.pass(t)
	if st.hashAt(auditexport.ActionLogForkKey("", "cell-a", unknownHistory, 1, events[0].Hash)) != events[0].Hash {
		t.Fatalf("a fork with no generation: writes %v", st.written())
	}
}

// A cursor that cannot be replaced fails the pass, and the next pass tries
// again.
func TestExportCursorSaveFailures(t *testing.T) {
	ctx := context.Background()
	events := chain("", 1, "e1")
	h := newHarness(t, newFakeCell(events...), newFakeStream(), nil)
	if err := os.MkdirAll(filepath.Join(h.path, "in-the-way"), 0o700); err != nil {
		t.Fatal(err)
	}
	if _, err := h.x.Pass(ctx); err == nil || !strings.Contains(err.Error(), "save the cursor") {
		t.Fatalf("a cursor path a folder stands on = %v", err)
	}
	if os.Geteuid() == 0 {
		return // root writes past file modes
	}
	h = newHarness(t, newFakeCell(events...), newFakeStream(), nil)
	dir := filepath.Dir(h.path)
	if err := os.MkdirAll(dir, 0o500); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(dir, 0o500); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.Chmod(dir, 0o700) })
	if _, err := h.x.Pass(ctx); err == nil || !strings.Contains(err.Error(), "save the cursor") {
		t.Fatalf("a cursor folder this node cannot write = %v", err)
	}
	_ = os.Chmod(dir, 0o700)
	h.pass(t)
	if h.saved(t).Seq != 1 {
		t.Fatal("the next pass did not save the cursor")
	}
}

func TestNoteErrLogsAChangeOnce(t *testing.T) {
	h := newHarness(t, newFakeCell(), newFakeStream(), nil)
	h.x.noteErr(errors.New("bucket down"))
	h.x.noteErr(errors.New("bucket down"))
	h.x.noteErr(errors.New("no leader"))
	logs := h.logs.String()
	if strings.Count(logs, "level=WARN") != 2 || strings.Count(logs, "level=DEBUG") != 1 {
		t.Fatalf("logs:\n%s", logs)
	}
}
