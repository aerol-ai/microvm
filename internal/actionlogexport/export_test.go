package actionlogexport

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"expvar"
	"fmt"
	"log/slog"
	"math"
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
	// overfill answers more events than the pull asked for.
	overfill bool
	// onConfirm runs at each confirm, before its answer.
	onConfirm func(through uint64)
	// pageLast, when set, is the page's last event, whatever the history
	// ends at, as no real server says.
	pageLast uint64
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
	if c.pageLast != 0 {
		p.Last = c.pageLast
	}
	for _, e := range c.history {
		if e.End() <= c.confirmed {
			continue
		}
		p.Held++
		if e.End() > since && (len(p.Events) < limit || c.overfill) {
			p.Events = append(p.Events, e)
		}
	}
	return p, nil
}

func (c *fakeCell) ConfirmActionLog(_ context.Context, through uint64, head string) (cluster.ActionLogConfirmAnswer, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.confirms = append(c.confirms, through)
	if c.onConfirm != nil {
		c.onConfirm(through)
	}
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
	// kind, when set, names the stream's backend (namedStream).
	kind string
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
	var stream auditexport.ActionLogStream = h.st
	if h.kind != "" {
		stream = namedStream{h.st, h.kind}
	}
	x, err := New(Config{Source: h.cell, Stream: stream, CursorPath: h.path, Every: 5 * time.Millisecond,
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

// held runs a pass that must end held: it did its work, and is not a
// finished pass.
func (h *harness) held(t *testing.T) {
	t.Helper()
	if _, err := h.x.Pass(context.Background()); !errors.Is(err, errHeld) {
		t.Fatalf("pass = %v, want the gateway held", err)
	}
}

// release writes the release file with seq, as a person does.
func (h *harness) release(t *testing.T, seq string) {
	t.Helper()
	if err := os.WriteFile(h.path+ReleaseSuffix, []byte(seq+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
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
	if got := h.saved(t); got != (cursor{Cell: "cell-a", Seq: 3, Hash: events[2].Hash, Pulled: true, Confirmed: mark{Seq: 3, Hash: events[2].Hash}}) {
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
	// A confirm the old history's cell refused: the rewind explains it.
	h.x.conflict = 6

	if more := h.pass(t); more || rewindsTotal.Value() != rewinds || h.saved(t).Seq != 6 {
		t.Fatalf("the first page below the cursor: more %v, %d rewinds, cursor %+v; want a wait", more, rewindsTotal.Value()-rewinds, h.saved(t))
	}
	// The cell's confirm is 3: the export holds the hash there, so the
	// first event after the rewind is checked against it.
	if more := h.pass(t); !more || rewindsTotal.Value()-rewinds != 1 || h.saved(t) != (cursor{Cell: "cell-a", Seq: 3, Hash: old[2].Hash, Pulled: true}) {
		t.Fatalf("pass on a cell that went back: more %v, %d rewinds, cursor %+v", more, rewindsTotal.Value()-rewinds, h.saved(t))
	}
	if h.x.conflict != 0 {
		t.Fatalf("the rewind kept the refused confirm %d (#2652 review P3-1)", h.x.conflict)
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
// break and is exported all the same, with the events after it; but the
// gateway confirms nothing from there on, and no pass counts as finished,
// until a person releases the hold, across a restart too. A release file
// that names another number releases nothing. So is one after a
// confirmed cursor.
func TestExportCountsAChainBreak(t *testing.T) {
	events := chain("", 1, "e1", "e2", "e3", "e4")
	events[2].Reason = "changed after it was hashed"
	h := newHarness(t, newFakeCell(events...), newFakeStream(), nil)
	breaks := chainBreaksTotal.Value()
	lastPassGauge.Set(0)
	h.held(t)
	if chainBreaksTotal.Value()-breaks != 1 || len(h.st.written()) != 4 || h.cell.confirmed != 0 || len(h.cell.confirmCalls()) != 0 {
		t.Fatalf("%d breaks, writes %v, confirms %v; want the events written and no confirm", chainBreaksTotal.Value()-breaks, h.st.written(), h.cell.confirmCalls())
	}
	if !strings.Contains(h.logs.String(), "does not chain") || heldGauge.Value() != 1 || lastPassGauge.Value() != 0 {
		t.Fatalf("held gauge %d, last pass %d, logs:\n%s", heldGauge.Value(), lastPassGauge.Value(), h.logs.String())
	}
	if got := h.saved(t); got.Seq != 4 || got.Held.Seq != 3 || got.Held.Stop {
		t.Fatalf("saved cursor = %+v, want 4 held at 3", got)
	}

	// A restart keeps the hold; a pass with nothing new counts nothing.
	h.x = h.build(t)
	*h.clock = h.clock.Add(time.Hour)
	h.held(t)
	if chainBreaksTotal.Value()-breaks != 1 || len(h.cell.confirmCalls()) != 0 {
		t.Fatalf("after a restart: %d breaks, confirms %v", chainBreaksTotal.Value()-breaks, h.cell.confirmCalls())
	}
	h.release(t, "4")
	h.held(t)
	if !strings.Contains(h.logs.String(), "does not name the held number") {
		t.Fatal("a release file with another number was not logged")
	}
	h.release(t, "3")
	h.pass(t)
	if h.cell.confirmed != 4 || heldGauge.Value() != 0 || h.saved(t).Held != (hold{}) {
		t.Fatalf("after the release: confirmed %d, held %d, cursor %+v", h.cell.confirmed, heldGauge.Value(), h.saved(t))
	}
	if _, err := os.Stat(h.path + ReleaseSuffix); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("the release file is still there: %v", err)
	}

	h.cell.add("e5")
	h.cell.history[4].Action = "changed too"
	h.held(t)
	if chainBreaksTotal.Value()-breaks != 2 || h.saved(t).Seq != 5 || h.saved(t).Held.Seq != 5 {
		t.Fatalf("a break after a confirmed cursor: %d breaks, cursor %+v", chainBreaksTotal.Value()-breaks, h.saved(t))
	}
}

// A hole: the cell leaves out numbers that no gateway confirmed, with no
// gap marker (the review of #2652: one server's page, or a cell that
// hides events). The gateway writes nothing from the hole on, counts a
// chain break and the missing numbers, confirms nothing, and finishes no
// pass, on a stream that reads back and on one that does not. Once a
// person releases it, it writes its own gap marker for the hole and goes
// on.
func TestExportHoleIsAChainBreak(t *testing.T) {
	events := chain("", 1, "e1", "e2", "e3", "e4", "e5", "e6", "e7", "e8")
	for _, noRead := range []bool{false, true} {
		t.Run(fmt.Sprintf("noRead=%v", noRead), func(t *testing.T) {
			cell := newFakeCell(append(append([]cluster.ActionLogEvent{}, events[:5]...), events[7])...)
			cell.confirmed = 5
			st := newFakeStream()
			st.noRead = noRead
			st.hold("cell-a", events[:5]...)
			h := newHarness(t, cell, st, &cursor{Cell: "cell-a", Seq: 5, Hash: events[4].Hash})
			breaks, gaps := chainBreaksTotal.Value(), gapEventsTotal.Value()
			lastPassGauge.Set(0)
			h.held(t)
			if chainBreaksTotal.Value()-breaks != 1 || gapEventsTotal.Value()-gaps != 2 || len(st.written()) != 0 ||
				len(cell.confirmCalls()) != 0 || lastPassGauge.Value() != 0 || heldGauge.Value() != 1 {
				t.Fatalf("%d breaks, %d gap events, writes %v, confirms %v, last pass %d", chainBreaksTotal.Value()-breaks,
					gapEventsTotal.Value()-gaps, st.written(), cell.confirmCalls(), lastPassGauge.Value())
			}
			if got := h.saved(t); got.Seq != 5 || got.Held.Seq != 6 || !got.Held.Stop {
				t.Fatalf("saved cursor = %+v, want 5 held at 6", got)
			}
			h.held(t)
			if chainBreaksTotal.Value()-breaks != 1 {
				t.Fatal("the same hole counted again on the next pass")
			}

			h.release(t, "6")
			h.pass(t)
			marker := st.object(t, key(6))
			if marker.Event.Phase != cluster.ActionLogPhaseGap || marker.Event.GapTo != 7 || marker.Event.Actor != "gateway" ||
				marker.PrevHash != events[4].Hash || !strings.Contains(marker.Note, "a person released") {
				t.Fatalf("the gateway's gap marker = %+v", marker)
			}
			if after := st.object(t, key(8)); after.PrevHash != "" || cell.confirmed != 8 {
				t.Fatalf("event 8 after the hole: %+v, confirmed %d", after, cell.confirmed)
			}
		})
	}
}

// What the cell may leave out with no hold. A fresh gateway on a cell that
// never exported starts at the oldest event the cell still has (older
// ones rolled off before any export), and checks it against the export
// where it can. On a cell that exports, a gap marker stands for what was
// dropped. But a fresh gateway on a cell that exports, whose first event
// is past the cell's confirm, has found a hole.
func TestExportFirstExport(t *testing.T) {
	events := chain("", 1, "e1", "e2", "e3", "e4", "e5", "e6")
	cell := newFakeCell(events[3:]...)
	h := newHarness(t, cell, newFakeStream(), nil)
	breaks := chainBreaksTotal.Value()
	h.pass(t)
	if obj := h.st.object(t, key(4)); obj.PrevHash != "" || chainBreaksTotal.Value() != breaks || cell.confirmed != 6 {
		t.Fatalf("a first export from 4: %+v, %d breaks, confirmed %d", obj, chainBreaksTotal.Value()-breaks, cell.confirmed)
	}

	cell = newFakeCell(events[3:]...)
	cell.confirmed = 2 // exporting, but 3 is in no export
	h = newHarness(t, cell, newFakeStream(), nil)
	h.held(t)
	if got := h.saved(t); got.Held.Seq != 1 || !got.Held.Stop || len(h.st.written()) != 0 || chainBreaksTotal.Value()-breaks != 1 {
		t.Fatalf("a hole before a fresh gateway's first event: cursor %+v, writes %v", got, h.st.written())
	}
}

// A restarted gateway checks the next event against the hash in its saved
// cursor, with no read of the export: a cell that changed the event after
// the cursor is caught on a stream that cannot read back.
func TestExportRestartMidChain(t *testing.T) {
	events := chain("", 1, "e1", "e2", "e3", "e4", "e5")
	forged := chain("forged", 4, "e4", "e5")
	cell := newFakeCell(append(append([]cluster.ActionLogEvent{}, events[:3]...), forged...)...)
	cell.confirmed = 3
	st := newFakeStream()
	st.noRead = true
	h := newHarness(t, cell, st, &cursor{Cell: "cell-a", Seq: 3, Hash: events[2].Hash, Confirmed: mark{Seq: 3, Hash: events[2].Hash}})
	breaks := chainBreaksTotal.Value()
	h.held(t)
	if chainBreaksTotal.Value()-breaks != 1 || h.saved(t).Held.Seq != 4 || cell.confirmed != 3 {
		t.Fatalf("a forged event after a restart: %d breaks, cursor %+v", chainBreaksTotal.Value()-breaks, h.saved(t))
	}

	cell = newFakeCell(events...)
	cell.confirmed = 3
	st = newFakeStream()
	st.noRead = true
	h = newHarness(t, cell, st, &cursor{Cell: "cell-a", Seq: 3, Hash: events[2].Hash})
	h.pass(t)
	if chainBreaksTotal.Value()-breaks != 1 || cell.confirmed != 5 {
		t.Fatalf("an honest event after a restart: %d breaks, confirmed %d", chainBreaksTotal.Value()-breaks, cell.confirmed)
	}
}

// Another gateway exported and confirmed the events before this one's
// first: the cell's confirm explains the jump, and the gateway checks its
// first event against what the export holds before it, when the stream
// can read it back. A file export holds only this gateway's own writes,
// so finding nothing there is no hole. A read that fails fails the pass:
// the gateway never skips a check it could make.
func TestExportChecksAJumpAgainstTheExport(t *testing.T) {
	events := chain("", 1, "e1", "e2", "e3", "e4", "e5", "e6", "e7")
	for _, tc := range []struct {
		name      string
		anchor    string
		noRead    bool
		breaks    int64
		prev      string
		confirmed uint64
	}{
		{"the export holds the event before", events[4].Hash, false, 0, events[4].Hash, 7},
		{"the export holds another event there", "other", false, 1, "other", 5},
		{"the stream cannot read back", events[4].Hash, true, 0, "", 7},
		{"the export does not hold it", "", false, 0, "", 7},
	} {
		t.Run(tc.name, func(t *testing.T) {
			cell := newFakeCell(events...)
			cell.confirmed = 5
			st := newFakeStream()
			st.noRead = tc.noRead
			st.hold("cell-a", events[:4]...)
			if tc.anchor != "" {
				st.hold("cell-a", cluster.ActionLogEvent{Seq: 5, Hash: tc.anchor})
			}
			h := newHarness(t, cell, st, nil)
			breaks := chainBreaksTotal.Value()
			_, err := h.x.Pass(context.Background())
			if (tc.breaks != 0) != errors.Is(err, errHeld) || (tc.breaks == 0 && err != nil) {
				t.Fatalf("pass = %v", err)
			}
			if chainBreaksTotal.Value()-breaks != tc.breaks {
				t.Fatalf("%d chain breaks, want %d", chainBreaksTotal.Value()-breaks, tc.breaks)
			}
			if obj := st.object(t, key(6)); obj.PrevHash != tc.prev {
				t.Fatalf("event 6's prev hash %q, want %q", obj.PrevHash, tc.prev)
			}
			if got := st.written(); len(got) != 2 || cell.confirmed != tc.confirmed {
				t.Fatalf("writes %v confirmed %d, want %d", got, cell.confirmed, tc.confirmed)
			}
		})
	}
	t.Run("a failed read fails the pass", func(t *testing.T) {
		cell := newFakeCell(events...)
		cell.confirmed = 5
		st := newFakeStream()
		st.readErr = errors.New("throttled")
		h := newHarness(t, cell, st, nil)
		if _, err := h.x.Pass(context.Background()); err == nil || !strings.Contains(err.Error(), "read event 5 back") {
			t.Fatalf("a failed read = %v", err)
		}
		if len(st.written()) != 0 || cell.confirmed != 5 || h.saved(t).Seq != 0 {
			t.Fatalf("a failed read wrote %v, confirmed %d", st.written(), cell.confirmed)
		}
	})
}

// missingCursors is the cursor-missing count under kind (key), then
// readback (key2).
func missingCursors(kind, readback string) int64 {
	inner, _ := cursorMissingTotal.Get(kind).(*expvar.Map)
	if inner == nil {
		return 0
	}
	if v, ok := inner.Get(readback).(*expvar.Int); ok {
		return v.Value()
	}
	return 0
}

// A gateway that starts with no cursor file on a cell that already
// exports counts it once and says so (#2652 review P3-4): a hold it had is
// gone with its cursor. The count says whether the export reads back,
// which SandboxdActionLogExportCursorLost selects on. On a cell that never
// exported, or with a cursor file, it is quiet. A pull that fails says
// nothing yet.
func TestExportCountsAMissingCursor(t *testing.T) {
	events := chain("", 1, "e1", "e2", "e3")
	exporting := func() *fakeCell { c := newFakeCell(events...); c.confirmed = 2; return c }
	missing := func(kind string) int64 { return missingCursors(kind, "yes") }
	for _, tc := range []struct {
		name     string
		cell     *fakeCell
		kind     string
		noRead   bool
		saved    *cursor
		readback string
		want     int64
	}{
		{"no cursor, the cell exports", exporting(), "", false, nil, "yes", 1},
		{"no cursor on a webhook export", exporting(), auditexport.BackendWebhook, true, nil, "no", 1},
		{"no cursor on an export that reads back", exporting(), auditexport.BackendS3, false, nil, "yes", 1},
		{"no cursor, a new cell", newFakeCell(events...), "", false, nil, "yes", 0},
		{"a cursor", exporting(), "", false, &cursor{Cell: "cell-a", Seq: 2, Hash: events[1].Hash}, "yes", 0},
	} {
		t.Run(tc.name, func(t *testing.T) {
			label := tc.kind
			if label == "" {
				label = "unknown"
			}
			other := map[string]string{"yes": "no", "no": "yes"}[tc.readback]
			before, beforeOther := missingCursors(label, tc.readback), missingCursors(label, other)
			tc.cell.pullErr = errors.New("link down")
			st := newFakeStream()
			st.noRead = tc.noRead
			h := newHarness(t, tc.cell, st, tc.saved)
			if tc.kind != "" {
				h.kind = tc.kind
				h.x = h.build(t)
			}
			if _, err := h.x.Pass(context.Background()); err == nil || missingCursors(label, tc.readback) != before {
				t.Fatalf("a failed pull = %v, counted %d", err, missingCursors(label, tc.readback)-before)
			}
			tc.cell.mu.Lock()
			tc.cell.pullErr = nil
			tc.cell.mu.Unlock()
			h.pass(t)
			h.pass(t)
			if got := missingCursors(label, tc.readback) - before; got != tc.want {
				t.Fatalf("counted %d under %q, %q, want %d", got, label, tc.readback, tc.want)
			}
			if got := missingCursors(label, other) - beforeOther; got != 0 {
				t.Fatalf("counted %d under %q, %q, want 0", got, label, other)
			}
			if said := strings.Contains(h.logs.String(), "starts with no cursor"); said != (tc.want == 1) {
				t.Fatalf("logged %v, logs:\n%s", said, h.logs.String())
			}
		})
	}

	// A restart after a failed first pull finds the cursor that pass
	// saved, which holds nothing from the cell: still no cursor.
	cell := exporting()
	cell.pullErr = errors.New("link down")
	h := newHarness(t, cell, newFakeStream(), nil)
	if _, err := h.x.Pass(context.Background()); err == nil {
		t.Fatal("a failed pull passed")
	}
	cell.mu.Lock()
	cell.pullErr = nil
	cell.mu.Unlock()
	before := missing("unknown")
	h.x = h.build(t)
	h.pass(t)
	if missing("unknown")-before != 1 {
		t.Fatalf("a restart after a failed first pull counted %d", missing("unknown")-before)
	}

	// A gateway that pulled before, while the cell had nothing to export,
	// keeps a cursor at 0. It is not missing when another gateway exports
	// by the time this one restarts (its pass may stop on the jump; the
	// count comes first).
	h = newHarness(t, exporting(), newFakeStream(), &cursor{Cell: "cell-a", Pulled: true})
	before = missing("unknown")
	_, _ = h.x.Pass(context.Background())
	if missing("unknown") != before || strings.Contains(h.logs.String(), "starts with no cursor") {
		t.Fatalf("a cursor at 0 after a pull counted %d, logs:\n%s", missing("unknown")-before, h.logs.String())
	}
}

// The cursor-missing counter's key is the backend's own name, which an
// operator reads to find the export (the alert selects on key2, the
// readback, in TestExportReadsBack).
func TestExportKindNamesTheBackend(t *testing.T) {
	webhook, err := auditexport.Open(auditexport.Config{Backend: auditexport.BackendWebhook,
		Webhook: auditexport.WebhookConfig{URL: "http://127.0.0.1:1/audit"}})
	if err != nil {
		t.Fatal(err)
	}
	file, err := auditexport.Open(auditexport.Config{Backend: auditexport.BackendFile,
		File: auditexport.FileConfig{Path: filepath.Join(t.TempDir(), "audit.jsonl")}})
	if err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		stream auditexport.ActionLogStream
		want   string
	}{
		{webhook.(auditexport.ActionLogStream), "webhook"},
		{file.(auditexport.ActionLogStream), "file"},
		{namedStream{newFakeStream(), auditexport.BackendBus}, "bus"},
		{namedStream{newFakeStream(), ""}, "unknown"},
		{newFakeStream(), "unknown"},
	} {
		if got := exportKind(tc.stream); got != tc.want {
			t.Errorf("exportKind(%T) = %q, want %q", tc.stream, got, tc.want)
		}
	}
}

// The cursor-missing counter's key2 says whether the export reads back,
// as the backend itself answers: SandboxdActionLogExportCursorLost warns
// on "no". stdout and a webhook cannot; a file on a disk can (a file on a
// lost disk has nothing to read, which the runbook says); a failed read
// is no "no".
func TestExportReadsBack(t *testing.T) {
	open := func(c auditexport.Config) auditexport.ActionLogStream {
		t.Helper()
		b, err := auditexport.Open(c)
		if err != nil {
			t.Fatal(err)
		}
		return b.(auditexport.ActionLogStream)
	}
	failing := newFakeStream()
	failing.readErr = errors.New("throttled")
	noRead := newFakeStream()
	noRead.noRead = true
	for _, tc := range []struct {
		name   string
		stream auditexport.ActionLogStream
		want   string
	}{
		{"webhook", open(auditexport.Config{Backend: auditexport.BackendWebhook,
			Webhook: auditexport.WebhookConfig{URL: "http://127.0.0.1:1/audit"}}), "no"},
		{"stdout", open(auditexport.Config{Backend: auditexport.BackendStdout}), "no"},
		{"file", open(auditexport.Config{Backend: auditexport.BackendFile,
			File: auditexport.FileConfig{Path: filepath.Join(t.TempDir(), "audit.jsonl")}}), "yes"},
		{"a backend with no read", noRead, "no"},
		{"a failed read", failing, "yes"},
		{"a miss", newFakeStream(), "yes"},
	} {
		if got := readsBack(context.Background(), tc.stream, "cell-a", 0); got != tc.want {
			t.Errorf("%s: readsBack = %q, want %q", tc.name, got, tc.want)
		}
	}
}

// namedStream is a stream with its backend's name, as the service's
// audit backends have.
type namedStream struct {
	*fakeStream
	name string
}

func (s namedStream) Name() string { return s.name }

// A hold lives in the cursor file, so a gateway that lost its state lost
// its hold. It finds the hold again by itself: the cell keeps every event
// after the last confirm, and a held gateway confirms nothing, so the new
// gateway pulls the same events and checks them the same way.
func TestExportHoldFormsAgainWithNoCursor(t *testing.T) {
	events := chain("", 1, "e1", "e2", "e3", "e4", "e5")
	events[3].Reason = "changed after it was hashed"
	cell := newFakeCell(events...)
	cell.confirmed = 2
	st := newFakeStream()
	first := newHarness(t, cell, st, nil)
	first.held(t)
	if got := first.saved(t); got.Held.Seq != 4 || len(cell.confirmCalls()) != 0 {
		t.Fatalf("the first gateway: cursor %+v, confirms %v", got, cell.confirmCalls())
	}
	// Its state is gone (a pod replaced on an emptyDir): a new gateway on
	// the same cell and the same export.
	again := newHarness(t, cell, st, nil)
	breaks := chainBreaksTotal.Value()
	again.held(t)
	if got := again.saved(t); got.Held.Seq != 4 || chainBreaksTotal.Value()-breaks != 1 || len(cell.confirmCalls()) != 0 {
		t.Fatalf("the new gateway: cursor %+v, %d breaks, confirms %v", got, chainBreaksTotal.Value()-breaks, cell.confirmCalls())
	}
}

// A gap marker that ends past the cell's last event is refused, and the
// gateway holds (#2652 review P3-2). A cell that says both, with a gap to
// the largest number, adds at most maxGapCount to the gap counter, never
// a wrap below 0.
func TestExportGapMarkerBounds(t *testing.T) {
	events := chain("", 1, "e1", "e2", "e3")
	gap := func(to uint64) cluster.ActionLogEvent {
		return cluster.ActionLogEvent{Seq: 4, GapTo: to, V: 1, At: t0, Phase: cluster.ActionLogPhaseGap,
			Action: "action_log.gap", Actor: "system", Hash: strings.Repeat("a", 64)}
	}
	cell := newFakeCell(append(append([]cluster.ActionLogEvent{}, events...), gap(9))...)
	cell.pageLast = 6
	h := newHarness(t, cell, newFakeStream(), nil)
	breaks := chainBreaksTotal.Value()
	h.held(t)
	if got := h.saved(t); got.Seq != 3 || got.Held.Seq != 4 || !strings.Contains(got.Held.Why, "past the cell's last event 6") ||
		chainBreaksTotal.Value()-breaks != 1 || len(h.st.written()) != 3 {
		t.Fatalf("a gap past the last event: cursor %+v, %d breaks, writes %v", got, chainBreaksTotal.Value()-breaks, h.st.written())
	}

	h = newHarness(t, newFakeCell(append(append([]cluster.ActionLogEvent{}, events...), gap(math.MaxUint64))...), newFakeStream(), nil)
	gaps := gapEventsTotal.Value()
	h.pass(t)
	if got := gapEventsTotal.Value() - gaps; got != maxGapCount {
		t.Fatalf("a gap to the largest number counted %d, want %d", got, int64(maxGapCount))
	}
	for _, tc := range []struct {
		n    uint64
		want int64
	}{{0, 0}, {4, 4}, {maxGapCount, maxGapCount}, {maxGapCount + 1, maxGapCount}, {math.MaxUint64, maxGapCount}} {
		if got := gapCount(tc.n); got != tc.want {
			t.Errorf("gapCount(%d) = %d, want %d", tc.n, got, tc.want)
		}
	}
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
	breaks, gaps := chainBreaksTotal.Value(), gapEventsTotal.Value()
	h.pass(t)
	obj := h.st.object(t, key(3))
	if obj.Seq != 3 || obj.Event.GapTo != 6 || obj.PrevHash != "" || h.st.hashAt(key(7)) != full[6].Hash {
		t.Fatalf("gap object %+v, writes %v", obj, h.st.written())
	}
	if gapEventsTotal.Value()-gaps != 4 || !strings.Contains(h.logs.String(), "a gap marker stands for them") {
		t.Fatalf("the gateway counted %d gap events, want 4", gapEventsTotal.Value()-gaps)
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
	if got := st.written(); len(got) != 2 || got[1] != key(7) || chainBreaksTotal.Value() != breaks || gapEventsTotal.Value()-gaps != 6 {
		t.Fatalf("writes %v, %d breaks, %d gap events", got, chainBreaksTotal.Value()-breaks, gapEventsTotal.Value()-gaps)
	}

	// A marker that starts past a hole nobody confirmed: the hole holds
	// the gateway; the marker covers only its own numbers.
	late := gap
	late.Seq = 4
	cell = newFakeCell(full[0], full[1], late, full[6])
	cell.confirmed = 1
	h = newHarness(t, cell, newFakeStream(), &cursor{Cell: "cell-a", Seq: 2, Hash: full[1].Hash})
	h.held(t)
	if got := h.saved(t); got.Held.Seq != 3 || !got.Held.Stop || len(h.st.written()) != 0 {
		t.Fatalf("a marker after a hole: cursor %+v, writes %v", got, h.st.written())
	}
}

// Events the cell's FSM never writes are refused: nothing from there on is
// written, the gateway counts a chain break and holds. A release takes the
// event once, as a stub with the cell's hash, so the event after it is
// still checked.
func TestExportRefusesAnEventTheCellNeverWrites(t *testing.T) {
	events := chain("", 1, "e1", "e2", "e3")
	odd := func(e cluster.ActionLogEvent) cluster.ActionLogEvent {
		e.Hash = cluster.ActionLogChainHash(events[2].Hash, e)
		return e
	}
	base := cluster.ActionLogEvent{Seq: 4, V: 1, At: t0, Phase: cluster.ActionLogPhaseOutcome, Action: "x", Actor: "fleet"}
	for _, tc := range []struct {
		name string
		e    cluster.ActionLogEvent
		why  string
	}{
		{"a normal event with a gap_to", odd(func() cluster.ActionLogEvent { e := base; e.GapTo = 9; return e }()), "names gap_to 9"},
		{"a gap marker that ends before it starts", func() cluster.ActionLogEvent {
			e := base
			e.Phase, e.GapTo, e.Hash = cluster.ActionLogPhaseGap, 3, events[2].Hash
			return e
		}(), "ends at 3"},
		{"a reason past the bounds", odd(func() cluster.ActionLogEvent { e := base; e.Reason = strings.Repeat("r", 1<<16); return e }()), "past the bounds"},
		{"a hash that is not hex", func() cluster.ActionLogEvent { e := base; e.Hash = strings.Repeat("Z", 64); return e }(), "not a SHA-256"},
		{"a hash of another length", func() cluster.ActionLogEvent { e := base; e.Hash = strings.Repeat("a", 1<<20); return e }(), "not a SHA-256"},
		{"an event numbered 0", func() cluster.ActionLogEvent { e := base; e.Seq, e.GapTo, e.Hash = 0, 4, events[2].Hash; return e }(), "numbered 0"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			cell := newFakeCell(append(append([]cluster.ActionLogEvent{}, events...), tc.e)...)
			h := newHarness(t, cell, newFakeStream(), nil)
			breaks := chainBreaksTotal.Value()
			h.held(t)
			got := h.saved(t)
			if chainBreaksTotal.Value()-breaks != 1 || got.Seq != 3 || got.Held.Seq != 4 || !got.Held.Stop ||
				!strings.Contains(got.Held.Why, tc.why) || len(h.st.written()) != 3 || cell.confirmed != 0 {
				t.Fatalf("%d breaks, cursor %+v, writes %v", chainBreaksTotal.Value()-breaks, got, h.st.written())
			}
		})
	}

	// The release: a stub at 4 with the cell's hash, then 5 is checked.
	e4 := odd(func() cluster.ActionLogEvent { e := base; e.GapTo = 9; return e }())
	cell := newFakeCell(append(append([]cluster.ActionLogEvent{}, events...), e4)...)
	cell.history = append(cell.history, chain(e4.Hash, 10, "e10")...)
	h := newHarness(t, cell, newFakeStream(), nil)
	h.held(t)
	h.release(t, "4")
	breaks := chainBreaksTotal.Value()
	h.held(t)
	stub := h.st.object(t, key(4))
	if stub.Event.Phase != "refused" || stub.Hash != e4.Hash || !strings.Contains(stub.Note, "names gap_to 9") {
		t.Fatalf("stub = %+v", stub)
	}
	// e4 claimed 4 to 9: the next event, 10, leaves 5-9 out, a hole.
	if got := h.saved(t); got.Seq != 4 || got.Held.Seq != 5 || chainBreaksTotal.Value()-breaks != 1 {
		t.Fatalf("after the stub: cursor %+v", got)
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
	if got := h.saved(t); got != (cursor{Cell: "cell-a", Pulled: true}) {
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

	// The fork key holds another object: only something other than this
	// stream's writes can, so the pass fails.
	st = newFakeStream()
	st.hold("cell-a", chain("x", 2, "other")...)
	st.objects[forkKey(2, events[1].Hash)] = auditexport.ActionLogObject{Cell: "cell-a", Seq: 2, Hash: "not-this"}
	h = newHarness(t, newFakeCell(events...), st, nil)
	if _, err := h.x.Pass(ctx); err == nil || !strings.Contains(err.Error(), "fork key of event 2 holds another object") {
		t.Fatalf("a fork key with another object = %v", err)
	}

	cell = newFakeCell(events...)
	cell.confirmErr = fmt.Errorf("%w: 3", cluster.ErrActionLogConfirm)
	h = newHarness(t, cell, newFakeStream(), nil)
	lastPassGauge.Set(0)
	h.pass(t)
	h.pass(t)
	if c := cell.confirmCalls(); len(c) != 1 {
		t.Fatalf("a 409 confirm was retried at once: %v", c)
	}
	// Until a pull explains the 409, no pass counts as done, so a cell
	// that refuses every confirm stalls the gateway between its confirms
	// too (#2652 review P3-1).
	if lastPassGauge.Value() != 0 {
		t.Fatalf("a pass after an unexplained 409 counted as done at %d", lastPassGauge.Value())
	}
	// A second 409, with no pull between that shows a confirm past the
	// first, fails the pass: a cell that refuses every confirm stalls.
	*h.clock = h.clock.Add(DefaultConfirmEvery)
	if _, err := h.x.Pass(ctx); err == nil || !strings.Contains(err.Error(), "refused a confirm again") {
		t.Fatalf("a second 409 = %v", err)
	}
	// Another gateway's confirm past it explains a 409: the next one is
	// the first again.
	cell.mu.Lock()
	cell.confirmed = 3
	cell.mu.Unlock()
	cell.add("e4")
	*h.clock = h.clock.Add(DefaultConfirmEvery)
	if _, err := h.x.Pass(ctx); err != nil {
		t.Fatalf("a 409 after another gateway's confirm = %v", err)
	}
	if lastPassGauge.Value() != 0 {
		t.Fatal("a pass whose own confirm the cell refused counted as done")
	}
	// A confirm the cell takes ends it: the pass counts as done.
	cell.mu.Lock()
	cell.confirmErr = nil
	cell.mu.Unlock()
	cell.add("e5")
	*h.clock = h.clock.Add(DefaultConfirmEvery)
	h.pass(t)
	if h.x.conflict != 0 || lastPassGauge.Value() != h.clock.Unix() {
		t.Fatalf("after a confirm the cell took: conflict %d, last pass %d", h.x.conflict, lastPassGauge.Value())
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

// A 404 from every server counts as a finished pass only before the
// gateway's first page from the cell, and for offGrace at most, counted
// from the first 404 across restarts. After either, it is a stall.
func TestExportOffGrace(t *testing.T) {
	ctx := context.Background()
	cell := newFakeCell(chain("", 1, "e1")...)
	cell.pullErr = cluster.ErrActionLogOff
	h := newHarness(t, cell, newFakeStream(), nil)
	if _, err := h.x.Pass(ctx); !errors.Is(err, cluster.ErrActionLogOff) || lastPassGauge.Value() != t0.Unix() || h.saved(t).OffSince != t0.Unix() {
		t.Fatalf("the first 404 = %v, last pass %d, cursor %+v", err, lastPassGauge.Value(), h.saved(t))
	}
	h.x = h.build(t)
	*h.clock = t0.Add(offGrace - time.Minute)
	if _, err := h.x.Pass(ctx); err == nil || lastPassGauge.Value() != h.clock.Unix() {
		t.Fatalf("a 404 within the grace, after a restart: last pass %d", lastPassGauge.Value())
	}
	*h.clock = t0.Add(offGrace)
	if _, err := h.x.Pass(ctx); err == nil || lastPassGauge.Value() == h.clock.Unix() {
		t.Fatal("a 404 past the grace counted as a finished pass")
	}

	// A page clears the grace; a 404 after it is a stall at once, and is
	// logged as a failure, not as a cell with no log yet.
	cell.pullErr = nil
	h.pass(t)
	if got := h.saved(t); !got.Pulled || got.OffSince != 0 {
		t.Fatalf("cursor after a page = %+v", got)
	}
	cell.pullErr = cluster.ErrActionLogOff
	*h.clock = h.clock.Add(time.Minute)
	_, err := h.x.Pass(ctx)
	if err == nil || lastPassGauge.Value() == h.clock.Unix() {
		t.Fatal("a 404 after a page counted as a finished pass")
	}
	h.x.noteErr(err)
	if !strings.Contains(h.logs.String(), "level=WARN msg=\"action-log export: pass failed") {
		t.Fatalf("a 404 after a page was not logged as a failure:\n%s", h.logs.String())
	}
}

// The cursor is on disk before the confirm goes: a crash between the two
// never leaves the cell trimmed past what the gateway can account for.
func TestExportSavesTheCursorBeforeTheConfirm(t *testing.T) {
	events := chain("", 1, "e1", "e2", "e3")
	cell := newFakeCell(events...)
	h := newHarness(t, cell, newFakeStream(), nil)
	var onDisk cursor
	cell.onConfirm = func(uint64) {
		raw, err := os.ReadFile(h.path)
		if err == nil {
			_ = json.Unmarshal(raw, &onDisk)
		}
	}
	h.pass(t)
	if onDisk.Seq != 3 || onDisk.Hash != events[2].Hash {
		t.Fatalf("the cursor on disk at the confirm = %+v, want 3", onDisk)
	}
}

// A page with more events than the pull asked for: the gateway takes a
// page's worth and pulls again for the rest.
func TestExportTakesAtMostAPage(t *testing.T) {
	cell := newFakeCell(chain("", 1, names("e", cluster.ActionLogPageMax+7)...)...)
	cell.overfill = true
	h := newHarness(t, cell, newFakeStream(), nil)
	if more := h.pass(t); !more || len(h.st.written()) != cluster.ActionLogPageMax {
		t.Fatalf("an overfull page: more %v, %d writes", more, len(h.st.written()))
	}
	h.pass(t)
	if len(h.st.written()) != cluster.ActionLogPageMax+7 {
		t.Fatalf("the next pull wrote %d in all", len(h.st.written()))
	}
}

// An object over the export's bound is never written.
func TestExportWritesNoObjectOverTheBound(t *testing.T) {
	h := newHarness(t, newFakeCell(chain("", 1, "e1")...), newFakeStream(), nil)
	h.x.cur.Cell = "cell-a"
	e := chain("", 1, "e1")[0]
	if err := h.x.write(context.Background(), 1, "", e, strings.Repeat("n", auditexport.ActionLogObjectMax)); !errors.Is(err, errTooBig) {
		t.Fatalf("a write over 1 MiB = %v", err)
	}
	if len(h.st.written()) != 0 {
		t.Fatal("an object over the bound was written")
	}
}

// A CA rotation pins the cell's old id and its new one. The stream stays
// under the old id while the pin holds it, and when the old id leaves the
// pin, goes on under the new one from the same place, with the same hash,
// so the next event is checked across the new cell= folder.
func TestExportCarriesTheCursorAcrossACARotation(t *testing.T) {
	events := chain("", 1, "e1", "e2", "e3")
	cell := newFakeCell(events[:2]...)
	cell.ids = []string{"cell-a", "cell-b"}
	h := newHarness(t, cell, newFakeStream(), nil)
	h.pass(t)
	if got := h.saved(t); got.Cell != "cell-a" || got.Next != "cell-b" {
		t.Fatalf("during the rotation: cursor %+v", got)
	}
	cell.ids = []string{"cell-b"}
	cell.history = append(cell.history, events[2])
	breaks := chainBreaksTotal.Value()
	*h.clock = h.clock.Add(DefaultConfirmEvery)
	h.pass(t)
	got := h.saved(t)
	if got.Cell != "cell-b" || got.Next != "" || got.Seq != 3 || chainBreaksTotal.Value() != breaks {
		t.Fatalf("after the rotation: cursor %+v, %d breaks", got, chainBreaksTotal.Value()-breaks)
	}
	obj := h.st.object(t, auditexport.ActionLogKey("", "cell-b", 3))
	if obj.PrevHash != events[1].Hash || !strings.Contains(h.logs.String(), "CA rotation ended") {
		t.Fatalf("event 3 under the new id: %+v", obj)
	}

	// A forged event after the rotation is still a chain break.
	cell.history = append(cell.history, chain("forged", 4, "e4")...)
	h.held(t)
	if chainBreaksTotal.Value()-breaks != 1 {
		t.Fatal("a forged event after a rotation was not a chain break")
	}
}

// dedupReceiver is a webhook receiver that honors Idempotency-Key the
// usual way: the first body under a key stays, a later one gets a 2xx and
// is dropped. It cannot be read back. It keys by the key the webhook
// backend sends: the number and the hash.
type dedupReceiver struct {
	mu      sync.Mutex
	objects map[string]auditexport.ActionLogObject
}

func (s *dedupReceiver) PutActionLog(_ context.Context, o auditexport.ActionLogObject) (auditexport.ActionLogPut, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	k := auditexport.ActionLogEventKey("", o.Cell, o.Seq, o.Hash)
	if o.Fork != "" {
		k = auditexport.ActionLogForkKey("", o.Cell, o.Fork, o.Seq, o.Hash)
	}
	if _, ok := s.objects[k]; !ok {
		s.objects[k] = o
	}
	return auditexport.ActionLogPutWritten, nil
}

func (s *dedupReceiver) ActionLogHash(context.Context, string, uint64) (string, bool, error) {
	return "", false, auditexport.ErrNotImplemented
}

// A cell restored to 3 writes b4-b7 over a4-a5 that a webhook export
// holds (the review of #2652). No restored event is deduped away: each
// goes under its number and its hash. The gateway rewinds and counts it.
// When its own last confirm is the cell's, it checks b4 against that hash
// and goes on. When it is not (another gateway confirmed 3), it cannot
// learn the hash at 3: it still writes the events, but holds its confirm
// and counts a chain break; and an event there that the cell's FSM never
// writes upgrades the hold to a stop.
func TestExportRestoreOnADedupWebhook(t *testing.T) {
	old := chain("", 1, "a1", "a2", "a3", "a4", "a5")
	restored := append(append([]cluster.ActionLogEvent{}, old[:3]...), chain(old[2].Hash, 4, "b4", "b5", "b6", "b7")...)
	for _, tc := range []struct {
		name      string
		confirmed mark
		held      bool
	}{
		{"its own confirm is the cell's", mark{Seq: 3, Hash: old[2].Hash}, false},
		{"another gateway confirmed it", mark{}, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			cell := newFakeCell(restored...)
			cell.confirmed = 3
			st := &dedupReceiver{objects: map[string]auditexport.ActionLogObject{}}
			for _, e := range old {
				st.objects[auditexport.ActionLogEventKey("", "cell-a", e.Seq, e.Hash)] = auditexport.ActionLogObject{Cell: "cell-a", Seq: e.Seq, Hash: e.Hash}
			}
			path := filepath.Join(t.TempDir(), "cursor.json")
			raw, _ := json.Marshal(cursor{Cell: "cell-a", Seq: 5, Hash: old[4].Hash, Confirmed: tc.confirmed})
			if err := os.WriteFile(path, raw, 0o600); err != nil {
				t.Fatal(err)
			}
			x, err := New(Config{Source: cell, Stream: st, CursorPath: path})
			if err != nil {
				t.Fatal(err)
			}
			rewinds, breaks := rewindsTotal.Value(), chainBreaksTotal.Value()
			for range 3 {
				if _, err := x.Pass(context.Background()); err != nil && !(tc.held && errors.Is(err, errHeld)) {
					t.Fatal(err)
				}
			}
			for _, e := range restored[3:] {
				if _, ok := st.objects[auditexport.ActionLogEventKey("", "cell-a", e.Seq, e.Hash)]; !ok {
					t.Errorf("restored event %s never reached the export", e.Action)
				}
			}
			if rewindsTotal.Value()-rewinds != 1 {
				t.Fatalf("%d rewinds, want 1", rewindsTotal.Value()-rewinds)
			}
			if tc.held {
				if chainBreaksTotal.Value()-breaks != 1 || cell.confirmed != 3 || x.cur.Held.Seq != 4 {
					t.Fatalf("%d breaks, confirmed %d, hold %+v", chainBreaksTotal.Value()-breaks, cell.confirmed, x.cur.Held)
				}
				return
			}
			if chainBreaksTotal.Value() != breaks || cell.confirmed != 7 {
				t.Fatalf("%d breaks, confirmed %d", chainBreaksTotal.Value()-breaks, cell.confirmed)
			}
		})
	}

	// After a rewind it cannot check, an event at that number the cell's
	// FSM never writes turns the hold into a stop.
	bad := chain(old[2].Hash, 4, "b4")[0]
	bad.GapTo = 6
	bad.Hash = cluster.ActionLogChainHash(old[2].Hash, bad)
	cell := newFakeCell(append(append([]cluster.ActionLogEvent{}, old[:3]...), bad)...)
	cell.confirmed = 3
	cell.history = append(cell.history, chain(bad.Hash, 7, "b7")...)
	st := &dedupReceiver{objects: map[string]auditexport.ActionLogObject{}}
	h := newHarness(t, cell, newFakeStream(), &cursor{Cell: "cell-a", Seq: 8, Hash: "ffff"})
	h.x.stream = st
	h.pass(t) // below the cursor once: wait
	h.held(t) // the rewind to 3, with no hash there
	h.held(t) // the refusal at 4
	if got := h.saved(t); got.Held.Seq != 4 || !got.Held.Stop || !strings.Contains(got.Held.Why, "names gap_to 6") {
		t.Fatalf("hold = %+v", got.Held)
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
	h.x.noteErr(fmt.Errorf("%w from 3", errHeld))
	logs := h.logs.String()
	if strings.Count(logs, "level=WARN") != 2 || strings.Count(logs, "level=DEBUG") != 1 ||
		!strings.Contains(logs, "level=ERROR msg=\"action-log export: holding the confirm") {
		t.Fatalf("logs:\n%s", logs)
	}
}

// Each step that can fail on the paths of a hold, a release or a rewind
// fails the pass, and moves nothing: a read of the export, the gateway's
// own gap marker or stub, the release file it cannot remove, and the
// cursor it cannot save at the end of a pass with no confirm due.
func TestExportHoldPathFailures(t *testing.T) {
	ctx := context.Background()
	events := chain("", 1, "e1", "e2", "e3", "e4", "e5", "e6")

	// A rewind whose read of the export fails: on two pulls below the
	// cursor, and on a first event that does not chain.
	for _, below := range []bool{true, false} {
		history := events[:3]
		if !below {
			history = append(append([]cluster.ActionLogEvent{}, events[:3]...), chain("other", 4, "b4", "b5", "b6", "b7")...)
		}
		cell := newFakeCell(history...)
		cell.confirmed = 2
		st := newFakeStream()
		st.readErr = errors.New("throttled")
		h := newHarness(t, cell, st, &cursor{Cell: "cell-a", Seq: 5, Hash: events[4].Hash})
		if below {
			h.pass(t)
		}
		if _, err := h.x.Pass(ctx); err == nil || !strings.Contains(err.Error(), "read event 2 back") || h.saved(t).Seq != 5 {
			t.Fatalf("a rewind with a failed read (below %v) = %v, cursor %+v", below, err, h.saved(t))
		}
	}

	// A rewind to 0: the hash before the first event is "", known.
	cell := newFakeCell(chain("", 1, "r1", "r2")...)
	h := newHarness(t, cell, newFakeStream(), &cursor{Cell: "cell-a", Seq: 5, Hash: events[4].Hash})
	h.pass(t)
	h.pass(t)
	h.pass(t)
	if got := h.saved(t); got.Seq != 2 || got.Held != (hold{}) || cell.confirmed != 2 {
		t.Fatalf("after a rewind to 0: cursor %+v, confirmed %d", got, cell.confirmed)
	}

	// The gateway's own gap marker, and its stub, fail to write.
	cell = newFakeCell(append(append([]cluster.ActionLogEvent{}, events[:2]...), events[4])...)
	st := newFakeStream()
	h = newHarness(t, cell, st, &cursor{Cell: "cell-a", Seq: 2, Hash: events[1].Hash})
	h.held(t)
	h.release(t, "3")
	st.putErr = errors.New("down")
	if _, err := h.x.Pass(ctx); err == nil || !strings.Contains(err.Error(), "write event 3") {
		t.Fatalf("a released hole whose marker fails = %v", err)
	}
	refused := odd4(events[2].Hash)
	cell = newFakeCell(append(append([]cluster.ActionLogEvent{}, events[:3]...), refused)...)
	st = newFakeStream()
	h = newHarness(t, cell, st, nil)
	h.held(t)
	h.release(t, "4")
	st.putErr = errors.New("down")
	if _, err := h.x.Pass(ctx); err == nil || !strings.Contains(err.Error(), "write event 4") {
		t.Fatalf("a released refusal whose stub fails = %v", err)
	}

	// A release file the gateway cannot remove: it keeps holding.
	if os.Geteuid() != 0 {
		cell = newFakeCell(append(append([]cluster.ActionLogEvent{}, events[:3]...), refused)...)
		h = newHarness(t, cell, newFakeStream(), nil)
		h.held(t)
		h.release(t, "4")
		dir := filepath.Dir(h.path)
		if err := os.Chmod(dir, 0o500); err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = os.Chmod(dir, 0o700) })
		h.x.checkRelease()
		if h.x.cur.Held.Seq != 4 || !strings.Contains(h.logs.String(), "could not remove the release file") {
			t.Fatalf("a release file that stays: hold %+v", h.x.cur.Held)
		}
		_ = os.Chmod(dir, 0o700)
	}

	// The cursor cannot be saved at the end of a pass that owes no
	// confirm.
	cell = newFakeCell(events[:2]...)
	h = newHarness(t, cell, newFakeStream(), nil)
	h.pass(t)
	cell.add("e3")
	h.x.path = filepath.Join(h.path, "under-a-file")
	if _, err := h.x.Pass(ctx); err == nil || !strings.Contains(err.Error(), "save the cursor") {
		t.Fatalf("a cursor that cannot be saved after a pass with no confirm = %v", err)
	}
}

// odd4 is event 4 with a gap_to, as the cell's FSM never writes one,
// hashed after prev.
func odd4(prev string) cluster.ActionLogEvent {
	e := cluster.ActionLogEvent{Seq: 4, GapTo: 9, V: 1, At: t0, Phase: cluster.ActionLogPhaseOutcome, Action: "x", Actor: "fleet"}
	e.Hash = cluster.ActionLogChainHash(prev, e)
	return e
}

// An event whose object would be over the export's bound is refused like
// any event the cell's FSM never writes, and its stub (small) is written
// once a person releases it.
func TestExportRefusesAnObjectOverTheBound(t *testing.T) {
	old := objectMax
	t.Cleanup(func() { objectMax = old })
	events := chain("", 1, "e1", "e2")
	big := chain(events[1].Hash, 3, "e3")[0]
	big.Reason = strings.Repeat("r", 500)
	big.Hash = cluster.ActionLogChainHash(events[1].Hash, big)
	// Small events and the stub are about 450-560 bytes; big is over 900.
	objectMax = 800
	cell := newFakeCell(append(append([]cluster.ActionLogEvent{}, events...), big)...)
	h := newHarness(t, cell, newFakeStream(), nil)
	h.held(t)
	if got := h.saved(t); got.Held.Seq != 3 || !got.Held.Stop || !strings.Contains(got.Held.Why, "1 MiB") || len(h.st.written()) != 2 {
		t.Fatalf("an object over the bound: cursor %+v, writes %v", got, h.st.written())
	}
	h.release(t, "3")
	h.pass(t)
	if stub := h.st.object(t, key(3)); stub.Event.Phase != "refused" || stub.Hash != big.Hash {
		t.Fatalf("stub = %+v", stub)
	}
}
