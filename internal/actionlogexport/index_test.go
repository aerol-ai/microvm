package actionlogexport

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"log/slog"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/aerol-ai/microvm/internal/cluster"
	"github.com/aerol-ai/microvm/internal/store"
	"github.com/aerol-ai/microvm/pkg/auditexport"
)

// evacuateRoute is the route of the calls in these tests' events.
const evacuateRoute = "POST /v1/cluster/nodes/{id}/evacuate"

// callChain is chain with a call id on each event ("" for a system
// change), on evacuateRoute.
func callChain(prev string, from uint64, calls ...string) []cluster.ActionLogEvent {
	out := make([]cluster.ActionLogEvent, 0, len(calls))
	for i, c := range calls {
		e := cluster.ActionLogEvent{Seq: from + uint64(i), V: 1, At: t0.Add(time.Duration(i) * time.Second),
			Phase: cluster.ActionLogPhaseIntent, Action: "node.evacuate", Actor: "fleet", ActorKind: "fleet_ticket", CallID: c}
		if c != "" {
			e.Route = evacuateRoute
		}
		e.Hash = cluster.ActionLogChainHash(prev, e)
		prev = e.Hash
		out = append(out, e)
	}
	return out
}

func (c *fakeCell) addCalls(calls ...string) {
	c.mu.Lock()
	defer c.mu.Unlock()
	last := c.history[len(c.history)-1]
	c.history = append(c.history, callChain(last.Hash, last.End()+1, calls...)...)
}

// fakeIndex is the gateway's index as the exporter writes it.
type fakeIndex struct {
	passes   []store.ActionLogIndexPass
	err      error
	prunes   []time.Time
	pruneErr error
}

func (f *fakeIndex) IndexActionLogCalls(_ context.Context, p store.ActionLogIndexPass) error {
	if f.err != nil {
		return f.err
	}
	f.passes = append(f.passes, p)
	return nil
}

func (f *fakeIndex) PruneActionLogCallIndex(_ context.Context, cutoff time.Time) (int64, error) {
	f.prunes = append(f.prunes, cutoff)
	return 0, f.pruneErr
}

func (f *fakeIndex) last(t *testing.T) store.ActionLogIndexPass {
	t.Helper()
	if len(f.passes) == 0 {
		t.Fatal("the index took no pass")
	}
	return f.passes[len(f.passes)-1]
}

// readBackStream is an export that reads an event's call back, as the S3
// and file backends do.
type readBackStream struct{ *fakeStream }

func (s readBackStream) ActionLogCall(_ context.Context, cell string, seq uint64) (auditexport.ActionLogEventCall, bool, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.readErr != nil {
		return auditexport.ActionLogEventCall{}, false, s.readErr
	}
	o, ok := s.objects[auditexport.ActionLogKey("", cell, seq)]
	if !ok {
		return auditexport.ActionLogEventCall{}, false, nil
	}
	var obj Object
	if err := json.Unmarshal(o.Body, &obj); err != nil {
		return auditexport.ActionLogEventCall{}, false, err
	}
	return auditexport.ActionLogEventCall{ID: obj.Event.CallID, Route: obj.Event.Route}, obj.Event.Phase != cluster.ActionLogPhaseGap, nil
}

// failingReader is an export whose read back fails.
type failingReader struct{ *fakeStream }

func (failingReader) ActionLogCall(context.Context, string, uint64) (auditexport.ActionLogEventCall, bool, error) {
	return auditexport.ActionLogEventCall{}, false, errors.New("throttled")
}

// countingReader reads back a call for every number, and counts the reads.
type countingReader struct {
	*fakeStream
	n int
}

func (s *countingReader) ActionLogCall(_ context.Context, _ string, seq uint64) (auditexport.ActionLogEventCall, bool, error) {
	s.n++
	return auditexport.ActionLogEventCall{ID: "call-" + strconv.FormatUint(seq, 10), Route: evacuateRoute}, true, nil
}

// indexed is an exporter over cell and st that indexes into idx (none
// when nil), with its cursor at path ("" for a fresh one).
func indexed(t *testing.T, cell *fakeCell, st auditexport.ActionLogStream, idx *fakeIndex, clock *time.Time, path ...string) *Exporter {
	t.Helper()
	cfg := Config{Source: cell, Stream: st, CursorPath: filepath.Join(t.TempDir(), actionLogCursorName),
		Logger: slog.New(slog.DiscardHandler), Now: func() time.Time { return *clock }}
	if len(path) > 0 {
		cfg.CursorPath = path[0]
	}
	if idx != nil {
		cfg.Index = idx
	}
	x, err := New(cfg)
	if err != nil {
		t.Fatal(err)
	}
	return x
}

func passOK(t *testing.T, x *Exporter) {
	t.Helper()
	if _, err := x.Pass(context.Background()); err != nil {
		t.Fatalf("pass: %v", err)
	}
}

// entries is the index entries for (call id, number) pairs, on
// evacuateRoute.
func entries(pairs ...any) []store.ActionLogCallIndexEntry {
	var out []store.ActionLogCallIndexEntry
	for i := 0; i < len(pairs); i += 2 {
		out = append(out, store.ActionLogCallIndexEntry{CallID: pairs[i].(string), Route: evacuateRoute, Seq: uint64(pairs[i+1].(int))})
	}
	return out
}

// A pass keeps the call and route of each event it exports. A fresh
// cursor starts the coverage; a quiet gateway writes that it read the cell
// to its end once a minute, not every pass; the index is pruned once an
// hour.
func TestIndexKeepsTheCallsItExports(t *testing.T) {
	clock := t0
	cell := newFakeCell(callChain("", 1, "call-1", "", "call-3")...)
	idx := &fakeIndex{}
	x := indexed(t, cell, newFakeStream(), idx, &clock)
	passOK(t, x)
	p := idx.last(t)
	if !slices.Equal(p.Entries, entries("call-1", 1, "call-3", 3)) || p.Cell != "cell-a" || !p.Started.Equal(t0) || !p.CaughtUp || !p.Restart {
		t.Fatalf("first pass = %+v", p)
	}
	if len(idx.prunes) != 1 || !idx.prunes[0].Equal(t0.Add(-indexKeep)) {
		t.Fatalf("prunes = %v", idx.prunes)
	}

	clock = t0.Add(30 * time.Second)
	passOK(t, x)
	if len(idx.passes) != 1 {
		t.Fatalf("a quiet pass inside the minute wrote %+v", idx.last(t))
	}
	clock = t0.Add(61 * time.Second)
	passOK(t, x)
	if p := idx.last(t); len(idx.passes) != 2 || len(p.Entries) != 0 || !p.CaughtUp || p.Restart || !p.Started.Equal(clock) {
		t.Fatalf("a quiet pass after the minute = %+v (%d passes)", p, len(idx.passes))
	}

	cell.addCalls("call-4")
	clock = clock.Add(time.Second)
	passOK(t, x)
	if p := idx.last(t); !slices.Equal(p.Entries, entries("call-4", 4)) || p.Restart || !p.CaughtUp {
		t.Fatalf("a new call = %+v", p)
	}
	if len(idx.prunes) != 1 {
		t.Fatalf("pruned again inside the hour: %v", idx.prunes)
	}

	// A prune that fails is tried on the next write.
	idx.pruneErr = errors.New("disk full")
	cell.addCalls("call-5")
	clock = clock.Add(time.Hour)
	passOK(t, x)
	idx.pruneErr = nil
	cell.addCalls("call-6")
	clock = clock.Add(time.Second)
	passOK(t, x)
	if len(idx.prunes) != 3 || !idx.prunes[2].Equal(clock.Add(-indexKeep)) {
		t.Fatalf("prunes after a failed one = %v", idx.prunes)
	}
}

// A fresh cursor starts the coverage once, not on every pass while the
// cell's log is empty. A pass with nothing to write keeps its restart in
// the cursor for the next write, so no write claims the time it lost.
func TestIndexRestartWaitsForTheNextWrite(t *testing.T) {
	ctx := context.Background()
	clock := t0
	cell := newFakeCell()
	cell.pullErr = errors.New("no server")
	idx := &fakeIndex{}
	x := indexed(t, cell, newFakeStream(), idx, &clock)
	if _, err := x.Pass(ctx); err == nil {
		t.Fatal("a failed pull passed")
	}
	if len(idx.passes) != 0 || !x.cur.IndexRestart {
		t.Fatalf("a failed pull wrote %+v; restart kept %v", idx.passes, x.cur.IndexRestart)
	}
	cell.pullErr = nil
	clock = clock.Add(time.Second)
	passOK(t, x)
	if p := idx.last(t); len(idx.passes) != 1 || !p.Restart || !p.CaughtUp || x.cur.IndexRestart {
		t.Fatalf("the first read = %+v, restart kept %v", idx.passes, x.cur.IndexRestart)
	}
	clock = clock.Add(30 * time.Second)
	passOK(t, x)
	if len(idx.passes) != 1 {
		t.Fatalf("an empty log wrote again inside the minute: %+v", idx.last(t))
	}
	clock = clock.Add(31 * time.Second)
	passOK(t, x)
	if p := idx.last(t); len(idx.passes) != 2 || p.Restart || !p.CaughtUp {
		t.Fatalf("an empty log after the minute = %+v", idx.passes)
	}
}

// A pass that reads a full page has not read the cell to its end: an
// event past the page may hold a command's call, so the index must not
// say it read that far, or a node's check could call the command
// unlogged. The next pass, which reads the rest, says it.
func TestIndexFullPageIsNotTheEnd(t *testing.T) {
	clock := t0
	calls := make([]string, cluster.ActionLogPageMax+3)
	for i := range calls {
		calls[i] = "call-" + strconv.Itoa(i+1)
	}
	cell := newFakeCell(callChain("", 1, calls...)...)
	idx := &fakeIndex{}
	x := indexed(t, cell, newFakeStream(), idx, &clock)
	more, err := x.Pass(context.Background())
	if err != nil || !more {
		t.Fatalf("first pass = %v, %v", more, err)
	}
	if p := idx.last(t); p.CaughtUp || len(p.Entries) != cluster.ActionLogPageMax {
		t.Fatalf("a full page = caught up %v, %d entries", p.CaughtUp, len(p.Entries))
	}
	clock = clock.Add(time.Second)
	passOK(t, x)
	if p := idx.last(t); !p.CaughtUp || !slices.Equal(p.Entries[len(p.Entries)-1:], entries(calls[len(calls)-1], len(calls))) {
		t.Fatalf("the rest = %+v", p)
	}
}

// Two gateways export one cell. When the other one confirms first, the
// cell drops events this one never pulled: it reads their calls back
// from the export, so its index has no hole. When it cannot, it starts
// the coverage again instead.
func TestIndexFillsAJumpFromTheExport(t *testing.T) {
	for _, tc := range []struct {
		name     string
		readBack bool
		drop     bool
		want     []store.ActionLogCallIndexEntry
		restart  bool
	}{
		{"read back", true, false, entries("call-4", 4, "call-5", 5, "call-6", 6), false},
		{"an export that cannot read back", false, false, entries("call-6", 6), true},
		{"an event the export lost", true, true, entries("call-6", 6), true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			clock := t0
			cell := newFakeCell(callChain("", 1, "call-1", "call-2", "call-3")...)
			fs := newFakeStream()
			var st auditexport.ActionLogStream = fs
			if tc.readBack {
				st = readBackStream{fs}
			}
			idx := &fakeIndex{}
			b := indexed(t, cell, st, idx, &clock)
			a := indexed(t, cell, st, nil, &clock)
			passOK(t, b)
			cell.addCalls("call-4", "call-5")
			passOK(t, a)
			if cell.confirmed != 5 {
				t.Fatalf("the other gateway confirmed %d", cell.confirmed)
			}
			// With nothing after the other gateway's confirm, this one's
			// cursor stays below the cell's last event: it has not read
			// the cell to its end, though its page is empty.
			clock = clock.Add(2 * time.Minute)
			n := len(idx.passes)
			passOK(t, b)
			if len(idx.passes) != n {
				t.Fatalf("a pass below the other gateway's confirm told the index %+v", idx.last(t))
			}
			if tc.drop {
				fs.mu.Lock()
				delete(fs.objects, key(4))
				fs.mu.Unlock()
			}
			cell.addCalls("call-6")
			restarts := indexJumpRestartsTotal.Value()
			passOK(t, b)
			if p := idx.last(t); !slices.Equal(p.Entries, tc.want) || p.Restart != tc.restart || !p.CaughtUp {
				t.Fatalf("after the jump = %+v", p)
			}
			// A restart on a jump is counted (it logged at Debug only
			// before #2671's review).
			if got, want := indexJumpRestartsTotal.Value()-restarts, map[bool]int64{true: 1}[tc.restart]; got != want {
				t.Fatalf("%d jump restarts counted, want %d", got, want)
			}
		})
	}

	// A jump of indexFillMax events is read back; one more starts the
	// coverage again with no read; and a pass that starts again reads
	// nothing back.
	clock := t0
	reads := &countingReader{fakeStream: newFakeStream()}
	x := indexed(t, newFakeCell(callChain("", 1, "call-1")...), reads, &fakeIndex{}, &clock)
	p := &indexPass{x: x}
	p.jump(context.Background(), 2, indexFillMax+1)
	if p.restart || reads.n != indexFillMax || len(p.entries) != indexFillMax {
		t.Fatalf("a jump at the bound: restart %v, %d reads, %d entries", p.restart, reads.n, len(p.entries))
	}
	reads.n, p = 0, &indexPass{x: x}
	restarts := indexJumpRestartsTotal.Value()
	p.jump(context.Background(), 2, indexFillMax+2)
	if !p.restart || reads.n != 0 || indexJumpRestartsTotal.Value()-restarts != 1 {
		t.Fatalf("a jump over the bound: restart %v, %d reads, %d counted", p.restart, reads.n, indexJumpRestartsTotal.Value()-restarts)
	}
	p.jump(context.Background(), 2, 3)
	if len(p.entries) != 0 || reads.n != 0 || indexJumpRestartsTotal.Value()-restarts != 1 {
		t.Fatalf("a pass that starts again read back %v, or counted again", p.entries)
	}
	// A read that fails starts the coverage again, counted, and says why.
	var logs bytes.Buffer
	x.logger = slog.New(slog.NewTextHandler(&logs, nil))
	x.stream = failingReader{newFakeStream()}
	p = &indexPass{x: x}
	p.jump(context.Background(), 2, 3)
	if !p.restart || indexJumpRestartsTotal.Value()-restarts != 2 || !strings.Contains(logs.String(), "reading a passed event's call back failed") {
		t.Fatalf("a failed read: restart %v, %d counted, logs %q", p.restart, indexJumpRestartsTotal.Value()-restarts, logs.String())
	}
	var none *indexPass
	none.saw(cluster.ActionLogEvent{CallID: "c"})
	none.lost()
	none.jump(context.Background(), 1, 2)
}

// A gap marker stands for events nobody holds: the coverage starts again.
func TestIndexStartsAgainAfterAGap(t *testing.T) {
	clock := t0
	full := callChain("", 1, "call-1", "call-2", "call-3", "call-4", "call-5", "call-6")
	cell := newFakeCell(full[:2]...)
	idx := &fakeIndex{}
	x := indexed(t, cell, newFakeStream(), idx, &clock)
	passOK(t, x)
	gap := cluster.ActionLogEvent{Seq: 3, GapTo: 5, V: 1, At: full[2].At, Phase: cluster.ActionLogPhaseGap,
		Action: "action_log.gap", Actor: "system", Hash: full[4].Hash, CallID: "call-gap"}
	cell.mu.Lock()
	cell.history = []cluster.ActionLogEvent{full[0], full[1], gap, full[5]}
	cell.mu.Unlock()
	clock = clock.Add(time.Second)
	passOK(t, x)
	if p := idx.last(t); !slices.Equal(p.Entries, entries("call-6", 6)) || !p.Restart {
		t.Fatalf("after a gap = %+v", p)
	}
}

// The gateway's own gap marker and its stub for a refused event, both
// written once a person releases a hold, start the coverage again: the
// calls they stand for are not known.
func TestIndexStartsAgainAfterARelease(t *testing.T) {
	ctx := context.Background()
	full := callChain("", 1, "call-1", "call-2", "call-3", "call-4", "call-5")
	for _, tc := range []struct {
		name    string
		history []cluster.ActionLogEvent
		release string
		want    []store.ActionLogCallIndexEntry
	}{
		// 3 and 4 are left out with no gap marker: a hole.
		{"a hole", []cluster.ActionLogEvent{full[0], full[1], full[4]}, "3", entries("call-5", 5)},
		// 3's reason is past the bound the cell's FSM keeps: refused.
		{"a refused event", func() []cluster.ActionLogEvent {
			odd := full[2]
			odd.Reason = strings.Repeat("r", 600)
			odd.Hash = cluster.ActionLogChainHash(full[1].Hash, odd)
			return []cluster.ActionLogEvent{full[0], full[1], odd}
		}(), "3", nil},
	} {
		t.Run(tc.name, func(t *testing.T) {
			clock := t0
			cell := newFakeCell(tc.history...)
			idx := &fakeIndex{}
			x := indexed(t, cell, newFakeStream(), idx, &clock)
			if _, err := x.Pass(ctx); !errors.Is(err, errHeld) {
				t.Fatalf("the pass did not hold: %v", err)
			}
			if p := idx.last(t); !slices.Equal(p.Entries, entries("call-1", 1, "call-2", 2)) || p.CaughtUp {
				t.Fatalf("the held pass = %+v", p)
			}
			if err := os.WriteFile(x.path+ReleaseSuffix, []byte(tc.release), 0o600); err != nil {
				t.Fatal(err)
			}
			clock = clock.Add(time.Second)
			passOK(t, x)
			if p := idx.last(t); !slices.Equal(p.Entries, tc.want) || !p.Restart || !p.CaughtUp {
				t.Fatalf("after the release = %+v", p)
			}
		})
	}
}

// The stub this gateway writes for an event it refused reads back from a
// real file export as no event, so another gateway whose cursor jumps
// over it starts its coverage again. The event before it reads back with
// its call. This pins the stub's shape to pkg/auditexport's read-back.
func TestIndexStubReadsBackAsNoEvent(t *testing.T) {
	ctx := context.Background()
	b, err := auditexport.Open(auditexport.Config{Backend: auditexport.BackendFile, File: auditexport.FileConfig{Path: filepath.Join(t.TempDir(), "audit.jsonl")}})
	if err != nil {
		t.Fatal(err)
	}
	st, sok := b.(auditexport.ActionLogStream)
	r, rok := b.(auditexport.ActionLogCallReader)
	if !sok || !rok {
		t.Fatalf("the file backend %T cannot export or read back", b)
	}
	full := callChain("", 1, "call-1", "call-2")
	odd := full[1]
	odd.Reason = strings.Repeat("r", 600)
	odd.Hash = cluster.ActionLogChainHash(full[0].Hash, odd)
	clock := t0
	x := indexed(t, newFakeCell(full[0], odd), st, &fakeIndex{}, &clock)
	if _, err := x.Pass(ctx); !errors.Is(err, errHeld) {
		t.Fatalf("the pass did not hold: %v", err)
	}
	if err := os.WriteFile(x.path+ReleaseSuffix, []byte("2"), 0o600); err != nil {
		t.Fatal(err)
	}
	passOK(t, x)
	if call, ok, err := r.ActionLogCall(ctx, "cell-a", 1); err != nil || !ok || call != (auditexport.ActionLogEventCall{ID: "call-1", Route: evacuateRoute}) {
		t.Fatalf("the event before = %+v, %v, %v", call, ok, err)
	}
	if call, ok, err := r.ActionLogCall(ctx, "cell-a", 2); err != nil || ok {
		t.Fatalf("the stub = %+v, %v, %v", call, ok, err)
	}
}

// When the index cannot take a pass, the pass fails before its confirm,
// and the cursor, saved past the events it wrote, says so: the next write
// starts the coverage again, after a restart too, so the index never
// claims calls it lost. A failed write keeps its own error, and the index
// still takes the events written before it.
func TestIndexFailureStartsTheCoverageAgain(t *testing.T) {
	ctx := context.Background()
	clock := t0
	cell := newFakeCell(callChain("", 1, "call-1", "call-2")...)
	st := &flakyStream{fakeStream: newFakeStream()}
	idx := &fakeIndex{err: errors.New("disk full")}
	path := filepath.Join(t.TempDir(), actionLogCursorName)
	x := indexed(t, cell, st, idx, &clock, path)
	if _, err := x.Pass(ctx); err == nil || !strings.Contains(err.Error(), "index the calls: disk full") {
		t.Fatalf("pass = %v", err)
	}
	if x.cur.Seq != 2 || !x.cur.IndexRestart || len(st.written()) != 2 || len(cell.confirmCalls()) != 0 {
		t.Fatalf("cursor %+v, writes %v, confirms %v", x.cur, st.written(), cell.confirmCalls())
	}
	// A restart keeps the word.
	idx.err = nil
	x = indexed(t, cell, st, idx, &clock, path)
	cell.addCalls("call-3")
	clock = clock.Add(time.Second)
	passOK(t, x)
	if p := idx.last(t); !slices.Equal(p.Entries, entries("call-3", 3)) || !p.Restart || x.cur.IndexRestart || len(cell.confirmCalls()) != 1 {
		t.Fatalf("the next pass = %+v, cursor %+v, confirms %v", p, x.cur, cell.confirmCalls())
	}

	// A write that fails: the index takes the events written before it,
	// and the write's error is the pass's.
	cell.addCalls("call-4", "call-5")
	st.failAt = st.puts + 2
	clock = clock.Add(time.Second)
	if _, err := x.Pass(ctx); err == nil || !strings.Contains(err.Error(), "bucket unreachable") || x.cur.Seq != 4 {
		t.Fatalf("a failed write = %v, cursor %d", err, x.cur.Seq)
	}
	if p := idx.last(t); !slices.Equal(p.Entries, entries("call-4", 4)) || p.CaughtUp || p.Restart {
		t.Fatalf("the index after a failed write = %+v", p)
	}
	// With the index failing too, the write's error stands, and the
	// cursor says the index starts again.
	cell.addCalls("call-6")
	st.failAt = st.puts + 2
	idx.err = errors.New("disk full")
	if _, err := x.Pass(ctx); err == nil || !strings.Contains(err.Error(), "bucket unreachable") || x.cur.Seq != 5 || !x.cur.IndexRestart {
		t.Fatalf("a failed write and index = %v, cursor %+v", err, x.cur)
	}
}

// flakyStream fails its failAt-th write and every one after it (never
// with failAt 0).
type flakyStream struct {
	*fakeStream
	puts, failAt int
}

func (s *flakyStream) PutActionLog(ctx context.Context, o auditexport.ActionLogObject) (auditexport.ActionLogPut, error) {
	s.puts++
	if s.failAt != 0 && s.puts >= s.failAt {
		return 0, errors.New("bucket unreachable")
	}
	return s.fakeStream.PutActionLog(ctx, o)
}
