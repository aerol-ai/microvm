package actionlogmatch

import (
	"bytes"
	"context"
	"errors"
	"log/slog"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/aerol-ai/microvm/internal/cluster"
	"github.com/aerol-ai/microvm/internal/store"
)

// fakeCheckStore is a node's records as the checker reads and decides them.
type fakeCheckStore struct {
	mu         sync.Mutex
	recs       []store.CellCommandRecord
	pendingErr error
	decideErr  error
	pruneErr   error
	countErr   error
	prunes     []time.Time
}

func (f *fakeCheckStore) PendingCellCommands(_ context.Context, by time.Time, after int64, limit int) ([]store.CellCommandRecord, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.pendingErr != nil {
		return nil, f.pendingErr
	}
	var out []store.CellCommandRecord
	for _, r := range f.recs {
		if r.State == store.CellCommandPending && r.ID > after && !r.ReceivedAt.After(by) && len(out) < limit {
			out = append(out, r)
		}
	}
	return out, nil
}

func (f *fakeCheckStore) DecideCellCommand(_ context.Context, id int64, state string, seq uint64, at time.Time) (bool, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.decideErr != nil {
		return false, f.decideErr
	}
	for i := range f.recs {
		if f.recs[i].ID == id && f.recs[i].State == store.CellCommandPending {
			f.recs[i].State, f.recs[i].Seq, f.recs[i].DecidedAt = state, seq, at
			return true, nil
		}
	}
	return false, nil
}

func (f *fakeCheckStore) PendingCellCommandStats(context.Context) (int, time.Time, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	n, oldest := 0, time.Time{}
	for _, r := range f.recs {
		if r.State == store.CellCommandPending {
			n++
			if oldest.IsZero() || r.ReceivedAt.Before(oldest) {
				oldest = r.ReceivedAt
			}
		}
	}
	return n, oldest, f.countErr
}

func (f *fakeCheckStore) PruneCellCommands(_ context.Context, cutoff time.Time) (int64, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.prunes = append(f.prunes, cutoff)
	return 0, f.pruneErr
}

func (f *fakeCheckStore) add(call string, age time.Duration, expect bool) {
	f.recs = append(f.recs, store.CellCommandRecord{ID: int64(len(f.recs) + 1), CallID: call, Route: moveRoute,
		ReceivedAt: t0.Add(-age), ExpectCall: expect, State: store.CellCommandPending})
}

func (f *fakeCheckStore) states() []string {
	f.mu.Lock()
	defer f.mu.Unlock()
	var out []string
	for _, r := range f.recs {
		out = append(out, r.State)
	}
	return out
}

// answers answers each call by its id: call-found-N is found at N,
// call-missing is missing, call-other-kind is missing as a keep's call at
// 12, anything else unknown.
func answers(asked *[][]cluster.ActionLogMatchQuery) Asker {
	return func(_ context.Context, calls []cluster.ActionLogMatchQuery) ([]cluster.ActionLogMatchAnswer, error) {
		*asked = append(*asked, calls)
		out := make([]cluster.ActionLogMatchAnswer, len(calls))
		for i, q := range calls {
			out[i] = cluster.ActionLogMatchAnswer{CallID: q.CallID, State: cluster.ActionLogMatchUnknown}
			switch {
			case strings.HasPrefix(q.CallID, "call-found"):
				out[i].State, out[i].Seq = cluster.ActionLogMatchFound, 9
			case q.CallID == "call-missing":
				out[i].State = cluster.ActionLogMatchMissing
			case q.CallID == "call-other-kind":
				out[i].State, out[i].Seq, out[i].Route = cluster.ActionLogMatchMissing, 12, "POST /v1/cluster/unplaced/keep"
			}
		}
		return out, nil
	}
}

func newTestChecker(st CheckStore, ask Asker, logs *bytes.Buffer) *Checker {
	c := NewChecker(st, ask, slog.New(slog.NewTextHandler(logs, nil)))
	c.Now = func() time.Time { return t0 }
	return c
}

// A pass decides the records older than Grace: found is matched, missing
// is unlogged and logged as an error (with the event's route and number
// when the call is logged as another kind), unknown waits until GiveUp,
// and a command with no call is unlogged when every server sends calls
// and unverified when not. A record inside Grace is not asked about yet.
func TestCheckerPass(t *testing.T) {
	st := &fakeCheckStore{}
	st.add("call-found", Grace, true)
	st.add("call-missing", time.Hour, true)
	st.add("call-later", time.Hour, true)
	st.add("call-old", GiveUp, true)
	st.add("", time.Hour, true)
	st.add("", time.Hour, false)
	st.add("call-new", Grace-time.Second, true)
	st.add("call-other-kind", time.Hour, true)
	var asked [][]cluster.ActionLogMatchQuery
	var logs bytes.Buffer
	c := newTestChecker(st, answers(&asked), &logs)
	unlogged, unverified := unloggedTotal.Value(), unverifiedTotal.Value()
	if err := c.Pass(context.Background()); err != nil {
		t.Fatal(err)
	}
	want := []string{store.CellCommandMatched, store.CellCommandUnlogged, store.CellCommandPending, store.CellCommandUnverified,
		store.CellCommandUnlogged, store.CellCommandUnverified, store.CellCommandPending, store.CellCommandUnlogged}
	if got := st.states(); !slices.Equal(got, want) {
		t.Fatalf("states = %v", got)
	}
	if st.recs[0].Seq != 9 || st.recs[7].Seq != 0 || unloggedTotal.Value()-unlogged != 3 || unverifiedTotal.Value()-unverified != 2 {
		t.Fatalf("seq %d and %d, %d unlogged, %d unverified", st.recs[0].Seq, st.recs[7].Seq, unloggedTotal.Value()-unlogged, unverifiedTotal.Value()-unverified)
	}
	if len(asked) != 1 || len(asked[0]) != 5 || asked[0][1].ReceivedUnixMilli != t0.Add(-time.Hour).UnixMilli() || asked[0][1].Route != moveRoute {
		t.Fatalf("asked %+v", asked)
	}
	if !strings.Contains(logs.String(), "its action log does not show") || pendingGauge.Value() != 2 {
		t.Fatalf("logs %q, pending %d", logs.String(), pendingGauge.Value())
	}
	// The oldest pending record is call-later, an hour old.
	if got := oldestPendingSeconds.Value(); got != int64(time.Hour/time.Second) {
		t.Fatalf("oldest pending %d s, want an hour", got)
	}
	if n := strings.Count(logs.String(), "nothing can check a command"); n != 2 {
		t.Fatalf("%d unverified records logged, want 2: %q", n, logs.String())
	}
	if !strings.Contains(logs.String(), `why="`+whyNoCall+`"`) || !strings.Contains(logs.String(), `why="`+whyOtherRoute+`"`) || !strings.Contains(logs.String(), `why="`+whyNoEvent+`"`) {
		t.Fatalf("an unlogged record's log line does not say why: %q", logs.String())
	}
	if !strings.Contains(logs.String(), `event_route="POST /v1/cluster/unplaced/keep" event_seq=12`) {
		t.Fatalf("the call of another kind is not named in the log: %q", logs.String())
	}
	if n := strings.Count(logs.String(), "event_route="); n != 1 {
		t.Fatalf("%d log lines name an event route, want 1: %q", n, logs.String())
	}
	if len(st.prunes) != 1 || !st.prunes[0].Equal(t0.Add(-GiveUp)) {
		t.Fatalf("prunes %v", st.prunes)
	}

	// The next pass inside the hour does not prune, and asks only what
	// is still pending.
	asked = nil
	if err := c.Pass(context.Background()); err != nil || len(st.prunes) != 1 || len(asked) != 1 || len(asked[0]) != 1 {
		t.Fatalf("second pass: %v, prunes %v, asked %+v", err, st.prunes, asked)
	}
}

// When no gateway answers, the records wait; one that waited GiveUp is
// unverified all the same. An answer that does not fit the question
// decides nothing.
func TestCheckerAskFailures(t *testing.T) {
	st := &fakeCheckStore{}
	st.add("call-a", time.Hour, true)
	st.add("call-b", GiveUp, true)
	var logs bytes.Buffer
	down := errors.New("no gateway")
	c := newTestChecker(st, func(context.Context, []cluster.ActionLogMatchQuery) ([]cluster.ActionLogMatchAnswer, error) {
		return nil, down
	}, &logs)
	if err := c.Pass(context.Background()); !errors.Is(err, down) {
		t.Fatalf("pass = %v", err)
	}
	if got := st.states(); !slices.Equal(got, []string{store.CellCommandPending, store.CellCommandUnverified}) {
		t.Fatalf("states = %v", got)
	}

	for name, ask := range map[string]Asker{
		"short": func(context.Context, []cluster.ActionLogMatchQuery) ([]cluster.ActionLogMatchAnswer, error) {
			return nil, nil
		},
		"another call": func(_ context.Context, q []cluster.ActionLogMatchQuery) ([]cluster.ActionLogMatchAnswer, error) {
			return []cluster.ActionLogMatchAnswer{{CallID: "call-z", State: cluster.ActionLogMatchMissing}}, nil
		},
	} {
		c := newTestChecker(st, ask, &logs)
		if err := c.Pass(context.Background()); err == nil || !strings.Contains(err.Error(), "does not fit") {
			t.Fatalf("%s: %v", name, err)
		}
		if st.states()[0] != store.CellCommandPending {
			t.Fatalf("%s: decided %v", name, st.states())
		}
	}

	// With the decision failing too, the decision's error is the pass's.
	st.decideErr = errors.New("disk full")
	st.recs[1].State = store.CellCommandPending
	c = newTestChecker(st, func(context.Context, []cluster.ActionLogMatchQuery) ([]cluster.ActionLogMatchAnswer, error) {
		return nil, down
	}, &logs)
	if err := c.Pass(context.Background()); err == nil || errors.Is(err, down) {
		t.Fatalf("a failed decision after a failed ask = %v", err)
	}
}

// Each store error ends the pass with it.
func TestCheckerStoreFailures(t *testing.T) {
	var logs bytes.Buffer
	var asked [][]cluster.ActionLogMatchQuery
	for name, set := range map[string]func(*fakeCheckStore){
		"prune":   func(s *fakeCheckStore) { s.pruneErr = errors.New("prune") },
		"pending": func(s *fakeCheckStore) { s.pendingErr = errors.New("pending") },
		"decide":  func(s *fakeCheckStore) { s.decideErr = errors.New("decide") },
	} {
		for _, call := range []string{"", "call-found"} {
			st := &fakeCheckStore{}
			st.add(call, time.Hour, true)
			set(st)
			if err := newTestChecker(st, answers(&asked), &logs).Pass(context.Background()); err == nil {
				t.Fatalf("%s, call %q: no error", name, call)
			}
		}
	}
	// A count that fails leaves the gauges as they were; with no record
	// pending, the oldest one's age is 0.
	st := &fakeCheckStore{countErr: errors.New("count")}
	pendingGauge.Set(42)
	oldestPendingSeconds.Set(42)
	if err := newTestChecker(st, answers(&asked), &logs).Pass(context.Background()); err != nil || pendingGauge.Value() != 42 || oldestPendingSeconds.Value() != 42 {
		t.Fatalf("count error: %v, gauges %d %d", err, pendingGauge.Value(), oldestPendingSeconds.Value())
	}
	st.countErr = nil
	if err := newTestChecker(st, answers(&asked), &logs).Pass(context.Background()); err != nil || pendingGauge.Value() != 0 || oldestPendingSeconds.Value() != 0 {
		t.Fatalf("nothing pending: %v, gauges %d %d", err, pendingGauge.Value(), oldestPendingSeconds.Value())
	}
}

// The node checks what the cell sent against itself before it asks a
// gateway: a rollout step whose call names no start time is unlogged once
// the record says every server makes timed calls; a call that began more
// than Slack after the command came, or more than MaxCallAge before it, is
// unlogged. An uncovered answer from every gateway is unverified, unless
// the oldest of their indexes started (restarts not counted) Slack or
// more before the call began: every gateway lost it, which pages.
func TestCheckerChecksTheCallsTime(t *testing.T) {
	now := t0
	type rec struct {
		name, call, route string
		expectTimed       bool
		// answer is the gateways' merged answer, with its index start.
		answer string
		start  time.Time
		want   string
		why    string
	}
	step, move := rolloutStepRoute, moveRoute
	recv := now.Add(-time.Hour)
	began := recv.Add(-10 * 24 * time.Hour)
	unk, unc := cluster.ActionLogMatchUnknown, cluster.ActionLogMatchUncovered
	rows := []rec{
		{"an untimed step, every server timed", "call-x", step, true, unk, time.Time{}, store.CellCommandUnlogged, whyUntimedStep},
		{"an untimed step, a server not timed yet", "call-x", step, false, unk, time.Time{}, store.CellCommandPending, ""},
		{"an untimed move, every server timed", "call-x", move, true, unk, time.Time{}, store.CellCommandPending, ""},
		{"a call that began after the command", timedID(recv.Add(Slack + time.Millisecond)), move, true, unk, time.Time{}, store.CellCommandUnlogged, whyCallLater},
		{"a call that began just inside Slack after it", timedID(recv.Add(Slack)), move, true, unk, time.Time{}, store.CellCommandPending, ""},
		{"a call older than MaxCallAge", timedID(recv.Add(-MaxCallAge - time.Millisecond)), step, true, unk, time.Time{}, store.CellCommandUnlogged, whyCallTooOld},
		{"a call MaxCallAge old", timedID(recv.Add(-MaxCallAge)), step, true, unk, time.Time{}, store.CellCommandPending, ""},
		{"uncovered, the index started after the call", timedID(began), step, true, unc, began.Add(-Slack + time.Millisecond), store.CellCommandUnverified, ""},
		{"uncovered, the index started Slack before the call", timedID(began), step, true, unc, began.Add(-Slack), store.CellCommandUnlogged, whyLostByAll},
		{"uncovered, the index started well before the call", timedID(began), step, true, unc, began.Add(-30 * 24 * time.Hour), store.CellCommandUnlogged, whyLostByAll},
		{"uncovered, no start given", timedID(began), step, true, unc, time.Time{}, store.CellCommandUnverified, ""},
		{"uncovered, an untimed step", "call-x", step, false, unc, began.Add(-30 * 24 * time.Hour), store.CellCommandUnverified, ""},
		{"uncovered, an untimed move whose hour the index held", "call-x", move, false, unc, recv.Add(-callLookback), store.CellCommandUnlogged, whyLostByAll},
		{"uncovered, an untimed move's hour not held", "call-x", move, false, unc, recv.Add(-callLookback + time.Millisecond), store.CellCommandUnverified, ""},
	}
	for _, r := range rows {
		st := &fakeCheckStore{recs: []store.CellCommandRecord{{ID: 1, CallID: r.call, Route: r.route, ReceivedAt: recv,
			ExpectCall: true, ExpectTimedCall: r.expectTimed, State: store.CellCommandPending}}}
		asked := 0
		var logs bytes.Buffer
		c := newTestChecker(st, func(_ context.Context, q []cluster.ActionLogMatchQuery) ([]cluster.ActionLogMatchAnswer, error) {
			asked++
			a := cluster.ActionLogMatchAnswer{CallID: q[0].CallID, State: r.answer}
			if !r.start.IsZero() {
				a.IndexStartUnixMilli = r.start.UnixMilli()
			}
			return []cluster.ActionLogMatchAnswer{a}, nil
		}, &logs)
		if err := c.Pass(context.Background()); err != nil {
			t.Fatalf("%s: %v", r.name, err)
		}
		if got := st.states()[0]; got != r.want {
			t.Errorf("%s: %s, want %s", r.name, got, r.want)
		}
		if r.why != "" && !strings.Contains(logs.String(), `why="`+r.why+`"`) {
			t.Errorf("%s: the log does not say why: %q", r.name, logs.String())
		}
		// A record the node decides itself is not asked about.
		if prechecked := r.why != "" && r.why != whyLostByAll; prechecked != (asked == 0) {
			t.Errorf("%s: asked %d times", r.name, asked)
		}
	}
}

// The checker reads its records a page after the last one it read, so the
// records no gateway can answer for yet never hold back newer ones: with
// a full page of unknowns ahead of it, a newer record is asked about on
// the next pass, and the pass after starts from the first again. (The
// review's probe kept the newer one pending for a day.)
func TestCheckerPagesPastUnknowns(t *testing.T) {
	st := &fakeCheckStore{}
	for range cluster.ActionLogMatchMax {
		st.add("call-later", time.Hour, true)
	}
	st.add("call-missing", time.Hour-time.Minute, true)
	var asked [][]cluster.ActionLogMatchQuery
	var logs bytes.Buffer
	c := newTestChecker(st, answers(&asked), &logs)
	for range 3 {
		if err := c.Pass(context.Background()); err != nil {
			t.Fatal(err)
		}
	}
	if got := st.states()[cluster.ActionLogMatchMax]; got != store.CellCommandUnlogged {
		t.Fatalf("the newer record is %s after three passes", got)
	}
	if len(asked) != 3 || len(asked[0]) != cluster.ActionLogMatchMax || len(asked[1]) != 1 || asked[1][0].CallID != "call-missing" ||
		len(asked[2]) != cluster.ActionLogMatchMax || asked[2][0].CallID != "call-later" {
		t.Fatalf("pages asked: %d, sizes %d %d %d", len(asked), len(asked[0]), len(asked[1]), len(asked[2]))
	}
}

// Run passes until its context ends, counts each failed pass, and logs a
// failure once until it changes or clears.
func TestCheckerRun(t *testing.T) {
	st := &fakeCheckStore{}
	st.add("call-a", time.Hour, true)
	var mu sync.Mutex
	errs := []error{errors.New("no gateway"), errors.New("no gateway"), errors.New("still none"), nil}
	calls := 0
	done := make(chan struct{})
	var logs syncBuf
	c := NewChecker(st, func(context.Context, []cluster.ActionLogMatchQuery) ([]cluster.ActionLogMatchAnswer, error) {
		mu.Lock()
		defer mu.Unlock()
		calls++
		if calls == len(errs) {
			close(done)
		}
		if calls > len(errs) || errs[calls-1] == nil {
			return []cluster.ActionLogMatchAnswer{{CallID: "call-a", State: cluster.ActionLogMatchUnknown}}, nil
		}
		return nil, errs[calls-1]
	}, slog.New(slog.NewTextHandler(&logs, nil)))
	c.Now = func() time.Time { return t0 }
	c.every = time.Millisecond
	failures := checkFailuresTotal.Value()
	ctx, cancel := context.WithCancel(context.Background())
	stopped := make(chan struct{})
	go func() { c.Run(ctx); close(stopped) }()
	select {
	case <-done:
	case <-time.After(10 * time.Second):
		t.Fatal("the checker did not pass four times")
	}
	cancel()
	<-stopped
	if n := checkFailuresTotal.Value() - failures; n != 3 {
		t.Fatalf("%d failures counted", n)
	}
	if got := strings.Count(logs.String(), "check failed"); got != 2 {
		t.Fatalf("logged %d failures: %s", got, logs.String())
	}

	// A pass that fails because the context ended is not counted.
	ctx, cancel = context.WithCancel(context.Background())
	cancel()
	failures = checkFailuresTotal.Value()
	NewChecker(st, func(ctx context.Context, _ []cluster.ActionLogMatchQuery) ([]cluster.ActionLogMatchAnswer, error) {
		return nil, ctx.Err()
	}, nil).Run(ctx)
	if checkFailuresTotal.Value() != failures {
		t.Fatal("a pass ended by its context was counted")
	}
}

type syncBuf struct {
	mu sync.Mutex
	b  bytes.Buffer
}

func (s *syncBuf) Write(p []byte) (int, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.b.Write(p)
}

func (s *syncBuf) String() string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.b.String()
}
