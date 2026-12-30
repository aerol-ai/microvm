package actionlogmatch

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/aerol-ai/microvm/internal/cluster"
	"github.com/aerol-ai/microvm/internal/routetable"
	"github.com/aerol-ai/microvm/internal/store"
)

var t0 = time.Date(2026, 12, 29, 10, 0, 0, 0, time.UTC)

const evacuateRoute = "POST /v1/cluster/nodes/{id}/evacuate"

// fakeIndexReader is a gateway's index.
type fakeIndexReader struct {
	state    store.ActionLogIndexState
	ok       bool
	stateErr error
	found    map[string]store.ActionLogCallIndexEntry
	foundErr error
	asked    []string
}

func (f *fakeIndexReader) ActionLogCallsIndexed(_ context.Context, ids []string) (map[string]store.ActionLogCallIndexEntry, error) {
	f.asked = append(f.asked, ids...)
	if f.foundErr != nil {
		return nil, f.foundErr
	}
	out := map[string]store.ActionLogCallIndexEntry{}
	for _, id := range ids {
		if e, ok := f.found[id]; ok {
			out[id] = e
		}
	}
	return out, nil
}

// Every command route the cell can send a node has its makers, and every
// maker is a route the API serves, so neither list can drift from
// internal/routetable.
func TestMakersAreTheCellsCommands(t *testing.T) {
	commands := map[string]bool{}
	for _, l := range routetable.Listeners() {
		for _, p := range routetable.Patterns(l) {
			if row, _ := routetable.Lookup(l, p); row.Allows(routetable.Orchestrator) && strings.HasPrefix(p, "POST ") {
				commands[p] = true
			}
		}
	}
	if len(commands) != len(makers) {
		t.Errorf("the cell's write commands are %v; makers names %d", commands, len(makers))
	}
	for route, by := range makers {
		if !commands[route] {
			t.Errorf("%s is no command the cell sends a node", route)
		}
		for _, m := range by {
			if _, ok := routetable.Lookup(routetable.API, m); !ok {
				t.Errorf("%s's maker %s is no API route", route, m)
			}
		}
	}
}

func (f *fakeIndexReader) ActionLogIndexStateNow(context.Context) (store.ActionLogIndexState, bool, error) {
	return f.state, f.ok, f.stateErr
}

// A gateway says found for a call its index holds on a route that makes
// the command, and missing for one it holds on any other route, at once.
// With no event, it says missing only when its index reaches back past the
// command's lookback and it read the cell to its end Slack after the
// command. A rollout's step looks back 7 days, every other command an
// hour. Anything else is unknown.
func TestAnswer(t *testing.T) {
	ctx := context.Background()
	rollout := rolloutStepRoute
	cases := []struct {
		name            string
		covered, caught time.Duration
		call, route     string
		want            string
		seq             uint64
		eventRoute      string
	}{
		{"found", -2 * time.Hour, 3 * time.Minute, "call-a", moveRoute, cluster.ActionLogMatchFound, 7, evacuateRoute},
		{"found, with no coverage", 0, 0, "call-a", moveRoute, cluster.ActionLogMatchFound, 7, evacuateRoute},
		{"a rollout step under a resume", 0, 0, "call-r", rollout, cluster.ActionLogMatchFound, 9, "POST /v1/cluster/upgrade/resume"},
		{"a move under a keep's call", 0, 0, "call-k", moveRoute, cluster.ActionLogMatchMissing, 8, "POST /v1/cluster/unplaced/keep"},
		{"a rollout step under an evacuate's call", 0, 0, "call-a", rollout, cluster.ActionLogMatchMissing, 7, evacuateRoute},
		{"a move under a resume's call", 0, 0, "call-r", moveRoute, cluster.ActionLogMatchMissing, 9, "POST /v1/cluster/upgrade/resume"},
		{"a command route with no makers", 0, 0, "call-a", "POST /v1/cluster/nodes/{id}/other", cluster.ActionLogMatchMissing, 7, evacuateRoute},
		{"missing", -2 * time.Hour, 3 * time.Minute, "call-x", moveRoute, cluster.ActionLogMatchMissing, 0, ""},
		{"missing at the edges", -time.Hour, Slack, "call-x", moveRoute, cluster.ActionLogMatchMissing, 0, ""},
		{"coverage too late", -59 * time.Minute, 3 * time.Minute, "call-x", moveRoute, cluster.ActionLogMatchUnknown, 0, ""},
		{"not read far enough", -2 * time.Hour, Slack - time.Millisecond, "call-x", moveRoute, cluster.ActionLogMatchUnknown, 0, ""},
		{"a rollout step looks back a week", -2 * time.Hour, 3 * time.Minute, "call-x", rollout, cluster.ActionLogMatchUnknown, 0, ""},
		{"a rollout step's week", -8 * 24 * time.Hour, 3 * time.Minute, "call-x", rollout, cluster.ActionLogMatchMissing, 0, ""},
		{"no call", -8 * 24 * time.Hour, 3 * time.Minute, "", moveRoute, cluster.ActionLogMatchUnknown, 0, ""},
	}
	for _, c := range cases {
		idx := &fakeIndexReader{ok: true, found: map[string]store.ActionLogCallIndexEntry{
			"call-a": {CallID: "call-a", Route: evacuateRoute, Seq: 7},
			"call-k": {CallID: "call-k", Route: "POST /v1/cluster/unplaced/keep", Seq: 8},
			"call-r": {CallID: "call-r", Route: "POST /v1/cluster/upgrade/resume", Seq: 9},
		}, state: store.ActionLogIndexState{Cell: "cell-a", CoveredSince: t0.Add(c.covered), CaughtUpAt: t0.Add(c.caught)}}
		got, err := Answer(ctx, idx, []cluster.ActionLogMatchQuery{{CallID: c.call, Route: c.route, ReceivedUnixMilli: t0.UnixMilli()}})
		if err != nil || len(got) != 1 || got[0].State != c.want || got[0].Seq != c.seq || got[0].CallID != c.call || got[0].Route != c.eventRoute {
			t.Errorf("%s: %+v, %v", c.name, got, err)
		}
		if c.call == "" && len(idx.asked) != 0 {
			t.Errorf("%s: the index was asked about %v", c.name, idx.asked)
		}
	}

	if _, err := Answer(ctx, &fakeIndexReader{}, nil); !errors.Is(err, ErrNoIndex) || !strings.Contains(err.Error(), "no index") {
		t.Fatalf("no index: %v", err)
	}
	if _, err := Answer(ctx, &fakeIndexReader{stateErr: errors.New("db")}, nil); err == nil {
		t.Fatal("a state read error was lost")
	}
	if _, err := Answer(ctx, &fakeIndexReader{ok: true, foundErr: errors.New("db")}, nil); err == nil {
		t.Fatal("an index read error was lost")
	}
}

// fakeRecordStore keeps what the recorder writes.
type fakeRecordStore struct {
	recs []store.CellCommandRecord
	err  error
}

func (f *fakeRecordStore) RecordCellCommand(_ context.Context, r store.CellCommandRecord) (int64, error) {
	if f.err != nil {
		return 0, f.err
	}
	f.recs = append(f.recs, r)
	return int64(len(f.recs)), nil
}

func callHeader(t *testing.T, id string) string {
	t.Helper()
	raw, err := json.Marshal(cluster.ActionLogCall{ID: id, Route: moveRoute, Actor: "fleet"})
	if err != nil {
		t.Fatal(err)
	}
	return base64.RawURLEncoding.EncodeToString(raw)
}

// The recorder keeps each command the cell sends, with its call cut as the
// event's is, and whether every server sends calls. A read is not kept, a
// garbled call is no call, a call from a caller that is not a server is
// not taken, and a store that fails is counted, never refused to the cell.
func TestRecorder(t *testing.T) {
	st := &fakeRecordStore{}
	expect := true
	var warned []string
	rc := NewRecorder(st, func() bool { return expect }, func(msg string, _ ...any) { warned = append(warned, msg) })
	rc.now = func() time.Time { return t0 }
	req := func(method, call string) *http.Request {
		r := httptest.NewRequest(method, "/v1/cluster/nodes/w-1/move", nil)
		if call != "" {
			r.Header.Set(cluster.HeaderActionLogCall, call)
		}
		return r
	}
	long := strings.Repeat("x", 300)
	recorded := recordedTotal.Value()
	rc.Record(req(http.MethodPost, callHeader(t, "call-1")), moveRoute, true)
	rc.Record(req(http.MethodPost, callHeader(t, long)), moveRoute, true)
	expect = false
	rc.Record(req(http.MethodPost, "not base64 json"), moveRoute, true)
	rc.Record(req(http.MethodGet, callHeader(t, "call-read")), moveRoute, true)
	rc.Record(req(http.MethodHead, ""), moveRoute, true)
	expect = true
	rc.Record(req(http.MethodPost, callHeader(t, "call-peer")), moveRoute, false)
	// The node still sees a server at the version before: only a server's
	// own "no call" mark makes the record expect one.
	expect = false
	rc.Record(req(http.MethodPost, cluster.ActionLogNoCall), moveRoute, true)
	rc.Record(req(http.MethodPost, cluster.ActionLogNoCall), moveRoute, false)
	rc.Record(req(http.MethodPost, ""), moveRoute, true)
	expect = true
	if len(st.recs) != 7 || recordedTotal.Value()-recorded != 7 {
		t.Fatalf("records %+v", st.recs)
	}
	if r := st.recs[3]; r.CallID != "" || !r.ExpectCall {
		t.Fatalf("a call from a caller that is no server was taken: %+v", r)
	}
	if r := st.recs[4]; r.CallID != "" || !r.ExpectCall {
		t.Fatalf("a server's no-call mark: %+v", r)
	}
	if r := st.recs[5]; r.CallID != "" || r.ExpectCall {
		t.Fatalf("a no-call mark from a caller that is no server: %+v", r)
	}
	if r := st.recs[6]; r.CallID != "" || r.ExpectCall {
		t.Fatalf("no header from a server the node sees at the version before: %+v", r)
	}
	if r := st.recs[0]; r.CallID != "call-1" || r.Route != moveRoute || r.Target != "/v1/cluster/nodes/w-1/move" || !r.ReceivedAt.Equal(t0) || !r.ExpectCall {
		t.Fatalf("first record %+v", r)
	}
	if got := st.recs[1].CallID; got != cluster.ActionLogEventCallID(long) || len(got) != 256 {
		t.Fatalf("a long call is kept as %d bytes", len(got))
	}
	if r := st.recs[2]; r.CallID != "" || r.ExpectCall {
		t.Fatalf("a garbled call %+v", r)
	}

	st.err = errors.New("disk full")
	failures := recordFailuresTotal.Value()
	rc.Record(req(http.MethodPost, callHeader(t, "call-2")), moveRoute, true)
	if recordFailuresTotal.Value()-failures != 1 || len(warned) != 1 {
		t.Fatalf("a failed record: %d failures, warnings %v", recordFailuresTotal.Value()-failures, warned)
	}
	var none *Recorder
	none.Record(req(http.MethodPost, ""), moveRoute, true)
}
