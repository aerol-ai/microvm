package cluster

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

// A node asks a gateway, never a peer that only gossips the role, about
// its commands' calls. A gateway with no index (503) is passed over, an
// oversized question is not sent, and with no gateway the node is told so.
func TestMatchActionLogCalls(t *testing.T) {
	ca, base := tokenForwardCA(t)
	var calls atomic.Int32
	busyURL := gatewayPeer(t, ca, "gw-busy", JoinRoleIngress, http.StatusServiceUnavailable, &calls)
	goodURL := gatewayPeer(t, ca, "gw-good", JoinRoleIngress, 0, &calls)
	workerURL := gatewayPeer(t, ca, "wkr-other", JoinRoleWorker, 0, &calls)
	ctx := context.Background()
	q := []ActionLogMatchQuery{{CallID: "call-a", Route: "POST /v1/cluster/nodes/{id}/move", ReceivedUnixMilli: 1}, {CallID: "call-b"}}

	a := signingAgent(base, gw("gw-busy", busyURL), gw("gw-good", goodURL))
	for range 6 {
		got, err := a.MatchActionLogCalls(ctx, q)
		if err != nil || len(got) != 2 || got[0].CallID != "call-a" || got[0].Route != "gw-good" || got[1].Seq != 2 || got[0].State != ActionLogMatchFound {
			t.Fatalf("match = %+v, %v", got, err)
		}
	}
	if _, err := signingAgent(base, gw("wkr-other", workerURL)).MatchActionLogCalls(ctx, q); !errors.Is(err, ErrPeerCertNotGateway) {
		t.Fatalf("a worker that gossips the role answered: %v", err)
	}
	if _, err := signingAgent(base).MatchActionLogCalls(ctx, q); !errors.Is(err, ErrNoGateway) {
		t.Fatalf("no gateway: %v", err)
	}
	before := calls.Load()
	if _, err := a.MatchActionLogCalls(ctx, make([]ActionLogMatchQuery, ActionLogMatchMax+1)); !errors.Is(err, ErrActionLogMatchTooMany) || calls.Load() != before {
		t.Fatalf("an oversized question: %v (%d calls)", err, calls.Load()-before)
	}
}

// matchPeer is a gateway whose answer for each call answer gives, or
// that refuses every question with status. It notes each call it is
// asked about, by gateway.
func matchPeer(t *testing.T, ca *ClusterCA, nodeID string, status int, answer func(ActionLogMatchQuery) ActionLogMatchAnswer, asked *askedCalls) string {
	t.Helper()
	h := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var req ActionLogMatchRequest
		_ = json.NewDecoder(r.Body).Decode(&req)
		for _, q := range req.Calls {
			asked.add(nodeID, q.CallID)
		}
		if status != 0 {
			http.Error(w, "refused", status)
			return
		}
		out := ActionLogMatchResponse{Answers: []ActionLogMatchAnswer{}}
		for _, q := range req.Calls {
			out.Answers = append(out.Answers, answer(q))
		}
		_ = json.NewEncoder(w).Encode(out)
	})
	return tokenForwardServer(t, ca, nodeID, JoinRoleIngress, h).URL
}

type askedCalls struct {
	mu  sync.Mutex
	got map[string][]string
}

func (a *askedCalls) add(gateway, call string) {
	a.mu.Lock()
	defer a.mu.Unlock()
	if a.got == nil {
		a.got = map[string][]string{}
	}
	a.got[gateway] = append(a.got[gateway], call)
}

func (a *askedCalls) of(gateway string) string {
	a.mu.Lock()
	defer a.mu.Unlock()
	return strings.Join(a.got[gateway], ",")
}

// answerBy answers each call with the state its id names before the
// first "-" (found-1, missing-2, unknown-3, uncovered-4), with start as
// an uncovered answer's index start.
func answerBy(start int64) func(ActionLogMatchQuery) ActionLogMatchAnswer {
	return func(q ActionLogMatchQuery) ActionLogMatchAnswer {
		state, _, _ := strings.Cut(q.CallID, "-")
		a := ActionLogMatchAnswer{CallID: q.CallID, State: state}
		if state == ActionLogMatchUncovered {
			a.IndexStartUnixMilli = start
		}
		return a
	}
}

// One gateway's index can start after a call another's still covers, so
// a node asks the next gateway about each call the ones before did not
// decide, and only about those. A found or missing answer is final; an
// unknown from any gateway waits; uncovered from all keeps the oldest
// index start. A gateway on a build with no match route (404) is passed
// over like one with no index (503). A gateway that answers out of order,
// or for other calls, is refused.
func TestMatchActionLogCallsAsksTheNextGateway(t *testing.T) {
	ca, base := tokenForwardCA(t)
	ctx := context.Background()
	calls := func(ids ...string) []ActionLogMatchQuery {
		out := make([]ActionLogMatchQuery, len(ids))
		for i, id := range ids {
			out[i] = ActionLogMatchQuery{CallID: id, Route: "POST /v1/cluster/nodes/{id}/move"}
		}
		return out
	}
	states := func(got []ActionLogMatchAnswer) string {
		var s []string
		for _, a := range got {
			s = append(s, a.State)
		}
		return strings.Join(s, ",")
	}

	// The first gateway leaves three calls open; the second decides one,
	// is still behind on one, and does not cover the last either.
	var asked askedCalls
	first := matchPeer(t, ca, "gw-a", 0, answerBy(5_000), &asked)
	second := matchPeer(t, ca, "gw-b", 0, func(q ActionLogMatchQuery) ActionLogMatchAnswer {
		switch q.CallID {
		case "found-1":
			return ActionLogMatchAnswer{CallID: q.CallID, State: ActionLogMatchFound}
		case "unknown-3":
			return ActionLogMatchAnswer{CallID: q.CallID, State: ActionLogMatchMissing}
		case "uncovered-4":
			return ActionLogMatchAnswer{CallID: q.CallID, State: ActionLogMatchUnknown}
		}
		return ActionLogMatchAnswer{CallID: q.CallID, State: ActionLogMatchUncovered, IndexStartUnixMilli: 3_000}
	}, &asked)
	a := signingAgent(base, gw("gw-a", first), gw("gw-b", second))
	all := "found-1,missing-2,unknown-3,uncovered-4,uncovered-5"
	q := calls(strings.Split(all, ",")...)
	for range 6 {
		asked = askedCalls{}
		got, err := a.MatchActionLogCalls(ctx, q)
		if err != nil || states(got) != "found,missing,missing,unknown,uncovered" {
			t.Fatalf("merged = %+v, %v", got, err)
		}
		if got[4].IndexStartUnixMilli != 3_000 {
			t.Fatalf("uncovered from both keeps start %d, want the older 3000", got[4].IndexStartUnixMilli)
		}
		// Whichever gateway comes first hears every call, and the second
		// only the three the first left open.
		ab, bb := asked.of("gw-a"), asked.of("gw-b")
		if (ab != all || strings.Count(bb, ",") != 2) && (bb != all || strings.Count(ab, ",") != 2) {
			t.Fatalf("asked gw-a %q, gw-b %q: one asks all, the next only what is open", ab, bb)
		}
	}

	// Decided by the first gateway: the next one is not asked.
	for range 4 {
		asked = askedCalls{}
		got, err := a.MatchActionLogCalls(ctx, calls("found-1"))
		if err != nil || states(got) != "found" || asked.of("gw-a")+asked.of("gw-b") != "found-1" {
			t.Fatalf("a decided call: %+v %v, asked %q %q", got, err, asked.of("gw-a"), asked.of("gw-b"))
		}
	}

	// This gateway's own answer comes first, and is not changed in place.
	asked = askedCalls{}
	own := []ActionLogMatchAnswer{{CallID: "x", State: ActionLogMatchFound}, {CallID: "y", State: ActionLogMatchUncovered, IndexStartUnixMilli: 9_000}}
	alone := signingAgent(base, gw("gw-b", second))
	got, err := alone.MatchActionLogCallsAfter(ctx, calls("x", "y"), own)
	if err != nil || states(got) != "found,uncovered" || got[1].IndexStartUnixMilli != 3_000 || asked.of("gw-b") != "y" || own[1].IndexStartUnixMilli != 9_000 {
		t.Fatalf("after its own answer: %+v %v, asked %q, own %+v", got, err, asked.of("gw-b"), own)
	}
	if got, err := signingAgent(base).MatchActionLogCallsAfter(ctx, calls("x", "y"), own); err != nil || states(got) != "found,uncovered" {
		t.Fatalf("a gateway alone keeps its own answer: %+v %v", got, err)
	}
	if _, err := alone.MatchActionLogCallsAfter(ctx, calls("x"), own); !errors.Is(err, errActionLogMatchMisfit) {
		t.Fatalf("an own answer that does not fit: %v", err)
	}

	// An old gateway with no route, and one with no index, are passed
	// over; with nothing but those, the first refusal is the answer.
	old := matchPeer(t, ca, "gw-old", http.StatusNotFound, nil, &asked)
	none := matchPeer(t, ca, "gw-none", http.StatusServiceUnavailable, nil, &asked)
	for range 4 {
		got, err := signingAgent(base, gw("gw-old", old), gw("gw-none", none), gw("gw-a", first)).MatchActionLogCalls(ctx, calls("found-1"))
		if err != nil || states(got) != "found" {
			t.Fatalf("past a 404 and a 503: %+v %v", got, err)
		}
	}
	if _, err := signingAgent(base, gw("gw-old", old)).MatchActionLogCalls(ctx, calls("found-1")); !isStatus(err, http.StatusNotFound) {
		t.Fatalf("only an old gateway: %v", err)
	}

	// A gateway that fails otherwise is the answer when nobody answered
	// yet; once one did, the answers so far are partial: an undecided one
	// is unknown, so the node asks again (#2671 review P2-2).
	broken := matchPeer(t, ca, "gw-broken", http.StatusInternalServerError, nil, &asked)
	if _, err := signingAgent(base, gw("gw-broken", broken)).MatchActionLogCalls(ctx, calls("found-1")); !isStatus(err, http.StatusInternalServerError) {
		t.Fatalf("a broken gateway alone: %v", err)
	}
	got, err = signingAgent(base, gw("gw-broken", broken)).MatchActionLogCallsAfter(ctx, calls("y"), own[1:])
	if err != nil || states(got) != "unknown" || got[0].IndexStartUnixMilli != 0 {
		t.Fatalf("a broken gateway after an answer: %+v %v", got, err)
	}

	// Answers that do not fit the question are refused: for another call,
	// or too few.
	odd := matchPeer(t, ca, "gw-odd", 0, func(q ActionLogMatchQuery) ActionLogMatchAnswer {
		return ActionLogMatchAnswer{CallID: q.CallID + "-other", State: ActionLogMatchFound}
	}, &asked)
	if _, err := signingAgent(base, gw("gw-odd", odd)).MatchActionLogCalls(ctx, calls("found-1")); !errors.Is(err, errActionLogMatchMisfit) {
		t.Fatalf("an answer for another call: %v", err)
	}
	short := tokenForwardServer(t, ca, "gw-short", JoinRoleIngress, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_ = json.NewEncoder(w).Encode(ActionLogMatchResponse{})
	})).URL
	if _, err := signingAgent(base, gw("gw-short", short)).MatchActionLogCalls(ctx, calls("found-1")); !errors.Is(err, errActionLogMatchMisfit) {
		t.Fatalf("too few answers: %v", err)
	}
}

// A gateway that could not be asked may hold a call the others call
// uncovered (#2671 review P2-2). The probe: an old gateway that indexed
// the call fails, and a newer one, whose index began before the call but
// restarted since, says uncovered with that start. Taken as final, that
// pages (every gateway lost it). So a failure that is not 503 or 404
// leaves every undecided call unknown, to be asked again; a found or
// missing stays. A 503 or a 404 cannot hold the call and leaves the
// answer as it is.
func TestMatchActionLogCallsPartialAnswerWaits(t *testing.T) {
	ca, base := tokenForwardCA(t)
	ctx := context.Background()
	q := []ActionLogMatchQuery{
		{CallID: "uncovered-1", Route: "POST /v1/cluster/nodes/{id}/move"},
		{CallID: "found-2", Route: "POST /v1/cluster/nodes/{id}/move"},
		{CallID: "unknown-3", Route: "POST /v1/cluster/nodes/{id}/move"},
	}
	var asked askedCalls
	var hits atomic.Int32
	newer := matchPeer(t, ca, "gw-new", 0, answerBy(1_000), &asked)
	gone := httptest.NewTLSServer(http.NotFoundHandler())
	goneURL := gone.URL
	gone.Close()
	odd := tokenForwardServer(t, ca, "gw-odd", JoinRoleIngress, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_ = json.NewEncoder(w).Encode(ActionLogMatchResponse{})
	})).URL
	for _, tc := range []struct {
		name string
		old  string
		want string
	}{
		{"fails (500)", matchPeer(t, ca, "gw-old", http.StatusInternalServerError, nil, &asked), "unknown,found,unknown"},
		{"cannot be reached", goneURL, "unknown,found,unknown"},
		{"does not prove its role", gatewayPeer(t, ca, "gw-old", JoinRoleWorker, 0, &hits), "unknown,found,unknown"},
		{"answers wrong", odd, "unknown,found,unknown"},
		{"holds no index (503)", matchPeer(t, ca, "gw-old", http.StatusServiceUnavailable, nil, &asked), "uncovered,found,unknown"},
		{"has no match route (404)", matchPeer(t, ca, "gw-old", http.StatusNotFound, nil, &asked), "uncovered,found,unknown"},
	} {
		for range 4 {
			got, err := signingAgent(base, gw("gw-old", tc.old), gw("gw-new", newer)).MatchActionLogCalls(ctx, q)
			if err != nil {
				t.Fatalf("%s: %v", tc.name, err)
			}
			var states []string
			for _, a := range got {
				states = append(states, a.State)
			}
			if s := strings.Join(states, ","); s != tc.want {
				t.Fatalf("%s: %s, want %s", tc.name, s, tc.want)
			}
			if want := map[bool]int64{true: 1_000, false: 0}[got[0].State == ActionLogMatchUncovered]; got[0].IndexStartUnixMilli != want {
				t.Fatalf("%s: index start %d, want %d", tc.name, got[0].IndexStartUnixMilli, want)
			}
		}
	}
}

// The merge of one call's answers from two gateways, both ways round.
func TestMergeActionLogMatch(t *testing.T) {
	a := func(state string, start int64) ActionLogMatchAnswer {
		return ActionLogMatchAnswer{CallID: "c", State: state, IndexStartUnixMilli: start}
	}
	for _, tc := range []struct {
		name       string
		prev, next ActionLogMatchAnswer
		want       ActionLogMatchAnswer
	}{
		{"first answer", ActionLogMatchAnswer{}, a(ActionLogMatchUncovered, 7), a(ActionLogMatchUncovered, 7)},
		{"found wins over uncovered", a(ActionLogMatchUncovered, 7), a(ActionLogMatchFound, 0), a(ActionLogMatchFound, 0)},
		{"missing wins over unknown", a(ActionLogMatchUnknown, 0), a(ActionLogMatchMissing, 0), a(ActionLogMatchMissing, 0)},
		{"a decided answer stays", a(ActionLogMatchMissing, 0), a(ActionLogMatchFound, 0), a(ActionLogMatchMissing, 0)},
		{"unknown then uncovered waits", a(ActionLogMatchUnknown, 0), a(ActionLogMatchUncovered, 7), a(ActionLogMatchUnknown, 0)},
		{"uncovered then unknown waits", a(ActionLogMatchUncovered, 7), a(ActionLogMatchUnknown, 0), a(ActionLogMatchUnknown, 0)},
		{"the older start", a(ActionLogMatchUncovered, 7), a(ActionLogMatchUncovered, 3), a(ActionLogMatchUncovered, 3)},
		{"a newer start", a(ActionLogMatchUncovered, 3), a(ActionLogMatchUncovered, 7), a(ActionLogMatchUncovered, 3)},
		{"a start where there was none", a(ActionLogMatchUncovered, 0), a(ActionLogMatchUncovered, 7), a(ActionLogMatchUncovered, 7)},
		{"no start keeps the one there", a(ActionLogMatchUncovered, 7), a(ActionLogMatchUncovered, 0), a(ActionLogMatchUncovered, 7)},
	} {
		if got := mergeActionLogMatch(tc.prev, tc.next); got != tc.want {
			t.Errorf("%s: %+v, want %+v", tc.name, got, tc.want)
		}
	}
}

// CommandCallsStamped and CommandCallsTimed are the R2a and R2b gates as
// a node reads them; nil reads no.
func TestCommandCallsGates(t *testing.T) {
	var none *Agent
	if none.CommandCallsStamped() || none.CommandCallsTimed() {
		t.Fatal("a nil agent reads the cell as stamping its commands")
	}
}

// A call id carries the time its call began, and gives it back; an id
// with no time, or one that is not a call id, gives none.
func TestActionLogCallTime(t *testing.T) {
	at := time.UnixMilli(1_798_000_000_123)
	id := newActionLogCallIDAt(at)
	if !strings.HasPrefix(id, "call_") || len(id) != len("call_")+actionLogCallTimeHex+actionLogCallRandomHex {
		t.Fatalf("id %q", id)
	}
	if got, ok := ActionLogCallTime(id); !ok || !got.Equal(at) {
		t.Fatalf("time of %q = %v %v, want %v", id, got, ok, at)
	}
	if other := newActionLogCallIDAt(at); other == id || other[:len("call_")+actionLogCallTimeHex] != id[:len("call_")+actionLogCallTimeHex] {
		t.Fatalf("two ids at one time: %q %q; want the same time and new random digits", id, other)
	}
	if got, ok := ActionLogCallTime(NewActionLogCallID()); !ok || time.Since(got) > time.Minute || time.Since(got) < -time.Minute {
		t.Fatalf("a fresh id's time %v %v", got, ok)
	}
	for _, bad := range []string{
		"", "call_", "call_0123456789abcdef01234567", // an id from before the time
		"call_" + strings.Repeat("0", 12) + strings.Repeat("a", 24), // time 0
		"call_" + strings.Repeat("g", 36),                           // not hex
		"xall_" + id[5:],                                            // not a call id
		id + "0",                                                    // too long
	} {
		if got, ok := ActionLogCallTime(bad); ok {
			t.Errorf("%q has time %v", bad, got)
		}
	}
	if got, ok := ActionLogCallTime(newActionLogCallIDAt(time.UnixMilli(-5))); ok {
		t.Errorf("a time before 1970 reads back as %v", got)
	}
}
