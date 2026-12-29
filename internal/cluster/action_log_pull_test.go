package cluster

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"strconv"
	"testing"
	"time"
)

// actionLogPullHandler serves the two delivery routes from c the way
// pkg/api's handlers do (their role and link checks are tested there), so
// a gateway's calls reach a real leader over the link.
func actionLogPullHandler(c *Cluster) http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("GET "+PublicInternalActionLogPath, func(w http.ResponseWriter, r *http.Request) {
		since, _ := strconv.ParseUint(r.URL.Query().Get("since"), 10, 64)
		limit, _ := strconv.Atoi(r.URL.Query().Get("limit"))
		_ = json.NewEncoder(w).Encode(c.ActionLogSince(since, limit))
	})
	mux.HandleFunc("POST "+PublicInternalActionLogConfirmPath, func(w http.ResponseWriter, r *http.Request) {
		var req ActionLogConfirmRequest
		_ = json.NewDecoder(r.Body).Decode(&req)
		out, err := c.ConfirmActionLog(r.Context(), req.Through, req.Head)
		switch {
		case errors.Is(err, ErrActionLogConfirm):
			http.Error(w, err.Error(), http.StatusConflict)
		case err != nil:
			http.Error(w, err.Error(), http.StatusServiceUnavailable)
		default:
			_ = json.NewEncoder(w).Encode(out)
		}
	})
	return mux
}

// A remote cell's gateway pulls the action log over the link, checks its
// chain from the first event, and confirms: the leader drops what the
// confirm covers, a confirm at or below the last one changes nothing, a
// wrong hash is a fork and drops nothing, and a number the outbox does
// not hold comes back as ErrActionLogConfirm across the hop. A cell that
// answers 404 (no link, or a server from before the pull) reads as
// ErrActionLogOff on both calls.
func TestActionLogPullAndConfirmOverTheLink(t *testing.T) {
	rc := startRemoteCell(t, http.NotFoundHandler())
	writeActiveVersionForTest(t, rc.orch)
	rc.orch.internalServer.SetExtraHandler(actionLogPullHandler(rc.orch))
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	for _, a := range []string{"cordon", "drain", "uncordon"} {
		if err := rc.orch.AppendActionLog(ctx, *alEvent(ActionLogPhaseOutcome, a)); err != nil {
			t.Fatalf("append %s: %v", a, err)
		}
	}

	var page ActionLogPage
	linkWaitLong(t, "the gateway's first pull", func() bool {
		var err error
		page, err = rc.gw.FetchActionLog(ctx, 0, 0)
		return err == nil && len(page.Events) == 4
	})
	if page.Last != 4 || page.Confirmed != 0 || page.Exporting || page.Events[0].Action != ActionLogStarted {
		t.Fatalf("first pull = last %d confirmed %d exporting %v first %q, want 4 events from the started event",
			page.Last, page.Confirmed, page.Exporting, page.Events[0].Action)
	}
	prev := ""
	for _, e := range page.Events {
		if !ActionLogEventChains(prev, e) {
			t.Fatalf("event %d does not chain on the gateway's side", e.Seq)
		}
		prev = e.Hash
	}
	if got, _ := rc.gw.FetchActionLog(ctx, 3, 1); len(got.Events) != 1 || got.Events[0].Seq != 4 {
		t.Fatalf("a pull after 3 with limit 1 = %+v, want event 4 alone", got.Events)
	}

	ans, err := rc.gw.ConfirmActionLog(ctx, 2, page.Events[1].Hash)
	if err != nil || ans.Trimmed != 2 || ans.Fork {
		t.Fatalf("confirm 2 = %+v, %v; want 2 trimmed", ans, err)
	}
	after, err := rc.gw.FetchActionLog(ctx, 0, 0)
	if err != nil || after.Confirmed != 2 || !after.Exporting || len(after.Events) != 2 || after.Events[0].Seq != 3 {
		t.Fatalf("pull after the confirm = %+v, %v; want events 3-4, confirmed 2, exporting", after, err)
	}
	if ans, err := rc.gw.ConfirmActionLog(ctx, 2, page.Events[1].Hash); err != nil || ans != (ActionLogConfirmAnswer{}) {
		t.Fatalf("a second confirm of 2 = %+v, %v; want nothing trimmed and no error", ans, err)
	}
	if ans, err := rc.gw.ConfirmActionLog(ctx, 4, "not-the-hash"); err != nil || !ans.Fork || ans.Trimmed != 0 {
		t.Fatalf("a confirm with another hash = %+v, %v; want a fork that trims nothing", ans, err)
	}
	if page, _ := rc.gw.FetchActionLog(ctx, 0, 0); page.Forks != 1 || len(page.Events) != 2 {
		t.Fatalf("after the fork: forks %d, %d events; want 1 fork and both events kept", page.Forks, len(page.Events))
	}
	if _, err := rc.gw.ConfirmActionLog(ctx, 99, "x"); !errors.Is(err, ErrActionLogConfirm) {
		t.Fatalf("a confirm past the last event = %v, want ErrActionLogConfirm across the hop", err)
	}

	rc.orch.internalServer.SetExtraHandler(http.NotFoundHandler())
	if _, err := rc.gw.FetchActionLog(ctx, 0, 0); !errors.Is(err, ErrActionLogOff) {
		t.Fatalf("a pull from a cell that answers 404 = %v, want ErrActionLogOff", err)
	}
	if _, err := rc.gw.ConfirmActionLog(ctx, 4, page.Events[3].Hash); !errors.Is(err, ErrActionLogOff) {
		t.Fatalf("a confirm to a cell that answers 404 = %v, want ErrActionLogOff", err)
	}
	rc.orch.internalServer.SetExtraHandler(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		http.Error(w, "broken", http.StatusInternalServerError)
	}))
	if _, err := rc.gw.ConfirmActionLog(ctx, 4, page.Events[3].Hash); err == nil || errors.Is(err, ErrActionLogConfirm) || errors.Is(err, ErrActionLogOff) {
		t.Fatalf("a confirm the cell fails = %v, want the plain error", err)
	}
	if _, err := rc.gw.FetchActionLog(ctx, 0, 0); err == nil || errors.Is(err, ErrActionLogOff) {
		t.Fatalf("a pull the cell fails = %v, want the plain error", err)
	}
}

// The leader's checks before a confirm's write: a cell with no link
// writes no action log, a confirm must name an event and its hash, and a
// confirm at or below the last one is answered with no Raft write.
func TestConfirmActionLogLeaderChecks(t *testing.T) {
	flat, closeFlat := newTestCluster(t, "flat-confirm", true, nil)
	defer closeFlat()
	waitForLeader(t, flat, 10*time.Second)
	ctx := context.Background()
	if _, err := flat.ConfirmActionLog(ctx, 1, "h"); !errors.Is(err, ErrActionLogOff) {
		t.Fatalf("a confirm on a flat cluster = %v, want ErrActionLogOff", err)
	}

	b := newBrakeCell(t, 0, true, nil)
	c := b.c
	writeActiveVersionForTest(t, c)
	if err := c.AppendActionLog(ctx, *alEvent(ActionLogPhaseOutcome, "drain")); err != nil {
		t.Fatal(err)
	}
	page := c.ActionLogSince(0, 0)
	if len(page.Events) != 2 {
		t.Fatalf("outbox holds %d events, want the started event and the drain", len(page.Events))
	}
	for _, tc := range []struct {
		through uint64
		head    string
	}{{0, page.Events[0].Hash}, {1, ""}, {1, "  "}} {
		if _, err := c.ConfirmActionLog(ctx, tc.through, tc.head); !errors.Is(err, ErrActionLogConfirm) {
			t.Fatalf("confirm(%d, %q) = %v, want ErrActionLogConfirm", tc.through, tc.head, err)
		}
	}
	if ans, err := c.ConfirmActionLog(ctx, 1, page.Events[0].Hash); err != nil || ans.Trimmed != 1 {
		t.Fatalf("confirm 1 = %+v, %v", ans, err)
	}
	// At or below the last confirm the leader answers itself: even a
	// hash that is not the outbox's is no fork there.
	if ans, err := c.ConfirmActionLog(ctx, 1, "anything"); err != nil || ans != (ActionLogConfirmAnswer{}) {
		t.Fatalf("a repeated confirm = %+v, %v; want nothing", ans, err)
	}
	if got := c.ActionLogSince(0, 0); got.Forks != 0 || got.Confirmed != 1 || len(got.Events) != 1 {
		t.Fatalf("after a repeated confirm: forks %d confirmed %d events %d", got.Forks, got.Confirmed, len(got.Events))
	}
}

// A follower of a remote cell refuses a confirm: only the leader proposes
// it, and the gateway tries the next server.
func TestConfirmActionLogOnAFollower(t *testing.T) {
	_, follower, _, _ := TwoServersOfARemoteCellForTest(t)
	if _, err := follower.ConfirmActionLog(context.Background(), 1, "h"); !errors.Is(err, ErrNotLeader) {
		t.Fatalf("a confirm on a follower = %v, want ErrNotLeader", err)
	}
}

// The chain helpers a reader uses: an honest event chains after the hash
// before it, and fails after any other; a changed field, another encoding
// version and a gap marker never chain. End is a gap marker's last number.
func TestActionLogChainHelpers(t *testing.T) {
	e := ActionLogEvent{Seq: 1, V: actionLogEncodingV1, At: alT0, Phase: ActionLogPhaseOutcome, Action: "drain", Actor: "alice"}
	e.Hash = ActionLogChainHash("", e)
	if e.Hash != actionLogHash("", e) || !ActionLogEventChains("", e) {
		t.Fatal("an honest first event does not chain")
	}
	if ActionLogEventChains("other", e) {
		t.Fatal("an event chains after a hash that is not the one before it")
	}
	changed := e
	changed.Reason = "added later"
	if ActionLogEventChains("", changed) {
		t.Fatal("a changed event still chains")
	}
	v2 := e
	v2.V = 2
	if ActionLogEventChains("", v2) {
		t.Fatal("an event of another encoding chains")
	}
	gap := ActionLogEvent{Seq: 3, GapTo: 7, Phase: ActionLogPhaseGap, V: actionLogEncodingV1}
	gap.Hash = ActionLogChainHash("", gap)
	if ActionLogEventChains("", gap) || gap.End() != 7 || e.End() != 1 {
		t.Fatalf("gap marker chains or End is wrong: gap end %d, event end %d", gap.End(), e.End())
	}
}

// A gateway sets the outbox gauges from its pull, with the server's rule:
// the warning only with Exporting set and half of either cap held.
func TestPublishActionLogPage(t *testing.T) {
	t.Cleanup(func() { publishActionLogPage(ActionLogPage{}) })
	for _, tc := range []struct {
		name string
		p    ActionLogPage
		warn int64
	}{
		{"quiet", ActionLogPage{Held: 3, Bytes: 900, Exporting: true}, 0},
		{"half the events", ActionLogPage{Held: actionLogMaxEvents / 2, Exporting: true}, 1},
		{"half the bytes", ActionLogPage{Bytes: actionLogMaxBytes / 2, Exporting: true}, 1},
		{"full but no export", ActionLogPage{Held: actionLogMaxEvents, GapEvents: 4, Forks: 2}, 0},
	} {
		publishActionLogPage(tc.p)
		exporting := int64(0)
		if tc.p.Exporting {
			exporting = 1
		}
		if actionLogEventsGauge.Value() != int64(tc.p.Held) || actionLogBytesGauge.Value() != int64(tc.p.Bytes) ||
			actionLogExportingGauge.Value() != exporting || actionLogWarningGauge.Value() != tc.warn ||
			actionLogGapGauge.Value() != int64(tc.p.GapEvents) || actionLogForkGauge.Value() != int64(tc.p.Forks) {
			t.Fatalf("%s: gauges events %d bytes %d exporting %d warning %d gap %d fork %d", tc.name,
				actionLogEventsGauge.Value(), actionLogBytesGauge.Value(), actionLogExportingGauge.Value(),
				actionLogWarningGauge.Value(), actionLogGapGauge.Value(), actionLogForkGauge.Value())
		}
	}
}
