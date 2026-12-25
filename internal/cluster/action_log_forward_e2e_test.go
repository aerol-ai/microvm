package cluster_test

import (
	"context"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/aerol-ai/microvm/internal/cluster"
	"github.com/aerol-ai/microvm/internal/config"
	"github.com/aerol-ai/microvm/internal/routetable"
	"github.com/aerol-ai/microvm/internal/service"
	"github.com/aerol-ai/microvm/internal/store"
	"github.com/aerol-ai/microvm/pkg/api"
)

// actionLogServer serves c's API as pkg/daemon does: a real service and
// API server, on the public side (the handler returned) and on c's mTLS
// internal listener, where peers forward to it.
func actionLogServer(t *testing.T, c *cluster.Cluster, cfg config.Config) http.Handler {
	t.Helper()
	logger := slog.New(slog.NewTextHandler(io.Discard, nil))
	st, err := store.Open(filepath.Join(t.TempDir(), cfg.NodeID+".db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = st.Close() })
	svc := service.New(cfg, logger, st, nil, nil, nil, nil, nil, nil)
	svc.AttachCluster(c)
	h := api.NewServer(logger, svc, nil, nil, cfg, "pat-token", nil).Handler()
	c.AttachInternalHandler(h)
	return h
}

// TestActionLogOneCallAcrossServers is two servers of a remote cell, each
// with its real API, service and edge, over real Raft and mTLS. An admin
// call on the follower that the leader carries out is one call in the
// log, under one id, whichever way it reaches the leader:
//
//   - a JSON write the follower's cluster sends the leader (tokens,
//     identity, quotas, warm pools, join tokens): the leader's raft
//     write logs the follower's call in its apply, and the follower's
//     edge writes the outcome;
//   - the whole request, which a handler sends to the leader (the rollout,
//     signing, a node gone, templates): the follower's edge writes its
//     intent (on an intent row) and outcome, the leader's write (if it
//     makes one) logs under the same id, and the leader's edge writes
//     nothing of its own.
//
// It reads the cell's log on the leader, where every event is.
func TestActionLogOneCallAcrossServers(t *testing.T) {
	leader, follower, leaderCfg, followerCfg := cluster.TwoServersOfARemoteCellForTest(t)
	leaderCfg.IdentityIssuerURL, followerCfg.IdentityIssuerURL = "https://cell.example", "https://cell.example"
	actionLogServer(t, leader, leaderCfg)
	h := actionLogServer(t, follower, followerCfg)

	for _, tc := range []struct {
		pattern, path, body string
		// applies: the leader makes a raft write for it here, so the log
		// has its in-apply event.
		applies bool
	}{
		// On a remote cell a server makes only an enrollment token (or the
		// operator's); a customer's token is made at a gateway (#2110).
		{"POST /v1/tokens", "/v1/tokens", `{"name":"join","role":"enrollment","team":"*","expires_in":"1d"}`, true},
		{"PUT /v1/identity/roles/{tag}", "/v1/identity/roles/dev?team=payments", `{"min_role":"runner"}`, true},
		{"PUT /v1/teams/{team}/quota", "/v1/teams/payments/quota", `{"max_sandboxes":5}`, true},
		{"PUT /v1/warm-pools/{image...}", "/v1/warm-pools/docker.io/library/alpine:3.20", `{"depth":1}`, true},
		{"POST /v1/cluster/join-tokens", "/v1/cluster/join-tokens", `{"role":"worker","ttl":"1h"}`, true},
		{"POST /v1/cluster/upgrade/stop", "/v1/cluster/upgrade/stop", "", false},
		{"POST /v1/cluster/upgrade/signing/start", "/v1/cluster/upgrade/signing/start", "", false},
		{"POST /v1/cluster/nodes/{id}/gone", "/v1/cluster/nodes/w-9/gone", "", false},
		{"POST /v1/templates/{id}/rebuild", "/v1/templates/tpl-1/rebuild", "", false},
	} {
		t.Run(tc.pattern, func(t *testing.T) {
			row, _ := routetable.Lookup(routetable.API, tc.pattern)
			if !row.ActionLog.Logs() {
				t.Fatalf("%q does not log", tc.pattern)
			}
			method, _, _ := strings.Cut(tc.pattern, " ")
			req := httptest.NewRequest(method, tc.path, strings.NewReader(tc.body))
			req.Header.Set("Authorization", "Bearer pat-token")
			if tc.body != "" {
				req.Header.Set("Content-Type", "application/json")
			}
			before := leader.ActionLogSince(0, 0).Last
			rec := httptest.NewRecorder()
			start := time.Now()
			h.ServeHTTP(rec, req)
			took := time.Since(start)
			if tc.applies && rec.Code/100 != 2 {
				t.Fatalf("answered %d: %s", rec.Code, strings.TrimSpace(rec.Body.String()))
			}
			var events []cluster.ActionLogEvent
			for _, e := range leader.ActionLogSince(before, 0).Events {
				// The log's own first event, written with the first call.
				if e.Action != cluster.ActionLogStarted {
					events = append(events, e)
				}
			}
			var phases []string
			for _, e := range events {
				phases = append(phases, e.Phase+" "+e.Status)
				if e.CallID != events[0].CallID || e.Route != tc.pattern {
					t.Errorf("an event of another call: %+v", e)
				}
			}
			// One intent on an intent row, the leader's in-apply event when it
			// wrote, and one outcome with the answer: no second call.
			var want []string
			if row.ActionLog == routetable.IntentOutcome {
				want = append(want, cluster.ActionLogPhaseIntent+" ")
			}
			if tc.applies || slices.Contains(phases, cluster.ActionLogPhaseInApply+" ") {
				want = append(want, cluster.ActionLogPhaseInApply+" ")
			}
			want = append(want, cluster.ActionLogPhaseOutcome+" "+strconv.Itoa(rec.Code))
			if strings.Join(phases, ",") != strings.Join(want, ",") {
				t.Fatalf("events %q, want %q (answered %d)", phases, want, rec.Code)
			}
			t.Logf("answered %d in %v: %q", rec.Code, took.Round(time.Millisecond), phases)
		})
	}

	// A join on the follower's join port (A2b): no edge runs there, so the
	// join makes its own call (join_action_log_test.go), and the follower's
	// JSON write to the leader carries it. The leader's admit logs it: one
	// in-apply event.
	t.Run("a join on the follower", func(t *testing.T) {
		before := leader.ActionLogSince(0, 0).Last
		tok := cluster.JoinAdmitForTest(t, follower, "w-joined")
		var got []cluster.ActionLogEvent
		for _, e := range leader.ActionLogSince(before, 0).Events {
			if e.Action != cluster.ActionLogStarted {
				got = append(got, e)
			}
		}
		if len(got) != 1 || got[0].Phase != cluster.ActionLogPhaseInApply || got[0].Route != "POST "+cluster.JoinPath ||
			got[0].Actor != tok || got[0].ActorKind != cluster.ActionLogActorJoinToken || got[0].Target != "w-joined" {
			t.Fatalf("events %+v, want one in-apply event of the join with token %s", got, tok)
		}
	})

	// What one event write costs, for the PR: the edge's own writes hold
	// the call's answer (pkg/api actionLogAppendTimeout).
	for _, c := range []*cluster.Cluster{leader, follower} {
		var worst, total time.Duration
		const n = 20
		for range n {
			start := time.Now()
			if err := c.AppendActionLog(context.Background(), cluster.ActionLogEvent{Phase: cluster.ActionLogPhaseOutcome,
				Action: "latency.probe", Actor: "test", Status: "200"}); err != nil {
				t.Fatal(err)
			}
			d := time.Since(start)
			total += d
			worst = max(worst, d)
		}
		t.Logf("one event write from %s: mean %v, worst %v over %d", c.SelfNodeID(), (total / n).Round(time.Microsecond), worst.Round(time.Microsecond), n)
	}
}
