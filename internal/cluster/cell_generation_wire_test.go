package cluster

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"testing"

	"github.com/aerol-ai/microvm/internal/config"
)

// fakeGenGate is a cellGenerationGate with a fixed view.
type fakeGenGate struct {
	hist  []CellGeneration
	ready bool
	// leaderErr is cellGenerationLeaderHistory's error (ErrNotLeader on a
	// follower); leaderHist, when set, is the history after the barrier
	// (a leader that had not applied the latest op when the request came).
	leaderErr  error
	leaderHist []CellGeneration
}

func (g *fakeGenGate) CellGenerationServing() (CellGeneration, bool, bool) {
	if len(g.hist) == 0 {
		return CellGeneration{}, false, g.ready
	}
	return g.hist[len(g.hist)-1], true, g.ready
}

func (g *fakeGenGate) cellGenerationLeaderHistory(context.Context) ([]CellGeneration, error) {
	if g.leaderErr != nil {
		return nil, g.leaderErr
	}
	if g.leaderHist != nil {
		return g.leaderHist, nil
	}
	return g.hist, nil
}

// TestInternalServerOuterStamp: a refusal before the rules (here the peer
// check, before membership is known) carries the id of a ready server,
// and none from a server that is not ready (review P3-6 on #2079).
func TestInternalServerOuterStamp(t *testing.T) {
	pool, tlsCert, err := generateTestCertForNode("node-outer-stamp")
	if err != nil {
		t.Fatalf("cert gen: %v", err)
	}
	ct := &ClusterTLS{nodeCert: tlsCert, caPool: pool}
	srv, err := startInternalServer("127.0.0.1:0", ct, func(context.Context, []byte) error { return nil }, slog.New(slog.NewTextHandler(io.Discard, nil)))
	if err != nil {
		t.Fatalf("start: %v", err)
	}
	defer srv.Close()
	client := &http.Client{Transport: &http.Transport{TLSClientConfig: ct.clientConfig()}}
	stamp := func() (int, string) {
		t.Helper()
		resp, err := client.Get("https://" + srv.Addr() + InternalReadIndexPath)
		if err != nil {
			t.Fatalf("get: %v", err)
		}
		defer resp.Body.Close()
		_, _ = io.Copy(io.Discard, resp.Body)
		return resp.StatusCode, resp.Header.Get(HeaderCellGeneration)
	}
	a := genID('a')
	hist := []CellGeneration{{ID: a, Reason: CellGenerationBootstrap, Index: 5}}

	srv.SetCellGenerationGate(&fakeGenGate{hist: hist, ready: true})
	if code, got := stamp(); code != http.StatusServiceUnavailable || got != a {
		t.Fatalf("ready server, peer refusal: status %d stamp %q, want 503 stamped %s", code, got, a)
	}
	srv.SetCellGenerationGate(&fakeGenGate{hist: hist, ready: false})
	if code, got := stamp(); code != http.StatusServiceUnavailable || got != "" {
		t.Fatalf("server not ready, peer refusal: status %d stamp %q, want 503 with no stamp", code, got)
	}
}

// TestInternalServerStampsEveryAnswer (#2223): a ready server stamps its
// id on every answer of the listener, also those no route of its own
// gives: a path no route knows (the delegated API's 404), a method a route
// does not take, and the redirect the mux answers itself for a path it
// cleans. A node that holds the id takes such an answer as its cell's and
// counts no no_header. A server that is not ready stamps none of them.
func TestInternalServerStampsEveryAnswer(t *testing.T) {
	pool, tlsCert, err := generateTestCertForNode("node-every-stamp")
	if err != nil {
		t.Fatalf("cert gen: %v", err)
	}
	ct := &ClusterTLS{nodeCert: tlsCert, caPool: pool}
	srv, err := startInternalServer("127.0.0.1:0", ct, func(context.Context, []byte) error { return nil }, slog.New(slog.NewTextHandler(io.Discard, nil)))
	if err != nil {
		t.Fatalf("start: %v", err)
	}
	defer srv.Close()
	srv.SetPeerAuthorizer(func(string) bool { return true })
	srv.SetExtraHandler(http.NotFoundHandler())
	client := &http.Client{
		Transport:     &http.Transport{TLSClientConfig: ct.clientConfig()},
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
	}
	a := genID('a')
	hist := []CellGeneration{{ID: a, Reason: CellGenerationBootstrap, Index: 5}}
	node, err := loadNodeCellGeneration(context.Background(), nil)
	if err != nil {
		t.Fatal(err)
	}
	if err := node.confirm(context.Background(), a, "none", false, ""); err != nil {
		t.Fatal(err)
	}

	// A server that is not ready refuses a node's request at its route
	// (rule 0: 503, unstamped); the mux's own redirect runs no route.
	for _, tc := range []struct {
		name, method, path     string
		status, notReadyStatus int
	}{
		{"a path no route knows", http.MethodGet, "/v1/cluster/internal/not-yet-a-route", http.StatusNotFound, http.StatusServiceUnavailable},
		{"a method the route does not take", http.MethodDelete, InternalReadIndexPath, http.StatusNotFound, http.StatusServiceUnavailable},
		{"a path the mux cleans", http.MethodGet, "/v1//sandboxes", http.StatusTemporaryRedirect, http.StatusTemporaryRedirect},
	} {
		for _, ready := range []bool{true, false} {
			srv.SetCellGenerationGate(&fakeGenGate{hist: hist, ready: ready})
			req, err := http.NewRequest(tc.method, "https://"+srv.Addr()+tc.path, nil)
			if err != nil {
				t.Fatal(err)
			}
			req.Header.Set(HeaderCellGenerationSeen, a)
			resp, err := client.Do(req)
			if err != nil {
				t.Fatalf("%s: %v", tc.name, err)
			}
			_, _ = io.Copy(io.Discard, resp.Body)
			_ = resp.Body.Close()
			got := resp.Header.Get(HeaderCellGeneration)
			want, wantStatus := "", tc.notReadyStatus
			if ready {
				want, wantStatus = a, tc.status
			}
			if resp.StatusCode != wantStatus || got != want {
				t.Errorf("%s, ready %v: status %d stamp %q, want %d stamped %q", tc.name, ready, resp.StatusCode, got, wantStatus, want)
			}
			if !ready {
				continue
			}
			before := expvarMapValue(cellGenerationNodeRefused, "no_header")
			if _, err := node.checkAnswer(resp.StatusCode, a, got); err != nil {
				t.Errorf("%s: the node refused its cell's answer: %v", tc.name, err)
			}
			if expvarMapValue(cellGenerationNodeRefused, "no_header") != before {
				t.Errorf("%s: the node counted its cell's answer as no_header", tc.name)
			}
		}
	}
}

// TestAdmitCellGeneration pins rules 0 to 5 (design note 2.2): which
// requests reach the handler, and that every mismatch, none included, is a
// stamped 503 that ran nothing (P2-1).
func TestAdmitCellGeneration(t *testing.T) {
	a, b := genID('a'), genID('b')
	first := []CellGeneration{{ID: a, Reason: CellGenerationBootstrap, Index: 5}}
	restored := []CellGeneration{first[0], {ID: b, From: a, CutIndex: 9, Reason: CellGenerationRestore, Index: 12}}
	cases := []struct {
		name      string
		gate      *fakeGenGate
		seen      string
		runs      bool
		status    int
		stamp     string
		key       string
		wantStart string
	}{
		{"no header: as before", &fakeGenGate{hist: first, ready: true}, "", true, 200, a, "", a},
		{"no header, not ready: as before", &fakeGenGate{hist: first}, "", true, 200, a, "", a},
		{"malformed", &fakeGenGate{hist: first, ready: true}, "abc", false, 400, a, "", ""},
		{"rule 0: not ready, unstamped", &fakeGenGate{hist: first}, a, false, 503, "", "not_ready", ""},
		{"rule 2: none, no id", &fakeGenGate{ready: true}, "none", true, 200, "", "", ""},
		{"rule 2: an id, no id here", &fakeGenGate{ready: true}, a, false, 503, "", "no_server_id", ""},
		{"rule 3: match", &fakeGenGate{hist: restored, ready: true}, b, true, 200, b, "", b},
		{"rule 4: follower", &fakeGenGate{hist: restored, ready: true, leaderErr: ErrNotLeader}, a, false, 503, b, "follower_503", ""},
		{"rule 4: follower, none", &fakeGenGate{hist: first, ready: true, leaderErr: ErrNotLeader}, "none", false, 503, a, "follower_503", ""},
		{"rule 5: barrier failed", &fakeGenGate{hist: restored, ready: true, leaderErr: fmt.Errorf("%w: x", ErrLeaderReadNotReady)}, a, false, 503, b, "barrier_failed", ""},
		{"rule 5: caught up", &fakeGenGate{hist: first, ready: true, leaderHist: restored}, b, true, 200, b, "leader_caught_up", b},
		{"rule 5: mismatch", &fakeGenGate{hist: restored, ready: true}, a, false, 503, b, "leader_503", ""},
		// The id moved during the barrier: the 503 names the id the node
		// must confirm, the one after it.
		{"rule 5: mismatch, moved under the barrier", &fakeGenGate{hist: first, ready: true, leaderHist: restored}, "none", false, 503, b, "leader_503", ""},
		{"rule 5: none at the first id runs nothing", &fakeGenGate{hist: first, ready: true}, "none", false, 503, a, "leader_503", ""},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			before := expvarMapValue(cellGenerationMismatch, tc.key)
			r := httptest.NewRequest(http.MethodGet, "/v1/cluster/internal/placements", nil)
			if tc.seen != "" {
				r.Header.Set(HeaderCellGenerationSeen, tc.seen)
			}
			w := httptest.NewRecorder()
			start, runs := admitCellGeneration(tc.gate, w, r, false)
			if runs {
				w.WriteHeader(http.StatusOK)
			}
			if runs != tc.runs || w.Code != tc.status {
				t.Fatalf("runs %v status %d, want %v %d (%s)", runs, w.Code, tc.runs, tc.status, w.Body.String())
			}
			if got := w.Header().Get(HeaderCellGeneration); got != tc.stamp {
				t.Fatalf("stamp %q, want %q", got, tc.stamp)
			}
			if start != tc.wantStart {
				t.Fatalf("start id %q, want %q", start, tc.wantStart)
			}
			if tc.status == 503 && w.Header().Get("Retry-After") != "1" {
				t.Fatal("a 503 with no Retry-After")
			}
			if tc.key != "" && expvarMapValue(cellGenerationMismatch, tc.key) != before+1 {
				t.Fatalf("key %s not counted", tc.key)
			}
		})
	}
}

// TestCellGenerationProbe: the probe is a leader call that answers the
// verdict and nothing else: adopt for none against a first id, reset with
// the cut after a restore, match for the current id; a follower, a leader
// with no id, a missing header and a failed barrier answer no verdict.
func TestCellGenerationProbe(t *testing.T) {
	a, b := genID('a'), genID('b')
	first := []CellGeneration{{ID: a, Reason: CellGenerationBootstrap, Index: 5}}
	restored := []CellGeneration{first[0], {ID: b, From: a, CutIndex: 9, Reason: CellGenerationRestore, Index: 12}}
	cases := []struct {
		name    string
		gate    *fakeGenGate
		seen    string
		status  int
		verdict string
		adopt   string
		cut     string
		root    string
	}{
		{"none, first id: adopt", &fakeGenGate{hist: first, ready: true}, "none", 200, "adopt", "1", "", "none"},
		{"none after a restore: reset", &fakeGenGate{hist: restored, ready: true}, "none", 200, "reset", "", "9", "9"},
		{"old id: reset", &fakeGenGate{hist: restored, ready: true}, a, 200, "reset", "", "9", "9"},
		{"unknown id: reset, unknown", &fakeGenGate{hist: restored, ready: true}, genID('c'), 200, "reset", "", "unknown", "9"},
		{"current id: match", &fakeGenGate{hist: restored, ready: true}, b, 200, "match", "", "", "9"},
		{"follower", &fakeGenGate{hist: restored, ready: true, leaderErr: ErrNotLeader}, a, 503, "", "", "", ""},
		{"barrier failed", &fakeGenGate{hist: restored, ready: true, leaderErr: fmt.Errorf("%w: x", ErrLeaderReadNotReady)}, a, 503, "", "", "", ""},
		{"no id yet", &fakeGenGate{ready: true}, "none", 503, "", "", "", ""},
		{"not ready", &fakeGenGate{hist: restored}, a, 503, "", "", "", ""},
		{"no header", &fakeGenGate{hist: restored, ready: true}, "", 400, "", "", "", ""},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			r := httptest.NewRequest(http.MethodGet, InternalCellGenerationPath, nil)
			if tc.seen != "" {
				r.Header.Set(HeaderCellGenerationSeen, tc.seen)
			}
			w := httptest.NewRecorder()
			if _, runs := admitCellGeneration(tc.gate, w, r, true); runs {
				t.Fatal("the probe reached a handler")
			}
			if w.Code != tc.status {
				t.Fatalf("status %d, want %d (%s)", w.Code, tc.status, w.Body.String())
			}
			if w.Header().Get(HeaderCellGenerationAdopt) != tc.adopt || w.Header().Get(HeaderCellGenerationCut) != tc.cut ||
				w.Header().Get(HeaderCellGenerationRootCut) != tc.root {
				t.Fatalf("headers %v", w.Header())
			}
			if tc.status != 200 {
				return
			}
			var ans cellGenerationProbeAnswer
			if err := json.NewDecoder(w.Body).Decode(&ans); err != nil || ans.Verdict != tc.verdict || ans.ID != tc.gate.hist[len(tc.gate.hist)-1].ID {
				t.Fatalf("answer %+v, %v", ans, err)
			}
			if w.Header().Get(HeaderCellGeneration) != ans.ID {
				t.Fatal("the probe's answer is not stamped with the current id")
			}
		})
	}
}

// TestCellGenerationMovedAndStraddle: a long-poll whose id moved answers
// 503 (it is a read); an answer whose handler ran is only counted, never
// converted (C3-2); a first id under a none request is the same history.
func TestCellGenerationMovedAndStraddle(t *testing.T) {
	a, b := genID('a'), genID('b')
	g := &fakeGenGate{hist: []CellGeneration{{ID: a, Reason: CellGenerationBootstrap}}, ready: true}
	c := &genGateClient{Noop: &Noop{}, fakeGenGate: g}
	ctx := ContextWithCellGenerationStart(context.Background(), a)
	if CellGenerationMoved(ctx, c) || CellGenerationMoved(context.Background(), c) || CellGenerationMoved(ctx, &Noop{}) {
		t.Fatal("moved with no move")
	}
	if CellGenerationMoved(ContextWithCellGenerationStart(context.Background(), ""), c) {
		t.Fatal("a first id under a none request counted as a move")
	}
	before := expvarMapValue(cellGenerationMismatch, "straddle")
	var logged []string
	logf := func(msg string, _ ...any) { logged = append(logged, msg) }
	checkCellGenerationStraddle(g, a, logf)
	checkCellGenerationStraddle(g, "", logf)
	if expvarMapValue(cellGenerationMismatch, "straddle") != before || len(logged) != 0 {
		t.Fatal("a straddle with no change was counted")
	}
	g.hist = append(g.hist, CellGeneration{ID: b, From: a, CutIndex: 3, Reason: CellGenerationRestore})
	if !CellGenerationMoved(ctx, c) {
		t.Fatal("a move under a long-poll was missed")
	}
	checkCellGenerationStraddle(g, a, logf)
	if expvarMapValue(cellGenerationMismatch, "straddle") != before+1 || len(logged) != 1 {
		t.Fatal("a straddle was not counted and logged")
	}
	w := httptest.NewRecorder()
	RefuseCellGenerationMoved(w)
	if w.Code != http.StatusServiceUnavailable || w.Header().Get("Retry-After") != "1" {
		t.Fatalf("moved answer %d %v", w.Code, w.Header())
	}
}

type genGateClient struct {
	*Noop
	*fakeGenGate
}

// TestInternalServerCellGenerationHelpers: a listener with no gate answers
// the probe 503 (it has no id to give) and every other route as before;
// the gate can be removed; errors go to the logger.
func TestInternalServerCellGenerationHelpers(t *testing.T) {
	pool, tlsCert, err := generateTestCertForNode("node-gen-helpers")
	if err != nil {
		t.Fatalf("cert gen: %v", err)
	}
	ct := &ClusterTLS{nodeCert: tlsCert, caPool: pool}
	srv, err := startInternalServer("127.0.0.1:0", ct, func(context.Context, []byte) error { return nil }, slog.New(slog.NewTextHandler(io.Discard, nil)))
	if err != nil {
		t.Fatalf("start: %v", err)
	}
	defer srv.Close()
	srv.SetPeerAuthorizer(func(string) bool { return true })
	client := &http.Client{Transport: &http.Transport{TLSClientConfig: ct.clientConfig()}}
	get := func(path string) (int, string, string) {
		t.Helper()
		req, _ := http.NewRequest(http.MethodGet, "https://"+srv.Addr()+path, nil)
		req.Header.Set(HeaderCellGenerationSeen, "none")
		resp, err := client.Do(req)
		if err != nil {
			t.Fatalf("get %s: %v", path, err)
		}
		defer resp.Body.Close()
		b, _ := io.ReadAll(resp.Body)
		return resp.StatusCode, string(b), resp.Header.Get(HeaderCellGeneration)
	}

	if code, body, _ := get(InternalCellGenerationPath); code != http.StatusServiceUnavailable || !strings.Contains(body, "no cell generation here") {
		t.Fatalf("probe with no gate: %d %q", code, body)
	}
	a := genID('a')
	srv.SetCellGenerationGate(&fakeGenGate{hist: []CellGeneration{{ID: a, Reason: CellGenerationBootstrap, Index: 5}}, ready: true})
	if code, _, stamp := get(InternalCellGenerationPath); code != http.StatusOK || stamp != a {
		t.Fatalf("probe with a gate: %d stamp %q", code, stamp)
	}
	srv.SetCellGenerationGate(nil)
	if code, _, stamp := get(InternalCellGenerationPath); code != http.StatusServiceUnavailable || stamp != "" {
		t.Fatalf("gate removed: %d stamp %q", code, stamp)
	}
	var nilSrv *internalServer
	nilSrv.SetCellGenerationGate(nil)

	var logged strings.Builder
	srv.logger = slog.New(slog.NewTextHandler(&logged, nil))
	srv.logError("cell generation: straddle", "id", a)
	if !strings.Contains(logged.String(), "straddle") {
		t.Fatalf("logError wrote %q", logged.String())
	}
	(&internalServer{}).logError("no logger: no panic")
}

// TestClusterCellGenerationEdges covers the server side's small paths: a
// marker file it cannot read, the loop on a server with no Raft, a lost
// race counted, a marker log with no logger, and the leader history on a
// follower.
func TestClusterCellGenerationEdges(t *testing.T) {
	dir := t.TempDir()
	if err := os.WriteFile(cellGenerationMarkerPath(dir), []byte("{not json"), 0o600); err != nil {
		t.Fatal(err)
	}
	c := &Cluster{cfg: config.Config{RaftDataDir: dir}, fsm: newPlacementFSM()}
	if err := c.loadCellGenerationMarker(); err == nil {
		t.Fatal("a corrupt marker loaded")
	}
	c.startCellGenerationLoop() // no Raft: returns, starts nothing
	if c.cellGen.stop != nil {
		t.Fatal("the loop started on a server with no Raft")
	}
	lost := expvarMapValue(cellGenerationProposals, "lost_race")
	c.countProposal(CellGenerationRestore, cellGenerationApplyResult{})
	if expvarMapValue(cellGenerationProposals, "lost_race") != lost+1 {
		t.Fatal("a proposal that changed nothing was not counted as a lost race")
	}
	logMarker(nil, "restore", &cellGenerationMarker{})
	if _, err := c.cellGenerationLeaderHistory(context.Background()); !errors.Is(err, ErrNotLeader) {
		t.Fatalf("history on a server that does not lead: %v", err)
	}
}
