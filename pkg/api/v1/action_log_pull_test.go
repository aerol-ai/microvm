package v1

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/aerol-ai/microvm/internal/cluster"
)

// The server type the routes find by a type assertion: a signature that
// drifts would turn the routes into 503s with no build error.
var _ actionLogCell = (*cluster.Cluster)(nil)

// actionLogStub is a server's cluster for the delivery routes: it answers
// a pull with page and a confirm with ans or err, and records what reached
// it. flat is a cell that serves no link; stale a follower cut off from
// its leader.
type actionLogStub struct {
	*cluster.Noop
	page        cluster.ActionLogPage
	ans         cluster.ActionLogConfirmAnswer
	err         error
	flat, stale bool
	pulls       []string
	confirms    []cluster.ActionLogConfirmRequest
}

func newActionLogStub() *actionLogStub {
	return &actionLogStub{Noop: cluster.NewNoop("srv-1", "http://srv-1", "")}
}

func (s *actionLogStub) ServesLink() bool         { return !s.flat }
func (s *actionLogStub) PlacementViewStale() bool { return s.stale }
func (s *actionLogStub) LookupMember(id string) (cluster.Member, bool) {
	return cluster.Member{NodeID: id, Alive: true}, true
}

func (s *actionLogStub) ActionLogSince(since uint64, limit int) cluster.ActionLogPage {
	s.pulls = append(s.pulls, fmt.Sprintf("%d/%d", since, limit))
	return s.page
}

func (s *actionLogStub) ConfirmActionLog(_ context.Context, through uint64, head string) (cluster.ActionLogConfirmAnswer, error) {
	s.confirms = append(s.confirms, cluster.ActionLogConfirmRequest{Through: through, Head: head})
	return s.ans, s.err
}

func pullActionLog(h *handlers, id, role, query string) *httptest.ResponseRecorder {
	rr := httptest.NewRecorder()
	h.clusterInternalActionLog(rr, asRolePeer(httptest.NewRequest(http.MethodGet, cluster.PublicInternalActionLogPath+query, nil), id, role))
	return rr
}

func confirmActionLog(h *handlers, id, role, body string) *httptest.ResponseRecorder {
	rr := httptest.NewRecorder()
	h.clusterInternalActionLogConfirm(rr, asRolePeer(httptest.NewRequest(http.MethodPost, cluster.PublicInternalActionLogConfirmPath, strings.NewReader(body)), id, role))
	return rr
}

// Only a gateway's certificate reads or confirms the action log: a worker
// (tenant code runs there), a server and a certificate that names no role
// are refused before anything reaches the cluster.
func TestActionLogRoutesOnlyForAGateway(t *testing.T) {
	stub := newActionLogStub()
	stub.page = cluster.ActionLogPage{Last: 2, Events: []cluster.ActionLogEvent{{Seq: 2, Action: "drain"}}}
	stub.ans = cluster.ActionLogConfirmAnswer{Trimmed: 2}
	h := newOwnedRecoveryHandlers(t, stub)
	for _, tc := range []struct {
		id, role string
		want     int
	}{
		{"wkr-1", cluster.JoinRoleWorker, http.StatusForbidden},
		{"srv-2", cluster.JoinRoleServer, http.StatusForbidden},
		{"old-1", "", http.StatusForbidden},
		{"gw-1", cluster.JoinRoleIngress, http.StatusOK},
	} {
		pulls, confirms := len(stub.pulls), len(stub.confirms)
		pull := pullActionLog(h, tc.id, tc.role, "?since=1&limit=10")
		confirm := confirmActionLog(h, tc.id, tc.role, `{"through":2,"head":"h2"}`)
		if pull.Code != tc.want || confirm.Code != tc.want {
			t.Fatalf("%s (%q): pull %d %s, confirm %d %s; want %d", tc.id, tc.role,
				pull.Code, pull.Body.String(), confirm.Code, confirm.Body.String(), tc.want)
		}
		if tc.want == http.StatusForbidden && (len(stub.pulls) != pulls || len(stub.confirms) != confirms) {
			t.Fatalf("%s (%q): a refused caller reached the cluster", tc.id, tc.role)
		}
	}
	if len(stub.pulls) != 1 || stub.pulls[0] != "1/10" {
		t.Fatalf("pulls = %v, want the gateway's since=1 limit=10", stub.pulls)
	}
	if len(stub.confirms) != 1 || stub.confirms[0] != (cluster.ActionLogConfirmRequest{Through: 2, Head: "h2"}) {
		t.Fatalf("confirms = %+v, want the gateway's", stub.confirms)
	}
}

// The pull answers the page as the cell holds it; a pull with no limit
// asks for the default page.
func TestActionLogPullAnswersThePage(t *testing.T) {
	stub := newActionLogStub()
	stub.page = cluster.ActionLogPage{Last: 7, Head: "h7", Confirmed: 5, Exporting: true, Held: 2, Bytes: 600,
		Events: []cluster.ActionLogEvent{{Seq: 6, Hash: "h6"}, {Seq: 7, Hash: "h7"}}}
	rr := pullActionLog(newOwnedRecoveryHandlers(t, stub), "gw-1", cluster.JoinRoleIngress, "?since=5")
	if rr.Code != http.StatusOK {
		t.Fatalf("pull = %d %s", rr.Code, rr.Body.String())
	}
	var got cluster.ActionLogPage
	if err := json.Unmarshal(rr.Body.Bytes(), &got); err != nil {
		t.Fatal(err)
	}
	if got.Last != 7 || got.Head != "h7" || got.Confirmed != 5 || !got.Exporting || len(got.Events) != 2 || got.Events[1].Hash != "h7" {
		t.Fatalf("page = %+v", got)
	}
	if stub.pulls[0] != "5/0" {
		t.Fatalf("pull reached the cluster as %q, want since 5 and the default limit", stub.pulls[0])
	}
}

// What the routes refuse before the cluster: a flat cluster (404, as a
// server from before the pull answers), a bad cursor or limit (400), a
// follower cut off from its leader (503: read the next server), a bad
// body (400), and a node that holds no placement state (503).
func TestActionLogRoutesRefusals(t *testing.T) {
	flat := newActionLogStub()
	flat.flat = true
	h := newOwnedRecoveryHandlers(t, flat)
	if rr := pullActionLog(h, "gw-1", cluster.JoinRoleIngress, "?since=0"); rr.Code != http.StatusNotFound ||
		!strings.Contains(rr.Body.String(), cluster.ErrActionLogOff.Error()) {
		t.Fatalf("pull on a flat cluster = %d %s", rr.Code, rr.Body.String())
	}
	if rr := confirmActionLog(h, "gw-1", cluster.JoinRoleIngress, `{"through":1,"head":"h"}`); rr.Code != http.StatusNotFound {
		t.Fatalf("confirm on a flat cluster = %d %s", rr.Code, rr.Body.String())
	}
	if len(flat.pulls)+len(flat.confirms) != 0 {
		t.Fatal("a flat cluster's routes reached the cluster")
	}

	stub := newActionLogStub()
	h = newOwnedRecoveryHandlers(t, stub)
	for _, q := range []string{"", "?since=x", "?since=-1", "?since=1&limit=x", "?since=1&limit=-2"} {
		if rr := pullActionLog(h, "gw-1", cluster.JoinRoleIngress, q); rr.Code != http.StatusBadRequest {
			t.Fatalf("pull %q = %d %s, want 400", q, rr.Code, rr.Body.String())
		}
	}
	if rr := confirmActionLog(h, "gw-1", cluster.JoinRoleIngress, `{"through":`); rr.Code != http.StatusBadRequest {
		t.Fatalf("confirm with a bad body = %d %s", rr.Code, rr.Body.String())
	}
	stub.stale = true
	if rr := pullActionLog(h, "gw-1", cluster.JoinRoleIngress, "?since=0"); rr.Code != http.StatusServiceUnavailable {
		t.Fatalf("pull on a cut-off follower = %d %s, want 503", rr.Code, rr.Body.String())
	}
	if len(stub.pulls)+len(stub.confirms) != 0 {
		t.Fatal("a refused call reached the cluster")
	}

	noState := newOwnedRecoveryHandlers(t, cluster.NewNoop("w-1", "http://w-1", ""))
	if rr := pullActionLog(noState, "gw-1", cluster.JoinRoleIngress, "?since=0"); rr.Code != http.StatusServiceUnavailable {
		t.Fatalf("pull on a node with no placement state = %d %s", rr.Code, rr.Body.String())
	}
}

// A refused confirm keeps its meaning on the wire (Agent.ConfirmActionLog
// restores the sentinels): 404 from a cell that writes no action log, 409
// for a number the outbox does not hold, 503 for what a retry on another
// server may fix.
func TestActionLogConfirmStatus(t *testing.T) {
	for _, tc := range []struct {
		err  error
		want int
	}{
		{cluster.ErrActionLogOff, http.StatusNotFound},
		{fmt.Errorf("cluster: fsm apply: %w: 9", cluster.ErrActionLogConfirm), http.StatusConflict},
		{cluster.ErrNotLeader, http.StatusServiceUnavailable},
		{fmt.Errorf("%w: below the gate", cluster.ErrClusterVersion), http.StatusServiceUnavailable},
		{errors.New("raft: timed out"), http.StatusServiceUnavailable},
	} {
		stub := newActionLogStub()
		stub.err = tc.err
		if rr := confirmActionLog(newOwnedRecoveryHandlers(t, stub), "gw-1", cluster.JoinRoleIngress, `{"through":1,"head":"h"}`); rr.Code != tc.want {
			t.Fatalf("%v = %d %s, want %d", tc.err, rr.Code, rr.Body.String(), tc.want)
		}
	}
	stub := newActionLogStub()
	stub.ans = cluster.ActionLogConfirmAnswer{Fork: true}
	rr := confirmActionLog(newOwnedRecoveryHandlers(t, stub), "gw-1", cluster.JoinRoleIngress, `{"through":1,"head":"h"}`)
	var got cluster.ActionLogConfirmAnswer
	if rr.Code != http.StatusOK || json.Unmarshal(rr.Body.Bytes(), &got) != nil || !got.Fork {
		t.Fatalf("a fork answer = %d %s", rr.Code, rr.Body.String())
	}
}
