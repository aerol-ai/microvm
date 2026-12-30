package v1

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/aerol-ai/microvm/internal/cluster"
	"github.com/aerol-ai/microvm/internal/config"
	"github.com/aerol-ai/microvm/internal/service"
	"github.com/aerol-ai/microvm/internal/store"
)

// evacuateRoute made call-1's event: the route of a command that moves a
// node's sandboxes.
const evacuateRoute = "POST /v1/cluster/nodes/{id}/evacuate"

// matchHandlers is a remote gateway's handlers over a real store, with
// its index holding call-1 at 4, on evacuateRoute, when indexed.
func matchHandlers(t *testing.T, role string, indexed bool, closed bool) *handlers {
	t.Helper()
	st, err := store.Open(filepath.Join(t.TempDir(), "state.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = st.Close() })
	if indexed {
		now := time.Now()
		if err := st.IndexActionLogCalls(context.Background(), store.ActionLogIndexPass{Cell: "cell-a", Started: now, Now: now,
			Entries: []store.ActionLogCallIndexEntry{{CallID: "call-1", Route: evacuateRoute, Seq: 4}}}); err != nil {
			t.Fatal(err)
		}
	}
	if closed {
		_ = st.Close()
	}
	logger := slog.New(slog.NewTextHandler(io.Discard, nil))
	svc := service.New(config.Config{EnableCluster: true, NodeRole: role, ClusterOrchestratorRemote: true}, logger, st, nil, nil, nil, nil, nil, nil)
	svc.AttachCluster(cluster.NewNoop("gw-1", "http://gw-1", ""))
	return &handlers{deps: Deps{Service: svc, Logger: logger}}
}

func askMatch(h *handlers, id, role, body string) *httptest.ResponseRecorder {
	rr := httptest.NewRecorder()
	h.clusterInternalActionLogMatch(rr, asRolePeer(httptest.NewRequest(http.MethodPost, cluster.PublicInternalActionLogMatchPath, strings.NewReader(body)), id, role))
	return rr
}

// A gateway answers a worker or another gateway, never a server or a
// certificate that names no role. It refuses a body it cannot read or
// that asks too much, answers 503 with no index (the node asks the next
// gateway), and 500 when its store fails. The answer names the route of
// the event it found.
func TestActionLogMatchRoute(t *testing.T) {
	body := `{"calls":[{"call_id":"call-1","route":"POST /v1/cluster/nodes/{id}/move"},{"call_id":"call-2"}]}`
	h := matchHandlers(t, config.NodeRoleIngress, true, false)
	for _, tc := range []struct {
		id, role string
		want     int
	}{
		{"wkr-1", cluster.JoinRoleWorker, http.StatusOK},
		{"gw-2", cluster.JoinRoleIngress, http.StatusOK},
		{"srv-1", cluster.JoinRoleServer, http.StatusForbidden},
		{"old-1", "", http.StatusForbidden},
	} {
		rr := askMatch(h, tc.id, tc.role, body)
		if rr.Code != tc.want {
			t.Fatalf("%s (%q): %d %s", tc.id, tc.role, rr.Code, rr.Body.String())
		}
		if tc.want != http.StatusOK {
			continue
		}
		var out cluster.ActionLogMatchResponse
		if err := json.Unmarshal(rr.Body.Bytes(), &out); err != nil || len(out.Answers) != 2 ||
			out.Answers[0] != (cluster.ActionLogMatchAnswer{CallID: "call-1", State: cluster.ActionLogMatchFound, Seq: 4, Route: evacuateRoute}) ||
			out.Answers[1].State != cluster.ActionLogMatchUnknown {
			t.Fatalf("answer = %s, %v", rr.Body.String(), err)
		}
	}

	if rr := askMatch(h, "wkr-1", cluster.JoinRoleWorker, "{"); rr.Code != http.StatusBadRequest {
		t.Fatalf("a bad body = %d", rr.Code)
	}
	many := `{"calls":[` + strings.Repeat(`{"call_id":"c"},`, cluster.ActionLogMatchMax) + `{"call_id":"c"}]}`
	if rr := askMatch(h, "wkr-1", cluster.JoinRoleWorker, many); rr.Code != http.StatusBadRequest || !strings.Contains(rr.Body.String(), fmt.Sprint(cluster.ActionLogMatchMax)) {
		t.Fatalf("too many calls = %d %s", rr.Code, rr.Body.String())
	}
	if rr := askMatch(matchHandlers(t, config.NodeRoleIngress, false, false), "wkr-1", cluster.JoinRoleWorker, body); rr.Code != http.StatusServiceUnavailable {
		t.Fatalf("no index = %d", rr.Code)
	}
	if rr := askMatch(matchHandlers(t, config.NodeRoleWorker, true, false), "wkr-1", cluster.JoinRoleWorker, body); rr.Code != http.StatusServiceUnavailable {
		t.Fatalf("a worker asked = %d", rr.Code)
	}
	if rr := askMatch(matchHandlers(t, config.NodeRoleIngress, true, true), "wkr-1", cluster.JoinRoleWorker, body); rr.Code != http.StatusInternalServerError {
		t.Fatalf("a closed store = %d %s", rr.Code, rr.Body.String())
	}
}
