package v1

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/aerol-ai/microvm/internal/cluster"
	"github.com/aerol-ai/microvm/internal/config"
	"github.com/aerol-ai/microvm/internal/service"
	"github.com/aerol-ai/microvm/pkg/controlplane"
)

// unplacedStubCluster is a server that lists what a restore left.
type unplacedStubCluster struct {
	*staleReadStubCluster
	err    error
	filter cluster.UnplacedFilter
}

func (c *unplacedStubCluster) UnplacedRows(_ context.Context, f cluster.UnplacedFilter) (cluster.UnplacedList, error) {
	c.filter = f
	if c.err != nil {
		return cluster.UnplacedList{}, c.err
	}
	return cluster.UnplacedList{Generation: "gen-b", Restored: true, Next: "next-1",
		Rows: []cluster.UnplacedRow{{SandboxID: "sb-1", NodeID: "wkr-1", Reason: cluster.UnplacedReasonNotHeld, Source: cluster.UnplacedSourceCell}}}, nil
}

// TestClusterUnplacedRoute: the query reaches the list as a filter; a bad
// limit or cursor is 400; outside cluster mode the list is empty.
func TestClusterUnplacedRoute(t *testing.T) {
	stub := func(err error) *unplacedStubCluster {
		return &unplacedStubCluster{staleReadStubCluster: &staleReadStubCluster{Noop: cluster.NewNoop("srv", "", "")}, err: err}
	}
	for _, tc := range []struct {
		name  string
		c     *unplacedStubCluster
		query string
		want  int
	}{
		{name: "list", c: stub(nil), query: "?node=wkr-1&reason=not_held&after=abc&limit=50", want: http.StatusOK},
		{name: "no query", c: stub(nil), want: http.StatusOK},
		{name: "a bad limit", c: stub(nil), query: "?limit=x", want: http.StatusBadRequest},
		{name: "a zero limit", c: stub(nil), query: "?limit=0", want: http.StatusBadRequest},
		{name: "a bad cursor", c: stub(cluster.ErrUnplacedCursor), query: "?after=zz", want: http.StatusBadRequest},
		{name: "another error", c: stub(errors.New("boom")), want: http.StatusInternalServerError},
	} {
		t.Run(tc.name, func(t *testing.T) {
			h := placementChangesHandlers(t, tc.c)
			rr := httptest.NewRecorder()
			h.clusterUnplaced(rr, httptest.NewRequest(http.MethodGet, PathPrefix+"/cluster/unplaced"+tc.query, nil))
			if rr.Code != tc.want {
				t.Fatalf("status = %d, want %d; body=%s", rr.Code, tc.want, rr.Body.String())
			}
			if tc.want != http.StatusOK {
				return
			}
			var got cluster.UnplacedList
			if err := json.Unmarshal(rr.Body.Bytes(), &got); err != nil || len(got.Rows) != 1 || got.Next != "next-1" {
				t.Fatalf("body = %s %v", rr.Body.String(), err)
			}
			if tc.name == "list" && tc.c.filter != (cluster.UnplacedFilter{NodeID: "wkr-1", Reason: "not_held", After: "abc", Limit: 50}) {
				t.Fatalf("filter = %+v", tc.c.filter)
			}
		})
	}

	// A worker or gateway holds no placement state: the route sends the
	// call to a server, never answers an empty list itself (#2189 review,
	// C13). A server answers.
	for role, wantSent := range map[string]bool{config.NodeRoleWorker: true, config.NodeRoleIngress: true, config.NodeRoleServer: false} {
		logger := slog.New(slog.NewTextHandler(io.Discard, nil))
		svc := service.New(config.Config{EnableCluster: true, NodeRole: role}, logger, nil, nil, nil, nil, nil, nil, nil)
		rec := &forwardRecorder{Noop: cluster.NewNoop("self-1", "http://self-1", "")}
		svc.AttachCluster(rec)
		mux := http.NewServeMux()
		RegisterRoutes(mux, Deps{Service: svc, Logger: logger, Auth: func(next http.Handler) http.Handler {
			return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				next.ServeHTTP(w, r.WithContext(controlplane.ContextWithAccess(r.Context(), controlplane.OperatorAccess())))
			})
		}})
		req := httptest.NewRequest(http.MethodGet, PathPrefix+"/cluster/unplaced?node=wkr-1", nil)
		req.Header.Set("Authorization", "Bearer operator")
		rr := httptest.NewRecorder()
		mux.ServeHTTP(rr, req)
		sent := len(rec.sent) == 1 && rec.sent[0] == "GET "+PathPrefix+"/cluster/unplaced"
		if sent != wantSent || (wantSent && rr.Code != http.StatusTeapot) || (!wantSent && rr.Code != http.StatusOK) {
			t.Errorf("%s: %d sent=%v %v", role, rr.Code, sent, rec.sent)
		}
	}

	// Outside cluster mode there is nothing a restore left.
	rr := httptest.NewRecorder()
	placementChangesHandlers(t, nil).clusterUnplaced(rr, httptest.NewRequest(http.MethodGet, PathPrefix+"/cluster/unplaced", nil))
	var got cluster.UnplacedList
	if rr.Code != http.StatusOK || json.Unmarshal(rr.Body.Bytes(), &got) != nil || got.Rows == nil || len(got.Rows) != 0 {
		t.Fatalf("no cluster: %d %s", rr.Code, rr.Body.String())
	}
}
