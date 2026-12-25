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

	"github.com/aerol-ai/microvm/internal/cluster"
	"github.com/aerol-ai/microvm/internal/config"
	"github.com/aerol-ai/microvm/internal/service"
	"github.com/aerol-ai/microvm/internal/store"
	"github.com/aerol-ai/microvm/pkg/controlplane"
)

// unplacedDeciderStub is a leader that takes the admin's keep and delete.
type unplacedDeciderStub struct {
	*brakeStubCluster
	err   error
	calls []string // "kind|id|name action gen rows"
}

func (c *unplacedDeciderStub) DecideUnplaced(_ context.Context, by cluster.BrakeActor, d cluster.UnplacedDecision) (cluster.UnplacedDecisionResult, error) {
	c.calls = append(c.calls, fmt.Sprintf("%s|%s|%s %s %s %d", by.Kind, by.ID, by.Name, d.Action, d.Generation, len(d.Rows)))
	if c.err != nil {
		return cluster.UnplacedDecisionResult{}, c.err
	}
	out := cluster.UnplacedDecisionResult{}
	for _, r := range d.Rows {
		out.Rows = append(out.Rows, cluster.UnplacedDecisionRow{SandboxID: r.SandboxID, NodeID: r.NodeID, Outcome: cluster.UnplacedDestroyed})
	}
	return out, nil
}

func unplacedDecideRequest(action, body string, p *controlplane.Principal) *http.Request {
	r := httptest.NewRequest(http.MethodPost, PathPrefix+"/cluster/unplaced/"+action, strings.NewReader(body))
	if p != nil {
		r = r.WithContext(controlplane.ContextWithAccess(r.Context(), controlplane.Access{Principal: *p}))
	}
	return r
}

// TestClusterUnplacedDecideRoutes: the leader takes a keep or a delete as
// the named person who sent it; a bad body is 400, a call with no named
// person 403, an older cluster 409, a marker pending or a lost lead 503.
func TestClusterUnplacedDecideRoutes(t *testing.T) {
	ana := &controlplane.Principal{Kind: controlplane.PrincipalToken, ID: "tok_1", Name: "Ana Admin"}
	operator := &controlplane.Principal{Kind: controlplane.PrincipalOperator, ID: "operator", Name: "operator"}
	body := `{"generation":"gen-b","rows":[{"sandbox_id":"sb-1","node_id":"wkr-1","source":"node","incarnation_id":"inc-1"}]}`
	stub := func(err error) *unplacedDeciderStub {
		return &unplacedDeciderStub{brakeStubCluster: &brakeStubCluster{staleReadStubCluster: &staleReadStubCluster{Noop: cluster.NewNoop("srv", "", "")}}, err: err}
	}
	for _, tc := range []struct {
		name   string
		c      *unplacedDeciderStub
		action string
		body   string
		p      *controlplane.Principal
		want   int
	}{
		{"keep", stub(nil), "keep", body, ana, http.StatusOK},
		{"delete", stub(nil), "delete", body, ana, http.StatusOK},
		{"bad body", stub(nil), "keep", `{"rows":`, ana, http.StatusBadRequest},
		{"the operator token", stub(nil), "delete", body, operator, http.StatusForbidden},
		{"no access", stub(nil), "delete", body, nil, http.StatusForbidden},
		{"a bad call", stub(fmt.Errorf("%w: no rows", cluster.ErrUnplacedDecisionInvalid)), "keep", body, ana, http.StatusBadRequest},
		{"no person", stub(cluster.ErrCreateControlActorRequired), "keep", body, ana, http.StatusBadRequest},
		{"an older cluster", stub(fmt.Errorf("%w: 49", cluster.ErrClusterVersion)), "keep", body, ana, http.StatusConflict},
		{"a marker pending", stub(cluster.ErrCutoffGenerationPending), "keep", body, ana, http.StatusServiceUnavailable},
		{"no barrier yet", stub(fmt.Errorf("%w: x", cluster.ErrLeaderReadNotReady)), "keep", body, ana, http.StatusServiceUnavailable},
		{"lost the lead", stub(cluster.ErrNotLeader), "delete", body, ana, http.StatusServiceUnavailable},
	} {
		t.Run(tc.name, func(t *testing.T) {
			h := placementChangesHandlers(t, tc.c)
			rr := httptest.NewRecorder()
			r := unplacedDecideRequest(tc.action, tc.body, tc.p)
			if tc.action == "keep" {
				h.clusterUnplacedKeep(rr, r)
			} else {
				h.clusterUnplacedDelete(rr, r)
			}
			if rr.Code != tc.want {
				t.Fatalf("status = %d, want %d; body=%s", rr.Code, tc.want, rr.Body.String())
			}
			if rr.Code == http.StatusServiceUnavailable && rr.Header().Get("Retry-After") == "" {
				t.Fatal("a 503 with no Retry-After")
			}
			if tc.want == http.StatusForbidden || tc.want == http.StatusBadRequest && tc.c.err == nil {
				if len(tc.c.calls) != 0 {
					t.Fatalf("a refused call reached the leader: %v", tc.c.calls)
				}
				return
			}
			if want := "token|tok_1|Ana Admin " + tc.action + " gen-b 1"; len(tc.c.calls) != 1 || tc.c.calls[0] != want {
				t.Fatalf("calls = %v, want %q", tc.c.calls, want)
			}
			if tc.want != http.StatusOK {
				return
			}
			var got cluster.UnplacedDecisionResult
			if err := json.Unmarshal(rr.Body.Bytes(), &got); err != nil || len(got.Rows) != 1 || got.Rows[0].Outcome != cluster.UnplacedDestroyed {
				t.Fatalf("body = %s %v", rr.Body.String(), err)
			}
		})
	}

	// A server that is not the leader forwards once; a forwarded call that
	// finds no leader answers 503.
	follower := stub(nil)
	follower.leader = "srv-2"
	rr := httptest.NewRecorder()
	r := unplacedDecideRequest("keep", body, ana)
	r.Header.Set(clusterUnplacedLeaderHeader, "1")
	placementChangesHandlers(t, follower).clusterUnplacedKeep(rr, r)
	if rr.Code != http.StatusServiceUnavailable || len(follower.calls) != 0 {
		t.Fatalf("forwarded to a follower: %d, calls %v", rr.Code, follower.calls)
	}
	// A worker agent has no leader route.
	rr = httptest.NewRecorder()
	placementChangesHandlers(t, cluster.NewNoop("wkr", "", "")).clusterUnplacedDelete(rr, unplacedDecideRequest("delete", body, ana))
	if rr.Code != http.StatusServiceUnavailable {
		t.Fatalf("a worker: %d", rr.Code)
	}
}

// The holder's route: only the leader may ask, and only for this node.
func TestClusterNodeRestoreHolds(t *testing.T) {
	c := &evacStubCluster{staleReadStubCluster: &staleReadStubCluster{Noop: cluster.NewNoop("wkr", "", "")}, leader: "srv-leader"}
	h := placementChangesHandlers(t, c)
	var logs strings.Builder
	h.deps.Logger = slog.New(slog.NewJSONHandler(&logs, nil))
	gen := strings.Repeat("b", 32)
	call := func(id, peer, body string) *httptest.ResponseRecorder {
		r := httptest.NewRequest(http.MethodPost, PathPrefix+"/cluster/nodes/x"+cluster.RestoreHoldActionSuffix, strings.NewReader(body))
		r.SetPathValue("id", id)
		if peer != "" {
			r = r.WithContext(context.WithValue(r.Context(), clusterPeerNodeIDContextKey{}, peer))
		}
		rr := httptest.NewRecorder()
		h.clusterNodeRestoreHolds(rr, r)
		return rr
	}
	view := `{"action":"view","sandbox_id":"sb-1","incarnation_id":"inc-1","generation":"` + gen + `"}`
	for _, tc := range []struct {
		name, id, peer, body string
		want                 int
	}{
		{"another node's id", "wkr-other", "srv-leader", view, http.StatusMisdirectedRequest},
		{"a peer that is not the leader", "wkr", "wkr-2", view, http.StatusForbidden},
		{"no peer identity", "wkr", "", view, http.StatusForbidden},
		{"bad JSON", "wkr", "srv-leader", `{`, http.StatusBadRequest},
		{"an unknown action", "wkr", "srv-leader", `{"action":"stop","sandbox_id":"sb-1","generation":"` + gen + `"}`, http.StatusBadRequest},
	} {
		if rr := call(tc.id, tc.peer, tc.body); rr.Code != tc.want {
			t.Errorf("%s: %d, want %d; %s", tc.name, rr.Code, tc.want, rr.Body.String())
		}
	}
	// The node logs each call it refuses itself, with the line the service
	// writes for the rest (#2205 review, P3-1). The unknown action reaches
	// the service, which logs it there.
	for _, want := range []string{`"status":421`, `"peer":"wkr-2"`, `"peer":""`, `"error":"invalid JSON body"`} {
		if !strings.Contains(logs.String(), want) {
			t.Errorf("no refused line with %s:\n%s", want, logs.String())
		}
	}
	if n := strings.Count(logs.String(), `"msg":"cluster: restore hold action asked by the cell","outcome":"refused"`); n != 4 {
		t.Errorf("%d refused lines, want 4:\n%s", n, logs.String())
	}
	// The leader's call reaches the service, which refuses on a node
	// whose cluster mode is off.
	rr := call("wkr", "srv-leader", view)
	if rr.Code != http.StatusServiceUnavailable || !strings.Contains(rr.Body.String(), "finalization") {
		t.Fatalf("view: %d %s", rr.Code, rr.Body.String())
	}
	rr = httptest.NewRecorder()
	(&handlers{}).clusterNodeRestoreHolds(rr, httptest.NewRequest(http.MethodPost, "/x", nil))
	if rr.Code != http.StatusServiceUnavailable {
		t.Fatalf("no service: %d", rr.Code)
	}

	// A node in cluster mode answers the leader with its hold's state: here
	// it holds nothing, so not_held, and nothing else in the answer.
	st, err := store.Open(filepath.Join(t.TempDir(), "node.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = st.Close() })
	logger := slog.New(slog.NewTextHandler(io.Discard, nil))
	svc := service.New(config.Config{EnableCluster: true, NodeRole: config.NodeRoleWorker}, logger, st, &noopRuntime{}, nil, nil, nil, nil, nil)
	svc.AttachCluster(c)
	h = &handlers{deps: Deps{Service: svc, Logger: logger}}
	rr = call("wkr", "srv-leader", view)
	if rr.Code != http.StatusOK || strings.TrimSpace(rr.Body.String()) != `{"outcome":"not_held"}` {
		t.Fatalf("a cluster node's answer: %d %s", rr.Code, rr.Body.String())
	}
}
