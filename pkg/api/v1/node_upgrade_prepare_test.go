package v1

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/aerol-ai/microvm/internal/cluster"
	"github.com/aerol-ai/microvm/internal/config"
	"github.com/aerol-ai/microvm/internal/service"
	"github.com/aerol-ai/microvm/pkg/controlplane"
	"github.com/aerol-ai/microvm/pkg/upgradewire"
)

// prepareStubCluster is a server that sends the pre-step's call to other
// nodes, and records what it sent.
type prepareStubCluster struct {
	*nodeStubCluster
	ans  cluster.UpgradePrepareAnswer
	err  error
	sent []string
	reqs []*upgradewire.UpgradePrepareRequest
}

func (c *prepareStubCluster) UpgradePrepareOnPeer(_ context.Context, id string, req *upgradewire.UpgradePrepareRequest) (cluster.UpgradePrepareAnswer, error) {
	c.sent = append(c.sent, id)
	c.reqs = append(c.reqs, req)
	return c.ans, c.err
}

func waitLocalPrepare(t *testing.T, svc *service.Service) upgradewire.UpgradePrepareStatus {
	t.Helper()
	deadline := time.Now().Add(10 * time.Second)
	for {
		if st, ok := svc.UpgradePrepareStatus(); ok && st.State == upgradewire.PrepareDone {
			return st
		}
		if time.Now().After(deadline) {
			t.Fatal("the run did not end")
		}
		time.Sleep(2 * time.Millisecond)
	}
}

// The node's own route answers in single-node and cluster mode alike (the
// upgrader calls it at the local admin URL before it stops sandboxd): 404
// before any run, 202 for a new run, 200 for the run there is, and 400
// for a body it does not take, sandbox IDs included.
func TestNodeUpgradePrepareRoute(t *testing.T) {
	for _, tc := range []struct {
		name string
		c    cluster.Client
	}{
		{"single node", cluster.NewNoop("solo", "http://solo", "")},
		{"in a cluster", newNodeStub()},
	} {
		t.Run(tc.name, func(t *testing.T) {
			mux := nodeRoutesMux(t, tc.c)
			if rr := serve(mux, http.MethodGet, upgradewire.NodeUpgradePreparePath); rr.Code != http.StatusNotFound || !strings.Contains(rr.Body.String(), `"error":"not_found"`) {
				t.Fatalf("GET before a run = %d %s", rr.Code, rr.Body.String())
			}
			for _, body := range []string{
				`{"sandbox_ids":["sb-1"]}`, `{"budget":"soon"}`, `{"op":"../x"}`, `{`,
			} {
				if rr := serveBody(mux, http.MethodPost, upgradewire.NodeUpgradePreparePath, body); rr.Code != http.StatusBadRequest {
					t.Fatalf("POST %s = %d %s", body, rr.Code, rr.Body.String())
				}
			}
			rr := serveBody(mux, http.MethodPost, upgradewire.NodeUpgradePreparePath, `{"op":"op-1","budget":"1m"}`)
			var st upgradewire.UpgradePrepareStatus
			if rr.Code != http.StatusAccepted || json.Unmarshal(rr.Body.Bytes(), &st) != nil || st.Op != "op-1" || st.Budget != "1m0s" {
				t.Fatalf("POST = %d %s", rr.Code, rr.Body.String())
			}
			// A retry of the same op starts nothing.
			if rr := serveBody(mux, http.MethodPost, upgradewire.NodeUpgradePreparePath, `{"op":"op-1"}`); rr.Code != http.StatusOK {
				t.Fatalf("retried POST = %d %s", rr.Code, rr.Body.String())
			}
			// No body is the default request.
			deadline := time.Now().Add(10 * time.Second)
			for {
				rr = serve(mux, http.MethodGet, upgradewire.NodeUpgradePreparePath)
				if json.Unmarshal(rr.Body.Bytes(), &st) == nil && st.State == upgradewire.PrepareDone {
					break
				}
				if time.Now().After(deadline) {
					t.Fatalf("GET = %d %s", rr.Code, rr.Body.String())
				}
				time.Sleep(2 * time.Millisecond)
			}
			if rr := serve(mux, http.MethodPost, upgradewire.NodeUpgradePreparePath); rr.Code != http.StatusAccepted {
				t.Fatalf("POST with no body = %d %s", rr.Code, rr.Body.String())
			}
		})
	}
}

// A node shutting down refuses a new run with 503, on its own route and
// on the cluster route's call for itself. A request the service refuses
// is a 400.
func TestNodeUpgradePrepareRouteWhileStopping(t *testing.T) {
	logger := slog.New(slog.NewTextHandler(io.Discard, nil))
	svc := service.New(config.Config{}, logger, nil, nil, nil, nil, nil, nil, nil)
	h := &handlers{deps: Deps{Service: svc, Logger: logger}}
	rr := httptest.NewRecorder()
	h.startLocalUpgradePrepare(rr, httptest.NewRequest(http.MethodPost, upgradewire.NodeUpgradePreparePath, nil), upgradewire.UpgradePrepareRequest{Budget: "soon"})
	if rr.Code != http.StatusBadRequest || !strings.Contains(rr.Body.String(), `"error":"invalid_request"`) {
		t.Fatalf("a request the service refuses = %d %s", rr.Code, rr.Body.String())
	}
	svc.StopUpgradePrepare(context.Background())
	rr = httptest.NewRecorder()
	h.nodeUpgradePrepareStart(rr, httptest.NewRequest(http.MethodPost, upgradewire.NodeUpgradePreparePath, strings.NewReader(`{}`)))
	if rr.Code != http.StatusServiceUnavailable || !strings.Contains(rr.Body.String(), `"error":"stopping"`) {
		t.Fatalf("POST while stopping = %d %s", rr.Code, rr.Body.String())
	}
	svc.AttachCluster(newNodeStub())
	req := httptest.NewRequest(http.MethodPost, "/v1/cluster/nodes/srv-1/upgrade-prepare", strings.NewReader(`{}`))
	req.SetPathValue("id", "srv-1")
	rr = httptest.NewRecorder()
	h.clusterNodeUpgradePrepare(rr, req)
	if rr.Code != http.StatusServiceUnavailable || !strings.Contains(rr.Body.String(), `"error":"stopping"`) {
		t.Fatalf("cluster POST for itself while stopping = %d %s", rr.Code, rr.Body.String())
	}
}

// What the service's refusals answer: 400, 503, and 500 for any other.
func TestUpgradePrepareRefusal(t *testing.T) {
	for _, tc := range []struct {
		err  error
		code int
		kind string
	}{
		{fmt.Errorf("%w: op", upgradewire.ErrBadUpgradePrepareRequest), http.StatusBadRequest, "invalid_request"},
		{fmt.Errorf("x: %w", service.ErrUpgradePrepareStopping), http.StatusServiceUnavailable, "stopping"},
		{errors.New("disk full"), http.StatusInternalServerError, "internal"},
	} {
		code, ans := upgradePrepareRefusal(tc.err)
		if code != tc.code || ans.Error != tc.kind || ans.Reason != tc.err.Error() {
			t.Fatalf("%v = %d %+v, want %d %s", tc.err, code, ans, tc.code, tc.kind)
		}
	}
}

// The cluster route sends the call to node {id}, which acts on its own
// sandboxes; a body with sandbox IDs is refused before it goes anywhere.
// A node not running, or from before the route, is a 404 (the operator
// goes on); one that cannot be reached is a 502. The node's own answer,
// a refusal included, comes back as it was.
func TestClusterNodeUpgradePrepareRoute(t *testing.T) {
	running := upgradewire.UpgradePrepareStatus{Op: "op-1", State: upgradewire.PrepareRunning, Budget: "2m30s", Found: 2}
	stub := func(ans cluster.UpgradePrepareAnswer, err error) *prepareStubCluster {
		return &prepareStubCluster{nodeStubCluster: newNodeStub(), ans: ans, err: err}
	}
	path := "/v1/cluster/nodes/wkr-1/upgrade-prepare"
	for _, tc := range []struct {
		name     string
		c        cluster.Client
		method   string
		path     string
		body     string
		want     int
		wantSent bool
		wantPost bool
		contains string
	}{
		{name: "start on another node", c: stub(cluster.UpgradePrepareAnswer{Code: http.StatusAccepted, Status: running}, nil),
			method: http.MethodPost, path: path, body: `{"op":"op-1","budget":"2m30s"}`, want: http.StatusAccepted, wantSent: true, wantPost: true, contains: `"found":2`},
		{name: "read another node", c: stub(cluster.UpgradePrepareAnswer{Code: http.StatusOK, Status: running}, nil),
			method: http.MethodGet, path: path, want: http.StatusOK, wantSent: true, contains: `"state":"running"`},
		{name: "the node's own refusal", c: stub(cluster.UpgradePrepareAnswer{Code: http.StatusNotFound, Refusal: upgradewire.ErrorResponse{Error: "not_found", Reason: "none"}}, nil),
			method: http.MethodGet, path: path, want: http.StatusNotFound, wantSent: true, contains: `"reason":"none"`},
		{name: "a node not running", c: stub(cluster.UpgradePrepareAnswer{}, cluster.ErrUnknownMember),
			method: http.MethodPost, path: path, body: `{}`, want: http.StatusNotFound, wantSent: true, wantPost: true},
		{name: "a node from before the route", c: stub(cluster.UpgradePrepareAnswer{}, cluster.ErrUpgradePrepareUnsupported),
			method: http.MethodPost, path: path, want: http.StatusNotFound, wantSent: true, wantPost: true},
		{name: "a node that cannot be reached", c: stub(cluster.UpgradePrepareAnswer{}, errors.New("dial: refused")),
			method: http.MethodGet, path: path, want: http.StatusBadGateway, wantSent: true},
		{name: "sandbox IDs are refused", c: stub(cluster.UpgradePrepareAnswer{}, nil),
			method: http.MethodPost, path: path, body: `{"sandbox_ids":["sb-other"]}`, want: http.StatusBadRequest},
		{name: "a bad budget is refused", c: stub(cluster.UpgradePrepareAnswer{}, nil),
			method: http.MethodPost, path: path, body: `{"budget":"-1s"}`, want: http.StatusBadRequest},
		{name: "this node answers for itself", c: stub(cluster.UpgradePrepareAnswer{}, nil),
			method: http.MethodPost, path: "/v1/cluster/nodes/srv-1/upgrade-prepare", body: `{"op":"self"}`, want: http.StatusAccepted, contains: `"op":"self"`},
		{name: "this node, nothing run yet", c: stub(cluster.UpgradePrepareAnswer{}, nil),
			method: http.MethodGet, path: "/v1/cluster/nodes/srv-1/upgrade-prepare", want: http.StatusNotFound},
		{name: "a node that cannot ask another", c: newNodeStub(),
			method: http.MethodGet, path: path, want: http.StatusServiceUnavailable},
		{name: "single-node mode", c: cluster.NewNoop("solo", "http://solo", ""),
			method: http.MethodPost, path: "/v1/cluster/nodes/solo/upgrade-prepare", want: http.StatusServiceUnavailable},
	} {
		t.Run(tc.name, func(t *testing.T) {
			rr := serveBody(nodeRoutesMux(t, tc.c), tc.method, tc.path, tc.body)
			if rr.Code != tc.want || !strings.Contains(rr.Body.String(), tc.contains) {
				t.Fatalf("%s %s = %d %s, want %d with %q", tc.method, tc.path, rr.Code, rr.Body.String(), tc.want, tc.contains)
			}
			s, ok := tc.c.(*prepareStubCluster)
			if !ok {
				return
			}
			if !tc.wantSent {
				if len(s.sent) != 0 {
					t.Fatalf("sent to %v", s.sent)
				}
				return
			}
			if len(s.sent) != 1 || s.sent[0] != "wkr-1" || (s.reqs[0] != nil) != tc.wantPost {
				t.Fatalf("sent %v %v", s.sent, s.reqs)
			}
		})
	}
	rr := httptest.NewRecorder()
	drainTestHandler(t, newNodeStub()).clusterNodeUpgradePrepare(rr, httptest.NewRequest(http.MethodGet, "/v1/cluster/nodes//upgrade-prepare", nil))
	if rr.Code != http.StatusBadRequest {
		t.Fatalf("empty id = %d", rr.Code)
	}
	rr = httptest.NewRecorder()
	(&handlers{}).clusterNodeUpgradePrepare(rr, httptest.NewRequest(http.MethodGet, "/v1/cluster/nodes/x/upgrade-prepare", nil))
	if rr.Code != http.StatusServiceUnavailable {
		t.Fatalf("no service = %d", rr.Code)
	}
}

// The internal route is the node's half: a server's certificate gets it,
// a worker's or a gateway's gets 403, as does a certificate with no role.
func TestClusterInternalUpgradePrepareRoute(t *testing.T) {
	h := drainTestHandler(t, newNodeStub())
	for _, tc := range []struct {
		name   string
		req    *http.Request
		method string
		want   int
	}{
		{"a server reads", peerRequest("srv-2", "server"), http.MethodGet, http.StatusNotFound},
		{"a server starts", peerRequest("srv-2", "server"), http.MethodPost, http.StatusAccepted},
		{"a worker", peerRequest("wkr-2", "worker"), http.MethodPost, http.StatusForbidden},
		{"a worker reads", peerRequest("wkr-2", "worker"), http.MethodGet, http.StatusForbidden},
		{"a gateway", peerRequest("gw-1", "ingress"), http.MethodPost, http.StatusForbidden},
		{"a certificate naming no role", peerRequest("old-1", ""), http.MethodPost, http.StatusForbidden},
		{"no peer at all", httptest.NewRequest(http.MethodPost, cluster.PublicInternalUpgradePreparePath, nil), http.MethodPost, http.StatusForbidden},
	} {
		t.Run(tc.name, func(t *testing.T) {
			tc.req.Method = tc.method
			tc.req.Body = io.NopCloser(strings.NewReader(`{"op":"from-a-server"}`))
			rr := httptest.NewRecorder()
			h.clusterInternalUpgradePrepare(rr, tc.req)
			if rr.Code != tc.want {
				t.Fatalf("%s = %d %s, want %d", tc.name, rr.Code, rr.Body.String(), tc.want)
			}
		})
	}
	// Only the server's start ran.
	if st := waitLocalPrepare(t, h.deps.Service); st.Op != "from-a-server" {
		t.Fatalf("run = %+v", st)
	}
}

// The routes take the fleet operator's permission: a sandbox user's call
// never reaches them (route_registry_test.go pins the permission).
func TestNodeUpgradePrepareRouteNeedsFleet(t *testing.T) {
	logger := slog.New(slog.NewTextHandler(io.Discard, nil))
	svc := service.New(config.Config{}, logger, nil, nil, nil, nil, nil, nil, nil)
	svc.AttachCluster(newNodeStub())
	mux := http.NewServeMux()
	RegisterRoutes(mux, Deps{Service: svc, Logger: logger, Auth: func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			ctx := controlplane.ContextWithAccess(r.Context(), controlplane.Access{Identity: controlplane.Identity{OwnerRef: "acme"}, Role: controlplane.RoleAdmin})
			next.ServeHTTP(w, r.WithContext(ctx))
		})
	}})
	for _, path := range []string{upgradewire.NodeUpgradePreparePath, "/v1/cluster/nodes/srv-1/upgrade-prepare"} {
		if rr := serveBody(mux, http.MethodPost, path, `{}`); rr.Code != http.StatusForbidden {
			t.Fatalf("POST %s as a sandbox user = %d %s", path, rr.Code, rr.Body.String())
		}
	}
	if _, ok := svc.UpgradePrepareStatus(); ok {
		t.Fatal("a sandbox user started a run")
	}
}
