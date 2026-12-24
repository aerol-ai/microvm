package clusterroute

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strconv"
	"testing"
	"time"

	"github.com/aerol-ai/microvm/internal/cluster"
	"github.com/aerol-ai/microvm/internal/config"
	"github.com/aerol-ai/microvm/internal/service"
	"github.com/aerol-ai/microvm/internal/store"
	"github.com/aerol-ai/microvm/pkg/api/apihttp"
	"github.com/aerol-ai/microvm/pkg/controlplane"
	"github.com/aerol-ai/microvm/pkg/models"
)

// Phase 3 item 4, routing in a cut (cluster/cut_routing.go): every lookup
// fails with the cut, the gateway routes a call on a sandbox that never
// moves by its feed row, and the owner answers from its own store.

// cutStub is a remote node in a cut: OwnerOf fails with the cut, and
// CutOwnerOf answers from a scripted feed row. It records where a forward
// went.
type cutStub struct {
	*stubCluster
	row     cluster.Placement
	owner   cluster.OwnerInfo
	hasRow  bool
	sentTo  string
	caughUp bool
}

func newCutStub() *cutStub {
	return &cutStub{stubCluster: &stubCluster{Noop: cluster.NewNoop("self", "http://self", ""),
		ownerErr: fmt.Errorf("%w: no cell node in view", cluster.ErrOrchestratorUnreachable)}, caughUp: true}
}

func (c *cutStub) CutOwnerOf(string) (cluster.Placement, cluster.OwnerInfo, bool) {
	return c.row, c.owner, c.hasRow
}

func (c *cutStub) PlacementViewCaughtUp() bool { return c.caughUp }

func (c *cutStub) ForwardHTTP(ep cluster.Endpoint, w http.ResponseWriter, r *http.Request) {
	c.sentTo = ep.NodeID
	c.stubCluster.ForwardHTTP(ep, w, r)
}

// cutRow is one sandbox row in a test store.
type cutRow struct {
	id       string
	recreate bool
	// moved is the status reason of a row this node released for a move
	// (decommission.go), set an hour ago so its fence has lapsed.
	moved string
}

func svcWithCutRows(t *testing.T, c cluster.Client, rows ...cutRow) *service.Service {
	t.Helper()
	st, err := store.Open(filepath.Join(t.TempDir(), "state.db"))
	if err != nil {
		t.Fatalf("store.Open: %v", err)
	}
	t.Cleanup(func() { _ = st.Close() })
	now := time.Now().UTC()
	for _, row := range rows {
		sb := &models.Sandbox{ID: row.id, Image: "alpine:3.20", Status: models.SandboxStatusStarted,
			CPU: 1, MemoryMB: 256, DiskGB: 1, OSUser: "root", CreatedAt: now, UpdatedAt: now, LastActiveAt: now}
		if row.recreate {
			sb.Failover = &models.Failover{Policy: models.FailoverPolicyRecreate}
		}
		if row.moved != "" {
			sb.Status, sb.StatusReason, sb.UpdatedAt = models.SandboxStatusStopped, row.moved, now.Add(-time.Hour)
		}
		if err := st.Create(context.Background(), sb); err != nil {
			t.Fatalf("Create %s: %v", row.id, err)
		}
	}
	svc := service.New(config.Config{}, slog.New(slog.NewTextHandler(io.Discard, nil)), st, nil, nil, nil, nil, nil, nil)
	svc.AttachCluster(c)
	return svc
}

// storeLocal stands in for the real local handler: it runs the call on the
// sandbox the store holds, and answers 404 for an id it does not hold.
func storeLocal(svc *service.Service, ranOn *[]string) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		id := r.PathValue("id")
		if !svc.HasLocalSandbox(r.Context(), id) {
			http.Error(w, "sandbox not found", http.StatusNotFound)
			return
		}
		*ranOn = append(*ranOn, id)
		w.WriteHeader(http.StatusNoContent)
	})
}

func asTenant(r *http.Request, owner string) *http.Request {
	return r.WithContext(controlplane.ContextWithAccess(r.Context(), controlplane.Access{
		Identity: controlplane.Identity{ExternalID: "u-" + owner, OwnerRef: owner},
	}))
}

func TestRoutingInACut(t *testing.T) {
	worker := cluster.OwnerInfo{NodeID: "worker-a", APIURL: "http://worker-a", InternalURL: "https://10.0.0.7:7443", Epoch: 7}
	retry := strconv.Itoa(cluster.OrchestratorUnreachableRetryAfterSeconds)
	for _, tc := range []struct {
		name      string
		ownerHop  bool // a forward from the gateway, not a client call
		hasRow    bool // the gateway's feed holds a servable row
		rowTenant string
		caller    string
		store     []cutRow
		caughtUp  bool
		// lookupNames: this node's own lookup reaches the cell (only the
		// gateway lost its link) and names this owner.
		lookupNames *cluster.OwnerInfo
		wantStatus  int
		wantSentTo  string
		wantRanOn   string
		wantCode    string
	}{
		// The gateway (the edge).
		{name: "gateway: a sandbox the cell does not recreate goes to its owner by the feed", hasRow: true,
			wantStatus: http.StatusAccepted, wantSentTo: "worker-a"},
		{name: "gateway: no feed row answers the cut", wantStatus: http.StatusServiceUnavailable,
			wantCode: models.ErrorCodeOrchestratorUnreachable},
		{name: "gateway: a tenant's own sandbox", hasRow: true, rowTenant: "acct-a", caller: "acct-a",
			wantStatus: http.StatusAccepted, wantSentTo: "worker-a"},
		{name: "gateway: another tenant's sandbox answers as an unknown id", hasRow: true, rowTenant: "acct-b", caller: "acct-a",
			wantStatus: http.StatusServiceUnavailable, wantCode: models.ErrorCodeOrchestratorUnreachable},
		// The owner: a forward routed here by a feed row.
		{name: "owner: its own sandbox the cell does not recreate is served", ownerHop: true, caughtUp: true,
			store: []cutRow{{id: "sb-cut"}}, wantStatus: http.StatusNoContent, wantRanOn: "sb-cut"},
		{name: "owner: a row deleted just before the cut answers 404 from its store", ownerHop: true, caughtUp: true,
			store: []cutRow{{id: "sb-other"}}, wantStatus: http.StatusNotFound},
		{name: "owner: a recreate sandbox keeps the cut's 503", ownerHop: true, caughtUp: true,
			store: []cutRow{{id: "sb-cut", recreate: true}}, wantStatus: http.StatusServiceUnavailable,
			wantCode: models.ErrorCodeOrchestratorUnreachable},
		// Stale routing after a move: the feed missed a move made just
		// before the cut. The old owner still holds the row it released,
		// whose fence has lapsed; only the cell knows if the move happened.
		{name: "owner: a row released for a move keeps the cut's 503", ownerHop: true, caughtUp: true,
			store: []cutRow{{id: "sb-cut", moved: "decommission_move"}}, wantStatus: http.StatusServiceUnavailable,
			wantCode: models.ErrorCodeOrchestratorUnreachable},
		{name: "owner: a stopped row released for a move keeps the cut's 503", ownerHop: true, caughtUp: true,
			store: []cutRow{{id: "sb-cut", moved: "decommission_move_stopped"}}, wantStatus: http.StatusServiceUnavailable,
			wantCode: models.ErrorCodeOrchestratorUnreachable},
		{name: "owner: not caught up and no row is no 404", ownerHop: true,
			wantStatus: http.StatusServiceUnavailable},
		// P3-R3-2: one gateway lost its link, and the cell moved the
		// sandbox (a drain) through the other gateways. The old owner still
		// holds a row, but its own lookup reaches the cell and names the
		// new owner: the forward gets "not here", and nothing runs.
		{name: "owner: a sandbox moved while only the gateway is cut gets not here", ownerHop: true, caughtUp: true,
			store:       []cutRow{{id: "sb-cut"}},
			lookupNames: &cluster.OwnerInfo{NodeID: "worker-b", APIURL: "http://worker-b", Epoch: 9},
			wantStatus:  http.StatusMisdirectedRequest},
	} {
		t.Run(tc.name, func(t *testing.T) {
			stub := newCutStub()
			stub.caughUp = tc.caughtUp || !tc.ownerHop
			stub.hasRow, stub.owner = tc.hasRow, worker
			if tc.lookupNames != nil {
				stub.stubCluster.owner, stub.stubCluster.ownerErr = *tc.lookupNames, nil
			}
			stub.row = cluster.Placement{SandboxID: "sb-cut", OwnerNodeID: "worker-a", OwnerRef: tc.rowTenant}
			svc := svcWithCutRows(t, stub, tc.store...)
			var ranOn []string
			opts := Options{WriteError: apihttp.WriteError, WriteErrorCode: apihttp.WriteErrorCode}
			var r *http.Request
			if tc.ownerHop {
				r = ownerHopRequest(t, "sb-cut", "", "7")
				r.SetPathValue("id", "sb-cut")
			} else {
				r = req("sb-cut")
			}
			if tc.caller != "" {
				r = asTenant(r, tc.caller)
			}
			rr := httptest.NewRecorder()
			Wrap(svc, opts, storeLocal(svc, &ranOn)).ServeHTTP(rr, r)
			if rr.Code != tc.wantStatus {
				t.Fatalf("status = %d (body %q), want %d", rr.Code, rr.Body.String(), tc.wantStatus)
			}
			if stub.sentTo != tc.wantSentTo {
				t.Fatalf("forwarded to %q, want %q", stub.sentTo, tc.wantSentTo)
			}
			if got := fmt.Sprint(ranOn); got != fmt.Sprint(nonEmpty(tc.wantRanOn)) {
				t.Fatalf("the call ran on %v, want %v", ranOn, nonEmpty(tc.wantRanOn))
			}
			if tc.wantCode != "" {
				var body models.ErrorResponse
				if err := json.Unmarshal(rr.Body.Bytes(), &body); err != nil || body.Code != tc.wantCode {
					t.Fatalf("body = %q (%v), want code %q", rr.Body.String(), err, tc.wantCode)
				}
				if got := rr.Header().Get("Retry-After"); got != retry {
					t.Fatalf("Retry-After = %q, want %q", got, retry)
				}
			}
		})
	}
}

func nonEmpty(s string) []string {
	if s == "" {
		return nil
	}
	return []string{s}
}

// LocalSandboxInACut's edges. An owner whose store cannot be read answers
// the cut's 503, never a 404 that would say the sandbox is gone.
func TestLocalSandboxInACut(t *testing.T) {
	ctx := context.Background()
	st, err := store.Open(filepath.Join(t.TempDir(), "state.db"))
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now().UTC()
	for _, sb := range []*models.Sandbox{
		{ID: "sb-keep", Status: models.SandboxStatusStarted},
		{ID: "sb-gone", Status: models.SandboxStatusDestroyed},
	} {
		sb.Image, sb.CPU, sb.MemoryMB, sb.DiskGB, sb.OSUser = "alpine:3.20", 1, 256, 1, "root"
		sb.CreatedAt, sb.UpdatedAt, sb.LastActiveAt = now, now, now
		if err := st.Create(ctx, sb); err != nil {
			t.Fatal(err)
		}
	}
	stub := newCutStub()
	svc := service.New(config.Config{}, slog.New(slog.NewTextHandler(io.Discard, nil)), st, nil, nil, nil, nil, nil, nil)
	svc.AttachCluster(stub)
	for _, tc := range []struct {
		id                    string
		wantHeld, wantServing bool
	}{
		{id: "sb-keep", wantHeld: true, wantServing: true},
		{id: "sb-gone"},
		{id: "sb-none"},
		{id: " "},
	} {
		if held, servable := svc.LocalSandboxInACut(ctx, tc.id); held != tc.wantHeld || servable != tc.wantServing {
			t.Fatalf("%q: held %v servable %v, want %v %v", tc.id, held, servable, tc.wantHeld, tc.wantServing)
		}
	}
	var nilSvc *service.Service
	if held, servable := nilSvc.LocalSandboxInACut(ctx, "sb-keep"); held || servable {
		t.Fatal("a nil service holds a row")
	}

	// The store fails: held, not servable, so the router answers the cut.
	_ = st.Close()
	if held, servable := svc.LocalSandboxInACut(ctx, "sb-keep"); !held || servable {
		t.Fatalf("an unreadable store: held %v servable %v, want true false", held, servable)
	}
	var ranOn []string
	r := ownerHopRequest(t, "sb-keep", "", "7")
	r.SetPathValue("id", "sb-keep")
	rr := httptest.NewRecorder()
	Wrap(svc, Options{WriteError: apihttp.WriteError, WriteErrorCode: apihttp.WriteErrorCode}, storeLocal(svc, &ranOn)).ServeHTTP(rr, r)
	if rr.Code != http.StatusServiceUnavailable || len(ranOn) != 0 {
		t.Fatalf("owner with an unreadable store: %d %q, ran on %v; want the cut's 503", rr.Code, rr.Body.String(), ranOn)
	}
}
