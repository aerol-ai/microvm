package clusterroute

import (
	"errors"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/aerol-ai/microvm/internal/cluster"
	"github.com/aerol-ai/microvm/internal/service"
	"github.com/aerol-ai/microvm/pkg/controlplane"
)

// The header names are written out (not cluster.HeaderRouteHint /
// HeaderNotOwner) on purpose: this file is the owner-side contract of the
// owner cache, and it must compile against a build without the cache to show
// that build serves or 404s a stale cache-routed forward.
const (
	routeHintHeader = "X-Cluster-Route-Hint"
	notOwnerHeader  = "X-Cluster-Not-Owner"
)

// A forward the edge can send again (it carries a route-hint token: from the
// owner cache, or from a lookup with a body the edge holds) is served only by
// a node whose own lookup says it owns the sandbox and that holds its row.
// Every other definite answer (no such id, orphaned, another owner, another
// tenant, no row here) is a 421 that echoes the edge's token, and the local
// handler never runs: a stale route must never turn into a 404 (local serve
// of an unknown id), a 410, or a serve on a node that no longer owns the
// sandbox. A lookup that failed is no answer at all: it is the 503 + Retry-
// After of a failed lookup, so a passing control-plane error never costs the
// leader a read and the call a second forward.
func TestWrapCacheRoutedForwardIsServedOnlyByTheOwner(t *testing.T) {
	peer := cluster.OwnerInfo{NodeID: "worker-b", APIURL: "http://worker-b", InternalURL: "https://worker-b:7002", Epoch: 5}
	self := cluster.OwnerInfo{NodeID: "self", IsSelf: true}
	tests := []struct {
		name       string
		stub       cluster.Client
		tenant     string // caller's OwnerRef; "" = operator
		noRow      bool   // this node holds no row for sb-1
		epoch      string // the edge's owner epoch (HeaderOwnerEpoch); "" = none
		wantLocal  bool
		wantStatus int // when not 0: this answer, with no "not here" token
	}{
		// F7: this node's reading still names it, but it destroyed the
		// sandbox and the id was made again on another node since. Its
		// local handler would answer 404 for a sandbox that is running.
		{name: "owned here by a stale reading, no row", stub: &stubCluster{Noop: cluster.NewNoop("self", "", ""), owner: self}, noRow: true},
		{name: "deleted: no placement", stub: &stubCluster{Noop: cluster.NewNoop("self", "", ""), ownerErr: cluster.ErrUnknownSandbox}},
		{name: "orphaned", stub: &stubCluster{Noop: cluster.NewNoop("self", "", ""), ownerErr: cluster.ErrOrphaned}},
		{name: "moved to another node", stub: &stubCluster{Noop: cluster.NewNoop("self", "", ""), owner: peer}},
		{name: "moved, edge's epoch older", stub: &stubCluster{Noop: cluster.NewNoop("self", "", ""), owner: peer}, epoch: "4"},
		{name: "moved, owner URL not known yet", stub: &stubCluster{Noop: cluster.NewNoop("self", "", ""), owner: cluster.OwnerInfo{NodeID: "worker-b"}}},
		{name: "lookup failed", stub: &stubCluster{Noop: cluster.NewNoop("self", "", ""), ownerErr: errors.New("control plane unreachable")}, wantStatus: http.StatusServiceUnavailable},
		{
			name:   "another tenant's sandbox",
			stub:   &placementStub{stubCluster: &stubCluster{Noop: cluster.NewNoop("self", "", ""), owner: self}, hasPlace: true, placement: cluster.Placement{OwnerRef: "acct-b"}},
			tenant: "acct-a",
		},
		// P2-2: this node's lookup lags the edge's reading, which named this
		// node at a newer epoch. It holds the row, so it serves; without
		// the row the edge's route is no better than the lookup.
		{name: "lookup names another node at an older epoch than the edge's", stub: &stubCluster{Noop: cluster.NewNoop("self", "", ""), owner: peer}, epoch: "7", wantLocal: true},
		{name: "lookup names another node at an older epoch, no row", stub: &stubCluster{Noop: cluster.NewNoop("self", "", ""), owner: peer}, epoch: "7", noRow: true},
		{name: "owned here", stub: &stubCluster{Noop: cluster.NewNoop("self", "", ""), owner: self}, wantLocal: true},
		{
			name:      "owned here, caller's own tenant",
			stub:      &placementStub{stubCluster: &stubCluster{Noop: cluster.NewNoop("self", "", ""), owner: self}, hasPlace: true, placement: cluster.Placement{OwnerRef: "acct-a"}},
			tenant:    "acct-a",
			wantLocal: true,
		},
	}
	for _, tc := range tests {
		for _, token := range []string{"tok-123", "lookup-tok-123"} {
			t.Run(tc.name+"/"+token, func(t *testing.T) {
				var rows []string
				if !tc.noRow {
					rows = []string{"sb-1"}
				}
				r := req("sb-1")
				if tc.epoch != "" {
					r.Header.Set("X-Cluster-Owner-Epoch", tc.epoch)
				}
				testWrapForwardWithToken(t, svcWithStore(t, tc.stub, rows...), r, token, tc.tenant, tc.wantLocal, tc.wantStatus)
			})
		}
	}
}

func testWrapForwardWithToken(t *testing.T, svc *service.Service, r *http.Request, token, tenant string, wantLocal bool, wantStatus int) {
	t.Helper()
	var sawHint string
	ran := false
	lh := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		ran = true
		sawHint = r.Header.Get(routeHintHeader)
		w.WriteHeader(http.StatusNoContent)
	})
	h := Wrap(svc, Options{WriteError: writeErr}, lh)
	r.Header.Set("X-Cluster-Forwarded", "1")
	r.Header.Set(routeHintHeader, token)
	if tenant != "" {
		r = r.WithContext(controlplane.ContextWithAccess(r.Context(), controlplane.Access{
			Identity: controlplane.Identity{ExternalID: "u", OwnerRef: tenant},
		}))
	}
	rr := httptest.NewRecorder()
	h.ServeHTTP(rr, r)

	if wantLocal {
		if !ran || rr.Code != http.StatusNoContent {
			t.Fatalf("owner did not serve: ran=%v status=%d body=%q", ran, rr.Code, rr.Body.String())
		}
		if sawHint != "" {
			t.Fatalf("local handler saw the route-hint token %q; it must be dropped before any handler runs", sawHint)
		}
		if got := rr.Header().Get(notOwnerHeader); got != "" {
			t.Fatalf("served answer carries %s=%q", notOwnerHeader, got)
		}
		return
	}
	if ran {
		t.Fatalf("local handler ran on a node that does not own the sandbox (status %d)", rr.Code)
	}
	if wantStatus != 0 {
		if rr.Code != wantStatus || rr.Header().Get(notOwnerHeader) != "" {
			t.Fatalf("status = %d with %s=%q, want %d and no token", rr.Code, notOwnerHeader, rr.Header().Get(notOwnerHeader), wantStatus)
		}
		return
	}
	if rr.Code != http.StatusMisdirectedRequest {
		t.Fatalf("status = %d, want 421 (body %q)", rr.Code, rr.Body.String())
	}
	if got := rr.Header().Get(notOwnerHeader); got != token {
		t.Fatalf("%s = %q, want the edge's token %q", notOwnerHeader, got, token)
	}
}

// Without the route hint a forwarded request keeps every answer it has
// always had: the "not here" exists only for forwards the edge can send
// again. An older edge, a body too big to hold, and the edge's last try
// from the leader's copy all come this way.
func TestWrapPlainForwardKeepsItsAnswers(t *testing.T) {
	tests := []struct {
		name       string
		stub       *stubCluster
		epoch      string // the edge's owner epoch (HeaderOwnerEpoch); "" = none
		wantStatus int    // 0 = served locally
	}{
		{name: "unknown: local handler answers", stub: &stubCluster{Noop: cluster.NewNoop("self", "", ""), ownerErr: cluster.ErrUnknownSandbox}},
		{name: "owned here, no row: local handler answers", stub: &stubCluster{Noop: cluster.NewNoop("self", "", ""), owner: cluster.OwnerInfo{NodeID: "self", IsSelf: true}}},
		{name: "orphaned: 410", stub: &stubCluster{Noop: cluster.NewNoop("self", "", ""), ownerErr: cluster.ErrOrphaned}, wantStatus: http.StatusGone},
		{name: "other owner: loop 421", stub: &stubCluster{Noop: cluster.NewNoop("self", "", ""), owner: cluster.OwnerInfo{NodeID: "worker-b", APIURL: "http://worker-b"}}, wantStatus: http.StatusMisdirectedRequest},
		// The edge read a newer placement than this node's lookup, and it
		// named this node: the last try from the leader's copy reaching a
		// new owner whose own reading lags. Served here, not looped.
		{name: "other owner at an older epoch than the edge's: local handler answers", stub: &stubCluster{Noop: cluster.NewNoop("self", "", ""), owner: cluster.OwnerInfo{NodeID: "worker-b", APIURL: "http://worker-b", Epoch: 5}}, epoch: "7"},
		{name: "other owner at a newer epoch: loop 421", stub: &stubCluster{Noop: cluster.NewNoop("self", "", ""), owner: cluster.OwnerInfo{NodeID: "worker-b", APIURL: "http://worker-b", Epoch: 9}}, epoch: "7", wantStatus: http.StatusMisdirectedRequest},
		// A server on an older build sends no epoch: nothing says which
		// reading is newer.
		{name: "other owner, lookup without an epoch: loop 421", stub: &stubCluster{Noop: cluster.NewNoop("self", "", ""), owner: cluster.OwnerInfo{NodeID: "worker-b", APIURL: "http://worker-b"}}, epoch: "7", wantStatus: http.StatusMisdirectedRequest},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			lh, ran := local()
			h := Wrap(svcWith(t, tc.stub), Options{WriteError: writeErr}, lh)
			r := req("sb-1")
			r.Header.Set("X-Cluster-Forwarded", "1")
			if tc.epoch != "" {
				r.Header.Set("X-Cluster-Owner-Epoch", tc.epoch)
			}
			rr := httptest.NewRecorder()
			h.ServeHTTP(rr, r)
			if tc.wantStatus == 0 {
				if !*ran {
					t.Fatalf("local handler did not run; status %d", rr.Code)
				}
				return
			}
			if *ran || rr.Code != tc.wantStatus {
				t.Fatalf("ran=%v status=%d, want %d", *ran, rr.Code, tc.wantStatus)
			}
			if got := rr.Header().Get(notOwnerHeader); got != "" {
				t.Fatalf("plain forward answered with %s=%q", notOwnerHeader, got)
			}
		})
	}
}
