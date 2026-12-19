package clusterroute

import (
	"context"
	"expvar"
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
	"golang.org/x/time/rate"
)

// F7: a sandbox id is destroyed on worker-a and made again on worker-b. A
// call routed from a reading taken before that must reach worker-b. Before
// the fix worker-a's local handler answered 404 "sandbox not found" while
// the sandbox ran on worker-b, and a client that reads a DELETE's 404 as
// "already gone" leaked it (fu2 run, 2026-12-18: 3 of 1380 rounds).

// recreate destroys id on its owner and places it again on node, the way a
// client's DELETE then create with the same id does.
func (f *fleet) recreate(id, node, ownerRef string) {
	f.destroy(id)
	f.placeOn(id, node, ownerRef)
}

// dropRow deletes node's local row for id and leaves the placement: a
// create still in flight there, or a recovery that has not run yet.
func (f *fleet) dropRow(node, id string) {
	f.mu.Lock()
	defer f.mu.Unlock()
	delete(f.rows[node], id)
	if err := f.nodes[node].st.Delete(context.Background(), id); err != nil {
		f.t.Fatalf("delete row %s on %s: %v", id, node, err)
	}
}

var staleOwnerVerbs = []struct {
	method, body string
}{
	{http.MethodGet, ""},
	{http.MethodDelete, ""},
	{http.MethodPost, `{"cmd":"ls"}`},
}

// wantServedByB checks the call reached worker-b, with its body intact, and
// that worker-a's local handler never answered it.
func wantServedByB(t *testing.T, rr *httptest.ResponseRecorder, body string, d counters) {
	t.Helper()
	if rr.Code != http.StatusOK || rr.Header().Get("X-Served-By") != "worker-b" {
		t.Fatalf("got %d from %q (body %q); want 200 from worker-b", rr.Code, rr.Header().Get("X-Served-By"), rr.Body.String())
	}
	if rr.Body.String() != body {
		t.Fatalf("worker-b got body %q, want %q", rr.Body.String(), body)
	}
	if d.missed["worker-a"] != 0 || d.served["worker-a"] != 0 {
		t.Fatalf("worker-a's local handler ran: missed=%d served=%d", d.missed["worker-a"], d.served["worker-a"])
	}
	if d.served["worker-b"] != 1 {
		t.Fatalf("worker-b served %d times, want 1", d.served["worker-b"])
	}
}

// The case seen live: the edge's cache entry names worker-a at the old
// epoch, and worker-a's ownership lease reading, taken before the destroy,
// still proves it at that epoch. The lease fast path served the local
// handler without a lookup, which answered 404.
func TestCachedCallAfterRecreateOnAnotherNodeReachesTheNewOwner(t *testing.T) {
	for _, v := range staleOwnerVerbs {
		t.Run(v.method, func(t *testing.T) {
			f := leaseFleet(t, true, "ingress-1", "worker-a", "worker-b")
			f.placeOn("sb-1", "worker-a", "")
			f.call("ingress-1", http.MethodGet, "sb-1", "", "") // the edge caches worker-a
			f.prove("worker-a", "sb-1", 0)                      // worker-a's lease proves the old epoch
			f.recreate("sb-1", "worker-b", "")

			serves0 := expvarInt(t, "aerolvm_cluster_owner_lease_serves_total")
			reroutes0 := expvarInt(t, "aerolvm_cluster_route_leader_reroutes_total")
			before := f.snapshot()
			rr := f.call("ingress-1", v.method, "sb-1", v.body, "")
			d := f.snapshot().since(before)
			wantServedByB(t, rr, v.body, d)
			if got := expvarInt(t, "aerolvm_cluster_owner_lease_serves_total") - serves0; got != 0 {
				t.Fatalf("lease serves delta = %d, want 0: worker-a holds no row", got)
			}
			if got := expvarInt(t, "aerolvm_cluster_route_leader_reroutes_total") - reroutes0; got != 1 {
				t.Fatalf("leader reroutes delta = %d, want 1", got)
			}
			// worker-a turns the cached forward down, and the edge asks the
			// leader: two forwards, one leader read.
			if d.notHere["worker-a"] != 1 || d.forwards["ingress-1"] != 2 || d.leaderReads != 1 {
				t.Fatalf("not-here=%d forwards=%d leader reads=%d; want 1, 2, 1", d.notHere["worker-a"], d.forwards["ingress-1"], d.leaderReads)
			}

			// The leader's answer is now the edge's entry: the next call goes
			// straight to worker-b.
			before = f.snapshot()
			rr = f.call("ingress-1", v.method, "sb-1", v.body, "")
			d = f.snapshot().since(before)
			wantServedByB(t, rr, v.body, d)
			if d.forwards["ingress-1"] != 1 || d.leaderReads != 0 {
				t.Fatalf("second call: forwards=%d leader reads=%d; want 1, 0", d.forwards["ingress-1"], d.leaderReads)
			}
		})
	}
}

// The edge's lookup is answered by a server that has not applied the
// destroy and the new placement yet, so it names worker-a. worker-a holds no
// row. Its lease vouches for the old epoch (a forward from a lookup takes a
// reading up to a full lease old), or its own lookup lags too. Either way
// it used to answer 404.
func TestLaggingLookupAfterRecreateReachesTheNewOwner(t *testing.T) {
	cases := []struct {
		name  string
		setup func(f *fleet)
	}{
		{name: "old owner's lease vouches", setup: func(f *fleet) { f.prove("worker-a", "sb-1", 5*time.Second) }},
		{name: "old owner's lookup lags", setup: func(f *fleet) { f.lag("worker-a") }},
		{name: "old owner's lookup is current", setup: func(*fleet) {}},
	}
	for _, tc := range cases {
		for _, v := range staleOwnerVerbs {
			t.Run(tc.name+"/"+v.method, func(t *testing.T) {
				f := leaseFleet(t, false, "ingress-1", "worker-a", "worker-b")
				f.placeOn("sb-1", "worker-a", "")
				f.lag("ingress-1")
				tc.setup(f)
				f.recreate("sb-1", "worker-b", "")

				before := f.snapshot()
				rr := f.call("ingress-1", v.method, "sb-1", v.body, "")
				d := f.snapshot().since(before)
				wantServedByB(t, rr, v.body, d)
				if d.notHere["worker-a"] != 1 || d.forwards["ingress-1"] != 2 || d.leaderReads != 1 {
					t.Fatalf("not-here=%d forwards=%d leader reads=%d; want 1, 2, 1", d.notHere["worker-a"], d.forwards["ingress-1"], d.leaderReads)
				}
				// The first forward could be sent again, so it carried a
				// lookup's token; the last one carries none.
				if d.lookupHinted["ingress-1"] != 1 || d.hinted["ingress-1"] != 0 {
					t.Fatalf("lookup-hinted=%d cache-hinted=%d; want 1, 0", d.lookupHinted["ingress-1"], d.hinted["ingress-1"])
				}
			})
		}
	}
}

// The new owner's own reading lags too: worker-b's lease has no reading for
// the new epoch yet, and its lookup still names worker-a at the old one. The
// forward that reaches worker-b names it at the new epoch: the edge's last
// try from the leader's copy, or a forward from a fresh lookup. worker-b used
// to send it on to worker-a, and the loop guard answered 421 "forwarding loop
// detected". The two readings disagree, so worker-b asks the leader once;
// the leader names worker-b, which holds the row, so it serves.
func TestNewOwnerWithALaggingLookupServesTheNewerRoute(t *testing.T) {
	cases := []struct {
		name                       string
		edgeLags                   bool
		wantForwards, wantLeader   int64
		wantNotHereA, wantLookupHt int64
	}{
		// The edge's lookup names worker-a, which says "not here"; the last
		// try from the leader's copy names worker-b, which confirms with a
		// leader read of its own.
		{name: "edge lags: last try from the leader", edgeLags: true, wantForwards: 2, wantLeader: 2, wantNotHereA: 1, wantLookupHt: 1},
		// The edge's lookup names worker-b already: one forward, and
		// worker-b's one leader read.
		{name: "edge is current", wantForwards: 1, wantLeader: 1, wantLookupHt: 1},
	}
	for _, tc := range cases {
		for _, v := range append(staleOwnerVerbs, struct{ method, body string }{"destroy", ""}) {
			t.Run(tc.name+"/"+v.method, func(t *testing.T) {
				f := leaseFleet(t, false, "ingress-1", "worker-a", "worker-b")
				f.placeOn("sb-1", "worker-a", "")
				if tc.edgeLags {
					f.lag("ingress-1")
				}
				f.lag("worker-b")
				f.recreate("sb-1", "worker-b", "")

				before := f.snapshot()
				var rr *httptest.ResponseRecorder
				if v.method == "destroy" {
					rr = f.deleteCall("ingress-1", "sb-1", "")
				} else {
					rr = f.call("ingress-1", v.method, "sb-1", v.body, "")
				}
				d := f.snapshot().since(before)
				wantServedByB(t, rr, v.body, d)
				if d.forwards["ingress-1"] != tc.wantForwards || d.leaderReads != tc.wantLeader || d.notHere["worker-a"] != tc.wantNotHereA || d.lookupHinted["ingress-1"] != tc.wantLookupHt {
					t.Fatalf("forwards=%d leader reads=%d worker-a not-here=%d lookup-hinted=%d; want %d, %d, %d, %d",
						d.forwards["ingress-1"], d.leaderReads, d.notHere["worker-a"], d.lookupHinted["ingress-1"], tc.wantForwards, tc.wantLeader, tc.wantNotHereA, tc.wantLookupHt)
				}
				if d.forwards["worker-b"] != 0 || d.notHere["worker-b"] != 0 {
					t.Fatalf("worker-b forwarded %d times and said not-here %d times; want 0, 0", d.forwards["worker-b"], d.notHere["worker-b"])
				}
			})
		}
	}
}

// The edge's reading can be stale too. The sandbox moved A (E1) → B (E2) →
// C (E3). worker-b still has its row (a move it has not finished) and its
// lookup still names worker-a at E1; the edge names worker-b at E2, from its
// cache or a lagging lookup. B's lookup is older than the edge's reading, but
// that does not make B the owner: only the leader can say. B must never
// serve: its DestroySandbox would drop only its stale copy and answer 204
// while C keeps running.
func TestMovedOnAgainIsNeverServedByTheMiddleOwner(t *testing.T) {
	big := strings.Repeat("x", maxReplayBody+1)
	cases := []struct {
		name      string
		withCache bool
		lagEdge   bool
		body      string
		wantC     bool // the call reaches worker-c; else it is answered without any serve
	}{
		// A forward with a token: B says "not here", the edge asks the
		// leader, and the last try reaches C.
		{name: "cache entry names B", withCache: true, wantC: true},
		{name: "lagging lookup names B", lagEdge: true, wantC: true},
		// No token (a body too big to hold): B cannot be turned down. Its
		// leader read names C, so it answers as before (the loop guard).
		{name: "lagging lookup names B, body too big", lagEdge: true, body: big},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			f := leaseFleet(t, tc.withCache, "ingress-1", "worker-a", "worker-b", "worker-c")
			f.placeOn("sb-1", "worker-a", "")
			f.lag("worker-b") // B's view: A at E1
			f.move("sb-1", "worker-b")
			if tc.withCache {
				f.call("ingress-1", http.MethodGet, "sb-1", "", "") // the edge caches B at E2
			}
			if tc.lagEdge {
				f.lag("ingress-1") // the edge's view: B at E2
			}
			f.move("sb-1", "worker-c") // B keeps its row

			before := f.snapshot()
			r := httptest.NewRequest(http.MethodDelete, "/x/sb-1", strings.NewReader(tc.body))
			rr := httptest.NewRecorder()
			f.nodes["ingress-1"].h.ServeHTTP(rr, r)
			d := f.snapshot().since(before)
			if d.served["worker-b"] != 0 || d.missed["worker-b"] != 0 {
				t.Fatalf("worker-b's handler ran (served=%d missed=%d, status %d): the middle owner answered for a sandbox on worker-c", d.served["worker-b"], d.missed["worker-b"], rr.Code)
			}
			if tc.wantC {
				if rr.Code != http.StatusOK || rr.Header().Get("X-Served-By") != "worker-c" || d.served["worker-c"] != 1 {
					t.Fatalf("got %d from %q; want 200 from worker-c", rr.Code, rr.Header().Get("X-Served-By"))
				}
				return
			}
			if rr.Code == http.StatusOK || rr.Code == http.StatusNoContent || rr.Code == http.StatusNotFound {
				t.Fatalf("got %d (body %q); want an answer that is neither a serve nor a 404", rr.Code, rr.Body.String())
			}
		})
	}
}

// The edge was the old owner: the client sent the call to worker-a itself,
// whose reading still names it. It holds no row, so it asks the leader
// instead of answering 404 from its own handler.
func TestEdgeNamedAsOwnerWithNoRowAsksTheLeader(t *testing.T) {
	for _, v := range staleOwnerVerbs {
		t.Run(v.method, func(t *testing.T) {
			f := leaseFleet(t, false, "worker-a", "worker-b")
			f.placeOn("sb-1", "worker-a", "")
			f.lag("worker-a")
			f.recreate("sb-1", "worker-b", "")

			before := f.snapshot()
			rr := f.call("worker-a", v.method, "sb-1", v.body, "")
			d := f.snapshot().since(before)
			wantServedByB(t, rr, v.body, d)
			// Nothing was forwarded before the leader read, so the one
			// forward is the last try: no token.
			if d.forwards["worker-a"] != 1 || d.leaderReads != 1 || d.lookupHinted["worker-a"] != 0 {
				t.Fatalf("forwards=%d leader reads=%d lookup-hinted=%d; want 1, 1, 0", d.forwards["worker-a"], d.leaderReads, d.lookupHinted["worker-a"])
			}
		})
	}
}

// What did not change: an id the edge's lookup does not know answers the
// local handler's 404 with no leader read (random ids cannot load the
// leader), and an id an owner holds is served with no leader read.
func TestKnownAndUnknownIDsNeedNoLeaderRead(t *testing.T) {
	f := leaseFleet(t, true, "ingress-1", "worker-a")
	f.placeOn("sb-1", "worker-a", "")
	before := f.snapshot()
	for range 2 {
		if rr := f.call("ingress-1", http.MethodGet, "sb-1", "", ""); rr.Code != http.StatusOK {
			t.Fatalf("known id: got %d, want 200", rr.Code)
		}
		if rr := f.call("ingress-1", http.MethodDelete, "sb-none", "", ""); rr.Code != http.StatusNotFound {
			t.Fatalf("unknown id: got %d, want 404", rr.Code)
		}
		if rr := f.call("worker-a", http.MethodGet, "sb-1", "", ""); rr.Code != http.StatusOK {
			t.Fatalf("owner as edge: got %d, want 200", rr.Code)
		}
	}
	if d := f.snapshot().since(before); d.leaderReads != 0 || d.notHere["worker-a"] != 0 {
		t.Fatalf("leader reads=%d not-here=%d; want 0, 0", d.leaderReads, d.notHere["worker-a"])
	}
}

// A destroyed id that was not made again: the edge's lagging lookup still
// names worker-a, worker-a holds no row, and the leader knows no such id. The
// edge's own handler answers the 404, as for any unknown id.
func TestLaggingLookupOfADestroyedIDAnswers404(t *testing.T) {
	f := leaseFleet(t, false, "ingress-1", "worker-a")
	f.placeOn("sb-1", "worker-a", "")
	f.lag("ingress-1")
	f.destroy("sb-1")

	before := f.snapshot()
	rr := f.call("ingress-1", http.MethodDelete, "sb-1", "", "")
	d := f.snapshot().since(before)
	if rr.Code != http.StatusNotFound {
		t.Fatalf("got %d, want 404", rr.Code)
	}
	if d.missed["ingress-1"] != 1 || d.missed["worker-a"] != 0 || d.leaderReads != 1 {
		t.Fatalf("edge missed=%d worker-a missed=%d leader reads=%d; want 1, 0, 1", d.missed["ingress-1"], d.missed["worker-a"], d.leaderReads)
	}
}

// The leader's copy names the same node (its row is still to come: a create
// in flight, a recovery not run yet). The last forward carries no token, so
// the node answers it as before, and the call is forwarded twice at most: a
// "not here" can never loop.
func TestRouteFromTheLeaderIsTheLastTry(t *testing.T) {
	f := leaseFleet(t, false, "ingress-1", "worker-a")
	f.placeOn("sb-1", "worker-a", "")
	f.dropRow("worker-a", "sb-1")

	before := f.snapshot()
	rr := f.call("ingress-1", http.MethodGet, "sb-1", "", "")
	d := f.snapshot().since(before)
	if rr.Code != http.StatusNotFound {
		t.Fatalf("got %d, want worker-a's own 404", rr.Code)
	}
	if d.forwards["ingress-1"] != 2 || d.notHere["worker-a"] != 1 || d.missed["worker-a"] != 1 || d.leaderReads != 1 {
		t.Fatalf("forwards=%d not-here=%d missed=%d leader reads=%d; want 2, 1, 1, 1",
			d.forwards["ingress-1"], d.notHere["worker-a"], d.missed["worker-a"], d.leaderReads)
	}
}

// A body the edge cannot hold for a second send (over maxReplayBody, or
// unsized) goes out once, untokened, as before the fix: it is never sent
// twice. The cost is that a stale route keeps its old answer for it.
func TestUnreplayableBodyIsSentOnce(t *testing.T) {
	big := strings.Repeat("x", maxReplayBody+1)
	for _, chunked := range []bool{false, true} {
		t.Run(map[bool]string{false: "too big", true: "unsized"}[chunked], func(t *testing.T) {
			f := leaseFleet(t, false, "ingress-1", "worker-a", "worker-b")
			f.placeOn("sb-1", "worker-a", "")
			f.lag("ingress-1")
			f.lag("worker-a")
			f.recreate("sb-1", "worker-b", "")

			r := httptest.NewRequest(http.MethodPost, "/x/sb-1", strings.NewReader(big))
			if chunked {
				r.ContentLength = -1
			}
			before := f.snapshot()
			rr := httptest.NewRecorder()
			f.nodes["ingress-1"].h.ServeHTTP(rr, r)
			d := f.snapshot().since(before)
			if d.forwards["ingress-1"] != 1 || d.lookupHinted["ingress-1"] != 0 || d.leaderReads != 0 {
				t.Fatalf("forwards=%d lookup-hinted=%d leader reads=%d; want 1, 0, 0", d.forwards["ingress-1"], d.lookupHinted["ingress-1"], d.leaderReads)
			}
			if rr.Code != http.StatusNotFound || d.missed["worker-a"] != 1 {
				t.Fatalf("got %d, worker-a missed=%d; want worker-a's 404 (the known gap)", rr.Code, d.missed["worker-a"])
			}
		})
	}
}

// The leader's pass checks the caller's tenant again, on the leader's copy:
// an id now owned by another tenant answers the local 404, never a route.
func TestRouteFromTheLeaderKeepsTheTenantCheck(t *testing.T) {
	f := leaseFleet(t, false, "ingress-1", "worker-a", "worker-b")
	f.placeOn("sb-1", "worker-a", "acct-a")
	f.lag("ingress-1")
	f.recreate("sb-1", "worker-b", "acct-b")

	before := f.snapshot()
	rr := f.call("ingress-1", http.MethodGet, "sb-1", "", "acct-a")
	d := f.snapshot().since(before)
	if rr.Code != http.StatusNotFound || d.missed["ingress-1"] != 1 {
		t.Fatalf("got %d, edge missed=%d; want the edge's local 404", rr.Code, d.missed["ingress-1"])
	}
	if d.served["worker-b"] != 0 || d.forwards["ingress-1"] != 1 {
		t.Fatalf("worker-b served=%d, edge forwards=%d; want 0, 1 (only the first, turned-down forward)", d.served["worker-b"], d.forwards["ingress-1"])
	}
}

// No leader to read after a "not here": nothing ran anywhere, so the answer
// is the retryable 503 of a failed lookup, never a 404.
func TestNoLeaderAfterNotHereAnswers503(t *testing.T) {
	f := leaseFleet(t, true, "ingress-1", "worker-a", "worker-b")
	f.placeOn("sb-1", "worker-a", "")
	f.call("ingress-1", http.MethodGet, "sb-1", "", "")
	f.recreate("sb-1", "worker-b", "")
	f.mu.Lock()
	f.noLeader = true
	f.mu.Unlock()

	before := f.snapshot()
	rr := f.call("ingress-1", http.MethodDelete, "sb-1", "", "")
	d := f.snapshot().since(before)
	if rr.Code != http.StatusServiceUnavailable {
		t.Fatalf("got %d (body %q), want 503", rr.Code, rr.Body.String())
	}
	if d.missed["worker-a"] != 0 || d.served["worker-b"] != 0 || d.forwards["ingress-1"] != 1 {
		t.Fatalf("worker-a missed=%d worker-b served=%d forwards=%d; want 0, 0, 1", d.missed["worker-a"], d.served["worker-b"], d.forwards["ingress-1"])
	}
}

// A single node routes nothing: an id it holds no row for is its local
// handler's to answer, with no leader read and no forward.
func TestSingleNodeAnswersAnIDWithNoRowLocally(t *testing.T) {
	lh, ran := local()
	h := Wrap(svcWithStore(t, cluster.NewNoop("self", "", "")), Options{WriteError: writeErr}, lh)
	reroutes0 := expvarInt(t, "aerolvm_cluster_route_leader_reroutes_total")
	rr := httptest.NewRecorder()
	h.ServeHTTP(rr, req("sb-1"))
	if !*ran {
		t.Fatalf("local handler did not run; status %d", rr.Code)
	}
	if got := expvarInt(t, "aerolvm_cluster_route_leader_reroutes_total") - reroutes0; got != 0 {
		t.Fatalf("leader reroutes delta = %d, want 0", got)
	}
	if expvar.Get("aerolvm_cluster_route_leader_reroutes_total") == nil {
		t.Fatal("aerolvm_cluster_route_leader_reroutes_total is not published")
	}
}

// The edge's lookup is answered by a server that has applied the delete but
// not the id's creation again on worker-b, so it knows no such id. A delete
// asks the leader before it answers 404: that 404 tells the client the
// sandbox is gone. Any other call answers the edge's 404 as before, with no
// leader read: a 404 there is not read as "gone", and random ids must not
// each cost the leader a read.
func TestDeleteTheEdgeDoesNotKnowAsksTheLeader(t *testing.T) {
	f := leaseFleet(t, true, "ingress-1", "worker-a", "worker-b")
	f.placeOn("sb-1", "worker-a", "")
	f.destroy("sb-1")
	f.lag("ingress-1") // applied the delete, not the new create
	f.placeOn("sb-1", "worker-b", "")

	before := f.snapshot()
	rr := f.call("ingress-1", http.MethodGet, "sb-1", "", "")
	d := f.snapshot().since(before)
	if rr.Code != http.StatusNotFound || d.leaderReads != 0 {
		t.Fatalf("GET: got %d with %d leader reads; want the edge's 404 and none", rr.Code, d.leaderReads)
	}

	before = f.snapshot()
	rr = f.deleteCall("ingress-1", "sb-1", "")
	d = f.snapshot().since(before)
	wantServedByB(t, rr, "", d)
	if d.leaderReads != 1 || d.forwards["ingress-1"] != 1 || d.missed["ingress-1"] != 0 {
		t.Fatalf("DELETE: leader reads=%d forwards=%d edge missed=%d; want 1, 1, 0", d.leaderReads, d.forwards["ingress-1"], d.missed["ingress-1"])
	}

	// An id the leader does not know either is still the edge's 404.
	before = f.snapshot()
	rr = f.deleteCall("ingress-1", "sb-none", "")
	d = f.snapshot().since(before)
	if rr.Code != http.StatusNotFound || d.leaderReads != 1 || d.missed["ingress-1"] != 1 {
		t.Fatalf("DELETE unknown: got %d, leader reads=%d edge missed=%d; want 404, 1, 1", rr.Code, d.leaderReads, d.missed["ingress-1"])
	}
	// A forwarded delete (an older edge's) is answered from this node's
	// reading, as before: only the edge asks the leader.
	before = f.snapshot()
	r := httptest.NewRequest(http.MethodDelete, "/d/sb-none", nil)
	r.Header.Set(cluster.HeaderForwarded, "1")
	rr = httptest.NewRecorder()
	f.nodes["worker-a"].h.ServeHTTP(rr, r)
	if d = f.snapshot().since(before); rr.Code != http.StatusNotFound || d.leaderReads != 0 {
		t.Fatalf("forwarded DELETE unknown: got %d with %d leader reads; want 404 and none", rr.Code, d.leaderReads)
	}
}

// leaderNameStub resolves a per-owner name only on the leader's copy: the
// edge's own reading has not applied the name yet.
type leaderNameStub struct {
	*stubCluster
	leaderReads int
}

func (c *leaderNameStub) LeaderOwnerOf(context.Context, string) (cluster.Placement, cluster.OwnerInfo, error) {
	c.leaderReads++
	return cluster.Placement{}, cluster.OwnerInfo{}, cluster.ErrUnknownSandbox
}

func (c *leaderNameStub) LeaderOwnerOfName(context.Context, string, string) (string, cluster.OwnerInfo, error) {
	c.leaderReads++
	return "sb-9", cluster.OwnerInfo{NodeID: "self", IsSelf: true}, nil
}

// A delete by name (Daytona's idOrName) that the edge's reading cannot
// resolve is resolved on the leader's copy, and served under the id it
// names.
func TestDeleteByNameResolvesOnTheLeader(t *testing.T) {
	stub := &leaderNameStub{stubCluster: &stubCluster{Noop: cluster.NewNoop("self", "", ""), ownerErr: cluster.ErrUnknownSandbox, nameErr: cluster.ErrUnknownSandbox}}
	var servedID string
	lh := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		servedID = r.PathValue("idOrName")
		w.WriteHeader(http.StatusNoContent)
	})
	mux := http.NewServeMux()
	mux.Handle("DELETE /s/{idOrName}", Wrap(svcWithStore(t, stub, "sb-9"), Options{PathKey: "idOrName", ResolveName: true, Destroy: true, WriteError: writeErr}, lh))
	rr := httptest.NewRecorder()
	mux.ServeHTTP(rr, httptest.NewRequest(http.MethodDelete, "/s/my-box", nil))
	if rr.Code != http.StatusNoContent || servedID != "my-box" || stub.leaderReads != 2 || stub.forwarded {
		t.Fatalf("got %d, served %q, leader reads %d, forwarded %v; want 204 served here after 2 leader reads", rr.Code, servedID, stub.leaderReads, stub.forwarded)
	}
}

// A node's leader reads for deletes of ids its lookup does not know are
// budgeted: past the budget the delete answers its lookup's 404, as before
// F7, and the limit is counted. A tenant deleting made-up ids cannot load the
// leader.
func TestDeleteOfUnknownIDsIsBudgeted(t *testing.T) {
	saved := unknownDeleteLeaderReads
	unknownDeleteLeaderReads = rate.NewLimiter(0, 1) // one read, never refilled
	t.Cleanup(func() { unknownDeleteLeaderReads = saved })

	f := leaseFleet(t, false, "ingress-1", "worker-a")
	limited0 := expvarInt(t, "aerolvm_cluster_route_leader_reads_limited_total")
	before := f.snapshot()
	for range 3 {
		if rr := f.deleteCall("ingress-1", "sb-none", ""); rr.Code != http.StatusNotFound {
			t.Fatalf("got %d, want 404", rr.Code)
		}
	}
	d := f.snapshot().since(before)
	if d.leaderReads != 1 || d.missed["ingress-1"] != 3 {
		t.Fatalf("leader reads=%d edge missed=%d; want 1 (the budget), 3", d.leaderReads, d.missed["ingress-1"])
	}
	if got := expvarInt(t, "aerolvm_cluster_route_leader_reads_limited_total") - limited0; got != 2 {
		t.Fatalf("limited delta = %d, want 2", got)
	}
}

// SB_CLUSTER_ROUTE_RECHECK=false routes the way the edge did before F7: a
// forward from a lookup carries no token, no call is routed from the
// leader's copy, and a cache entry turned down is routed again from a
// lookup. The owner still turns down a cache-routed forward it holds no row
// for, and with a current lookup that still reaches the new owner.
func TestRouteRecheckOffRoutesAsBefore(t *testing.T) {
	cfg := config.Config{EnableCluster: true, ClusterOwnerCache: true, ClusterDeadOwnerGrace: 30 * time.Second, NodeRole: config.NodeRoleWorker, ClusterRouteRecheckOff: true}

	t.Run("lookup path", func(t *testing.T) {
		f := newFleetWithConfig(t, false, cfg, "ingress-1", "worker-a")
		f.placeOn("sb-1", "worker-a", "")
		before := f.snapshot()
		if rr := f.call("ingress-1", http.MethodPost, "sb-1", `{"cmd":"ls"}`, ""); rr.Code != http.StatusOK {
			t.Fatalf("known id: got %d, want 200", rr.Code)
		}
		if rr := f.deleteCall("ingress-1", "sb-none", ""); rr.Code != http.StatusNotFound {
			t.Fatalf("unknown id: got %d, want 404", rr.Code)
		}
		f.dropRow("worker-a", "sb-1")
		if rr := f.call("worker-a", http.MethodGet, "sb-1", "", ""); rr.Code != http.StatusNotFound {
			t.Fatalf("edge named as owner, no row: got %d, want its own 404", rr.Code)
		}
		d := f.snapshot().since(before)
		if d.leaderReads != 0 || d.lookupHinted["ingress-1"] != 0 || d.forwards["ingress-1"] != 1 {
			t.Fatalf("leader reads=%d lookup-hinted=%d forwards=%d; want 0, 0, 1", d.leaderReads, d.lookupHinted["ingress-1"], d.forwards["ingress-1"])
		}
	})

	t.Run("cache path", func(t *testing.T) {
		f := newFleetWithConfig(t, true, cfg, "ingress-1", "worker-a", "worker-b")
		f.placeOn("sb-1", "worker-a", "")
		f.call("ingress-1", http.MethodGet, "sb-1", "", "") // the edge caches worker-a
		f.prove("worker-a", "sb-1", 0)
		f.recreate("sb-1", "worker-b", "")

		reroutes0 := expvarInt(t, "aerolvm_cluster_route_leader_reroutes_total")
		before := f.snapshot()
		rr := f.call("ingress-1", http.MethodDelete, "sb-1", "", "")
		d := f.snapshot().since(before)
		wantServedByB(t, rr, "", d)
		if d.leaderReads != 0 || d.notHere["worker-a"] != 1 || d.hinted["ingress-1"] != 1 || d.lookupHinted["ingress-1"] != 0 {
			t.Fatalf("leader reads=%d not-here=%d cache-hinted=%d lookup-hinted=%d; want 0, 1, 1, 0", d.leaderReads, d.notHere["worker-a"], d.hinted["ingress-1"], d.lookupHinted["ingress-1"])
		}
		if got := expvarInt(t, "aerolvm_cluster_route_leader_reroutes_total") - reroutes0; got != 0 {
			t.Fatalf("leader reroutes delta = %d, want 0", got)
		}
	})

	// The owner-side half: a forward whose epoch is newer than this node's
	// lookup costs no leader read here and keeps its old answer (the loop
	// guard's 421), as before F7.
	t.Run("owner with an older lookup than the edge", func(t *testing.T) {
		stub := &leaderStub{
			stubCluster: &stubCluster{Noop: cluster.NewNoop("self", "", ""), owner: cluster.OwnerInfo{NodeID: "worker-b", APIURL: "http://worker-b", Epoch: 5}},
			leaderOwner: cluster.OwnerInfo{NodeID: "self", IsSelf: true, Epoch: 7},
		}
		svc := service.New(cfg, slog.New(slog.NewTextHandler(io.Discard, nil)), nil, nil, nil, nil, nil, nil, nil)
		svc.AttachCluster(stub)
		lh, ran := local()
		r := req("sb-1")
		r.Header.Set(cluster.HeaderForwarded, "1")
		r.Header.Set(cluster.HeaderOwnerEpoch, "7")
		rr := httptest.NewRecorder()
		Wrap(svc, Options{WriteError: writeErr}, lh).ServeHTTP(rr, r)
		if *ran || rr.Code != http.StatusMisdirectedRequest || stub.leaderReads != 0 {
			t.Fatalf("ran=%v status=%d leader reads=%d; want the loop guard's 421 and no leader read", *ran, rr.Code, stub.leaderReads)
		}
	})
}
