package clusterroute

import (
	"expvar"
	"net/http"
	"net/http/httptest"
	"testing"
)

const (
	rerouteMetric         = "aerolvm_cluster_route_leader_reroutes_total"
	ownerLeaderReadMetric = "aerolvm_cluster_route_owner_leader_reads_total"
)

// rerouteCauses are the keys of aerolvm_cluster_route_leader_reroutes_total.
var rerouteCauses = []string{"cache_not_here", "lookup_not_here", "self_no_row", "unknown_id_delete"}

// rerouteCounts reads the re-route counter by cause. It fails when the
// counter has no causes: a single number cannot say which fix a fleet needs
// (#1907).
func rerouteCounts(t testing.TB) map[string]int64 {
	t.Helper()
	v := expvar.Get(rerouteMetric)
	m, ok := v.(*expvar.Map)
	if !ok {
		t.Fatalf("%s is %T, want a map keyed by cause", rerouteMetric, v)
	}
	out := make(map[string]int64, len(rerouteCauses))
	for _, cause := range rerouteCauses {
		n, ok := m.Get(cause).(*expvar.Int)
		if !ok {
			t.Fatalf("%s has no %q key", rerouteMetric, cause)
		}
		out[cause] = n.Value()
	}
	return out
}

// rerouteTotal is the re-route count summed over its causes.
func rerouteTotal(t testing.TB) int64 {
	t.Helper()
	var n int64
	for _, v := range rerouteCounts(t) {
		n += v
	}
	return n
}

// Each way a call is routed once more from the leader's copy is counted
// under its own cause and no other, and an owner's own leader read is
// counted apart (#1907). The scenarios are the ones the tests above prove
// end to end.
func TestLeaderRerouteIsCountedByCause(t *testing.T) {
	cases := []struct {
		name       string
		cause      string // "" when the call is not routed again
		ownerReads int64
		run        func(t *testing.T) (*httptest.ResponseRecorder, func() counters)
	}{
		{
			// The edge's cache names worker-a, which says "not here".
			name: "cache entry turned down", cause: "cache_not_here",
			run: func(t *testing.T) (*httptest.ResponseRecorder, func() counters) {
				f := leaseFleet(t, true, "ingress-1", "worker-a", "worker-b")
				f.placeOn("sb-1", "worker-a", "")
				f.call("ingress-1", http.MethodGet, "sb-1", "", "")
				f.recreate("sb-1", "worker-b", "")
				before := f.snapshot()
				rr := f.call("ingress-1", http.MethodGet, "sb-1", "", "")
				return rr, func() counters { return f.snapshot().since(before) }
			},
		},
		{
			// The edge's lagging lookup names worker-a, which says "not here".
			name: "lookup's forward turned down", cause: "lookup_not_here",
			run: func(t *testing.T) (*httptest.ResponseRecorder, func() counters) {
				f := leaseFleet(t, false, "ingress-1", "worker-a", "worker-b")
				f.placeOn("sb-1", "worker-a", "")
				f.lag("ingress-1")
				f.recreate("sb-1", "worker-b", "")
				before := f.snapshot()
				rr := f.call("ingress-1", http.MethodGet, "sb-1", "", "")
				return rr, func() counters { return f.snapshot().since(before) }
			},
		},
		{
			// The client called worker-a, whose lagging lookup names itself.
			name: "edge named as owner with no row", cause: "self_no_row",
			run: func(t *testing.T) (*httptest.ResponseRecorder, func() counters) {
				f := leaseFleet(t, false, "worker-a", "worker-b")
				f.placeOn("sb-1", "worker-a", "")
				f.lag("worker-a")
				f.recreate("sb-1", "worker-b", "")
				before := f.snapshot()
				rr := f.call("worker-a", http.MethodGet, "sb-1", "", "")
				return rr, func() counters { return f.snapshot().since(before) }
			},
		},
		{
			// The edge applied the delete but not the create again.
			name: "delete of an id the lookup does not know", cause: "unknown_id_delete",
			run: func(t *testing.T) (*httptest.ResponseRecorder, func() counters) {
				f := leaseFleet(t, true, "ingress-1", "worker-a", "worker-b")
				f.placeOn("sb-1", "worker-a", "")
				f.destroy("sb-1")
				f.lag("ingress-1")
				f.placeOn("sb-1", "worker-b", "")
				before := f.snapshot()
				rr := f.deleteCall("ingress-1", "sb-1", "")
				return rr, func() counters { return f.snapshot().since(before) }
			},
		},
		{
			// The edge is current and names worker-b, whose own lookup lags:
			// worker-b reads the leader once and serves. No re-route.
			name: "owner reads the leader", ownerReads: 1,
			run: func(t *testing.T) (*httptest.ResponseRecorder, func() counters) {
				f := leaseFleet(t, false, "ingress-1", "worker-a", "worker-b")
				f.placeOn("sb-1", "worker-a", "")
				f.lag("worker-b")
				f.recreate("sb-1", "worker-b", "")
				before := f.snapshot()
				rr := f.call("ingress-1", http.MethodGet, "sb-1", "", "")
				return rr, func() counters { return f.snapshot().since(before) }
			},
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			before := rerouteCounts(t)
			ownerBefore := expvarInt(t, ownerLeaderReadMetric)
			rr, delta := tc.run(t)
			wantServedByB(t, rr, "", delta())
			after := rerouteCounts(t)
			for _, cause := range rerouteCauses {
				want := int64(0)
				if cause == tc.cause {
					want = 1
				}
				if got := after[cause] - before[cause]; got != want {
					t.Errorf("%s{key=%q} delta = %d, want %d", rerouteMetric, cause, got, want)
				}
			}
			if expvar.Get(ownerLeaderReadMetric) == nil {
				t.Fatalf("%s is not published", ownerLeaderReadMetric)
			}
			if got := expvarInt(t, ownerLeaderReadMetric) - ownerBefore; got != tc.ownerReads {
				t.Errorf("%s delta = %d, want %d", ownerLeaderReadMetric, got, tc.ownerReads)
			}
		})
	}
}
