package cluster

import (
	"errors"
	"fmt"
	"slices"
	"testing"
	"time"

	"github.com/aerol-ai/microvm/pkg/edgedns"
)

func edgeReport(addrs ...string) edgedns.Report {
	return edgedns.Report{
		Domain:           "sandboxes.bank.example.com",
		Addresses:        addrs,
		DNS:              edgedns.DNSState{Status: edgedns.DNSStatusTrue, Reason: "Pointed"},
		CertNotAfterUnix: 1798761600,
	}
}

// The leader keeps the last report for its own term only: a follower
// holds none, a repeat is not a change, and after a leader change the
// report is gone until a gateway sends it again (it does on a leader
// change: agent_edge_report.go).
func TestEdgeStateKeptForTheLeadersTerm(t *testing.T) {
	leading, term := false, uint64(3)
	c := &Cluster{}
	c.leaderTermHook = func() (bool, uint64) { return leading, term }

	if _, err := c.PutEdgeState(edgeReport("34.120.7.10")); !errors.Is(err, ErrNotLeader) {
		t.Fatalf("put on a follower: err = %v, want ErrNotLeader", err)
	}
	if _, err := c.EdgeState(); !errors.Is(err, ErrNotLeader) {
		t.Fatalf("read on a follower: err = %v, want ErrNotLeader", err)
	}

	leading = true
	if st, err := c.EdgeState(); err != nil || st.Report != nil || st.ReceivedAt != nil {
		t.Fatalf("read before any post = %+v, %v; want none", st, err)
	}
	before := time.Now()
	if changed, err := c.PutEdgeState(edgeReport("34.120.7.10")); err != nil || !changed {
		t.Fatalf("first post: changed %v, err %v; want a change", changed, err)
	}
	st, err := c.EdgeState()
	if err != nil || st.Report == nil || !slices.Equal(st.Report.Addresses, []string{"34.120.7.10"}) || st.ReceivedAt == nil || st.ReceivedAt.Before(before) {
		t.Fatalf("read = %+v, %v; want the report and when it came", st, err)
	}
	if changed, err := c.PutEdgeState(edgeReport("34.120.7.10")); err != nil || changed {
		t.Fatalf("the same report again: changed %v, err %v; want no change", changed, err)
	}
	for _, tc := range []struct {
		name string
		r    edgedns.Report
	}{
		{"another address", edgeReport("34.120.7.11")},
		{"another DNS state", func() edgedns.Report {
			r := edgeReport("34.120.7.11")
			r.DNS = edgedns.DNSState{Status: edgedns.DNSStatusFalse, Reason: "WrongAddress"}
			return r
		}()},
		{"another certificate", func() edgedns.Report {
			r := edgeReport("34.120.7.11")
			r.DNS = edgedns.DNSState{Status: edgedns.DNSStatusFalse, Reason: "WrongAddress"}
			r.CertNotAfterUnix++
			return r
		}()},
	} {
		if changed, err := c.PutEdgeState(tc.r); err != nil || !changed {
			t.Fatalf("%s: changed %v, err %v; want a change", tc.name, changed, err)
		}
	}

	// A new term: this server leads again, after an election.
	term = 4
	if st, err := c.EdgeState(); err != nil || st.Report != nil {
		t.Fatalf("read in a new term = %+v, %v; want none until the next post", st, err)
	}
	if changed, err := c.PutEdgeState(edgeReport("34.120.7.10")); err != nil || !changed {
		t.Fatalf("first post in a new term: changed %v, err %v; want a change", changed, err)
	}

	// Lost the lead: nothing is served, and nothing is kept.
	leading = false
	if _, err := c.EdgeState(); !errors.Is(err, ErrNotLeader) {
		t.Fatalf("read after losing the lead: err = %v, want ErrNotLeader", err)
	}
}

// The kept report is a copy: neither the caller that posted it nor one
// that read it can change what the leader holds.
func TestEdgeStateIsACopy(t *testing.T) {
	c := &Cluster{}
	c.leaderTermHook = func() (bool, uint64) { return true, 1 }
	r := edgeReport("34.120.7.10", "lb.example.net")
	if _, err := c.PutEdgeState(r); err != nil {
		t.Fatal(err)
	}
	r.Addresses[0] = "changed by the poster"
	st, _ := c.EdgeState()
	st.Report.Addresses[1] = "changed by a reader"
	again, _ := c.EdgeState()
	if !slices.Equal(again.Report.Addresses, []string{"34.120.7.10", "lb.example.net"}) {
		t.Fatalf("kept addresses = %q, want them as posted", again.Report.Addresses)
	}
}

// One cell takes 6 changes at once, then one every 10 seconds. A refused
// post keeps nothing. A post of the report the leader holds changes
// nothing and spends nothing (every gateway sends the same one, #2268):
// it is taken even while changes are refused, and it says when the report
// was last confirmed. The numbers are written out, not read from the
// constants, so a change to the limit fails here: the runbook promises
// them.
func TestEdgeStateRateLimit(t *testing.T) {
	var b edgeStateBox
	now := time.Unix(1_800_000_000, 0)
	addr := func(i int) string { return fmt.Sprintf("34.120.7.%d", 10+i) }
	for i := range 6 {
		if p, err := b.put(true, 1, now, edgeReport(addr(i))); err != nil || !p.changed {
			t.Fatalf("change %d of the burst: %+v, %v", i+1, p, err)
		}
	}
	if _, err := b.put(true, 1, now, edgeReport("34.120.7.99")); !errors.Is(err, ErrEdgeStateRateLimited) {
		t.Fatalf("change 7, past the burst: err = %v, want ErrEdgeStateRateLimited", err)
	}
	if st, _ := b.get(true, 1); !slices.Equal(st.Report.Addresses, []string{addr(5)}) {
		t.Fatalf("a refused post was kept: %q", st.Report.Addresses)
	}
	// 50 gateways confirm the kept report while the limit is spent.
	for i := range 50 {
		later := now.Add(time.Duration(i) * 100 * time.Millisecond)
		if p, err := b.put(true, 1, later, edgeReport(addr(5))); err != nil || p.changed {
			t.Fatalf("confirmation %d: %+v, %v; want taken, no change", i+1, p, err)
		}
	}
	if st, _ := b.get(true, 1); !st.ReceivedAt.Equal(now.Add(49 * 100 * time.Millisecond)) {
		t.Fatalf("received_at %v, want the last confirmation", st.ReceivedAt)
	}
	if _, err := b.put(true, 1, now.Add(9*time.Second), edgeReport("34.120.7.99")); !errors.Is(err, ErrEdgeStateRateLimited) {
		t.Fatalf("a change 9 s later: err = %v, want ErrEdgeStateRateLimited", err)
	}
	if _, err := b.put(true, 1, now.Add(10*time.Second), edgeReport("34.120.7.99")); err != nil {
		t.Fatalf("a change 10 s later: %v", err)
	}
	if _, err := b.put(true, 1, now.Add(10*time.Second), edgeReport("34.120.7.98")); !errors.Is(err, ErrEdgeStateRateLimited) {
		t.Fatalf("a second change 10 s later: err = %v, want ErrEdgeStateRateLimited", err)
	}
	// A follower's refusal does not spend the cell's limit.
	if _, err := b.put(false, 1, now.Add(20*time.Second), edgeReport("34.120.7.98")); !errors.Is(err, ErrNotLeader) {
		t.Fatalf("post on a follower: %v", err)
	}
	if _, err := b.put(true, 1, now.Add(20*time.Second), edgeReport("34.120.7.98")); err != nil {
		t.Fatalf("a change 20 s later: %v", err)
	}
	// In a new term the same report is new to this leader: it spends one.
	if p, err := b.put(true, 2, now.Add(30*time.Second), edgeReport("34.120.7.98")); err != nil || !p.changed {
		t.Fatalf("the same report in a new term: %+v, %v; want a change", p, err)
	}
}

// A change back to the report before the last, in the same term, is a
// flip; a new term starts with no report before the last.
func TestEdgeStateFlips(t *testing.T) {
	var b edgeStateBox
	now := time.Unix(1_800_000_000, 0)
	flips := edgeReportFlips.Value()
	for i, tc := range []struct {
		term uint64
		addr string
		flip bool
	}{
		{1, "34.120.7.10", false},
		{1, "34.120.7.11", false},
		{1, "34.120.7.10", true},
		{1, "34.120.7.11", true},
		{1, "34.120.7.12", false},
		// The leader's new term: no report before, so no flip.
		{2, "34.120.7.11", false},
		{2, "34.120.7.12", false},
		{2, "34.120.7.11", true},
	} {
		p, err := b.put(true, tc.term, now.Add(time.Duration(i)*time.Minute), edgeReport(tc.addr))
		if err != nil || !p.changed || p.flip != tc.flip {
			t.Fatalf("put %d (%s, term %d): %+v, %v; want flip %v", i+1, tc.addr, tc.term, p, err, tc.flip)
		}
	}
	if got := edgeReportFlips.Value() - flips; got != 3 {
		t.Fatalf("flips counted %d, want 3", got)
	}
}

// The operator's generation orders its reports (#2311). For edgeStaleGrace
// after the leader takes one, it drops an older one, spending none of the
// limit and counting no flip: a gateway the kubelet has not given the new
// file yet. Past the grace an older report is taken as before, so a second
// data plane still shows as flips. A newer report that says what the one
// before the last said is the operator's own change, not a flip. A report
// with no generation is never older, and a new term has nothing to be
// older than.
func TestEdgeStateGenerations(t *testing.T) {
	var b edgeStateBox
	t0 := time.Unix(1_800_000_000, 0)
	flips := edgeReportFlips.Value()
	gen := func(g uint64, addr string) edgedns.Report {
		r := edgeReport(addr)
		r.Generation = g
		return r
	}
	grace := edgeStaleGrace
	for _, tc := range []struct {
		name          string
		at            time.Duration
		term          uint64
		rep           edgedns.Report
		stale         bool
		changed, flip bool
		kept          string // the address the leader holds after
	}{
		{name: "the first report", term: 1, rep: gen(5, "34.120.7.10"), changed: true, kept: "34.120.7.10"},
		{name: "the operator's change", at: time.Minute, term: 1, rep: gen(6, "34.120.7.11"), changed: true, kept: "34.120.7.11"},
		{name: "the report before, from a gateway behind", at: time.Minute + 30*time.Second, term: 1, rep: gen(5, "34.120.7.10"), stale: true, kept: "34.120.7.11"},
		{name: "a repeat of the kept one", at: 2 * time.Minute, term: 1, rep: gen(6, "34.120.7.11"), kept: "34.120.7.11"},
		{name: "the operator changes back", at: 3 * time.Minute, term: 1, rep: gen(7, "34.120.7.10"), changed: true, kept: "34.120.7.10"},
		// Every gateway repeats the kept report every 5 minutes: a repeat
		// must not push the grace on, or an older report is never taken
		// again, and a second data plane never shows as a flip.
		{name: "a repeat late in the grace", at: 3*time.Minute + grace - 2*time.Second, term: 1, rep: gen(7, "34.120.7.10"), kept: "34.120.7.10"},
		{name: "older, just inside the grace", at: 3*time.Minute + grace - time.Second, term: 1, rep: gen(6, "34.120.7.11"), stale: true, kept: "34.120.7.10"},
		{name: "older, past the grace", at: 3*time.Minute + grace, term: 1, rep: gen(6, "34.120.7.11"), changed: true, flip: true, kept: "34.120.7.11"},
		{name: "no generation", at: 3*time.Minute + grace + time.Second, term: 1, rep: edgeReport("34.120.7.12"), changed: true, kept: "34.120.7.12"},
		{name: "a low generation after none", at: 3*time.Minute + grace + 2*time.Second, term: 1, rep: gen(1, "34.120.7.13"), changed: true, kept: "34.120.7.13"},
		{name: "a new term", at: 4*time.Minute + grace, term: 2, rep: gen(3, "34.120.7.10"), changed: true, kept: "34.120.7.10"},
		{name: "older in the new term", at: 4*time.Minute + grace + time.Second, term: 2, rep: gen(2, "34.120.7.11"), stale: true, kept: "34.120.7.10"},
		// The operator goes .10, .11, .10 in one kubelet swap. A gateway
		// that skipped .11 sends .10 with the last generation: a repeat,
		// which holds that generation from now. A gateway that caught .11
		// then sends a report from before the operator's last change.
		{name: "the same report, a newer generation", at: 15 * time.Minute, term: 2, rep: gen(5, "34.120.7.10"), kept: "34.120.7.10"},
		{name: "the change between, from a gateway behind", at: 15*time.Minute + 30*time.Second, term: 2, rep: gen(4, "34.120.7.11"), stale: true, kept: "34.120.7.10"},
	} {
		now := t0.Add(tc.at)
		var tokens float64
		if b.limit != nil {
			tokens = b.limit.TokensAt(now)
		}
		p, err := b.put(true, tc.term, now, tc.rep)
		switch {
		case tc.stale && !errors.Is(err, ErrEdgeReportStale):
			t.Fatalf("%s: %+v, %v; want ErrEdgeReportStale", tc.name, p, err)
		case tc.stale && b.limit.TokensAt(now) != tokens:
			t.Fatalf("%s: a stale report spent the limit", tc.name)
		case !tc.stale && (err != nil || p.changed != tc.changed || p.flip != tc.flip):
			t.Fatalf("%s: %+v, %v; want changed %v, flip %v", tc.name, p, err, tc.changed, tc.flip)
		}
		st, err := b.get(true, tc.term)
		if err != nil || st.Report == nil || !slices.Equal(st.Report.Addresses, []string{tc.kept}) {
			t.Fatalf("%s: the leader holds %+v, %v; want %s", tc.name, st.Report, err, tc.kept)
		}
	}
	if got := edgeReportFlips.Value() - flips; got != 1 {
		t.Fatalf("flips counted %d, want 1", got)
	}
}

// The waits the runbook gives. Written out, so a change to one fails here.
func TestEdgeStaleGrace(t *testing.T) {
	if edgeStaleGrace != 3*time.Minute {
		t.Fatalf("edgeStaleGrace = %v", edgeStaleGrace)
	}
}
