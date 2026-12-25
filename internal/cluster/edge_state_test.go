package cluster

import (
	"errors"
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
// report is gone until the operator posts again.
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

// One cell takes 6 posts at once, then one every 10 seconds. A refused
// post keeps nothing. The numbers are written out, not read from the
// constants, so a change to the limit fails here: the runbook and the
// operator's retry timing promise them.
func TestEdgeStateRateLimit(t *testing.T) {
	var b edgeStateBox
	now := time.Unix(1_800_000_000, 0)
	for i := range 6 {
		if _, err := b.put(true, 1, now, edgeReport("34.120.7.10")); err != nil {
			t.Fatalf("post %d of the burst: %v", i+1, err)
		}
	}
	if _, err := b.put(true, 1, now, edgeReport("34.120.7.99")); !errors.Is(err, ErrEdgeStateRateLimited) {
		t.Fatalf("post 7, past the burst: err = %v, want ErrEdgeStateRateLimited", err)
	}
	if st, _ := b.get(true, 1); !slices.Equal(st.Report.Addresses, []string{"34.120.7.10"}) {
		t.Fatalf("a refused post was kept: %q", st.Report.Addresses)
	}
	if _, err := b.put(true, 1, now.Add(9*time.Second), edgeReport("34.120.7.10")); !errors.Is(err, ErrEdgeStateRateLimited) {
		t.Fatalf("post 9 s later: err = %v, want ErrEdgeStateRateLimited", err)
	}
	if _, err := b.put(true, 1, now.Add(10*time.Second), edgeReport("34.120.7.10")); err != nil {
		t.Fatalf("post 10 s later: %v", err)
	}
	if _, err := b.put(true, 1, now.Add(10*time.Second), edgeReport("34.120.7.10")); !errors.Is(err, ErrEdgeStateRateLimited) {
		t.Fatalf("a second post 10 s later: err = %v, want ErrEdgeStateRateLimited", err)
	}
	// A follower's refusal does not spend the cell's limit.
	if _, err := b.put(false, 1, now.Add(20*time.Second), edgeReport("34.120.7.10")); !errors.Is(err, ErrNotLeader) {
		t.Fatalf("post on a follower: %v", err)
	}
	if _, err := b.put(true, 1, now.Add(20*time.Second), edgeReport("34.120.7.10")); err != nil {
		t.Fatalf("post 20 s later: %v", err)
	}
}
