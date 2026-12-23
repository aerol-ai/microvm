package cluster

import (
	"context"
	"net"
	"slices"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

func reportOf(ids ...string) LinkReport {
	var r LinkReport
	for _, id := range ids {
		r.Members = append(r.Members, LinkMember{NodeID: id, Role: JoinRoleWorker, Version: "v1"})
	}
	return r
}

// TestLinkReportToSend is the gateway's choice (BYOC M1 review P2-2):
// unchanged and held by the node → the hash only; changed → full; a node
// that never names a hash (an older build) → always full; and full at
// least every linkFullReportEvery.
func TestLinkReportToSend(t *testing.T) {
	r := reportOf("w-1", "w-2")
	hash := linkReportHash(r.Members)
	if hash == "" || hash != linkReportHash(reportOf("w-2", "w-1").Members) {
		t.Fatal("the hash depends on member order")
	}
	if hash == linkReportHash(reportOf("w-1").Members) {
		t.Fatal("two reports have one hash")
	}
	for _, tc := range []struct {
		name      string
		report    LinkReport
		held      string
		sinceFull time.Duration
		same      bool
	}{
		{"unchanged, held", r, hash, time.Second, true},
		{"changed", reportOf("w-1", "w-3"), hash, time.Second, false},
		{"older node: no hash held", r, "", time.Second, false},
		{"held, last full a minute ago", r, hash, linkFullReportEvery, false},
		{"node holds another report", r, "other", time.Second, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			got := linkReportToSend(tc.report, tc.held, tc.sinceFull)
			if got.Same != tc.same {
				t.Fatalf("same = %v, want %v", got.Same, tc.same)
			}
			if got.Hash != linkReportHash(tc.report.Members) {
				t.Fatal("the report carries the wrong hash")
			}
			if tc.same && got.Members != nil {
				t.Fatal("a hash-only report carries members")
			}
			if !tc.same && len(got.Members) != len(tc.report.Members) {
				t.Fatal("a full report lost members")
			}
		})
	}
}

// TestLinkReportBook is the node's side: a hash-only report stands for the
// full one it holds; one it does not hold is not taken, and the answer
// asks for the full report.
func TestLinkReportBook(t *testing.T) {
	b := newLinkReportBook()
	now := time.Unix(1_000_000, 0)
	b.now = func() time.Time { return now }
	full := linkReportToSend(reportOf("w-1", "w-2"), "", 0)

	if _, held, ok := b.take("gw-1", LinkReport{Hash: full.Hash, Same: true}); ok || held != "" {
		t.Fatalf("hash-only before any full report: ok %v held %q", ok, held)
	}
	got, held, ok := b.take("gw-1", full)
	if !ok || held != full.Hash || len(got.Members) != 2 {
		t.Fatalf("full report: %+v %q %v", got, held, ok)
	}
	got, held, ok = b.take("gw-1", LinkReport{Hash: full.Hash, Same: true})
	if !ok || held != full.Hash || !slices.Equal(got.Members, full.Members) {
		t.Fatalf("hash-only report: %+v %q %v", got, held, ok)
	}
	if _, held, ok := b.take("gw-1", LinkReport{Hash: "other", Same: true}); ok || held != full.Hash {
		t.Fatalf("hash-only report of another report: ok %v held %q", ok, held)
	}
	if _, _, ok := b.take("gw-2", LinkReport{Hash: full.Hash, Same: true}); ok {
		t.Fatal("gw-2's hash-only report took gw-1's report")
	}
	// An older gateway sends no hash: nothing held for it.
	if _, held, ok := b.take("gw-3", reportOf("w-9")); !ok || held != "" {
		t.Fatalf("report with no hash: ok %v held %q", ok, held)
	}
	// A copy unused for three full-report rounds goes.
	now = now.Add(3*linkFullReportEvery + time.Second)
	if _, _, ok := b.take("gw-1", LinkReport{Hash: full.Hash, Same: true}); ok {
		t.Fatal("a stale copy stood for a hash-only report")
	}
}

// TestLinkSyncSendsOnlyTheHash runs the exchange over a real session: the
// first sync sends the full list, the next sends only the hash, and the
// orchestrator still hands onReport the full list each time.
func TestLinkSyncSendsOnlyTheHash(t *testing.T) {
	tlsByID := linkTestTLS(t, map[string]string{"orch-1": JoinRoleServer, "gw-1": JoinRoleIngress})
	var mu sync.Mutex
	var got []int
	srv, addr := startLinkServer(t, tlsByID["orch-1"], LinkServerConfig{
		Handlers: map[string]LinkStreamHandler{
			LinkStreamSync: linkSyncHandler(func(_ string, r LinkReport) {
				mu.Lock()
				got = append(got, len(r.Members))
				mu.Unlock()
			}, func() LinkInfo {
				return LinkInfo{NodeID: "orch-1", Servers: []LinkMember{{NodeID: "orch-1", Role: JoinRoleServer}}}
			}),
		},
	})
	sameBefore := expvarMapInt(linkReportsSent, "same")
	startLinkClient(t, tlsByID["gw-1"], LinkClientConfig{
		Endpoints: []string{addr},
		Report:    func() LinkReport { return reportOf("gw-1", "w-1", "w-2") },
	})
	linkWait(t, "linked", func() bool { return srv.IsLinked("gw-1") })
	linkWaitLong(t, "a hash-only report", func() bool { return expvarMapInt(linkReportsSent, "same") > sameBefore })
	mu.Lock()
	defer mu.Unlock()
	if len(got) < 2 {
		t.Fatalf("onReport ran %d times", len(got))
	}
	for i, n := range got {
		if n != 3 {
			t.Fatalf("report %d handed onReport %d members, want 3", i, n)
		}
	}
}

// TestLinkSyncOlderNodeGetsFullReports: a node that names no report hash
// in its answer (an older build) gets the full list on every sync.
func TestLinkSyncOlderNodeGetsFullReports(t *testing.T) {
	tlsByID := linkTestTLS(t, map[string]string{"orch-1": JoinRoleServer, "gw-1": JoinRoleIngress})
	var full, same atomic.Int32
	srv, addr := startLinkServer(t, tlsByID["orch-1"], LinkServerConfig{
		Handlers: map[string]LinkStreamHandler{
			// The sync handler of a build before hash-only reports.
			LinkStreamSync: func(context.Context, string, string) (func(net.Conn), error) {
				return func(c net.Conn) {
					_ = c.SetDeadline(time.Now().Add(linkSyncTimeout))
					var r LinkReport
					if err := readLinkJSON(c, &r); err != nil {
						return
					}
					if r.Same || len(r.Members) == 0 {
						same.Add(1)
					} else {
						full.Add(1)
					}
					_ = writeLinkJSON(c, LinkInfo{NodeID: "orch-1", Servers: []LinkMember{{NodeID: "orch-1", Role: JoinRoleServer}}})
				}, nil
			},
		},
	})
	startLinkClient(t, tlsByID["gw-1"], LinkClientConfig{
		Endpoints: []string{addr},
		Report:    func() LinkReport { return reportOf("gw-1", "w-1") },
	})
	linkWait(t, "linked", func() bool { return srv.IsLinked("gw-1") })
	linkWaitLong(t, "two syncs", func() bool { return full.Load()+same.Load() >= 2 })
	if same.Load() != 0 {
		t.Fatalf("%d reports to an older node carried no members", same.Load())
	}
}
