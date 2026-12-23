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

// TestLinkChangeReportRoundTrip: the changes against a held list, made to
// that list, give the full list back, whatever changed.
func TestLinkChangeReportRoundTrip(t *testing.T) {
	changed := reportOf("w-1", "w-2")
	changed.Members[1].Version = "v2"
	for _, tc := range []struct {
		name       string
		base, full LinkReport
		members    int
		gone       []string
	}{
		{"nothing changed", reportOf("w-1", "w-2"), reportOf("w-1", "w-2"), 0, nil},
		{"one joined", reportOf("w-1"), reportOf("w-1", "w-2"), 1, nil},
		{"two gone", reportOf("w-1", "w-2", "w-3"), reportOf("w-2"), 0, []string{"w-1", "w-3"}},
		{"one changed", reportOf("w-1", "w-2"), changed, 1, nil},
		{"from nothing", LinkReport{}, reportOf("w-1"), 1, nil},
	} {
		t.Run(tc.name, func(t *testing.T) {
			baseHash := linkReportHash(tc.base.Members)
			full := linkReportToSend(tc.full, "", 0)
			r := linkChangeReport(tc.base.Members, baseHash, full)
			if r.Base != baseHash || r.Hash != full.Hash || r.Same || len(r.Members) != tc.members || !slices.Equal(r.Gone, tc.gone) {
				t.Fatalf("changes = %+v", r)
			}
			if got := applyLinkChanges(tc.base.Members, r); linkReportHash(got) != full.Hash {
				t.Fatalf("applied = %+v, want %+v", got, full.Members)
			}
		})
	}
}

// TestLinkReportBookTakesChanges is the node's side of a change-only
// report: made to the list it holds it stands for the full one; against a
// list it does not hold it is refused and changes nothing; one that comes
// out at the wrong hash is refused and drops the copy, so the gateway
// sends the full list next.
func TestLinkReportBookTakesChanges(t *testing.T) {
	b := newLinkReportBook()
	first := linkReportToSend(reportOf("w-1", "w-2", "w-3"), "", 0)
	second := linkReportToSend(reportOf("w-1", "w-3", "w-4"), "", 0)
	changes := linkChangeReport(first.Members, first.Hash, second)

	took := func(form string) int64 { return expvarMapInt(livenessReportsTaken, form) }
	refusedBefore, changesBefore := took("refused"), took("changes")
	if _, _, ok := b.take("gw-1", changes); ok {
		t.Fatal("changes taken before any full list")
	}
	if _, held, ok := b.take("gw-1", first); !ok || held != first.Hash {
		t.Fatal("full list refused")
	}
	got, held, ok := b.take("gw-1", changes)
	if !ok || held != second.Hash || !slices.Equal(got.Members, second.Members) {
		t.Fatalf("changes: %+v %q %v", got, held, ok)
	}
	// The same changes again stand on a list the node no longer holds.
	if _, held, ok := b.take("gw-1", changes); ok || held != second.Hash {
		t.Fatalf("stale changes: held %q ok %v", held, ok)
	}
	if got, _, ok := b.take("gw-1", LinkReport{Hash: second.Hash, Same: true}); !ok || len(got.Members) != 3 {
		t.Fatal("the list the changes made does not stand for a hash-only report")
	}
	// Changes that come out wrong drop the copy.
	bad := linkChangeReport(second.Members, second.Hash, linkReportToSend(reportOf("w-1"), "", 0))
	bad.Hash = first.Hash
	if _, held, ok := b.take("gw-1", bad); ok || held != "" {
		t.Fatalf("wrong-hash changes: held %q ok %v", held, ok)
	}
	if _, _, ok := b.take("gw-1", LinkReport{Hash: second.Hash, Same: true}); ok {
		t.Fatal("the copy outlived changes that came out wrong")
	}
	if took("refused")-refusedBefore != 4 || took("changes")-changesBefore != 1 {
		t.Fatalf("refused +%d, changes +%d", took("refused")-refusedBefore, took("changes")-changesBefore)
	}
}

// TestLinkReportSender is the gateway's choice of form, one session: the
// full list first; the hash only while nothing changed; the changes while
// the node takes them and holds a list the gateway knows; the full list
// to a node that does not take changes (an older build), after an error,
// and at least every linkFullReportEvery.
func TestLinkReportSender(t *testing.T) {
	now := time.Unix(1_000_000, 0)
	var s linkReportSender
	listA, listB, listC := reportOf("w-1", "w-2"), reportOf("w-1", "w-3"), reportOf("w-3")
	// exchange sends list; the node answers it holds what it was sent and
	// takes changes when changes is true.
	exchange := func(list LinkReport, changes bool, err error) LinkReport {
		t.Helper()
		sent := s.next(list, now)
		var held string
		switch {
		case err != nil:
		case sent.Base != "" || sent.Same:
			held = sent.Hash
		default:
			held = linkReportHash(sent.Members)
		}
		s.answered(LinkInfo{ReportHash: held, Changes: changes}, err, sent, list.Members, now)
		now = now.Add(linkSyncEvery)
		return sent
	}
	form := func(r LinkReport) string {
		switch {
		case r.Same:
			return "same"
		case r.Base != "":
			return "changes"
		}
		return "full"
	}
	steps := []struct {
		list    LinkReport
		changes bool
		err     error
		want    string
	}{
		{listA, true, nil, "full"},
		{listA, true, nil, "same"},
		{listB, true, nil, "changes"},
		{listB, true, nil, "same"},
		{listC, false, nil, "changes"}, // this answer says the node no longer takes them
		{listA, false, nil, "full"},
		{listA, true, net.ErrClosed, "same"},
		{listB, true, nil, "full"}, // the error: the gateway knows nothing the node holds
		{listC, true, nil, "changes"},
	}
	sentBefore := expvarMapInt(linkReportsSent, "changes")
	for i, st := range steps {
		if got := form(exchange(st.list, st.changes, st.err)); got != st.want {
			t.Fatalf("step %d: sent %s, want %s", i, got, st.want)
		}
	}
	if got := expvarMapInt(linkReportsSent, "changes") - sentBefore; got != 3 {
		t.Fatalf("changes counted %d times, want 3", got)
	}
	// A minute after the last full list, the full list goes again.
	now = now.Add(linkFullReportEvery)
	if got := form(exchange(listA, true, nil)); got != "full" {
		t.Fatalf("after a minute: sent %s", got)
	}
}

// TestLinkSyncSendsChangesOverASession: a gateway whose list changes sends
// only the changes to a node that takes them, and the node still hands
// onReport the full list each time.
func TestLinkSyncSendsChangesOverASession(t *testing.T) {
	tlsByID := linkTestTLS(t, map[string]string{"orch-1": JoinRoleServer, "gw-1": JoinRoleIngress})
	var mu sync.Mutex
	var got []int
	_, addr := startLinkServer(t, tlsByID["orch-1"], LinkServerConfig{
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
	var n atomic.Int32
	changesBefore := expvarMapInt(linkReportsSent, "changes")
	startLinkClient(t, tlsByID["gw-1"], LinkClientConfig{
		Endpoints: []string{addr},
		// Every sync the list has one more worker.
		Report: func() LinkReport {
			ids := []string{"gw-1"}
			for i := range n.Add(1) {
				ids = append(ids, "w-"+string(rune('a'+i%26)))
			}
			return reportOf(ids...)
		},
	})
	linkWaitLong(t, "a change-only report", func() bool { return expvarMapInt(linkReportsSent, "changes") > changesBefore })
	mu.Lock()
	defer mu.Unlock()
	for i := 1; i < len(got); i++ {
		if got[i] < got[i-1] {
			t.Fatalf("onReport got %v: a change-only report reached it as a short list", got)
		}
	}
}

// TestLinkSyncMixedVersions: an older gateway (full lists, no hash) is
// taken by a new node in full, every time; and a new gateway never sends
// changes to a node whose answer does not say it takes them (M1).
func TestLinkSyncMixedVersions(t *testing.T) {
	t.Run("old gateway, new node", func(t *testing.T) {
		var mu sync.Mutex
		var got []int
		h := linkSyncHandler(func(_ string, r LinkReport) {
			mu.Lock()
			got = append(got, len(r.Members))
			mu.Unlock()
		}, func() LinkInfo { return LinkInfo{NodeID: "orch-1"} })
		serve, err := h(context.Background(), "gw-old", "")
		if err != nil {
			t.Fatal(err)
		}
		for range 3 {
			a, b := net.Pipe()
			done := make(chan struct{})
			go func() { serve(a); close(done) }()
			// The M1 gateway before hashes: Members only.
			if err := writeLinkJSON(b, reportOf("gw-old", "w-1", "w-2")); err != nil {
				t.Fatal(err)
			}
			var info LinkInfo
			if err := readLinkJSON(b, &info); err != nil {
				t.Fatal(err)
			}
			_ = b.Close()
			<-done
			if !info.Changes || info.ReportHash != "" {
				t.Fatalf("answer to an old gateway = %+v", info)
			}
		}
		mu.Lock()
		defer mu.Unlock()
		if !slices.Equal(got, []int{3, 3, 3}) {
			t.Fatalf("onReport got %v, want three full lists", got)
		}
	})

	t.Run("new gateway, M1 node", func(t *testing.T) {
		tlsByID := linkTestTLS(t, map[string]string{"orch-1": JoinRoleServer, "gw-1": JoinRoleIngress})
		var withBase, syncs atomic.Int32
		book := newLinkReportBook()
		srv, addr := startLinkServer(t, tlsByID["orch-1"], LinkServerConfig{
			Handlers: map[string]LinkStreamHandler{
				// An M1 node: it holds hashes but leaves Changes out.
				LinkStreamSync: func(context.Context, string, string) (func(net.Conn), error) {
					return func(c net.Conn) {
						_ = c.SetDeadline(time.Now().Add(linkSyncTimeout))
						var r LinkReport
						if err := readLinkJSON(c, &r); err != nil {
							return
						}
						syncs.Add(1)
						if r.Base != "" {
							withBase.Add(1)
						}
						_, held, _ := book.take("gw-1", LinkReport{Members: r.Members, Hash: r.Hash, Same: r.Same})
						_ = writeLinkJSON(c, LinkInfo{NodeID: "orch-1", ReportHash: held})
					}, nil
				},
			},
		})
		var n atomic.Int32
		startLinkClient(t, tlsByID["gw-1"], LinkClientConfig{
			Endpoints: []string{addr},
			Report: func() LinkReport {
				if n.Add(1)%2 == 0 {
					return reportOf("gw-1", "w-1")
				}
				return reportOf("gw-1", "w-2")
			},
		})
		linkWait(t, "linked", func() bool { return srv.IsLinked("gw-1") })
		linkWaitLong(t, "three syncs", func() bool { return syncs.Load() >= 3 })
		if withBase.Load() != 0 {
			t.Fatalf("%d change-only reports went to a node that does not take them", withBase.Load())
		}
	})
}

// TestLinkWitnessVerdict is what the gateways' reports say of one node:
// alive while named; lost once a gateway that named it has reported
// without it, after reporting for linkConfirmAfter without a gap; unheard
// while no such gateway reports. A node no gateway holds is lost once any
// gateway is settled.
func TestLinkWitnessVerdict(t *testing.T) {
	now := time.Unix(1_000_000, 0)
	w := newLinkWitness()
	w.now = func() time.Time { return now }
	report := func(gw string, ids ...string) {
		now = now.Add(5 * time.Second)
		w.record(gw, reportOf(ids...))
	}
	want := func(step string, verdicts map[string]witnessVerdict) {
		t.Helper()
		for id, v := range verdicts {
			if got := w.verdict(id); got != v {
				t.Fatalf("%s: %s = %d, want %d", step, id, got, v)
			}
		}
	}
	want("nothing reported", map[string]witnessVerdict{"w-1": witnessUnheard})
	if w.reporting() != 0 {
		t.Fatal("reporting before any report")
	}

	report("gw-1", "w-1", "w-2")
	report("gw-1", "w-1")
	report("gw-1", "w-1")
	// gw-1 has reported for 10 s: w-2 is not alive, but not lost yet.
	want("a new gateway", map[string]witnessVerdict{"w-1": witnessAlive, "w-2": witnessUnheard, "w-9": witnessUnheard})
	for range 5 {
		report("gw-1", "w-1")
	}
	want("a settled gateway", map[string]witnessVerdict{"w-1": witnessAlive, "w-2": witnessLost, "w-9": witnessLost})
	if !w.holds("w-2") || w.holds("w-9") || w.reporting() != 1 {
		t.Fatal("holds or reporting is wrong")
	}

	// gw-1 goes quiet: what it saw is unheard, whatever it said before.
	now = now.Add(linkReportAlive + time.Second)
	want("gw-1 quiet", map[string]witnessVerdict{"w-1": witnessUnheard, "w-2": witnessUnheard, "w-9": witnessUnheard})

	// gw-2 starts reporting w-3 and not w-1: gw-2 never named w-1, so its
	// silence about w-1 confirms nothing.
	for range 8 {
		report("gw-2", "w-3")
	}
	want("gw-2 settled", map[string]witnessVerdict{"w-1": witnessUnheard, "w-3": witnessAlive, "w-9": witnessLost})

	// gw-1 is back after the gap: its run starts again, so for
	// linkConfirmAfter what it leaves out is not lost.
	report("gw-1", "w-2")
	want("gw-1 back", map[string]witnessVerdict{"w-1": witnessUnheard, "w-2": witnessAlive})
	for range 6 {
		report("gw-1", "w-2")
	}
	want("gw-1 settled again", map[string]witnessVerdict{"w-1": witnessLost, "w-2": witnessAlive})

	// An hour on, every record of a quiet gateway goes.
	now = now.Add(linkForgetAfter + time.Second)
	report("gw-2", "w-3")
	if w.holds("w-1") || w.reporting() != 1 {
		t.Fatal("an hour-old record outlived linkForgetAfter")
	}
}
