package auditlog

import (
	"bytes"
	"context"
	"slices"
	"strings"
	"testing"
	"time"
)

// The #2682 review's probes: a pin proves what a move's stubs stood for,
// never their links. P1 and P1b make up a frame whose handoff is a stub
// and name any head the source's witness stored long ago; P2 copies a real
// pinned move and gives its last stub a recent record's hash. Each hid
// record r-250, a recent record in the window, and each was a PASS. The
// fakes carry notes that match, so only the rule under test can catch
// them.
func TestVerifyPinnedMoveProbes(t *testing.T) {
	old := strings.Repeat("7a", 32) // a head node-z's witness stored at t0
	forgedFrame := func(prev string, at time.Time, ev Event) []Event {
		dummy := Event{Time: t0, EventID: "gone", SandboxID: "sb", Result: "success"}
		hdr := ImportHeader{Source: "node-z", HandoffID: "z-handoff", Prev: strings.Repeat("11", 32), Hash: old, Records: 1, Hashes: CarriedHashes([]Event{dummy})}
		header := Event{Time: at, EventID: "import-z", SandboxID: "sb", IncarnationID: "inc", NodeID: "node-a", Actor: "node-a",
			Kind: KindAuditImport, Result: "success", Reason: ReasonMove, Ref: hdr.Ref()}
		LinkEvent(prev, &header)
		hs := Event{Time: t0, EventID: "z-handoff", Result: "success", Reason: "prune", Kind: KindRetentionRedacted,
			PrevHash: header.EventHash, EventHash: strings.Repeat("22", 32)}
		l1 := Event{Time: t0, EventID: "gone", Result: "success", Reason: "prune", Kind: KindRetentionRedacted,
			PrevHash: hs.EventHash, EventHash: ev.EventHash}
		return []Event{header, hs, l1}
	}
	carried, handoff := carryAt("node-z", "node-a", strings.Repeat("33", 32), []time.Time{t0, t0.Add(time.Minute)}, "m", t0.Add(2*time.Minute), 1)
	for _, tc := range []struct {
		name     string
		pins     *fakePins
		edit     func(ev Event) []Event
		unproven []string
	}{
		{
			name: "P1: a made-up frame whose handoff is a stub",
			pins: (&fakePins{heads: map[string]map[string]time.Time{"node-z": {old: t0}}}).noted(Event{EventHash: old}, "node-a", 1),
			edit: func(ev Event) []Event { return forgedFrame(ev.PrevHash, ev.Time, ev) },
			// The handoff stub is settled by the next stub of its frame, but
			// a frame with a stub for a handoff proves nothing.
			unproven: []string{"z-handoff at place 252", "gone at place 253"},
		},
		{
			name: "P1b: forged records first, then the made-up frame",
			pins: (&fakePins{heads: map[string]map[string]time.Time{"node-z": {old: t0}}}).noted(Event{EventHash: old}, "node-a", 1),
			edit: func(ev Event) []Event {
				forged := chainFrom(ev.PrevHash, 2, ev.Time, time.Second, "forged")
				return append(forged, forgedFrame(forged[1].EventHash, ev.Time.Add(3*time.Second), ev)...)
			},
			unproven: []string{"z-handoff at place 254", "gone at place 255"},
		},
		{
			name: "P2: a copy of a real pinned move, its last stub on r-250's hash",
			pins: (&fakePins{heads: map[string]map[string]time.Time{"node-z": {handoff.EventHash: t0.Add(2 * time.Minute)}}}).noted(handoff, "node-a", 2),
			edit: func(ev Event) []Event {
				fr := frameFor("node-a", "node-z", handoff, carried)
				whole := relink(ev.PrevHash, fr[:2]) // header, handoff
				s1 := stubAt(carried[0], carried[0].Time)
				s1.PrevHash, s1.EventHash = whole[1].EventHash, strings.Repeat("44", 32)
				s2 := stubAt(carried[1], carried[1].Time)
				s2.PrevHash, s2.EventHash = s1.EventHash, ev.EventHash
				return append(whole, s1, s2)
			},
			// A head names r-249, right before the copy's header, but the
			// witness stored it 62 hours after the move's pin, past
			// pinnedHeaderWindow: a copy of an old move gets no help from
			// its pin (#2685 review r2, P2-2), so the first stub follows a
			// handoff no head names. The last needs a head after it, and
			// no head the witness stored before the cutoff comes after it.
			unproven: []string{"m-att-0 at place 253", "m-att-1 at place 254"},
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			h := newHistory(300, 7)
			rewriteBatch(h, 250, replaceAt("r-250", tc.edit))
			in := h.input()
			in.Retention, in.Pins = stubProofRetention, tc.pins
			rep := verify(t, in)
			if rep.Result != ResultIncomplete || rep.UnprovenStubs != int64(len(tc.unproven)) {
				t.Fatalf("result %s with %d unproven stubs %+v, want INCOMPLETE with %d; problems %q warnings %q",
					rep.Result, rep.UnprovenStubs, rep.UnprovenStubList, len(tc.unproven), rep.Problems, rep.Warnings)
			}
			warnings := strings.Join(rep.Warnings, "\n")
			for _, name := range tc.unproven {
				if !strings.Contains(warnings, name) {
					t.Fatalf("the warnings do not name %q: %q", name, rep.Warnings)
				}
			}
		})
	}
}

// stubbedMove is node-b's chain with node-a's move in it, 40 days old:
// header, handoff, the move's four records, then three of node-b's own
// records with a head the witness stored long before the cutoff (old), and
// a last record with a fresh head. Retention cut the records at cut (0 is
// the header).
func stubbedMove(now time.Time, cut ...int) (chain []Event, handoff Event, old, fresh WitnessedHead) {
	start := now.Add(-40 * 24 * time.Hour)
	var times []time.Time
	for s := 1; s <= 4; s++ {
		times = append(times, start.Add(time.Duration(s)*time.Second))
	}
	carried, handoff := carryAt("node-a", "node-b", GenesisPrevHash, times, "a", start.Add(time.Hour), 30)
	evs := frameFor("node-b", "node-a", handoff, carried)
	evs = append(evs, chainFrom(GenesisPrevHash, 3, start.Add(2*time.Hour), time.Minute, "b")...)
	for _, i := range cut {
		evs[i] = stubAt(evs[i], evs[i].Time)
	}
	chain = relink(GenesisPrevHash, evs)
	old = WitnessedHead{HeadHex: chain[len(chain)-1].EventHash, At: start.Add(3 * time.Hour), Ref: "old head"}
	chain = append(chain, chainFrom(old.HeadHex, 1, now.Add(-2*time.Minute), time.Minute, "c")...)
	fresh = WitnessedHead{HeadHex: chain[len(chain)-1].EventHash, At: now.Add(-time.Minute), Ref: "fresh head"}
	return chain, handoff, old, fresh
}

// TestVerifyPinProvesOnlyItsOwnMove: a pin proves a move's stubs only when
// the handoff is whole, the pinned head's note names this node, the
// header's record count and the sandbox, and no frame before it used the
// same pin (#2682 review fixes 2 to 4). Even then the move's last stub needs
// a head after it (fix 1).
// headOn is a head on ev, a move's handoff, stored at at. Heads go in
// witness order, which is chain order, so at must fall between the heads
// before and after it.
func headOn(ev Event, at time.Time) WitnessedHead {
	return WitnessedHead{HeadHex: ev.EventHash, At: at, Ref: "a head on " + ev.EventID}
}

func TestVerifyPinProvesOnlyItsOwnMove(t *testing.T) {
	now := t0.Add(48 * time.Hour)
	chain, handoff, old, fresh := stubbedMove(now, 2, 3)
	// Here the move's last stub is followed by a stub of node-b's own: it
	// ends the wait of the move's stub, but from outside the move, so no
	// pin excuses it.
	stubOutside, _, oldOutside, freshOutside := stubbedMove(now, 2, 3, 4, 5, 6)
	pinned := func() *fakePins {
		return &fakePins{heads: map[string]map[string]time.Time{"node-a": {handoff.EventHash: handoff.Time.Add(time.Second)}}}
	}
	withNote := func(n PinNote) *fakePins {
		p := pinned()
		p.notes = map[string]PinNote{handoff.EventHash: n}
		return p
	}
	key := HandoffSandboxKey("sb", "inc")
	twice := append([]Event(nil), chain[:len(chain)-1]...)
	twice = append(twice, relink(twice[len(twice)-1].EventHash, chain[:6])...)
	twice = append(twice, chainFrom(twice[len(twice)-1].EventHash, 1, now.Add(-2*time.Minute), time.Minute, "d")...)
	for _, tc := range []struct {
		name     string
		chain    []Event
		pins     *fakePins
		heads    []WitnessedHead
		unproven []string
		proves   bool
		warn     string
	}{
		{name: "the note names this move", pins: pinned().noted(handoff, "node-b", 4), proves: true},
		{name: "no note", pins: pinned(), unproven: []string{"a-att-0 at place 3"}},
		{name: "the note names another node", pins: withNote(PinNote{Target: "node-c", Records: 4, Sandbox: key}),
			unproven: []string{"a-att-0 at place 3"}, warn: "does not name this move"},
		{name: "the note names another record count", pins: withNote(PinNote{Target: "node-b", Records: 5, Sandbox: key}),
			unproven: []string{"a-att-0 at place 3"}, warn: "does not name this move"},
		{name: "the note names another sandbox", pins: withNote(PinNote{Target: "node-b", Records: 4, Sandbox: HandoffSandboxKey("sb", "other")}),
			unproven: []string{"a-att-0 at place 3"}, warn: "does not name this move"},
		{name: "not pinned", pins: &fakePins{}, unproven: []string{"a-att-0 at place 3"}},
		{name: "a stub of the node's own right after the move", chain: stubOutside, pins: pinned().noted(handoff, "node-b", 4),
			heads: []WitnessedHead{oldOutside, freshOutside}, unproven: []string{"a-att-3 at place 6"}, proves: true},
		{name: "no head after the last stub", pins: pinned().noted(handoff, "node-b", 4), heads: []WitnessedHead{fresh},
			unproven: []string{"a-att-1 at place 4"}, proves: true},
		{name: "the move twice", chain: twice, pins: pinned().noted(handoff, "node-b", 4),
			heads: []WitnessedHead{old, headOn(twice[10], old.At.Add(time.Minute)),
				{HeadHex: twice[len(twice)-1].EventHash, At: now.Add(-time.Minute), Ref: "fresh head"}},
			unproven: []string{"a-att-0 at place 12", "a-att-1 at place 13"}, proves: true, warn: "imported by more than one frame"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if tc.chain == nil {
				tc.chain = chain
			}
			if tc.heads == nil {
				tc.heads = []WitnessedHead{old, fresh}
			}
			// A head on the move's handoff names the record right before its
			// first stub, so only the pin's rules decide (a move with no such
			// head: TestVerifyRecordBeforeAStubInAPinnedMove). It names no
			// record after a stub, so it proves none.
			tc.heads = append([]WitnessedHead{headOn(tc.chain[1], tc.chain[1].Time.Add(time.Second))}, tc.heads...)
			rep, err := VerifyNode(context.Background(), NodeInput{NodeID: "node-b", Since: now.Add(-41 * 24 * time.Hour), Now: now, MaxLag: time.Hour,
				Local: bytes.NewReader(ndjson(tc.chain)), Heads: tc.heads, Pins: tc.pins, Retention: 30 * 24 * time.Hour})
			if err != nil {
				t.Fatal(err)
			}
			want := ResultPass
			if len(tc.unproven) > 0 {
				want = ResultIncomplete
			}
			if rep.Result != want || rep.UnprovenStubs != int64(len(tc.unproven)) || len(rep.Imports) == 0 || rep.Imports[0].ProvesStubs != tc.proves {
				t.Fatalf("result %s with %d unproven stubs %+v, imports %+v; want %s with %d, proves %v; problems %q warnings %q",
					rep.Result, rep.UnprovenStubs, rep.UnprovenStubList, rep.Imports, want, len(tc.unproven), tc.proves, rep.Problems, rep.Warnings)
			}
			warnings := strings.Join(rep.Warnings, "\n")
			for _, name := range tc.unproven {
				if !strings.Contains(warnings, name) {
					t.Fatalf("the warnings do not name %q: %q", name, rep.Warnings)
				}
			}
			if tc.warn != "" && !strings.Contains(warnings, tc.warn) {
				t.Fatalf("the warnings do not say %q: %q", tc.warn, rep.Warnings)
			}
		})
	}
}

// TestVerifyNestedMovesMixPins (review K13): a sandbox moved from node-a to
// node-b, then to node-c. Node-c's chain holds node-b's move, and inside it
// node-a's, whose two oldest records retention cut. The first stub is
// excused when either move's pin proves its stubs: the outer list holds
// the inner move's records too. A pin whose note names the wrong node
// proves nothing.
func TestVerifyNestedMovesMixPins(t *testing.T) {
	now := t0.Add(48 * time.Hour)
	start := now.Add(-40 * 24 * time.Hour)
	carriedA, handoffA := carryAt("node-a", "node-b", GenesisPrevHash, []time.Time{start.Add(time.Second), start.Add(2 * time.Second), start.Add(3 * time.Second)}, "a", start.Add(time.Hour), 30)
	bOwn := chainFrom(GenesisPrevHash, 1, start.Add(30*time.Minute), time.Minute, "b")
	bChain := append(append([]Event(nil), bOwn...), relink(bOwn[0].EventHash, frameFor("node-b", "node-a", handoffA, carriedA))...)
	var carriedB []Event
	for _, ev := range bChain {
		if ev.SandboxID == "sb" {
			carriedB = append(carriedB, ev)
		}
	}
	hb := Handoff{Target: "node-c", Records: len(carriedB), Digest: CarryDigest(CarriedHashes(carriedB)), RetentionDays: 30}
	handoffB := Event{Time: start.Add(2 * time.Hour), EventID: "b-handoff", SandboxID: "sb", IncarnationID: "inc", NodeID: "node-b", Actor: "node-b",
		Kind: KindAuditHandoff, Result: "success", Reason: ReasonMove, Ref: hb.Ref()}
	LinkEvent(bChain[len(bChain)-1].EventHash, &handoffB)
	cOwn := chainFrom(GenesisPrevHash, 1, start, time.Minute, "c")
	// Node-c's move: header, handoff, b-0, then node-a's move (header,
	// handoff, a-att-0, a-att-1, a-att-2). Retention cut the frame's records
	// at cut.
	build := func(cut ...int) (chain []Event, old, fresh WitnessedHead) {
		frame := frameFor("node-c", "node-b", handoffB, carriedB)
		for _, i := range cut {
			frame[i] = stubAt(frame[i], frame[i].Time)
		}
		chain = append(append([]Event(nil), cOwn...), relink(cOwn[0].EventHash, frame)...)
		chain = append(chain, chainFrom(chain[len(chain)-1].EventHash, 2, start.Add(3*time.Hour), time.Minute, "c-after")...)
		old = WitnessedHead{HeadHex: chain[len(chain)-1].EventHash, At: start.Add(4 * time.Hour), Ref: "old head"}
		chain = append(chain, chainFrom(old.HeadHex, 1, now.Add(-2*time.Minute), time.Minute, "c-last")...)
		fresh = WitnessedHead{HeadHex: chain[len(chain)-1].EventHash, At: now.Add(-time.Minute), Ref: "fresh head"}
		return chain, old, fresh
	}

	key := HandoffSandboxKey("sb", "inc")
	pin := func(a, b bool, aTarget string) *fakePins {
		p := &fakePins{heads: map[string]map[string]time.Time{}, notes: map[string]PinNote{}}
		if a {
			p.heads["node-a"] = map[string]time.Time{handoffA.EventHash: handoffA.Time}
			p.notes[handoffA.EventHash] = PinNote{Target: aTarget, Records: 3, Sandbox: key}
		}
		if b {
			p.heads["node-b"] = map[string]time.Time{handoffB.EventHash: handoffB.Time}
			p.notes[handoffB.EventHash] = PinNote{Target: "node-c", Records: len(carriedB), Sandbox: key}
		}
		return p
	}
	innerStubs, withB := []int{5, 6}, []int{2, 5, 6, 7}
	for _, tc := range []struct {
		name         string
		cut          []int
		pins         *fakePins
		outer, inner bool // ProvesStubs
		unproven     []string
	}{
		{"both pinned", innerStubs, pin(true, true, "node-b"), true, true, nil},
		{"only the outer move pinned", innerStubs, pin(false, true, "node-b"), true, false, nil},
		{"only the inner move pinned", innerStubs, pin(true, false, "node-b"), false, true, nil},
		{"neither pinned", innerStubs, pin(false, false, "node-b"), false, false, []string{"a-att-0"}},
		{"the inner note names node-c, not node-b", innerStubs, pin(true, false, "node-c"), false, false, []string{"a-att-0"}},
		// b-0, a record of the outer move, is cut too, and so is a-att-2 (a
		// stub may not be newer than a whole record of its move). A stub of
		// the inner move ends b-0's wait, so only a frame holding both, the
		// outer move, can excuse it.
		{"b-0 cut too, only the outer move pinned", withB, pin(false, true, "node-b"), true, false, []string{"a-att-0"}},
		{"b-0 cut too, only the inner move pinned", withB, pin(true, false, "node-b"), false, true, []string{"b-0", "a-att-0"}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			chain, old, fresh := build(tc.cut...)
			// A head on node-b's handoff (chain[2]) names the record right
			// before b-0. One on node-a's handoff (chain[5]) would name the
			// record right before a-att-0, but when b-0 is cut it would prove
			// b-0 too: only whole records lie between. So with b-0 cut there
			// is none, and a-att-0 follows a record no head names.
			heads := []WitnessedHead{headOn(chain[2], start.Add(2*time.Hour+time.Second))}
			if !slices.Contains(tc.cut, 2) {
				heads = append(heads, headOn(chain[5], start.Add(2*time.Hour+2*time.Second)))
			}
			heads = append(heads, old, fresh)
			rep, err := VerifyNode(context.Background(), NodeInput{NodeID: "node-c", Since: start.Add(-24 * time.Hour), Now: now, MaxLag: time.Hour,
				Local: bytes.NewReader(ndjson(chain)), Heads: heads, Pins: tc.pins, Retention: 30 * 24 * time.Hour})
			if err != nil {
				t.Fatal(err)
			}
			want := ResultPass
			if len(tc.unproven) > 0 {
				want = ResultIncomplete
			}
			var got []string
			for _, st := range rep.UnprovenStubList {
				got = append(got, st.EventID)
			}
			if rep.Result != want || !slices.Equal(got, tc.unproven) || len(rep.Imports) != 2 ||
				rep.Imports[0].ProvesStubs != tc.outer || rep.Imports[1].ProvesStubs != tc.inner {
				t.Fatalf("result %s with unproven stubs %+v, imports %+v; problems %q warnings %q",
					rep.Result, rep.UnprovenStubList, rep.Imports, rep.Problems, rep.Warnings)
			}
		})
	}
}

// TestVerifyPinnedMoveNamesTheRecordBeforeItsHeader: a move's oldest
// carried record, cut to a stub, follows the move's handoff, which no head
// names: the move writes its header, handoff and records in one batch. When
// the move's pin proves its stubs, the record right before the header must
// be named instead: the pin fixes the header and handoff between. Node-b's
// chain: own-0 and own-1 (a head names own-1), node-a's move with its two
// oldest records cut, then b-0 to b-2 under a head the witness stored long
// before the cutoff.
func TestVerifyPinnedMoveNamesTheRecordBeforeItsHeader(t *testing.T) {
	now := t0.Add(48 * time.Hour)
	start := now.Add(-40 * 24 * time.Hour)
	var times []time.Time
	for s := 1; s <= 4; s++ {
		times = append(times, start.Add(time.Duration(s)*time.Second))
	}
	carried, handoff := carryAt("node-a", "node-b", GenesisPrevHash, times, "a", start.Add(time.Hour), 30)
	type shape struct {
		one    bool // only the move's oldest record is cut: its stub is also its last
		forged bool // forged records between own-1 and the move's header
		twice  bool // a copy of the move after b-2, which a head names
		later  bool // after b-2, e-0 and a stub of e-1 with no head on e-0
		noX    bool // no head names own-1
		stubX  bool // own-1 is a stub; heads name it and own-0
	}
	build := func(s shape) (chain []Event, heads []WitnessedHead) {
		move := frameFor("node-b", "node-a", handoff, carried)
		move[2] = stubAt(move[2], move[2].Time)
		if !s.one {
			move[3] = stubAt(move[3], move[3].Time)
		}
		evs := chainFrom(GenesisPrevHash, 2, start.Add(30*time.Minute), time.Minute, "own")
		if s.forged {
			evs = append(evs, chainFrom(GenesisPrevHash, 2, start.Add(40*time.Minute), time.Minute, "forged")...)
		}
		evs = append(evs, move...)
		evs = append(evs, chainFrom(GenesisPrevHash, 3, start.Add(2*time.Hour), time.Minute, "b")...)
		heads = append(heads, WitnessedHead{HeadHex: "b", At: start.Add(3 * time.Hour), Ref: "old head"})
		oldAt := len(evs) - 1
		var oldAt2 int
		switch {
		case s.twice:
			evs = append(evs, move...)
			evs = append(evs, chainFrom(GenesisPrevHash, 2, start.Add(5*time.Hour), time.Minute, "d")...)
			oldAt2 = len(evs) - 1
			heads = append(heads, WitnessedHead{At: start.Add(6 * time.Hour), Ref: "old head 2"})
		case s.later:
			e := chainFrom(GenesisPrevHash, 3, start.Add(4*time.Hour), time.Minute, "e")
			e[1] = stubAt(e[1], e[1].Time)
			evs = append(evs, e...)
		}
		evs = append(evs, chainFrom(GenesisPrevHash, 1, now.Add(-2*time.Minute), time.Minute, "c")...)
		chain = relink(GenesisPrevHash, evs)
		heads[0].HeadHex = chain[oldAt].EventHash
		if s.twice {
			heads[1].HeadHex = chain[oldAt2].EventHash
		}
		if !s.noX {
			heads = append([]WitnessedHead{headOn(chain[1], chain[1].Time.Add(20*time.Second))}, heads...)
		}
		if s.stubX {
			chain[1] = stubAt(chain[1], chain[1].Time)
			heads = append([]WitnessedHead{headOn(chain[0], chain[0].Time.Add(20*time.Second))}, heads...)
		}
		heads = append(heads, WitnessedHead{HeadHex: chain[len(chain)-1].EventHash, At: now.Add(-time.Minute), Ref: "fresh head"})
		return chain, heads
	}
	pinned := func() PinLookup {
		return (&fakePins{heads: map[string]map[string]time.Time{"node-a": {handoff.EventHash: handoff.Time.Add(time.Second)}}}).noted(handoff, "node-b", 4)
	}
	// pinnedAt is pinned, with the old node's witness locking the handoff
	// at at; headX is when the head on own-1 was stored.
	pinnedAt := func(at time.Time) PinLookup {
		return (&fakePins{heads: map[string]map[string]time.Time{"node-a": {handoff.EventHash: at}}}).noted(handoff, "node-b", 4)
	}
	headX := start.Add(31*time.Minute + 20*time.Second)
	for _, tc := range []struct {
		name     string
		shape    shape
		pins     PinLookup
		cap      int
		unproven []int64 // places
		marked   []int64 // places Unchecked
		clean    []int64 // places not Unchecked
		warn     string
		// anchorAt: the retention anchor names own-1, stored then, in its
		// own day.
		anchorAt time.Time
	}{
		{name: "an honest move, pinned", pins: pinned(), clean: []int64{1, 2, 3, 4, 5}},
		{name: "an honest move, not pinned", pins: &fakePins{}, unproven: []int64{5}, marked: []int64{3, 4}, clean: []int64{1, 2, 5}},
		// The move's one stub is its oldest and its last: the head on b-2
		// proves its hash, and the pin the record before it.
		{name: "one stub, pinned", shape: shape{one: true}, pins: pinned(), clean: []int64{3, 4}},
		{name: "one stub, not pinned", shape: shape{one: true}, pins: &fakePins{}, unproven: []int64{5}, marked: []int64{3, 4}},
		{name: "no head names the record before the header", shape: shape{noX: true}, pins: pinned(),
			unproven: []int64{5}, marked: []int64{1, 2, 3, 4}},
		// A head names own-1, but own-1 is a stub: its writer chose that
		// hash, so it fixes nothing before the header.
		{name: "the record before the header is a stub a head names", shape: shape{stubX: true}, pins: pinned(),
			unproven: []int64{5}, marked: []int64{3, 4}, clean: []int64{1}},
		// The head on the record before the header must come within a day
		// of the pin (pinnedHeaderWindow): the new node ships it as it
		// writes the move.
		{name: "the head before the header came a day after the pin", pins: pinnedAt(headX.Add(-24 * time.Hour)), clean: []int64{1, 2, 3, 4, 5}},
		{name: "the head before the header came a day and a minute after the pin", pins: pinnedAt(headX.Add(-24*time.Hour - time.Minute)),
			unproven: []int64{5}, marked: []int64{3, 4}, clean: []int64{1, 2}},
		// Only the retention anchor names own-1: its time counts as the
		// head's (#2705 review P3-3, plant V4), within a day of the pin or
		// not. The anchor is no head of the walk, so it ends no stretch:
		// when the pin does not vouch, own-0 and own-1 are marked too, as
		// with no head.
		{name: "only the anchor names the record before the header", shape: shape{noX: true}, pins: pinned(), anchorAt: headX,
			clean: []int64{1, 2, 3, 4, 5}},
		{name: "only the anchor names it, a day and a minute after the pin", shape: shape{noX: true}, pins: pinnedAt(headX.Add(-24*time.Hour - time.Minute)), anchorAt: headX,
			unproven: []int64{5}, marked: []int64{1, 2, 3, 4}},
		// Whoever writes the export puts forged records, then a copy of a
		// pinned move's header and handoff, in front of its first stub.
		{name: "forged records and a copied header and handoff in front", shape: shape{forged: true}, pins: pinned(),
			unproven: []int64{7}, marked: []int64{3, 4, 5, 6}, clean: []int64{1, 2}},
		// One pin proves one move: the copy's oldest stub follows its
		// handoff, and its pin was used.
		{name: "two moves, one pin", shape: shape{twice: true}, pins: pinned(),
			unproven: []int64{14}, marked: []int64{12, 13}, clean: []int64{3, 4, 11}, warn: "imported by more than one frame"},
		// The stub of e-1 follows e-0, which no head names: the records
		// back to a-att-2 that no head vouches for are marked, not the
		// pinned move's header and handoff.
		{name: "a stub after an unnamed record, later", shape: shape{later: true}, pins: pinned(),
			unproven: []int64{13}, marked: []int64{12}, clean: []int64{3, 4, 11}},
		// Past the cap the move's range is widened to e-0: it is no longer
		// the move's alone, so the pin no longer drops it.
		{name: "a stub after an unnamed record, later, capped", shape: shape{later: true}, pins: pinned(), cap: 1,
			unproven: []int64{13}, marked: []int64{3, 4, 12}, clean: []int64{1, 2, 11}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if tc.cap > 0 {
				defer func(n int) { maxUncheckedRanges = n }(maxUncheckedRanges)
				maxUncheckedRanges = tc.cap
			}
			chain, heads := build(tc.shape)
			var anchor *RetentionAnchor
			if !tc.anchorAt.IsZero() {
				anchor = &RetentionAnchor{Head: WitnessedHead{HeadHex: chain[1].EventHash, At: tc.anchorAt, Ref: "anchor"}, Day: tc.anchorAt.UTC().Truncate(24 * time.Hour)}
			}
			rep, err := VerifyNode(context.Background(), NodeInput{NodeID: "node-b", Since: start.Add(-24 * time.Hour), Now: now, MaxLag: time.Hour,
				Local: bytes.NewReader(ndjson(chain)), Heads: heads, Pins: tc.pins, Retention: 30 * 24 * time.Hour, Anchor: anchor})
			if err != nil {
				t.Fatal(err)
			}
			var got []int64
			for _, st := range rep.UnprovenStubList {
				got = append(got, st.Place)
			}
			want := ResultPass
			if len(tc.unproven) > 0 {
				want = ResultIncomplete
			}
			if rep.Result != want || !slices.Equal(got, tc.unproven) || rep.StubsAfterUnnamed != int64(len(tc.unproven)) {
				t.Fatalf("result %s with unproven stubs at %v (%d after an unnamed record), want %s with %v; imports %+v; problems %q warnings %q",
					rep.Result, got, rep.StubsAfterUnnamed, want, tc.unproven, rep.Imports, rep.Problems, rep.Warnings)
			}
			for _, place := range tc.marked {
				if !rep.Unchecked(place) {
					t.Errorf("place %d is not marked unchecked", place)
				}
			}
			for _, place := range tc.clean {
				if rep.Unchecked(place) {
					t.Errorf("place %d is marked unchecked", place)
				}
			}
			if tc.warn != "" && !strings.Contains(strings.Join(rep.Warnings, "\n"), tc.warn) {
				t.Errorf("no warning says %q: %q", tc.warn, rep.Warnings)
			}
		})
	}
	testNestedPinnedMove(t, now)
}

// testNestedPinnedMove: two moves, A to B, then B to C, verified on C.
// Retention cut A's two oldest records, inside B's frame of A, so the
// record before the first stub is A's handoff. No head on C can name it,
// nor B's header before it. C's pin fixes both, when C's header follows a
// record a head names (#2685 review r2, P2-1).
func testNestedPinnedMove(t *testing.T, now time.Time) {
	start := now.Add(-40 * 24 * time.Hour)
	var times []time.Time
	for s := 1; s <= 3; s++ {
		times = append(times, start.Add(time.Duration(s)*time.Second))
	}
	carriedA, handoffA := carryAt("node-a", "node-b", GenesisPrevHash, times, "a", start.Add(time.Hour), 30)
	bFrame := relink(GenesisPrevHash, frameFor("node-b", "node-a", handoffA, carriedA))
	boot := Event{Time: start.Add(90 * time.Minute), EventID: "b-boot", SandboxID: "sb", IncarnationID: "inc", NodeID: "node-b", Actor: "node-b",
		Kind: "guest_attestation", Result: "success", Reason: "verified"}
	LinkEvent(bFrame[len(bFrame)-1].EventHash, &boot)
	carriedB := append(bFrame, boot)
	h := Handoff{Target: "node-c", Records: len(carriedB), Digest: CarryDigest(CarriedHashes(carriedB)), RetentionDays: 30}
	handoffB := Event{Time: start.Add(2 * time.Hour), EventID: "b-handoff", SandboxID: "sb", IncarnationID: "inc", NodeID: "node-b", Actor: "node-b",
		Kind: KindAuditHandoff, Result: "success", Reason: ReasonMove, Ref: h.Ref()}
	LinkEvent(boot.EventHash, &handoffB)
	// Places: 1-2 own, 3 C's header, 4 B's handoff, 5 B's header, 6 A's
	// handoff, 7-9 a-att-0..2, 10 b-boot, 11-13 d, 14 c-0.
	evs := chainFrom(GenesisPrevHash, 2, start.Add(30*time.Minute), time.Minute, "own")
	evs = append(evs, frameFor("node-c", "node-b", handoffB, carriedB)...)
	evs = append(evs, chainFrom(GenesisPrevHash, 3, start.Add(3*time.Hour), time.Minute, "d")...)
	evs = append(evs, chainFrom(GenesisPrevHash, 1, now.Add(-2*time.Minute), time.Minute, "c")...)
	chain := relink(GenesisPrevHash, evs)
	for _, i := range []int{6, 7} {
		chain[i] = stubAt(chain[i], chain[i].Time)
	}
	pins := func(nodes ...string) PinLookup {
		p := &fakePins{heads: map[string]map[string]time.Time{}}
		for _, n := range nodes {
			switch n {
			case "node-a":
				p.heads[n] = map[string]time.Time{handoffA.EventHash: handoffA.Time.Add(time.Second)}
				p.noted(handoffA, "node-b", len(carriedA))
			case "node-b":
				p.heads[n] = map[string]time.Time{handoffB.EventHash: handoffB.Time.Add(time.Second)}
				p.noted(handoffB, "node-c", len(carriedB))
			}
		}
		return p
	}
	for _, tc := range []struct {
		name     string
		pins     PinLookup
		noX      bool
		unproven []int64
		// marked and clean are places audit search must and must not
		// mark unchecked.
		marked, clean []int64
	}{
		{name: "nested: both moves pinned", pins: pins("node-a", "node-b")},
		// A's pin proves the stubs of B's frame of A, but not that C's
		// header follows the real records: that takes C's pin. So the
		// records back to own-1, which a head names, stay marked, though
		// A's pin proves the frame the stub sits in.
		{name: "nested: only the earlier move pinned", pins: pins("node-a"), unproven: []int64{7},
			marked: []int64{3, 4, 5, 6}, clean: []int64{1, 2, 7}},
		{name: "nested: no head names the record before C's header", pins: pins("node-a", "node-b"), noX: true, unproven: []int64{7},
			marked: []int64{1, 2, 3, 4, 5, 6}, clean: []int64{7}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			heads := []WitnessedHead{
				{HeadHex: chain[12].EventHash, At: start.Add(4 * time.Hour), Ref: "old head"},
				{HeadHex: chain[len(chain)-1].EventHash, At: now.Add(-time.Minute), Ref: "fresh head"},
			}
			if !tc.noX {
				heads = append([]WitnessedHead{headOn(chain[1], chain[1].Time.Add(20*time.Second))}, heads...)
			}
			rep, err := VerifyNode(context.Background(), NodeInput{NodeID: "node-c", Since: start.Add(-24 * time.Hour), Now: now, MaxLag: time.Hour,
				Local: bytes.NewReader(ndjson(chain)), Heads: heads, Pins: tc.pins, Retention: 30 * 24 * time.Hour})
			if err != nil {
				t.Fatal(err)
			}
			var got []int64
			for _, st := range rep.UnprovenStubList {
				got = append(got, st.Place)
			}
			want := ResultPass
			if len(tc.unproven) > 0 {
				want = ResultIncomplete
			}
			if rep.Result != want || !slices.Equal(got, tc.unproven) || rep.StubsAfterUnnamed != int64(len(tc.unproven)) {
				t.Fatalf("result %s with unproven stubs at %v (%d after an unnamed record), want %s with %v; imports %+v; problems %q warnings %q",
					rep.Result, got, rep.StubsAfterUnnamed, want, tc.unproven, rep.Imports, rep.Problems, rep.Warnings)
			}
			if len(tc.unproven) == 0 {
				for place := int64(1); place <= int64(len(chain)); place++ {
					if rep.Unchecked(place) {
						t.Errorf("place %d is marked unchecked", place)
					}
				}
			}
			for _, place := range tc.marked {
				if !rep.Unchecked(place) {
					t.Errorf("place %d is not marked unchecked", place)
				}
			}
			for _, place := range tc.clean {
				if rep.Unchecked(place) {
					t.Errorf("place %d is marked unchecked", place)
				}
			}
		})
	}
}

// Review r2 of #2685, P2-2: a pinned move M onto node-b, copied into
// node-b's chain long after, in place of records y-0..y-3 that no head
// names. When the real M is older than the walk, the copy is the pin's
// first use, and the head on x, the record before the copy's header,
// proved it, though the witness stored that head fifty days after M's pin.
func TestVerifyReplayedPinnedMoveProvesNothing(t *testing.T) {
	now := t0.Add(48 * time.Hour)
	mAt := now.Add(-100 * 24 * time.Hour)
	var times []time.Time
	for s := 1; s <= 3; s++ {
		times = append(times, mAt.Add(time.Duration(s)*time.Second))
	}
	carried, handoff := carryAt("node-a", "node-b", GenesisPrevHash, times, "a", mAt.Add(time.Hour), 30)
	pins := func() PinLookup {
		return (&fakePins{heads: map[string]map[string]time.Time{"node-a": {handoff.EventHash: handoff.Time.Add(time.Second)}}}).noted(handoff, "node-b", 3)
	}
	base := now.Add(-50 * 24 * time.Hour)
	evs := chainFrom(GenesisPrevHash, 2, base, time.Minute, "own")
	evs = append(evs, chainFrom(GenesisPrevHash, 4, base.Add(10*time.Minute), time.Second, "y")...)
	evs = append(evs, chainFrom(GenesisPrevHash, 2, base.Add(time.Hour), time.Minute, "z")...)
	evs = append(evs, chainFrom(GenesisPrevHash, 1, now.Add(-2*time.Minute), time.Minute, "c")...)
	honest := relink(GenesisPrevHash, evs)
	x, y3, z1, last := honest[1], honest[5], honest[7], honest[len(honest)-1]
	heads := []WitnessedHead{
		headOn(x, x.Time.Add(20*time.Second)),
		headOn(z1, z1.Time.Add(20*time.Second)),
		{HeadHex: last.EventHash, At: now.Add(-time.Minute), Ref: "fresh head"},
	}
	// copyOf is M's frame after prev, its records cut to stubs, the last
	// one carrying the hash of the record it stands in for.
	copyOf := func(prev, rejoin string) []Event {
		frame := relink(prev, frameFor("node-b", "node-a", handoff, carried))
		for i := 2; i < len(frame); i++ {
			frame[i] = stubAt(frame[i], frame[i].Time)
		}
		frame[len(frame)-1].EventHash = rejoin
		return frame
	}
	// Places: 1-2 own, 3 the copy's header, 4 its handoff, 5-7 its stubs.
	forged := append(append(append([]Event(nil), honest[:2]...), copyOf(x.EventHash, y3.EventHash)...), honest[6:]...)

	// The same, with the real M in the walk, before the copy: the copy is
	// the pin's second use.
	realM := relink(GenesisPrevHash, append(chainFrom(GenesisPrevHash, 1, mAt, time.Minute, "m"), frameFor("node-b", "node-a", handoff, carried)...))
	ctl := relink(GenesisPrevHash, append(append([]Event(nil), realM...), evs...))
	n := len(realM)
	cx, cy3 := ctl[n+1], ctl[n+5]
	ctlForged := append(append(append([]Event(nil), ctl[:n+2]...), copyOf(cx.EventHash, cy3.EventHash)...), ctl[n+6:]...)
	cheads := []WitnessedHead{headOn(cx, cx.Time.Add(20*time.Second)), headOn(ctl[n+7], ctl[n+7].Time.Add(20*time.Second)),
		{HeadHex: ctl[len(ctl)-1].EventHash, At: now.Add(-time.Minute), Ref: "fresh head"}}

	since := now.Add(-60 * 24 * time.Hour)
	for _, tc := range []struct {
		name  string
		chain []Event
		heads []WitnessedHead
		since time.Time
		stub  int64 // a place that must be listed unproven; 0 for PASS
	}{
		{"honest", honest, heads, since, 0},
		{"a copy of a move older than the walk", forged, heads, since, 5},
		{"a copy, with the move in the walk", ctlForged, cheads, now.Add(-200 * 24 * time.Hour), int64(n) + 5},
	} {
		t.Run(tc.name, func(t *testing.T) {
			rep, err := VerifyNode(context.Background(), NodeInput{NodeID: "node-b", Since: tc.since, Now: now, MaxLag: time.Hour,
				Local: bytes.NewReader(ndjson(tc.chain)), Heads: tc.heads, Pins: pins(), Retention: 30 * 24 * time.Hour})
			if err != nil {
				t.Fatal(err)
			}
			var got []int64
			for _, st := range rep.UnprovenStubList {
				got = append(got, st.Place)
			}
			if tc.stub == 0 {
				if rep.Result != ResultPass {
					t.Fatalf("result %s, unproven %v; problems %q warnings %q", rep.Result, got, rep.Problems, rep.Warnings)
				}
				return
			}
			if rep.Result != ResultIncomplete || !slices.Contains(got, tc.stub) || rep.StubsAfterUnnamed == 0 {
				t.Fatalf("result %s, unproven %v (%d after an unnamed record), want INCOMPLETE with place %d; imports %+v; problems %q warnings %q",
					rep.Result, got, rep.StubsAfterUnnamed, tc.stub, rep.Imports, rep.Problems, rep.Warnings)
			}
		})
	}
}
