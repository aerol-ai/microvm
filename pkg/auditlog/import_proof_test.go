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
			// The pin proves the first stub: the second, of the same move,
			// settled it. The last needs a head after it, and no head the
			// witness stored before the cutoff comes after it.
			unproven: []string{"m-att-1 at place 254"},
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
			heads:    []WitnessedHead{old, {HeadHex: twice[len(twice)-1].EventHash, At: now.Add(-time.Minute), Ref: "fresh head"}},
			unproven: []string{"a-att-0 at place 12", "a-att-1 at place 13"}, proves: true, warn: "imported by more than one frame"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if tc.chain == nil {
				tc.chain = chain
			}
			if tc.heads == nil {
				tc.heads = []WitnessedHead{old, fresh}
			}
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
		{"b-0 cut too, only the outer move pinned", withB, pin(false, true, "node-b"), true, false, nil},
		{"b-0 cut too, only the inner move pinned", withB, pin(true, false, "node-b"), false, true, []string{"b-0"}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			chain, old, fresh := build(tc.cut...)
			rep, err := VerifyNode(context.Background(), NodeInput{NodeID: "node-c", Since: start.Add(-24 * time.Hour), Now: now, MaxLag: time.Hour,
				Local: bytes.NewReader(ndjson(chain)), Heads: []WitnessedHead{old, fresh}, Pins: tc.pins, Retention: 30 * 24 * time.Hour})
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
