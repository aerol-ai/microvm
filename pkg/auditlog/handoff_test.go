package auditlog

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"strings"
	"testing"
	"time"
)

// carryOn builds what one move carries: n of the sandbox's records on the
// source's chain, another tenant's record before each (as a node's chain
// interleaves tenants), and the source's handoff after them. It returns the
// records and the handoff, each with its source links.
func carryOn(source, target string, prev string, n int, at time.Time, tag string) (carried []Event, handoff Event) {
	for i := range n {
		noise := Event{Time: at.Add(time.Duration(2*i) * time.Second), EventID: fmt.Sprintf("%s-noise-%d", tag, i), SandboxID: "other-tenant", Result: "success"}
		LinkEvent(prev, &noise)
		prev = noise.EventHash
		ev := Event{Time: at.Add(time.Duration(2*i+1) * time.Second), EventID: fmt.Sprintf("%s-att-%d", tag, i), SandboxID: "sb", IncarnationID: "inc",
			NodeID: source, Actor: source, Kind: "guest_attestation", Result: "success", Reason: "verified", Ref: fmt.Sprintf("pcr0=%064x", i)}
		LinkEvent(prev, &ev)
		prev = ev.EventHash
		carried = append(carried, ev)
	}
	h := Handoff{Target: target, Records: n, Digest: CarryDigest(CarriedHashes(carried)), RetentionDays: 1}
	handoff = Event{Time: at.Add(time.Hour), EventID: tag + "-handoff", SandboxID: "sb", IncarnationID: "inc", NodeID: source, Actor: source,
		Kind: KindAuditHandoff, Result: "success", Reason: ReasonMove, Ref: h.Ref()}
	LinkEvent(prev, &handoff)
	return carried, handoff
}

// frameFor is the target's import of one handoff: header, handoff, records,
// not linked yet.
func frameFor(importer, source string, handoff Event, carried []Event) []Event {
	hdr := ImportHeader{Source: source, HandoffID: handoff.EventID, Prev: handoff.PrevHash, Hash: handoff.EventHash,
		Records: len(carried), Hashes: CarriedHashes(carried)}
	header := Event{Time: handoff.Time.Add(time.Second), EventID: "import-" + handoff.EventID, SandboxID: "sb", IncarnationID: "inc",
		NodeID: importer, Actor: importer, Kind: KindAuditImport, Result: "success", Reason: ReasonMove, Ref: hdr.Ref()}
	return append([]Event{header, handoff}, carried...)
}

// relink copies evs onto a chain after prev, the way a target's writer
// does: content kept, links new.
func relink(prev string, evs []Event) []Event {
	out := make([]Event, len(evs))
	for i, ev := range evs {
		LinkEvent(prev, &ev)
		prev = ev.EventHash
		out[i] = ev
	}
	return out
}

type fakePins struct {
	heads map[string]map[string]time.Time
	// notes are the move notes of pinned heads, by head.
	notes map[string]PinNote
	err   error
	asked []string
}

func (f *fakePins) Pinned(_ context.Context, nodeID, head string, _ time.Time) (Pin, bool, error) {
	f.asked = append(f.asked, nodeID)
	if f.err != nil {
		return Pin{}, false, f.err
	}
	at, ok := f.heads[nodeID][head]
	pin := Pin{At: at}
	if n, noted := f.notes[head]; noted {
		pin.Note = &n
	}
	return pin, ok, nil
}

// noted adds the note a source writes for handoff: the move to target, of
// records records, of sandbox "sb" in lifetime "inc".
func (f *fakePins) noted(handoff Event, target string, records int) *fakePins {
	if f.notes == nil {
		f.notes = map[string]PinNote{}
	}
	f.notes[handoff.EventHash] = PinNote{Target: target, Records: records, Sandbox: HandoffSandboxKey("sb", "inc")}
	return f
}

func verifyLocal(t *testing.T, node string, chain []Event, pins PinLookup) NodeReport {
	t.Helper()
	rep, err := VerifyNode(context.Background(), NodeInput{NodeID: node, Since: t0.Add(-24 * time.Hour), Now: t0.Add(48 * time.Hour),
		MaxLag: time.Hour, Local: bytes.NewReader(ndjson(chain)), NoWitness: true, Pins: pins, Retention: 24 * time.Hour})
	if err != nil {
		t.Fatalf("VerifyNode: %v", err)
	}
	return rep
}

func TestHandoffRefsRoundTripAndRefusals(t *testing.T) {
	h := Handoff{Target: "node-b", Records: 2, Digest: CarryDigest([]string{strings.Repeat("a", 64), strings.Repeat("b", 64)}), Gaps: 1, Truncated: 3}
	if got, err := ParseHandoff(h.Ref()); err != nil || got != h {
		t.Fatalf("handoff round trip = %+v, %v", got, err)
	}
	if h.Complete() || !(Handoff{}).Complete() {
		t.Fatal("Complete must be false with gaps or records left behind, true without")
	}
	hdr := ImportHeader{Source: "node-a", HandoffID: "ae-01", Prev: GenesisPrevHash, Hash: strings.Repeat("c", 64), Records: 1, Hashes: []string{strings.Repeat("d", 64) + "@1700000000000000000"}}
	got, err := ParseImportHeader(hdr.Ref())
	if err != nil || got.Source != hdr.Source || got.Hash != hdr.Hash || len(got.Hashes) != 1 {
		t.Fatalf("header round trip = %+v, %v", got, err)
	}
	empty := ImportHeader{Source: "node-a", HandoffID: "ae-01", Prev: strings.Repeat("e", 64), Hash: strings.Repeat("c", 64)}
	if got, err := ParseImportHeader(empty.Ref()); err != nil || got.Records != 0 || got.Hashes != nil {
		t.Fatalf("empty header = %+v, %v", got, err)
	}
	hex := strings.Repeat("a", 64)
	for _, bad := range []string{
		"",
		"target=node-b records=1 digest=sha256:" + hex + " gaps=0",
		"records=1 target=node-b digest=sha256:" + hex + " gaps=0 truncated=0 retention=30d",
		"target=node b records=1 digest=sha256:" + hex + " gaps=0 truncated=0 retention=30d",
		"target=node-b records=01 digest=sha256:" + hex + " gaps=0 truncated=0 retention=30d",
		"target=node-b records=-1 digest=sha256:" + hex + " gaps=0 truncated=0 retention=30d",
		"target=node-b records=10001 digest=sha256:" + hex + " gaps=0 truncated=0 retention=30d",
		"target=node-b records=1 digest=md5:" + hex + " gaps=0 truncated=0 retention=30d",
		"target=node-b records=1 digest=sha256:" + hex + " gaps=x truncated=0 retention=30d",
		"target=node=b records=1 digest=sha256:" + hex + " gaps=0 truncated=0 retention=30d",
		"target=node-b records=1 digest=sha256:" + hex + " gaps=0 truncated=x retention=30d",
		"target=node-b records=1 digest=sha256:" + hex + " gaps=0 truncated=2147483648 retention=30d",
		"target=node-b records=1 digest=sha256:" + hex + " gaps=0 truncated=0",
		"target=node-b records=1 digest=sha256:" + hex + " gaps=0 truncated=0 retention=30",
		"target=node-b records=1 digest=sha256:" + hex + " gaps=0 truncated=0 retention=-1d",
		"target=node-b records=1 digest=sha256:" + hex + " gaps=0 truncated=0 retention=36501d",
		"target=node-b records=1 digest=sha256:" + hex + " gaps=0 truncated=0 retention=xd",
	} {
		if _, err := ParseHandoff(bad); err == nil {
			t.Errorf("ParseHandoff(%q) passed", bad)
		}
	}
	for _, bad := range []string{
		"source=node-a handoff=ae-01 prev=0 hash=" + hex + " records=1 hashes=",
		"source=node-a handoff=ae-01 prev=0 hash=" + hex + " records=0 hashes=" + hex,
		"source=node-a handoff=ae-01 prev=0 hash=" + hex + " records=1 hashes=xyz",
		"source=node-a handoff=ae-01 prev=0 hash=" + hex + " records=1 hashes=" + hex,
		"source=node-a handoff=ae-01 prev=0 hash=" + hex + " records=1 hashes=" + hex + "@",
		"source=node-a handoff=ae-01 prev=0 hash=" + hex + " records=1 hashes=" + hex + "@-1",
		"source=node-a handoff=ae-01 prev=0 hash=" + hex + " records=1 hashes=" + hex + "@01",
		"source=node-a handoff=ae-01 prev=0 hash=" + hex + " records=1 hashes=xyz@1",
		"source=node-a handoff=ae 01 prev=0 hash=" + hex + " records=0 hashes=",
		"source=node-a handoff=ae=01 prev=0 hash=" + hex + " records=0 hashes=",
		"source=node-a handoff=ae-01 prev=00 hash=" + hex + " records=0 hashes=",
		"source=node-a handoff=ae-01 prev=0 hash=abc records=0 hashes=",
		"source==a handoff=ae-01 prev=0 hash=" + hex + " records=0 hashes=",
		"source=node-a handoff=ae-01 prev=0 hash=" + hex + " records=10001 hashes=",
		"source=node-a handoff=ae-01 prev=0 hash=" + hex + " records=x hashes=",
	} {
		if _, err := ParseImportHeader(bad); err == nil {
			t.Errorf("ParseImportHeader(%q) passed", bad)
		}
	}
	if kinds := CarriedKinds(); len(kinds) != 8 || kinds[0] != KindAuditHandoff || !IsCarriedKind("guest_attestation") || IsCarriedKind("egress") || IsCarriedKind("api") {
		t.Fatalf("carried kinds = %v", kinds)
	}
}

// A copy changes only its links, so its content hash is the original's;
// any change to what it says changes the hash.
func TestContentHashIgnoresLinksOnly(t *testing.T) {
	carried, _ := carryOn("node-a", "node-b", GenesisPrevHash, 1, t0, "a")
	copied := relink(strings.Repeat("f", 64), carried)[0]
	if copied.EventHash == carried[0].EventHash || ContentHash(copied) != ContentHash(carried[0]) {
		t.Fatal("a relinked copy must keep the content hash and change the chain hash")
	}
	copied.Reason = "measure_mismatch"
	if ContentHash(copied) == ContentHash(carried[0]) {
		t.Fatal("a changed record kept its content hash")
	}
}

// The target's check of a bundle before it imports.
func TestCheckCarry(t *testing.T) {
	carried, handoff := carryOn("node-a", "node-b", GenesisPrevHash, 3, t0, "a")
	h, hashes, err := CheckCarry(handoff, carried)
	if err != nil || h.Records != 3 || len(hashes) != 3 || h.Target != "node-b" {
		t.Fatalf("good carry = %+v %v %v", h, hashes, err)
	}
	forged := append([]Event(nil), carried...)
	forged[1].Reason = "made_up"
	reordered := []Event{carried[1], carried[0], carried[2]}
	retargeted := handoff
	retargeted.Ref = strings.Replace(handoff.Ref, "node-b", "node-c", 1)
	wrongKind := handoff
	wrongKind.Kind = KindAuditImport
	unlinked := handoff
	unlinked.PrevHash = ""
	badRef := handoff
	badRef.Ref = "nonsense"
	LinkEvent(handoff.PrevHash, &badRef)
	for _, tc := range []struct {
		name    string
		handoff Event
		carried []Event
		want    string
	}{
		{"a changed record", handoff, forged, "digest"},
		{"reordered records", handoff, reordered, "digest"},
		{"a record dropped", handoff, carried[:2], "carries 2"},
		{"a handoff changed after its hash", retargeted, carried, "own event_hash"},
		{"not a handoff", wrongKind, carried, "record"},
		{"no source links", unlinked, carried, "own event_hash"},
		{"a ref that does not parse", badRef, carried, "fields"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if _, _, err := CheckCarry(tc.handoff, tc.carried); err == nil || !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("err = %v, want %q", err, tc.want)
			}
		})
	}
}

func TestCheckHandoffAgainstItsHeader(t *testing.T) {
	carried, handoff := carryOn("node-a", "node-b", GenesisPrevHash, 2, t0, "a")
	frame := frameFor("node-b", "node-a", handoff, carried)
	hdr, err := ParseImportHeader(frame[0].Ref)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := CheckHandoff(hdr, handoff, "node-b"); err != nil {
		t.Fatalf("good handoff: %v", err)
	}
	other := handoff
	other.EventID = "someone-else"
	short := hdr
	short.Records, short.Hashes = 1, hdr.Hashes[:1]
	swapped := hdr
	swapped.Hashes = []string{hdr.Hashes[1], hdr.Hashes[0]}
	wrongPrev := hdr
	wrongPrev.Prev = strings.Repeat("0", 64)
	badRef := handoff
	badRef.Ref = "target=node-b"
	for _, tc := range []struct {
		name     string
		hdr      ImportHeader
		handoff  Event
		importer string
		want     string
	}{
		{"another record after the header", hdr, carried[0], "node-b", "not the handoff"},
		{"another handoff", hdr, other, "node-b", "names handoff"},
		{"wrong source links", wrongPrev, handoff, "node-b", "does not hash"},
		{"another count", short, handoff, "node-b", "carried 2"},
		{"another list", swapped, handoff, "node-b", "digest"},
		{"another importer", hdr, handoff, "node-c", "went to node-b"},
		{"a ref that does not parse", hdr, badRef, "node-b", "does not hash"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if _, err := CheckHandoff(tc.hdr, tc.handoff, tc.importer); err == nil || !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("err = %v, want %q", err, tc.want)
			}
		})
	}
	// A parse failure is caught only when the hash still matches.
	unparsable := handoff
	unparsable.Ref = "target=node-b"
	LinkEvent(handoff.PrevHash, &unparsable)
	hdr2 := hdr
	hdr2.Hash = unparsable.EventHash
	if _, err := CheckHandoff(hdr2, unparsable, "node-b"); err == nil || !strings.Contains(err.Error(), "fields") {
		t.Fatalf("unparsable handoff: %v", err)
	}
}

// A move's frame on the target verifies, and is tied to the source's
// pinned head; every way of changing it fails.
func TestVerifyImportFrames(t *testing.T) {
	carried, handoff := carryOn("node-a", "node-b", GenesisPrevHash, 3, t0, "a")
	pinnedAt := handoff.Time.Add(2 * time.Second)
	pins := (&fakePins{heads: map[string]map[string]time.Time{"node-a": {handoff.EventHash: pinnedAt}}}).noted(handoff, "node-b", 3)
	before := chainFrom(GenesisPrevHash, 2, t0, time.Minute, "b")
	frame := frameFor("node-b", "node-a", handoff, carried)
	build := func(mutate func([]Event) []Event) []Event {
		f := append([]Event(nil), frame...)
		if mutate != nil {
			f = mutate(f)
		}
		chain := append([]Event(nil), before...)
		chain = append(chain, relink(before[len(before)-1].EventHash, f)...)
		after := chainFrom(chain[len(chain)-1].EventHash, 1, t0.Add(3*time.Hour), time.Minute, "after")
		return append(chain, after...)
	}

	rep := verifyLocal(t, "node-b", build(nil), pins)
	wantResult(t, rep, ResultPass, "")
	if len(rep.Imports) != 1 {
		t.Fatalf("imports = %+v", rep.Imports)
	}
	imp := rep.Imports[0]
	if !imp.OK || !imp.Pinned || imp.Records != 3 || imp.Source != "node-a" || imp.Importer != "node-b" || !imp.PinnedAt.Equal(pinnedAt) || imp.Depth != 0 {
		t.Fatalf("import = %+v", imp)
	}
	if s := ImportSummary(imp); !strings.Contains(s, "3 records of sandbox sb from node-a") || !strings.Contains(s, "witnessed") {
		t.Fatalf("summary = %q", s)
	}

	for _, tc := range []struct {
		name   string
		mutate func([]Event) []Event
		want   string
	}{
		{"a carried record changed", func(f []Event) []Event { f[3].Reason = "made_up"; return f }, "is not the one"},
		{"two records swapped", func(f []Event) []Event { f[2], f[3] = f[3], f[2]; return f }, "is not the one"},
		{"the handoff changed", func(f []Event) []Event { f[1].Ref = strings.Replace(f[1].Ref, "gaps=0", "gaps=1", 1); return f }, "does not hash"},
		{"a record slipped into the frame", func(f []Event) []Event {
			extra := Event{Time: t0, EventID: "slipped", SandboxID: "sb", Result: "success"}
			return append(f[:3:3], append([]Event{extra}, f[3:]...)...)
		}, "is not the one"},
		{"a header that does not parse", func(f []Event) []Event { f[0].Ref = "source=node-a"; return f }, "import header"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			wantResult(t, verifyLocal(t, "node-b", build(tc.mutate), pins), ResultFail, tc.want)
		})
	}

	t.Run("not pinned", func(t *testing.T) {
		rep := verifyLocal(t, "node-b", build(nil), &fakePins{})
		wantResult(t, rep, ResultPass, "")
		if rep.Imports[0].Pinned || !strings.Contains(strings.Join(rep.Warnings, "\n"), "not proven") ||
			!strings.Contains(strings.Join(rep.Warnings, "\n"), "has no head") || !strings.Contains(strings.Join(rep.Warnings, "\n"), "near that time") {
			t.Fatalf("an unpinned handoff passed without a warning: %+v %q", rep.Imports, rep.Warnings)
		}
	})
	t.Run("no witness", func(t *testing.T) {
		rep := verifyLocal(t, "node-b", build(nil), nil)
		if rep.Imports[0].Pinned || !strings.Contains(strings.Join(rep.Warnings, "\n"), "no handoff against its source's witness") {
			t.Fatalf("report = %+v %q", rep.Imports, rep.Warnings)
		}
	})
	t.Run("a witness that cannot be read", func(t *testing.T) {
		_, err := VerifyNode(context.Background(), NodeInput{NodeID: "node-b", Since: t0.Add(-24 * time.Hour), Now: t0.Add(48 * time.Hour),
			Local: bytes.NewReader(ndjson(build(nil))), NoWitness: true, Pins: &fakePins{err: errors.New("s3 down")}})
		if err == nil || !strings.Contains(err.Error(), "s3 down") {
			t.Fatalf("err = %v", err)
		}
	})
	// The frame is chain[len(before)+i]: 0 the header, 1 the handoff, then
	// the records, oldest first. stubbed cuts the given positions to stubs,
	// the way retention does, then the chain is linked again.
	stubbed := func(at ...int) []Event {
		chain := build(nil)
		for _, i := range at {
			chain[len(before)+i] = RedactForRetention(chain[len(before)+i])
		}
		return relink(GenesisPrevHash, chain)
	}
	// The pin proves the first stub, which the second settled. The second is
	// the move's last: it needs a head, and with no witness there is none.
	t.Run("retention cut the oldest records", func(t *testing.T) {
		rep := verifyLocal(t, "node-b", stubbed(2, 3), pins)
		wantResult(t, rep, ResultIncomplete, "")
		if rep.Imports[0].Expired != 2 || !rep.Imports[0].Pinned || !rep.Imports[0].ProvesStubs || rep.UnprovenStubs != 1 || rep.UnprovenStubList[0].EventID != "a-att-1" {
			t.Fatalf("import = %+v, unproven %+v", rep.Imports[0], rep.UnprovenStubList)
		}
		if s := ImportSummary(rep.Imports[0]); !strings.Contains(s, "2 expired") {
			t.Fatalf("summary = %q", s)
		}
	})
	// A move whose handoff is a stub proves none of its stubs (#2666 review
	// fix 2): nothing fixes its list any more.
	t.Run("retention cut the handoff and every record", func(t *testing.T) {
		rep := verifyLocal(t, "node-b", stubbed(1, 2, 3, 4), pins)
		wantResult(t, rep, ResultIncomplete, "")
		imp := rep.Imports[0]
		if !imp.OK || !imp.HandoffExpired || imp.Expired != 3 || !imp.Pinned || imp.ProvesStubs || rep.UnprovenStubs != 4 || !imp.At.Equal(handoff.Time) {
			t.Fatalf("import = %+v", imp)
		}
		if s := ImportSummary(imp); !strings.Contains(s, "expired, not checked") || strings.Contains(s, "match") {
			t.Fatalf("summary = %q", s)
		}
		rep = verifyLocal(t, "node-b", stubbed(1, 2, 3, 4), &fakePins{})
		if w := strings.Join(rep.Warnings, "\n"); !strings.Contains(w, "nothing ties this import to node-a") || !strings.Contains(w, "near that time") {
			t.Fatalf("an expired frame whose handoff is not witnessed passed without a warning: %q", rep.Warnings)
		}
	})
	for _, tc := range []struct {
		name   string
		mutate func(chain []Event)
		want   string
	}{
		// The reviewer's probe: a target drops a record and writes a stub
		// with a fresh time in its place.
		{"a fresh stub in place of a record", func(chain []Event) {
			stub := RedactForRetention(chain[len(before)+3])
			stub.Time = time.Now().UTC()
			chain[len(before)+3] = stub
		}, "but the handoff listed"},
		{"a stub newer than a whole record", func(chain []Event) {
			chain[len(before)+3] = RedactForRetention(chain[len(before)+3])
		}, "retention cuts the oldest first"},
		{"a whole record older than a stub", func(chain []Event) {
			// The newest record cut, then the oldest still whole.
			chain[len(before)+4] = RedactForRetention(chain[len(before)+4])
		}, "retention cuts the oldest first"},
		{"a whole record behind a stubbed handoff", func(chain []Event) {
			chain[len(before)+1] = RedactForRetention(chain[len(before)+1])
		}, "was cut to a stub"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			chain := build(nil)
			tc.mutate(chain)
			rep := verifyLocal(t, "node-b", relink(GenesisPrevHash, chain), pins)
			wantResult(t, rep, ResultFail, tc.want)
			if s := ImportSummary(rep.Imports[0]); !strings.Contains(s, "FAIL") {
				t.Fatalf("summary = %q", s)
			}
		})
	}
	// The reviewer's probe: a target stubs the handoff and forges every
	// record, keeping the header that names the real pinned hash.
	t.Run("a stubbed handoff in front of forged records", func(t *testing.T) {
		forged, _ := carryOn("node-a", "node-b", GenesisPrevHash, 3, t0, "forged")
		for i := range forged {
			forged[i].Ref = "pcr0=deadbeef"
		}
		f := frameFor("node-b", "node-a", handoff, forged)
		f[1] = RedactForRetention(f[1])
		rep := verifyLocal(t, "node-b", relink(GenesisPrevHash, f), pins)
		wantResult(t, rep, ResultFail, "was cut to a stub")
		if s := ImportSummary(rep.Imports[0]); !strings.Contains(s, "FAIL") {
			t.Fatalf("summary = %q", s)
		}
	})
	t.Run("the evidence ends inside the frame", func(t *testing.T) {
		chain := build(nil)
		chain = chain[:len(before)+3]
		rep := verifyLocal(t, "node-b", chain, pins)
		wantResult(t, rep, ResultPass, "")
		if !strings.Contains(strings.Join(rep.Warnings, "\n"), "evidence ends inside it") {
			t.Fatalf("warnings %q", rep.Warnings)
		}
	})
}

// A sandbox that moved A→B→C: C's chain holds B's frame, and inside it A's
// frame, unchanged. Both check, and each is tied to its own source's head.
func TestVerifyNestedImportFrames(t *testing.T) {
	carriedA, handoffA := carryOn("node-a", "node-b", GenesisPrevHash, 2, t0, "a")
	// On B: some of its own records, then A's frame, then a boot on B.
	bOwn := chainFrom(GenesisPrevHash, 1, t0, time.Minute, "b")
	bChain := append([]Event(nil), bOwn...)
	bChain = append(bChain, relink(bOwn[0].EventHash, frameFor("node-b", "node-a", handoffA, carriedA))...)
	boot := Event{Time: t0.Add(2 * time.Hour), EventID: "b-boot", SandboxID: "sb", IncarnationID: "inc", NodeID: "node-b", Actor: "node-b",
		Kind: "guest_attestation", Result: "success", Reason: "verified"}
	LinkEvent(bChain[len(bChain)-1].EventHash, &boot)
	bChain = append(bChain, boot)
	// B hands off every record of the sandbox it holds, in chain order.
	var carriedB []Event
	for _, ev := range bChain {
		if ev.SandboxID == "sb" {
			carriedB = append(carriedB, ev)
		}
	}
	h := Handoff{Target: "node-c", Records: len(carriedB), Digest: CarryDigest(CarriedHashes(carriedB))}
	handoffB := Event{Time: t0.Add(3 * time.Hour), EventID: "b-handoff", SandboxID: "sb", IncarnationID: "inc", NodeID: "node-b", Actor: "node-b",
		Kind: KindAuditHandoff, Result: "success", Reason: ReasonMove, Ref: h.Ref()}
	LinkEvent(boot.EventHash, &handoffB)

	cOwn := chainFrom(GenesisPrevHash, 1, t0, time.Minute, "c")
	cChain := append([]Event(nil), cOwn...)
	cChain = append(cChain, relink(cOwn[0].EventHash, frameFor("node-c", "node-b", handoffB, carriedB))...)
	pins := &fakePins{heads: map[string]map[string]time.Time{
		"node-a": {handoffA.EventHash: handoffA.Time},
		"node-b": {handoffB.EventHash: handoffB.Time},
	}}
	rep := verifyLocal(t, "node-c", cChain, pins)
	wantResult(t, rep, ResultPass, "")
	if len(rep.Imports) != 2 {
		t.Fatalf("imports = %+v", rep.Imports)
	}
	outer, inner := rep.Imports[0], rep.Imports[1]
	if outer.Source != "node-b" || outer.Depth != 0 || !outer.Pinned || inner.Source != "node-a" || inner.Importer != "node-b" || inner.Depth != 1 || !inner.Pinned {
		t.Fatalf("imports = %+v", rep.Imports)
	}
	if s := ImportSummary(inner); !strings.Contains(s, "an earlier move, via node-b") {
		t.Fatalf("summary = %q", s)
	}

	// An inner frame that claims more records than the frame it sits in.
	bad := append([]Event(nil), cChain...)
	innerHdrAt := -1
	for i, ev := range bad {
		if ev.EventID == "import-a-handoff" {
			innerHdrAt = i
		}
	}
	hdr, err := ParseImportHeader(bad[innerHdrAt].Ref)
	if err != nil {
		t.Fatal(err)
	}
	hdr.Records++
	hdr.Hashes = append(hdr.Hashes, strings.Repeat("a", 64)+"@1")
	bad[innerHdrAt].Ref = hdr.Ref()
	wantResult(t, verifyLocal(t, "node-c", relink(GenesisPrevHash, bad), pins), ResultFail, "")
}

// A frame cut in two by an export gap is reported as unchecked, not failed.
func TestVerifyImportFrameAcrossAnExportGap(t *testing.T) {
	carried, handoff := carryOn("node-a", "node-b", GenesisPrevHash, 4, t0, "a")
	chain := chainFrom(GenesisPrevHash, 1, t0, time.Minute, "b")
	chain = append(chain, relink(chain[0].EventHash, frameFor("node-b", "node-a", handoff, carried))...)
	chain = append(chain, chainFrom(chain[len(chain)-1].EventHash, 2, t0.Add(4*time.Hour), time.Minute, "after")...)
	ex := newMemExport()
	day := t0.Format("2006-01-02")
	// chain[0] is B's own, then the header, the handoff and four records.
	// The last three records are missing from the export: a gap inside the
	// frame, and the walk resumes at the record after it.
	ex.put(day, "b1.jsonl", chain[:4])
	ex.put(day, "b2.jsonl", chain[7:])
	rep, err := VerifyNode(context.Background(), NodeInput{NodeID: "node-b", Since: t0.Add(-24 * time.Hour), Now: t0.Add(48 * time.Hour),
		MaxLag: time.Hour, Export: ex, NoWitness: true})
	if err != nil {
		t.Fatal(err)
	}
	if rep.Result == ResultFail && strings.Contains(strings.Join(rep.Problems, "\n"), "is not the one") {
		t.Fatalf("a frame cut by a gap failed record by record: %q", rep.Problems)
	}
	if !strings.Contains(strings.Join(rep.Warnings, "\n"), "the export has a gap there") {
		t.Fatalf("warnings %q", rep.Warnings)
	}
}

func TestImportReportsAreBounded(t *testing.T) {
	var c importChecker
	v := newNodeVerifier(NodeInput{NodeID: "node-b", NoWitness: true})
	carried, handoff := carryOn("node-a", "node-b", GenesisPrevHash, 0, t0, "a")
	frame := frameFor("node-b", "node-a", handoff, carried)
	for range maxImportReports + 2 {
		for _, ev := range frame {
			c.add(v, ev, "test")
		}
	}
	if len(c.reports) != maxImportReports || c.extra != 2 {
		t.Fatalf("reports %d extra %d", len(c.reports), c.extra)
	}
	if err := c.finish(context.Background(), v); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(strings.Join(v.rep.Warnings, "\n"), "2 more imports") {
		t.Fatalf("warnings %q", v.rep.Warnings)
	}
}

// An earlier move's frame that claims more records than the later frame
// around it holds was not written as one batch: a FAIL.
func TestVerifyInnerFrameRunningPastItsOuterFrame(t *testing.T) {
	carriedA, handoffA := carryOn("node-a", "node-b", GenesisPrevHash, 2, t0, "a")
	inner := frameFor("node-b", "node-a", handoffA, carriedA)
	hdr, err := ParseImportHeader(inner[0].Ref)
	if err != nil {
		t.Fatal(err)
	}
	hdr.Records++
	hdr.Hashes = append(hdr.Hashes, strings.Repeat("a", 64)+"@1")
	inner[0].Ref = hdr.Ref()
	// B hands off exactly A's frame, so B's frame ends where A's should not.
	carriedB := relink(GenesisPrevHash, inner)
	h := Handoff{Target: "node-c", Records: len(carriedB), Digest: CarryDigest(CarriedHashes(carriedB))}
	handoffB := Event{Time: t0.Add(3 * time.Hour), EventID: "b-handoff", SandboxID: "sb", IncarnationID: "inc", NodeID: "node-b",
		Kind: KindAuditHandoff, Result: "success", Reason: ReasonMove, Ref: h.Ref()}
	LinkEvent(carriedB[len(carriedB)-1].EventHash, &handoffB)
	chain := relink(GenesisPrevHash, frameFor("node-c", "node-b", handoffB, carriedB))
	chain = append(chain, chainFrom(chain[len(chain)-1].EventHash, 1, t0.Add(4*time.Hour), time.Minute, "after")...)
	wantResult(t, verifyLocal(t, "node-c", chain, nil), ResultFail, "runs past the end of the frame it sits in")
}

func TestImportSummaryWording(t *testing.T) {
	at := t0
	for _, tc := range []struct {
		r    ImportReport
		want string
	}{
		{ImportReport{Records: 2, SandboxID: "sb", Source: "a", OK: true, Handoff: strings.Repeat("f", 64)}, "which is not witnessed"},
		{ImportReport{Records: 2, SandboxID: "sb", Source: "a", OK: true, Pinned: true, PinnedAt: &at, Gaps: 1, Truncated: 3}, "1 gap markers and left 3 records behind"},
	} {
		if got := ImportSummary(tc.r); !strings.Contains(got, tc.want) {
			t.Errorf("summary %q lacks %q", got, tc.want)
		}
	}
	if got := ImportSummary(ImportReport{Records: 1, Source: "a"}); !strings.HasSuffix(got, ": FAIL") {
		t.Fatalf("a failed frame reads %q", got)
	}
}

// Records can sit out of time order in a frame (a spilled record lands
// after a newer one). Retention still cuts by time: a stub ahead of an
// older whole record of the same frame was not retention's.
func TestVerifyImportStubAheadOfAnOlderRecord(t *testing.T) {
	at := func(sec int) time.Time { return t0.Add(time.Duration(sec) * time.Second) }
	carried := []Event{
		{Time: at(10), EventID: "late", SandboxID: "sb", IncarnationID: "inc", NodeID: "node-a", Kind: "guest_attestation", Result: "success"},
		{Time: at(5), EventID: "spilled", SandboxID: "sb", IncarnationID: "inc", NodeID: "node-a", Kind: "secret_open", Result: "success"},
	}
	carried = relink(GenesisPrevHash, carried)
	h := Handoff{Target: "node-b", Records: 2, Digest: CarryDigest(CarriedHashes(carried)), RetentionDays: 1}
	handoff := Event{Time: at(60), EventID: "a-handoff", SandboxID: "sb", IncarnationID: "inc", NodeID: "node-a",
		Kind: KindAuditHandoff, Result: "success", Reason: ReasonMove, Ref: h.Ref()}
	LinkEvent(carried[1].EventHash, &handoff)
	frame := frameFor("node-b", "node-a", handoff, carried)
	frame[2] = RedactForRetention(frame[2]) // "late" cut, "spilled" (older) still whole
	wantResult(t, verifyLocal(t, "node-b", relink(GenesisPrevHash, frame), nil), ResultFail, "older than a stub of the same import")
	frame[3] = RedactForRetention(frame[3]) // both cut: what retention does
	rep := verifyLocal(t, "node-b", relink(GenesisPrevHash, frame), nil)
	// The order is right, but no pin proves the stubs (#2666).
	wantResult(t, rep, ResultIncomplete, "")
	if rep.Imports[0].Expired != 2 || rep.UnprovenStubs != 2 {
		t.Fatalf("import = %+v, %d unproven stubs", rep.Imports[0], rep.UnprovenStubs)
	}
}

// carryAt is carryOn with chosen record times (chain order need not be
// time order) and a pinned retention of days.
func carryAt(source, target, prev string, times []time.Time, tag string, handoffAt time.Time, days int) (carried []Event, handoff Event) {
	for i, at := range times {
		ev := Event{Time: at, EventID: fmt.Sprintf("%s-att-%d", tag, i), SandboxID: "sb", IncarnationID: "inc",
			NodeID: source, Actor: source, Kind: "guest_attestation", Result: "success", Reason: "verified", Ref: fmt.Sprintf("pcr0=%064x", i)}
		LinkEvent(prev, &ev)
		prev = ev.EventHash
		carried = append(carried, ev)
	}
	h := Handoff{Target: target, Records: len(carried), Digest: CarryDigest(CarriedHashes(carried)), RetentionDays: days}
	handoff = Event{Time: handoffAt, EventID: tag + "-handoff", SandboxID: "sb", IncarnationID: "inc", NodeID: source, Actor: source,
		Kind: KindAuditHandoff, Result: "success", Reason: ReasonMove, Ref: h.Ref()}
	LinkEvent(prev, &handoff)
	return carried, handoff
}

func stubAt(ev Event, at time.Time) Event { s := RedactForRetention(ev); s.Time = at; return s }

// The reviewer's round-2 probes: a stub at its right listed time, with no
// whole record of the move older than it, still hid the oldest records of
// a move, because its age was never checked against retention. Now a stub
// is retention's only if it is older than the longer of --retention and the
// retention the source pinned on its handoff.
func TestVerifyStubsMustBeOlderThanRetention(t *testing.T) {
	now := t0.Add(48 * time.Hour)
	verify := func(chain []Event, pins PinLookup, flag time.Duration) NodeReport {
		t.Helper()
		// A head an hour after the last record proves the stub nearest
		// before it, the move's last, when it was stored before the cutoff.
		last := chain[len(chain)-1]
		head := WitnessedHead{HeadHex: last.EventHash, At: last.Time.Add(time.Hour), Ref: "head"}
		// And one on the handoff, the record right before the move's first
		// stub, stored before the head after it: heads go in chain order.
		rep, err := VerifyNode(context.Background(), NodeInput{NodeID: "node-b", Since: t0.Add(-24 * time.Hour), Now: now, MaxLag: time.Hour,
			Local: bytes.NewReader(ndjson(chain)), Heads: []WitnessedHead{headOn(chain[1], chain[1].Time.Add(time.Second)), head}, Pins: pins, Retention: flag})
		if err != nil {
			t.Fatal(err)
		}
		return rep
	}
	secs := func(base time.Time, s ...int) []time.Time {
		out := make([]time.Time, len(s))
		for i, x := range s {
			out[i] = base.Add(time.Duration(x) * time.Second)
		}
		return out
	}
	month := 30 * 24 * time.Hour
	young, old := t0, now.Add(-40*24*time.Hour) // two days old; forty days old
	for _, tc := range []struct {
		name   string
		times  []time.Time
		days   int
		flag   time.Duration
		mutate func(f []Event) // f = header, handoff, records...
		want   string          // "" for PASS
	}{
		{"honest", secs(young, 1, 2, 3, 4), 30, month, nil, ""},
		{"the oldest record, two days old", secs(young, 1, 2, 3, 4), 30, month, func(f []Event) { f[2] = stubAt(f[2], f[2].Time) }, "inside the retention of 30d"},
		{"the oldest two", secs(young, 1, 2, 3, 4), 30, month, func(f []Event) { f[2], f[3] = stubAt(f[2], f[2].Time), stubAt(f[3], f[3].Time) }, "inside the retention of 30d"},
		{"the oldest, times out of chain order", secs(young, 30, 10, 20, 40), 30, month, func(f []Event) { f[3] = stubAt(f[3], f[3].Time) }, "inside the retention of 30d"},
		{"a flag shorter than the pin does not pass it", secs(young, 1, 2, 3, 4), 30, 24 * time.Hour, func(f []Event) { f[2] = stubAt(f[2], f[2].Time) }, "inside the retention of 30d"},
		{"a flag longer than the pin wins", secs(old, 1, 2, 3, 4), 30, 60 * 24 * time.Hour, func(f []Event) { f[2] = stubAt(f[2], f[2].Time) }, "inside the retention of 60d"},
		{"a source that never cuts", secs(old, 1, 2, 3, 4), 0, month, func(f []Event) { f[2] = stubAt(f[2], f[2].Time) }, "never cuts"},
		{"the oldest, forty days old: retention's", secs(old, 1, 2, 3, 4), 30, month, func(f []Event) { f[2] = stubAt(f[2], f[2].Time) }, ""},
		// The pin alone decides the stub's age, but with no cutoff no head
		// can prove it.
		{"no flag: the pin alone decides", secs(old, 1, 2, 3, 4), 30, 0, func(f []Event) { f[2] = stubAt(f[2], f[2].Time) }, "INCOMPLETE:not checked (no retention given)"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			carried, handoff := carryAt("node-a", "node-b", GenesisPrevHash, tc.times, "a", tc.times[0].Add(time.Hour), tc.days)
			pins := (&fakePins{heads: map[string]map[string]time.Time{"node-a": {handoff.EventHash: handoff.Time.Add(time.Second)}}}).noted(handoff, "node-b", len(carried))
			f := frameFor("node-b", "node-a", handoff, carried)
			if tc.mutate != nil {
				tc.mutate(f)
			}
			rep := verify(relink(GenesisPrevHash, f), pins, tc.flag)
			if tc.want == "" {
				wantResult(t, rep, ResultPass, "")
				if s := ImportSummary(rep.Imports[0]); tc.mutate != nil && !strings.Contains(s, "1 expired (retention 30d)") {
					t.Fatalf("summary = %q", s)
				}
				return
			}
			if w, ok := strings.CutPrefix(tc.want, "INCOMPLETE:"); ok {
				wantResult(t, rep, ResultIncomplete, "")
				if !strings.Contains(strings.Join(rep.Warnings, "\n"), w) || !strings.Contains(ImportSummary(rep.Imports[0]), "1 expired (retention 30d)") {
					t.Fatalf("warnings %q, summary %q", rep.Warnings, ImportSummary(rep.Imports[0]))
				}
				return
			}
			wantResult(t, rep, ResultFail, tc.want)
		})
	}
	// The flag shorter than the pin is warned about.
	carried, handoff := carryAt("node-a", "node-b", GenesisPrevHash, secs(young, 1, 2), "a", young.Add(time.Hour), 30)
	rep := verify(relink(GenesisPrevHash, frameFor("node-b", "node-a", handoff, carried)), nil, 24*time.Hour)
	if !strings.Contains(strings.Join(rep.Warnings, "\n"), "pin a retention of 30d, longer than --retention 1d") || rep.Imports[0].Retention != "30d" {
		t.Fatalf("warnings %q, retention %q", rep.Warnings, rep.Imports[0].Retention)
	}

	// Two moves of the sandbox onto this node (a retried move): stubs of
	// the two oldest records in both frames, two days old, still fail.
	c1, h1 := carryAt("node-a", "node-b", GenesisPrevHash, secs(young, 1, 2), "a1", young.Add(time.Hour), 30)
	c2, h2 := carryAt("node-a", "node-b", h1.EventHash, secs(young, 1, 2, 3), "a2", young.Add(2*time.Hour), 30)
	f1, f2 := frameFor("node-b", "node-a", h1, c1), frameFor("node-b", "node-a", h2, c2)
	for _, f := range [][]Event{f1, f2} {
		f[2], f[3] = stubAt(f[2], f[2].Time), stubAt(f[3], f[3].Time)
	}
	wantResult(t, verify(relink(GenesisPrevHash, append(f1, f2...)), nil, month), ResultFail, "inside the retention of 30d")

	// A stubbed handoff: judged by its pin (or, unpinned, its own time)
	// against the flag; with no flag, nothing can judge it.
	for _, tc := range []struct {
		name      string
		base      time.Time
		handoffAt time.Time
		flag      time.Duration
		want      string
	}{
		{"young, flag 30d", young, young.Add(time.Hour), month, "inside the retention of 30d"},
		// Old enough, but a move whose handoff is a stub proves none of its
		// stubs (#2666 review fix 2). The head proves only the last.
		{"old, flag 30d", old, old.Add(time.Hour), month, "INCOMPLETE:2 retention stub(s) are not proven"},
		{"old, no flag", old, old.Add(time.Hour), 0, "no retention is known"},
		// Old records moved two days ago: the records may be cut, the
		// handoff not yet.
		{"old records, a young handoff", old, young.Add(time.Hour), month, "is a stub, but it cannot be retention's"},
	} {
		t.Run("stubbed handoff/"+tc.name, func(t *testing.T) {
			carried, handoff := carryAt("node-a", "node-b", GenesisPrevHash, secs(tc.base, 1, 2), "a", tc.handoffAt, 30)
			pins := (&fakePins{heads: map[string]map[string]time.Time{"node-a": {handoff.EventHash: handoff.Time.Add(time.Second)}}}).noted(handoff, "node-b", len(carried))
			f := frameFor("node-b", "node-a", handoff, carried)
			for i := 1; i < len(f); i++ {
				f[i] = stubAt(f[i], f[i].Time)
			}
			rep := verify(relink(GenesisPrevHash, f), pins, tc.flag)
			if w, ok := strings.CutPrefix(tc.want, "INCOMPLETE:"); ok {
				wantResult(t, rep, ResultIncomplete, "")
				if imp := rep.Imports[0]; !imp.HandoffExpired || imp.ProvesStubs || !strings.Contains(ImportSummary(imp), "expired, not checked (retention 30d)") ||
					!strings.Contains(strings.Join(rep.Warnings, "\n"), w) {
					t.Fatalf("import %+v, warnings %q", imp, rep.Warnings)
				}
				return
			}
			wantResult(t, rep, ResultFail, tc.want)
		})
	}
}

// A source's witness lists each move's handoff with its target. A target
// that holds no import of one, though it wrote records of the sandbox after
// the move, dropped them: a FAIL. Every other case is at most a warning.
func TestVerifyExpectedImports(t *testing.T) {
	carried, handoff := carryOn("node-a", "node-b", GenesisPrevHash, 2, t0, "a")
	pinnedAt := handoff.Time.Add(time.Second)
	key := HandoffSandboxKey("sb", "inc")
	expect := ExpectedImport{Source: "node-a", Head: handoff.EventHash, At: pinnedAt, Records: 2, Sandbox: key}
	pins := &fakePins{heads: map[string]map[string]time.Time{"node-a": {handoff.EventHash: pinnedAt}}}
	own := chainFrom(GenesisPrevHash, 1, t0, time.Minute, "b")
	// later is a record node-b wrote of the sandbox after the move.
	later := func(prev string, at time.Time) Event {
		ev := Event{Time: at, EventID: "b-boot", SandboxID: "sb", IncarnationID: "inc", NodeID: "node-b", Kind: "guest_attestation", Result: "success"}
		LinkEvent(prev, &ev)
		return ev
	}
	withFrame := append(append([]Event(nil), own...), relink(own[0].EventHash, frameFor("node-b", "node-a", handoff, carried))...)
	withFrame = append(withFrame, later(withFrame[len(withFrame)-1].EventHash, pinnedAt.Add(time.Hour)))
	dropped := append(append([]Event(nil), own...), later(own[0].EventHash, pinnedAt.Add(time.Hour)))
	notFinished := append([]Event(nil), own...)
	retention := time.Duration(0)
	verifyWith := func(chain []Event, pins PinLookup, expected ...ExpectedImport) NodeReport {
		t.Helper()
		rep, err := VerifyNode(context.Background(), NodeInput{NodeID: "node-b", Since: t0.Add(-24 * time.Hour), Now: t0.Add(48 * time.Hour),
			MaxLag: time.Hour, Local: bytes.NewReader(ndjson(chain)), NoWitness: true, Pins: pins, Expected: expected, Retention: retention})
		if err != nil {
			t.Fatal(err)
		}
		return rep
	}
	warned := func(rep NodeReport, want string) bool {
		return strings.Contains(strings.Join(rep.Warnings, "\n"), want)
	}

	if rep := verifyWith(withFrame, pins, expect); rep.Result != ResultPass || len(rep.MissingImports) != 0 {
		t.Fatalf("held: %s %q", rep.Result, rep.Problems)
	}
	rep := verifyWith(dropped, pins, expect)
	wantResult(t, rep, ResultFail, "the records were dropped")
	if len(rep.MissingImports) != 1 || rep.MissingImports[0].Head != handoff.EventHash {
		t.Fatalf("missing imports = %+v", rep.MissingImports)
	}
	if rep := verifyWith(dropped, nil, expect); rep.Result != ResultFail {
		t.Fatalf("no witness to confirm the note: %s", rep.Result)
	}
	if rep := verifyWith(dropped, &fakePins{}, expect); rep.Result != ResultPass || !warned(rep, "not written by its source") {
		t.Fatalf("a note whose head was never pinned: %s %q", rep.Result, rep.Warnings)
	}
	if rep := verifyWith(notFinished, pins, expect); rep.Result != ResultPass || !warned(rep, "the move did not finish") {
		t.Fatalf("a move that did not finish: %s %q", rep.Result, rep.Warnings)
	}
	// A move tried again: the first try never reached node-b, the second did.
	firstTry := expect
	firstTry.Head, firstTry.At = strings.Repeat("9", 64), pinnedAt.Add(-time.Minute)
	bothPinned := &fakePins{heads: map[string]map[string]time.Time{"node-a": {handoff.EventHash: pinnedAt, firstTry.Head: firstTry.At}}}
	if rep := verifyWith(withFrame, bothPinned, firstTry, expect); rep.Result != ResultPass {
		t.Fatalf("a retried move: %s %q", rep.Result, rep.Problems)
	}
	// Before the window: not this audit's to check.
	early := expect
	early.At = t0.Add(-48 * time.Hour)
	if rep := verifyWith(dropped, pins, early); rep.Result != ResultPass || len(rep.Warnings) > 1 {
		t.Fatalf("a handoff before the window: %s %q", rep.Result, rep.Warnings)
	}
	// Another sandbox's records do not count as this one running here.
	other := expect
	other.Sandbox = HandoffSandboxKey("sb-other", "inc")
	if rep := verifyWith(dropped, pins, other); rep.Result != ResultPass {
		t.Fatalf("another sandbox: %s %q", rep.Result, rep.Problems)
	}
	_, err := VerifyNode(context.Background(), NodeInput{NodeID: "node-b", Since: t0.Add(-24 * time.Hour), Now: t0.Add(48 * time.Hour),
		Local: bytes.NewReader(ndjson(dropped)), NoWitness: true, Pins: &fakePins{err: errors.New("s3 down")}, Expected: []ExpectedImport{expect}})
	if err == nil {
		t.Fatal("a witness that cannot be read passed")
	}
	// The same note read twice (a re-shipped pin) is one move.
	if rep := verifyWith(dropped, pins, expect, expect); len(rep.MissingImports) != 1 {
		t.Fatalf("a note read twice: missing %+v", rep.MissingImports)
	}

	// The reviewer's probe: the target keeps the header, which names the
	// real pinned hash, cuts the handoff and every record to stubs, and runs
	// the sandbox. Within the retention period that is no retention's
	// doing: a FAIL.
	stubbed := append([]Event(nil), own...)
	frame := frameFor("node-b", "node-a", handoff, carried)
	for i := 1; i < len(frame); i++ {
		frame[i] = RedactForRetention(frame[i])
	}
	stubbed = append(stubbed, relink(own[0].EventHash, frame)...)
	stubbed = append(stubbed, later(stubbed[len(stubbed)-1].EventHash, pinnedAt.Add(time.Hour)))
	rep = verifyWith(stubbed, pins, expect)
	wantResult(t, rep, ResultFail, "only as a retention stub")
	if len(rep.MissingImports) != 1 {
		t.Fatalf("missing imports = %+v", rep.MissingImports)
	}
	// A pin older than the retention period: retention cut it, as it should.
	retention = 24 * time.Hour
	oneDay := 1
	pinnedRetention := expect
	pinnedRetention.RetentionDays = &oneDay
	// Its handoff is a stub, so the pin proves none of its stubs (#2666
	// review fix 2): INCOMPLETE, but no move is missing.
	if rep := verifyWith(stubbed, pins, pinnedRetention); rep.Result != ResultIncomplete || len(rep.MissingImports) != 0 || rep.Imports[0].ProvesStubs {
		t.Fatalf("an import retention cut: %s %q, imports %+v", rep.Result, rep.Problems, rep.Imports)
	}
	retention = 0
	// A header alone holds nothing: one whose handoff does not check out.
	forged := append([]Event(nil), own...)
	bad := frameFor("node-b", "node-a", handoff, carried)
	bad[1].Reason = "edited"
	forged = append(forged, relink(own[0].EventHash, bad)...)
	forged = append(forged, later(forged[len(forged)-1].EventHash, pinnedAt.Add(time.Hour)))
	if rep := verifyWith(forged, pins, expect); rep.Result != ResultFail || len(rep.MissingImports) != 1 {
		t.Fatalf("a header whose handoff does not check out: %s missing %+v", rep.Result, rep.MissingImports)
	}
}

// The reviewer's round-2 probes on the move notes: a whole move cut to
// stubs, pinned 47 hours before the check, passed with --retention 1d. The
// note now pins the source's retention, and the longer of it and the flag
// decides; a note from an older source has none, so the flag decides,
// with a warning.
func TestVerifyExpectedImportsRetention(t *testing.T) {
	carried, handoff := carryAt("node-a", "node-b", GenesisPrevHash, []time.Time{t0.Add(time.Second), t0.Add(2 * time.Second)}, "a", t0.Add(time.Hour), 30)
	pinnedAt := handoff.Time.Add(time.Second) // 47 hours before Now
	pins := &fakePins{heads: map[string]map[string]time.Time{"node-a": {handoff.EventHash: pinnedAt}}}
	f := frameFor("node-b", "node-a", handoff, carried)
	for i := 1; i < len(f); i++ {
		f[i] = stubAt(f[i], f[i].Time)
	}
	chain := relink(GenesisPrevHash, f)
	boot := Event{Time: pinnedAt.Add(time.Hour), EventID: "b-boot", SandboxID: "sb", IncarnationID: "inc", NodeID: "node-b", Kind: "guest_attestation", Result: "success"}
	LinkEvent(chain[len(chain)-1].EventHash, &boot)
	chain = append(chain, boot)
	days := func(n int) *int { return &n }
	for _, tc := range []struct {
		name     string
		pinned   *int
		flag     time.Duration
		pass     bool
		warnings string
	}{
		{"pin 30d, flag 1d: the pin wins", days(30), 24 * time.Hour, false, "pin a retention of 30d, longer than --retention 1d"},
		{"pin 30d, flag 30d", days(30), 30 * 24 * time.Hour, false, ""},
		{"pin 1d, flag 60d: the flag wins", days(1), 60 * 24 * time.Hour, false, ""},
		{"pin 1d, flag 1d: retention's", days(1), 24 * time.Hour, true, ""},
		{"a source that never cuts", days(0), 24 * time.Hour, false, ""},
		// Round 3: a note with no retention fails closed, whatever the flag.
		// The reviewer's probe: real retention 90d, the default 30d flag, a
		// whole stubbed move pinned 40 days ago.
		{"no pin, flag 1d", nil, 24 * time.Hour, false, ""},
		{"no pin, flag 30d", nil, 30 * 24 * time.Hour, false, ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			expect := ExpectedImport{Source: "node-a", Head: handoff.EventHash, At: pinnedAt, Records: 2, Sandbox: HandoffSandboxKey("sb", "inc"), RetentionDays: tc.pinned}
			rep, err := VerifyNode(context.Background(), NodeInput{NodeID: "node-b", Since: t0.Add(-24 * time.Hour), Now: t0.Add(48 * time.Hour), MaxLag: time.Hour,
				Local: bytes.NewReader(ndjson(chain)), NoWitness: true, Pins: pins, Expected: []ExpectedImport{expect}, Retention: tc.flag})
			if err != nil {
				t.Fatal(err)
			}
			if held := len(rep.MissingImports) == 0; held != tc.pass {
				t.Fatalf("held %v, want %v: %s %q", held, tc.pass, rep.Result, rep.Problems)
			}
			if !tc.pass && !strings.Contains(strings.Join(rep.Problems, "\n"), "only as a retention stub") {
				t.Fatalf("problems %q", rep.Problems)
			}
			if tc.pinned == nil && !strings.Contains(strings.Join(rep.Problems, "\n"), "names no retention") {
				t.Fatalf("a note with no retention does not say why: %q", rep.Problems)
			}
			if tc.warnings != "" && !strings.Contains(strings.Join(rep.Warnings, "\n"), tc.warnings) {
				t.Fatalf("warnings %q, want %q", rep.Warnings, tc.warnings)
			}
		})
	}
}

// The reviewer's round-3 probe: the real retention is 90 days, the check
// runs with the default 30, and a whole move cut to stubs was pinned 40
// days ago by a source whose note names no retention. That used to pass on
// the flag alone; it fails now, and says why.
func TestVerifyExpectedImportsNoteWithoutRetentionFailsClosed(t *testing.T) {
	now := time.Date(2026, 12, 9, 12, 0, 0, 0, time.UTC)
	day := 24 * time.Hour
	pinAt := now.Add(-40 * day)
	carried, handoff := carryAt("node-a", "node-b", GenesisPrevHash, []time.Time{pinAt.Add(-3 * day), pinAt.Add(-2 * day)}, "a", pinAt.Add(-time.Second), 90)
	pins := &fakePins{heads: map[string]map[string]time.Time{"node-a": {handoff.EventHash: pinAt}}}
	f := frameFor("node-b", "node-a", handoff, carried)
	for i := 1; i < len(f); i++ {
		f[i] = stubAt(f[i], f[i].Time)
	}
	chain := relink(GenesisPrevHash, f)
	boot := Event{Time: now.Add(-time.Hour), EventID: "b-boot", SandboxID: "sb", IncarnationID: "inc", NodeID: "node-b", Kind: "guest_attestation", Result: "success"}
	LinkEvent(chain[len(chain)-1].EventHash, &boot)
	chain = append(chain, boot)
	for _, tc := range []struct {
		name string
		note *int
		pass bool
	}{
		{"no retention in the note", nil, false},
		{"the note pins 90d", func() *int { n := 90; return &n }(), false},
		{"the note pins 30d", func() *int { n := 30; return &n }(), true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			expect := ExpectedImport{Source: "node-a", Head: handoff.EventHash, At: pinAt, Records: 2, Sandbox: HandoffSandboxKey("sb", "inc"), RetentionDays: tc.note}
			rep, err := VerifyNode(context.Background(), NodeInput{NodeID: "node-b", Since: now.Add(-60 * day), Now: now, MaxLag: time.Hour,
				Local: bytes.NewReader(ndjson(chain)), NoWitness: true, Pins: pins, Expected: []ExpectedImport{expect}, Retention: 30 * day})
			if err != nil {
				t.Fatal(err)
			}
			if held := len(rep.MissingImports) == 0; held != tc.pass {
				t.Fatalf("held %v, want %v: %s %q", held, tc.pass, rep.Result, rep.Problems)
			}
		})
	}
}
