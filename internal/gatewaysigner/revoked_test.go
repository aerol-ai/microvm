package gatewaysigner

import (
	"bytes"
	"crypto/ed25519"
	"crypto/sha256"
	"errors"
	"fmt"
	"maps"
	"reflect"
	"slices"
	"testing"
	"time"

	"github.com/aerol-ai/microvm/pkg/signing"
)

// revokedRing is a data ring's signing key and the key set that checks it.
func revokedRing(t *testing.T, b byte) (ed25519.PrivateKey, signing.KeySet) {
	t.Helper()
	root := ed25519.NewKeyFromSeed(key(b))
	ks, err := signing.NewKeySet(root.Public())
	if err != nil {
		t.Fatal(err)
	}
	return root, ks
}

func testRevoked() map[string]int64 {
	return map[string]int64{"tok_0123456789ab": 1_810_000_000, "tok_ba9876543210": 1_820_000_000}
}

// Answers used across these tests: the full list at a head, and the
// changes from one logged mark to a later one.
var (
	testFull    = RevokedAnswer{Full: true, To: RevokedMark{Version: 9, Tag: 99}}
	testChanges = RevokedAnswer{From: RevokedMark{Version: 7, Tag: 77}, To: RevokedMark{Version: 9, Tag: 99}}
)

// A signed list checks under the ring and names its answer, whatever
// order the map was filled in. An empty list signs too: a Secret with no
// revocations still tells a reader it holds them all, and changes whose
// tokens all expired still move a reader to the head.
func TestRevokedListRoundTrip(t *testing.T) {
	root, ks := revokedRing(t, 1)
	for _, a := range []RevokedAnswer{testFull, testChanges, {Full: true}} {
		signed, err := SignRevoked(root, a, testRevoked())
		if err != nil {
			t.Fatal(err)
		}
		b := map[string]int64{}
		b["tok_ba9876543210"] = 1_820_000_000
		b["tok_0123456789ab"] = 1_810_000_000
		again, err := SignRevoked(root, a, b)
		if err != nil || !bytes.Equal(signed, again) {
			t.Fatalf("%+v: the same list signed twice differs: %v", a, err)
		}
		if got, err := VerifyRevoked(ks, b, signed); err != nil || got != a {
			t.Fatalf("%+v: VerifyRevoked = %+v, %v", a, got, err)
		}
		empty, err := SignRevoked(root, a, nil)
		if err != nil {
			t.Fatal(err)
		}
		if got, err := VerifyRevoked(ks, map[string]int64{}, empty); err != nil || got != a {
			t.Fatalf("%+v: an empty list: %+v, %v", a, got, err)
		}
	}
}

// The payload's layout, byte for byte, for a reader in another language.
func TestRevokedPayloadLayout(t *testing.T) {
	h := sha256.New()
	h.Write([]byte{16})
	h.Write([]byte("tok_0123456789ab"))
	h.Write([]byte{0, 0, 0, 0, 0x5f, 0x5e, 0x10, 0x00})
	list := map[string]int64{"tok_0123456789ab": 0x5f5e1000}
	for _, tc := range []struct {
		a    RevokedAnswer
		head []byte
	}{
		{RevokedAnswer{Full: true, To: RevokedMark{Version: 0x0102, Tag: 0x0304}}, []byte{2, 0,
			0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
			0, 0, 0, 0, 0, 0, 1, 2, 0, 0, 0, 0, 0, 0, 3, 4}},
		{RevokedAnswer{From: RevokedMark{Version: 0x0101, Tag: 0x0505}, To: RevokedMark{Version: 0x0102, Tag: 0x0304}}, []byte{2, 1,
			0, 0, 0, 0, 0, 0, 1, 1, 0, 0, 0, 0, 0, 0, 5, 5,
			0, 0, 0, 0, 0, 0, 1, 2, 0, 0, 0, 0, 0, 0, 3, 4}},
	} {
		got, err := revokedPayload(tc.a, list)
		if err != nil {
			t.Fatal(err)
		}
		if want := append(tc.head, h.Sum(nil)...); !bytes.Equal(got, want) {
			t.Fatalf("%+v: payload %x, want %x", tc.a, got, want)
		}
	}
}

// Anything but the list and the marks that were signed, by the ring, as a
// revoked list, is refused: so no one without the data ring can tell a
// reader it holds every revocation up to a mark when it does not.
func TestVerifyRevokedRefuses(t *testing.T) {
	root, ks := revokedRing(t, 1)
	other, _ := revokedRing(t, 2)
	list := testRevoked()
	signed, err := SignRevoked(root, testChanges, list)
	if err != nil {
		t.Fatal(err)
	}
	byOther, err := SignRevoked(other, testChanges, list)
	if err != nil {
		t.Fatal(err)
	}
	p, err := revokedPayload(testChanges, list)
	if err != nil {
		t.Fatal(err)
	}
	sign := func(p []byte) []byte {
		t.Helper()
		s, err := signing.Sign(root, signing.KindRevokedTokens, p)
		if err != nil {
			t.Fatal(err)
		}
		return s
	}
	with := func(i int, b byte) []byte {
		q := bytes.Clone(p)
		q[i] = b
		return q
	}
	otherKind, err := signing.Sign(root, signing.KindTokenRecord, p)
	if err != nil {
		t.Fatal(err)
	}
	less := testRevoked()
	delete(less, "tok_ba9876543210")
	sooner := testRevoked()
	sooner["tok_ba9876543210"]--
	more := testRevoked()
	more["tok_0000000000aa"] = 1_830_000_000
	cases := []struct {
		name   string
		list   map[string]int64
		signed []byte
		want   error
	}{
		{"one revocation left out", less, signed, ErrRevokedListMismatch},
		{"an expiry moved", sooner, signed, ErrRevokedListMismatch},
		{"one revocation added", more, signed, ErrRevokedListMismatch},
		{"signed by a key the ring does not hold", list, byOther, signing.ErrUnknownKey},
		{"another signing kind", list, otherKind, signing.ErrWrongKind},
		{"a short payload", list, sign(p[:len(p)-1]), ErrRevokedListMismatch},
		{"format 1", list, sign(with(0, 1)), ErrRevokedListMismatch},
		{"an answer kind past changes", list, sign(with(1, 2)), ErrRevokedListMismatch},
		// Changes read as the full list would move a reader that never
		// held the from mark.
		{"changes sent as the full list", list, sign(with(1, 0)), ErrRevokedListMismatch},
		{"changes from tag 0", list, sign(with(17, 0)), ErrRevokedListMismatch},
		{"changes to an earlier version", list, sign(with(25, 6)), ErrRevokedListMismatch},
		{"no signature", list, nil, signing.ErrMalformed},
	}
	for _, c := range cases {
		if got, err := VerifyRevoked(ks, c.list, c.signed); !errors.Is(err, c.want) || got != (RevokedAnswer{}) {
			t.Errorf("%s: VerifyRevoked = %+v, %v; want %v", c.name, got, err, c.want)
		}
	}
}

// A gateway signs no list or marks a state could not hold.
func TestSignRevokedRefuses(t *testing.T) {
	root, _ := revokedRing(t, 1)
	big := map[string]int64{}
	for i := range MaxListed + 1 {
		big[fmt.Sprintf("tok_%012x", i)] = 1_810_000_000
	}
	m := func(v, tag uint64) RevokedMark { return RevokedMark{Version: v, Tag: tag} }
	for name, tc := range map[string]struct {
		a    RevokedAnswer
		list map[string]int64
	}{
		"the full list from a mark":   {RevokedAnswer{Full: true, From: m(1, 1), To: m(2, 2)}, testRevoked()},
		"changes from version 0":      {RevokedAnswer{From: m(0, 1), To: m(2, 2)}, testRevoked()},
		"changes from tag 0":          {RevokedAnswer{From: m(1, 0), To: m(2, 2)}, testRevoked()},
		"changes to tag 0":            {RevokedAnswer{From: m(1, 1), To: m(2, 0)}, testRevoked()},
		"changes to the same version": {RevokedAnswer{From: m(2, 1), To: m(2, 2)}, testRevoked()},
		"not a token id":              {testFull, map[string]int64{"nope": 1_810_000_000}},
		"no expiry":                   {testFull, map[string]int64{"tok_0123456789ab": 0}},
		"past the bound":              {testFull, map[string]int64{"tok_0123456789ab": MaxRevokedExpiry}},
		"over MaxListed":              {testFull, big},
	} {
		if _, err := SignRevoked(root, tc.a, tc.list); !errors.Is(err, ErrInvalid) {
			t.Errorf("%s: %v", name, err)
		}
	}
}

// A mark goes through the feed's query parameter and back as it was;
// anything else is refused.
func TestParseRevokedMark(t *testing.T) {
	for _, m := range []RevokedMark{{}, {Version: 1, Tag: 2}, {Version: ^uint64(0), Tag: ^uint64(0)}} {
		if got, err := ParseRevokedMark(m.String()); err != nil || got != m {
			t.Fatalf("%v: %+v, %v", m, got, err)
		}
	}
	for _, s := range []string{"", "1", "1.", ".1", "a.1", "1.b", "1.2.3", "-1.2", "1.-2", "18446744073709551616.1"} {
		if _, err := ParseRevokedMark(s); err == nil {
			t.Errorf("%q was taken", s)
		}
	}
}

// revokedState is a version 4 state with list as its revoked list, and no
// log.
func revokedState(list map[string]int64) State {
	st := goodState()
	st.Version = StateVersion
	st.Revoked = list
	return st
}

// mustAdd is st with add as one change tagged tag.
func mustAdd(t *testing.T, st State, add map[string]int64, tag uint64) State {
	t.Helper()
	next, changed, err := st.addRevoked(add, tag)
	if err != nil || !changed {
		t.Fatalf("addRevoked(%v) = %v, %v", add, changed, err)
	}
	if err := next.Validate(); err != nil {
		t.Fatalf("the state after addRevoked(%v): %v", add, err)
	}
	return next
}

// testID is the n'th test token id.
func testID(n int) string { return fmt.Sprintf("tok_%012d", n) }

// A revoke is one change at the next version, with its tokens in order;
// the first change keeps none (no reader needs them). Tokens already
// listed with the same or a later expiry make no change, so a revoke sent
// twice writes nothing; a later expiry is a change, since readers keep
// the later one. The state it came from is left as it was.
func TestAddRevoked(t *testing.T) {
	st := revokedState(map[string]int64{testID(0): 1_800_000_000})
	first := mustAdd(t, st, map[string]int64{testID(2): 1_800_000_000, testID(1): 1_800_000_000}, 11)
	if want := []RevokedChange{{RevokedMark: RevokedMark{Version: 1, Tag: 11}}}; !reflect.DeepEqual(first.RevokedLog, want) || len(first.Revoked) != 3 {
		t.Fatalf("the first change: log %+v, %d listed", first.RevokedLog, len(first.Revoked))
	}
	if len(st.Revoked) != 1 || st.RevokedLog != nil {
		t.Fatal("addRevoked changed the state it came from")
	}
	second := mustAdd(t, first, map[string]int64{testID(4): 1_800_000_000, testID(3): 1_800_000_000, testID(1): 1_800_000_000}, 22)
	if got := second.RevokedLog[1]; got.Version != 2 || got.Tag != 22 || !slices.Equal(got.IDs, []string{testID(3), testID(4)}) {
		t.Fatalf("the second change: %+v", got)
	}
	if second.RevokedHead() != (RevokedMark{Version: 2, Tag: 22}) {
		t.Fatalf("head %+v", second.RevokedHead())
	}
	for name, add := range map[string]map[string]int64{
		"the same tokens again":          {testID(1): 1_800_000_000, testID(3): 1_800_000_000},
		"a listed token, earlier expiry": {testID(4): 1_700_000_000},
		"nothing":                        {},
	} {
		if next, changed, err := second.addRevoked(add, 33); err != nil || changed || !reflect.DeepEqual(next, second) {
			t.Errorf("%s: changed %v, %v", name, changed, err)
		}
	}
	later := mustAdd(t, second, map[string]int64{testID(4): 1_900_000_000}, 33)
	if got := later.RevokedLog[2]; !slices.Equal(got.IDs, []string{testID(4)}) || later.Revoked[testID(4)] != 1_900_000_000 {
		t.Fatalf("a later expiry: %+v, %d", got, later.Revoked[testID(4)])
	}
	for name, tc := range map[string]struct {
		add map[string]int64
		tag uint64
	}{
		"tag 0":          {map[string]int64{testID(9): 1_800_000_000}, 0},
		"not a token id": {map[string]int64{"nope": 1_800_000_000}, 1},
		"no expiry":      {map[string]int64{testID(9): 0}, 1},
		"past the bound": {map[string]int64{testID(9): MaxRevokedExpiry}, 1},
	} {
		if _, _, err := second.addRevoked(tc.add, tc.tag); !errors.Is(err, ErrInvalid) {
			t.Errorf("%s: %v", name, err)
		}
	}
}

// #2033: a rolled-back reset puts back the revoked tokens the gateway
// verified and the backup's list lacks, as one change of the list. Only
// tokens a state can hold and that have not expired go back. At the
// list's bound the ones that expire last go back, and the rest are
// counted as lost. The tag is asked for only when something goes back.
func TestKeepRevoked(t *testing.T) {
	now := time.Unix(1_900_000_000, 0)
	exp := now.Unix() + 3600
	// base is a backup: token 0 revoked, token 1 made, token 2 revoked
	// and expired past PruneGrace.
	base := func() State {
		st := revokedState(map[string]int64{testID(0): exp, testID(2): now.Add(-PruneGrace).Unix() - 1})
		st.Made = map[string]int64{testID(1): exp + 100}
		return st
	}
	// full is a backup with room for room more tokens in its lists, one
	// of them the made token 1.
	full := func(room int) func() State {
		return func() State {
			st := revokedState(map[string]int64{})
			for i := range MaxListed - room - 1 {
				st.Revoked[testID(100_000+i)] = exp
			}
			st.Made = map[string]int64{testID(1): exp + 100}
			return st
		}
	}
	noTag := func() (uint64, error) { return 0, errors.New("the tag was asked for") }
	tag := func() (uint64, error) { return 77, nil }
	cases := []struct {
		name     string
		backup   func() State
		verified map[string]int64
		tag      func() (uint64, error)
		// added is the tokens that go into the list, by expiry; gone the
		// listed or made tokens that leave.
		added   map[string]int64
		gone    []string
		lost    int
		wantErr bool
	}{
		{name: "nothing verified", backup: base, tag: noTag, gone: []string{testID(2)}},
		{name: "every verified token is listed", backup: base, tag: noTag, gone: []string{testID(2)},
			verified: map[string]int64{testID(0): exp}},
		{name: "a token revoked after the backup goes back", backup: base, tag: tag, gone: []string{testID(2)},
			verified: map[string]int64{testID(0): exp, testID(5): exp}, added: map[string]int64{testID(5): exp}},
		{name: "a made token moves to the list at its made expiry", backup: base, tag: tag, gone: []string{testID(2)},
			verified: map[string]int64{testID(1): exp}, added: map[string]int64{testID(1): exp + 100}},
		// The made expiry counts before the expired check: a revoke whose
		// own expiry has passed still ends a token made to live longer.
		{name: "a made token goes back when only its revoke has expired", backup: base, tag: tag, gone: []string{testID(2)},
			verified: map[string]int64{testID(1): now.Unix() - 1}, added: map[string]int64{testID(1): exp + 100}},
		{name: "a listed token goes back with its later expiry", backup: base, tag: tag, gone: []string{testID(2)},
			verified: map[string]int64{testID(0): exp + 50}, added: map[string]int64{testID(0): exp + 50}},
		{name: "left out: expired, not a token id, past the bound", backup: base, tag: noTag, gone: []string{testID(2)},
			verified: map[string]int64{testID(6): now.Unix(), "nope": exp, testID(7): MaxRevokedExpiry}},
		{name: "full: the made token and the latest expiries go back", backup: full(2), tag: tag,
			verified: map[string]int64{testID(1): exp, testID(50_000): exp, testID(50_001): exp + 20, testID(50_002): exp + 10, testID(50_003): exp + 30},
			added:    map[string]int64{testID(1): exp + 100, testID(50_003): exp + 30, testID(50_001): exp + 20}, lost: 2},
		{name: "full: the lower id wins a tie", backup: full(1), tag: tag,
			verified: map[string]int64{testID(50_002): exp, testID(50_001): exp},
			added:    map[string]int64{testID(50_001): exp}, lost: 1},
		{name: "full: none fits", backup: full(0), tag: noTag,
			verified: map[string]int64{testID(50_000): exp}, lost: 1},
		{name: "the tag fails", backup: base, tag: noTag, wantErr: true,
			verified: map[string]int64{testID(5): exp}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			backup := tc.backup()
			next, putBack, lost, err := keepRevoked(backup, tc.verified, now, tc.tag)
			if tc.wantErr {
				if err == nil || putBack != 0 || lost != 0 {
					t.Fatalf("keepRevoked = %d put back, %d lost, %v", putBack, lost, err)
				}
				return
			}
			if err != nil || putBack != len(tc.added) || lost != tc.lost {
				t.Fatalf("keepRevoked = %d put back, %d lost, %v; want %d, %d", putBack, lost, err, len(tc.added), tc.lost)
			}
			if err := next.Validate(); err != nil {
				t.Fatalf("the reset's state: %v", err)
			}
			want := maps.Clone(backup.Revoked)
			maps.Copy(want, tc.added)
			for _, id := range tc.gone {
				delete(want, id)
			}
			if !maps.Equal(next.Revoked, want) {
				t.Fatalf("listed %d tokens, want %d; added %v", len(next.Revoked), len(want), tc.added)
			}
			if _, made := next.Made[testID(1)]; made == (tc.added[testID(1)] != 0) {
				t.Fatalf("the made token: still made %v, added %v", made, tc.added[testID(1)] != 0)
			}
			head, was := next.RevokedHead(), backup.RevokedHead()
			if len(tc.added) == 0 {
				if head != was {
					t.Fatalf("nothing went back, yet the list moved from %+v to %+v", was, head)
				}
				return
			}
			if head != (RevokedMark{Version: was.Version + 1, Tag: 77}) {
				t.Fatalf("the list's head %+v after %+v", head, was)
			}
			if len(next.Revoked)+len(next.Made) > MaxListed {
				t.Fatalf("%d listed and made, past MaxListed", len(next.Revoked)+len(next.Made))
			}
		})
	}
}

// The log keeps its bounds by dropping its oldest changes, and its first
// change always keeps no ids. A change larger than the id bound is kept
// alone. Every state on the way validates.
func TestRevokedLogBounds(t *testing.T) {
	st := revokedState(nil)
	for i := range MaxRevokedLog + 6 {
		st = mustAdd(t, st, map[string]int64{testID(i): 1_800_000_000}, uint64(i+1))
	}
	log := st.RevokedLog
	if len(log) != MaxRevokedLog || log[0].IDs != nil || st.RevokedHead().Version != MaxRevokedLog+6 || log[0].Version != 7 {
		t.Fatalf("after %d changes: %d kept, first %+v, head %+v", MaxRevokedLog+6, len(log), log[0], st.RevokedHead())
	}
	// Big changes push the id count to its bound: the oldest go first.
	for i := range 3 {
		add := map[string]int64{}
		for j := range 400 {
			add[testID(1_000+i*400+j)] = 1_800_000_000
		}
		st = mustAdd(t, st, add, uint64(1_000+i))
	}
	if n := loggedIDs(st.RevokedLog); n > MaxRevokedLogIDs || n < 800 {
		t.Fatalf("%d ids logged after three changes of 400", n)
	}
	// One change over the bound is kept alone: readers behind it get the
	// full list, which is about its size anyway.
	add := map[string]int64{}
	for j := range MaxRevokedLogIDs + 1 {
		add[testID(5_000+j)] = 1_800_000_000
	}
	before := st.RevokedHead()
	st = mustAdd(t, st, add, 9_999)
	if want := []RevokedChange{{RevokedMark: RevokedMark{Version: before.Version + 1, Tag: 9_999}}}; !reflect.DeepEqual(st.RevokedLog, want) {
		t.Fatalf("after one change over the bound: %+v", st.RevokedLog)
	}
}

// The answer to each reader: nothing for one at the head, the tokens added
// after a mark the log holds (only those still listed), and the full list
// for no mark, a mark the log no longer holds, or a mark of another line:
// a Secret restored from a backup reuses version numbers with new tags.
func TestRevokedSince(t *testing.T) {
	st := revokedState(map[string]int64{testID(0): 1_800_000_000})
	st = mustAdd(t, st, map[string]int64{testID(1): 1_800_000_000}, 11)
	st = mustAdd(t, st, map[string]int64{testID(2): 1_800_000_000, testID(3): 1_800_000_000}, 22)
	st = mustAdd(t, st, map[string]int64{testID(4): 1_800_000_000}, 33)
	head, v1, v2 := RevokedMark{Version: 3, Tag: 33}, RevokedMark{Version: 1, Tag: 11}, RevokedMark{Version: 2, Tag: 22}
	pruned := st.clone()
	delete(pruned.Revoked, testID(2))
	// The backup line: the same numbers, written with other tags.
	restored := revokedState(map[string]int64{testID(0): 1_800_000_000})
	restored = mustAdd(t, restored, map[string]int64{testID(1): 1_800_000_000}, 11)
	restored = mustAdd(t, restored, map[string]int64{testID(7): 1_800_000_000}, 44)
	restored = mustAdd(t, restored, map[string]int64{testID(8): 1_800_000_000}, 55)
	full := func(s State) map[string]int64 { return maps.Clone(s.Revoked) }
	ptr := func(m RevokedMark) *RevokedMark { return &m }
	cases := []struct {
		name  string
		st    State
		after *RevokedMark
		want  RevokedAnswer
		list  map[string]int64
		send  bool
	}{
		{"no mark", st, nil, RevokedAnswer{Full: true, To: head}, full(st), true},
		{"the head", st, ptr(head), RevokedAnswer{}, nil, false},
		{"one change behind", st, ptr(v2), RevokedAnswer{From: v2, To: head}, map[string]int64{testID(4): 1_800_000_000}, true},
		{"the log's first change", st, ptr(v1), RevokedAnswer{From: v1, To: head},
			map[string]int64{testID(2): 1_800_000_000, testID(3): 1_800_000_000, testID(4): 1_800_000_000}, true},
		{"a token pruned since", pruned, ptr(v1), RevokedAnswer{From: v1, To: head},
			map[string]int64{testID(3): 1_800_000_000, testID(4): 1_800_000_000}, true},
		{"before the log", st, ptr(RevokedMark{}), RevokedAnswer{Full: true, To: head}, full(st), true},
		{"ahead of the head", st, ptr(RevokedMark{Version: 9, Tag: 9}), RevokedAnswer{Full: true, To: head}, full(st), true},
		{"another line's mark", restored, ptr(v2), RevokedAnswer{Full: true, To: restored.RevokedHead()}, full(restored), true},
		{"another line's head number", restored, ptr(head), RevokedAnswer{Full: true, To: restored.RevokedHead()}, full(restored), true},
		{"an empty log", revokedState(nil), ptr(RevokedMark{}), RevokedAnswer{}, nil, false},
	}
	for _, c := range cases {
		a, list, send := c.st.revokedSince(c.after)
		if a != c.want || send != c.send || !reflect.DeepEqual(list, c.list) {
			t.Errorf("%s: %+v, %v, %v; want %+v, %v, %v", c.name, a, list, send, c.want, c.list, c.send)
		}
	}
}

// A log that breaks its form is refused on read, so a gateway never
// serves changes that skip a version; a state below version 4 holds no
// log at all.
func TestValidateRevokedLog(t *testing.T) {
	m := func(v, tag uint64, ids ...string) RevokedChange {
		return RevokedChange{RevokedMark: RevokedMark{Version: v, Tag: tag}, IDs: ids}
	}
	tooMany := []RevokedChange{m(1, 1)}
	for i := 2; i <= MaxRevokedLog+1; i++ {
		tooMany = append(tooMany, m(uint64(i), 1, testID(i)))
	}
	var many []string
	for i := range MaxRevokedLogIDs + 1 {
		many = append(many, testID(i))
	}
	cases := map[string][]RevokedChange{
		"too many changes":         tooMany,
		"too many ids":             {m(1, 1), m(2, 2, many...)},
		"a first change with ids":  {m(1, 1, testID(1))},
		"a later change with none": {m(1, 1), m(2, 2)},
		"a version skipped":        {m(1, 1), m(3, 3, testID(1))},
		"tag 0":                    {m(1, 0)},
		"version 0":                {m(0, 1)},
		"not a token id":           {m(1, 1), m(2, 2, "nope")},
	}
	for name, log := range cases {
		st := revokedState(nil)
		st.RevokedLog = log
		if err := st.Validate(); !errors.Is(err, ErrInvalid) {
			t.Errorf("%s: %v", name, err)
		}
	}
	for v := 1; v < 4; v++ {
		st := goodState()
		st.Version = v
		st.RevokedLog = []RevokedChange{m(1, 1)}
		if err := st.Validate(); !errors.Is(err, ErrInvalid) {
			t.Errorf("a version %d state with a log: %v", v, err)
		}
	}
	ok := revokedState(nil)
	ok.RevokedLog = []RevokedChange{m(5, 1), m(6, 2, testID(1)), m(7, 3, testID(2), testID(3))}
	if err := ok.Validate(); err != nil {
		t.Fatalf("a good log: %v", err)
	}
}

// A token leaves both lists PruneGrace after its expiry, not before. A
// list with nothing to drop is the same map, not a copy.
func TestPruned(t *testing.T) {
	now := time.Unix(1_900_000_000, 0)
	cut := now.Add(-PruneGrace).Unix()
	st := goodState()
	st.Revoked = map[string]int64{testID(0): cut, testID(1): cut + 1}
	st.Made = map[string]int64{testID(2): cut, testID(3): cut + 1}
	got := st.pruned(now)
	if !reflect.DeepEqual(got.Revoked, map[string]int64{testID(1): cut + 1}) || !reflect.DeepEqual(got.Made, map[string]int64{testID(3): cut + 1}) {
		t.Fatalf("pruned = %v, %v", got.Revoked, got.Made)
	}
	if len(st.Revoked) != 2 || len(st.Made) != 2 {
		t.Fatalf("the state it came from changed: %v, %v", st.Revoked, st.Made)
	}
	kept := got.pruned(now)
	if reflect.ValueOf(kept.Revoked).UnsafePointer() != reflect.ValueOf(got.Revoked).UnsafePointer() ||
		reflect.ValueOf(kept.Made).UnsafePointer() != reflect.ValueOf(got.Made).UnsafePointer() {
		t.Fatal("a list with nothing to drop was copied")
	}
	if empty := goodState().pruned(now); empty.Revoked != nil || empty.Made != nil {
		t.Fatalf("no lists = %v, %v", empty.Revoked, empty.Made)
	}
}
