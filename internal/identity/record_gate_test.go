package identity

import (
	"bytes"
	"crypto"
	"crypto/ed25519"
	"errors"
	"log/slog"
	"net/http/httptest"
	"reflect"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/aerol-ai/microvm/pkg/controlplane"
	"github.com/aerol-ai/microvm/pkg/identitywire"
	"github.com/aerol-ai/microvm/pkg/signing"
)

// fakeRecordKeys is a data node's key source in miniature: a key set and
// its generation, a revoked list, the node's cells, and a refresh that
// can bring the next key set, the first revoked list and revocations.
type fakeRecordKeys struct {
	mu        sync.Mutex
	set       signing.KeySet
	gen       uint64
	have      bool
	revoked   map[string]bool
	cells     []string
	refreshes int
	// next is what a refresh brings: a key set at the next generation.
	next []crypto.PublicKey
	// noList: no revoked list read yet. listNext: a refresh reads one,
	// naming revokeNext, as one gateway answer brings keys and list.
	noList     bool
	listNext   bool
	revokeNext []string
}

func (k *fakeRecordKeys) ApprovalKeys() (signing.KeySet, uint64, bool) {
	k.mu.Lock()
	defer k.mu.Unlock()
	return k.set, k.gen, k.have
}

func (k *fakeRecordKeys) RefreshApprovalKeys() {
	k.mu.Lock()
	defer k.mu.Unlock()
	k.refreshes++
	if k.next != nil {
		k.set, _ = signing.NewKeySet(k.next...)
		k.gen++
		k.have, k.next = true, nil
	}
	if k.listNext {
		k.noList, k.listNext = false, false
		for _, id := range k.revokeNext {
			if k.revoked == nil {
				k.revoked = map[string]bool{}
			}
			k.revoked[id] = true
		}
	}
}

func (k *fakeRecordKeys) Revoked(id string) (bool, bool) {
	k.mu.Lock()
	defer k.mu.Unlock()
	return k.revoked[id], !k.noList
}

func (k *fakeRecordKeys) Cells() []string {
	k.mu.Lock()
	defer k.mu.Unlock()
	return k.cells
}

// setKeys holds keys at generation gen.
func (k *fakeRecordKeys) setKeys(t *testing.T, gen uint64, keys ...crypto.PublicKey) {
	t.Helper()
	set := keySetOf(t, keys...)
	k.mu.Lock()
	defer k.mu.Unlock()
	k.set, k.gen, k.have = set, gen, true
}

func (k *fakeRecordKeys) revoke(id string) {
	k.mu.Lock()
	defer k.mu.Unlock()
	if k.revoked == nil {
		k.revoked = map[string]bool{}
	}
	k.revoked[id] = true
}

// signedMint is a token and its record, signed for cell with key.
func signedMint(t *testing.T, key ed25519.PrivateKey, cell, name string) (identitywire.APIToken, TokenRecord) {
	t.Helper()
	tok, rec := mint(t, name, "payments", controlplane.RoleRunner)
	signed, err := SignTokenRecord(key, cell, rec)
	if err != nil {
		t.Fatal(err)
	}
	rec.Signed = signed
	return tok, rec
}

// gatedMirror is a mirror over feed that checks records with keys, synced
// once, logging to logs.
func gatedMirror(t *testing.T, feed TokenFeed, keys RecordKeys, logs *bytes.Buffer) *TokenMirror {
	t.Helper()
	m := NewTokenMirror(feed, MirrorConfig{Now: func() time.Time { return testNow }, RecordKeys: keys,
		Logger: slog.New(slog.NewTextHandler(logs, nil))})
	mustSync(t, m)
	return m
}

func refusedCount(reason string) int64 {
	if v, ok := recordRefused.Get(reason).(interface{ Value() int64 }); ok {
		return v.Value()
	}
	return 0
}

// With no RecordKeys (every node but a split cell's data nodes) the mirror
// checks nothing: an unsigned record is found as it always was.
func TestRecordGateOffChangesNothing(t *testing.T) {
	feed := newFakeFeed()
	_, rec := mint(t, "plain", "payments", controlplane.RoleRunner)
	rec = feed.put(rec)
	m, _ := newTestMirror(feed)
	mustSync(t, m)
	before := refusedCount(RecordRefusedUnsigned)
	if got, found, fresh := m.LookupToken(rec.ID); !found || !fresh || got.ID != rec.ID || m.gate != nil {
		t.Fatalf("lookup = %+v, %v, %v", got, found, fresh)
	}
	if refusedCount(RecordRefusedUnsigned) != before {
		t.Fatal("a mirror with no RecordKeys counted a refusal")
	}
}

// Each kind of record the gateways did not sign as it stands is not found,
// and counted under its reason. A good record is found.
func TestRecordGateRefuses(t *testing.T) {
	key, other := approvalKey(1), approvalKey(2)
	cases := []struct {
		name   string
		make   func(t *testing.T) TokenRecord
		cells  []string
		reason string // "" for found
	}{
		{"signed for this cell", func(t *testing.T) TokenRecord { _, r := signedMint(t, key, testCell, "good"); return r }, nil, ""},
		{"unsigned: the orchestrator wrote it", func(t *testing.T) TokenRecord {
			_, r := mint(t, "plain", "payments", controlplane.RoleRunner)
			return r
		}, nil, RecordRefusedUnsigned},
		{"a key no gateway published", func(t *testing.T) TokenRecord { _, r := signedMint(t, other, testCell, "other"); return r }, nil, RecordRefusedUnknownKey},
		{"a role raised after signing", func(t *testing.T) TokenRecord {
			_, r := signedMint(t, key, testCell, "raised")
			r.Role = controlplane.RoleAdmin
			return r
		}, nil, RecordRefusedChanged},
		{"an expiry pushed out after signing", func(t *testing.T) TokenRecord {
			_, r := signedMint(t, key, testCell, "longer")
			r.ExpiresAt = r.ExpiresAt.Add(time.Hour)
			return r
		}, nil, RecordRefusedChanged},
		{"another record's signature", func(t *testing.T) TokenRecord {
			_, a := signedMint(t, key, testCell, "a")
			_, b := mint(t, "b", "payments", controlplane.RoleRunner)
			b.Signed = a.Signed
			return b
		}, nil, RecordRefusedChanged},
		{"a broken signature", func(t *testing.T) TokenRecord {
			_, r := signedMint(t, key, testCell, "broken")
			r.Signed = bytes.Clone(r.Signed)
			r.Signed[len(r.Signed)-1] ^= 1
			return r
		}, nil, RecordRefusedSignature},
		{"another cell's record", func(t *testing.T) TokenRecord {
			_, r := signedMint(t, key, "sha256:"+strings.Repeat("d1", 32), "moved")
			return r
		}, nil, RecordRefusedOtherCell},
		{"a node with no cell id", func(t *testing.T) TokenRecord { _, r := signedMint(t, key, testCell, "nocell"); return r }, []string{}, RecordRefusedNoCell},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			keys := &fakeRecordKeys{cells: []string{testCell}}
			if tc.cells != nil {
				keys.cells = tc.cells
			}
			keys.setKeys(t, 1, key.Public())
			feed := newFakeFeed()
			rec := feed.put(tc.make(t))
			var logs bytes.Buffer
			m := gatedMirror(t, feed, keys, &logs)
			before := refusedCount(tc.reason)
			got, found, fresh := m.LookupToken(rec.ID)
			if !fresh || found != (tc.reason == "") {
				t.Fatalf("lookup = %+v, found %v, fresh %v", got, found, fresh)
			}
			if tc.reason == "" {
				if got.ID != rec.ID || refusedCount(tc.reason) != before || strings.Contains(logs.String(), "refused") {
					t.Fatalf("a good record: %+v, logs %q", got, logs.String())
				}
				return
			}
			if got.ID != "" || refusedCount(tc.reason) != before+1 {
				t.Fatalf("refused record = %+v, %s counted %d", got, tc.reason, refusedCount(tc.reason)-before)
			}
			if !strings.Contains(logs.String(), "reason="+tc.reason) || strings.Contains(logs.String(), "secret") {
				t.Fatalf("log = %q", logs.String())
			}
		})
	}
}

// The coordinator's rule for the cache: a verdict is kept per record and
// key set, and the revoked list is asked on every lookup outside it. So a
// token that checked a moment ago is refused at once when the customer
// revokes it, with no key change, and the caller gets 401.
func TestRecordGateRevokeBeatsTheCache(t *testing.T) {
	key := approvalKey(1)
	keys := &fakeRecordKeys{cells: []string{testCell}}
	keys.setKeys(t, 4, key.Public())
	feed := newFakeFeed()
	tok, rec := signedMint(t, key, testCell, "ci")
	feed.put(rec)
	var logs bytes.Buffer
	m := gatedMirror(t, feed, keys, &logs)
	a := NewTokenAuthenticator(m, nil)
	a.now = func() time.Time { return testNow }
	r := httptest.NewRequest("GET", "/v1/x", nil)
	r = r.WithContext(controlplane.ContextWithRoutePermission(r.Context(), controlplane.PermSandboxRead))
	if _, _, err := a.Authenticate(r, tok.Plaintext()); err != nil {
		t.Fatalf("before the revoke: %v", err)
	}
	keys.revoke(rec.ID)
	before := refusedCount(RecordRefusedRevoked)
	_, _, err := a.Authenticate(r, tok.Plaintext())
	wantReason(t, err, controlplane.RejectUnknownOrRevoked)
	if _, gen, _ := keys.ApprovalKeys(); gen != 4 || keys.refreshes != 0 || refusedCount(RecordRefusedRevoked) != before+1 {
		t.Fatalf("generation %d, refreshes %d, revoked counted %d", gen, keys.refreshes, refusedCount(RecordRefusedRevoked)-before)
	}
	// One log line per record, however often it is asked for.
	for range 3 {
		if _, found, _ := m.LookupToken(rec.ID); found {
			t.Fatal("a revoked token was found")
		}
	}
	if n := strings.Count(logs.String(), "revoked API token"); n != 1 {
		t.Fatalf("%d revoke log lines:\n%s", n, logs.String())
	}
}

// A verdict holds until the key set's generation or the record changes:
// the same record under the same generation is not checked again, a new
// generation checks it again, and so does a record changed in any way,
// even under the same version.
func TestRecordGateCachesPerRecordAndKeySet(t *testing.T) {
	key, other := approvalKey(1), approvalKey(2)
	keys := &fakeRecordKeys{cells: []string{testCell}}
	keys.setKeys(t, 1, key.Public())
	feed := newFakeFeed()
	_, rec := signedMint(t, key, testCell, "ci")
	rec = feed.put(rec)
	var logs bytes.Buffer
	m := gatedMirror(t, feed, keys, &logs)
	if _, found, _ := m.LookupToken(rec.ID); !found {
		t.Fatal("a good record was refused")
	}
	// The same generation with a set that no longer holds the key: the
	// cached verdict answers, so no check ran.
	keys.mu.Lock()
	keys.set = keySetOf(t, other.Public())
	keys.mu.Unlock()
	if _, found, _ := m.LookupToken(rec.ID); !found {
		t.Fatal("the verdict was not kept for the same record and generation")
	}
	// A new generation without the key: checked again, and refused.
	keys.setKeys(t, 2, other.Public())
	if _, found, _ := m.LookupToken(rec.ID); found {
		t.Fatal("a new key set did not check the record again")
	}
	keys.setKeys(t, 3, key.Public())
	if _, found, _ := m.LookupToken(rec.ID); !found {
		t.Fatal("the key came back but the record stayed refused")
	}
	// The same version served with another signature or secret hash (a
	// cell may serve any bytes under a version): not the record checked,
	// so checked again, and refused.
	for name, change := range map[string]func(*TokenRecord){
		"signature":   func(r *TokenRecord) { r.Signed[len(r.Signed)-1] ^= 1 },
		"secret hash": func(r *TokenRecord) { r.SecretHash = bytes.Repeat([]byte{1}, 32) },
	} {
		changed := rec.Clone()
		change(&changed)
		m.mu.Lock()
		m.rows[rec.ID] = changed
		m.mu.Unlock()
		if _, found, _ := m.LookupToken(rec.ID); found {
			t.Fatalf("a record with another %s under its version took the old verdict", name)
		}
		m.mu.Lock()
		m.rows[rec.ID] = rec
		m.mu.Unlock()
		if _, found, _ := m.LookupToken(rec.ID); !found {
			t.Fatalf("the record back as signed was refused after the %s change", name)
		}
	}
	// A new version that raises the role, the signature kept: refused,
	// and logged once however often it is asked for.
	raised := rec
	raised.Role = controlplane.RoleAdmin
	feed.put(raised)
	mustSync(t, m)
	if _, found, _ := m.LookupToken(rec.ID); found {
		t.Fatal("a changed record took the old verdict")
	}
	logged := strings.Count(logs.String(), "reason="+RecordRefusedChanged)
	for range 3 {
		m.LookupToken(rec.ID)
	}
	if n := strings.Count(logs.String(), "reason="+RecordRefusedChanged); n != logged {
		t.Fatalf("%d more log lines for one changed record:\n%s", n-logged, logs.String())
	}
}

// A record under a key the node does not hold reads the entries again
// (rate limited by the source), so a key made just now checks at once. A
// node that holds no key yet reads them too. The unknown verdict is never
// kept.
func TestRecordGateRefreshesOnAnUnknownKey(t *testing.T) {
	key, newer := approvalKey(1), approvalKey(2)
	feed := newFakeFeed()
	_, rec := signedMint(t, newer, testCell, "new")
	rec = feed.put(rec)
	for _, held := range []bool{true, false} {
		keys := &fakeRecordKeys{cells: []string{testCell}, next: []crypto.PublicKey{key.Public(), newer.Public()}}
		if held {
			keys.setKeys(t, 1, key.Public())
		}
		var logs bytes.Buffer
		m := gatedMirror(t, feed, keys, &logs)
		if _, found, _ := m.LookupToken(rec.ID); !found || keys.refreshes != 1 {
			t.Fatalf("held=%v: found %v after %d refreshes", held, found, keys.refreshes)
		}
	}
	// A refresh that brings nothing: refused, and asked again next time.
	keys := &fakeRecordKeys{cells: []string{testCell}}
	keys.setKeys(t, 1, key.Public())
	var logs bytes.Buffer
	m := gatedMirror(t, feed, keys, &logs)
	for range 2 {
		if _, found, _ := m.LookupToken(rec.ID); found {
			t.Fatal("a record under an unknown key was found")
		}
	}
	if keys.refreshes != 2 {
		t.Fatalf("%d refreshes, want one a lookup", keys.refreshes)
	}
	none := &fakeRecordKeys{cells: []string{testCell}}
	m = gatedMirror(t, feed, none, &logs)
	if _, found, _ := m.LookupToken(rec.ID); found || none.refreshes != 1 {
		t.Fatalf("no keys at all: found %v, %d refreshes", found, none.refreshes)
	}
}

// During a CA rotation a node trusts two CAs and takes a record signed for
// either cell id; a third is another cell's.
func TestRecordGateTakesEitherCellInARotation(t *testing.T) {
	key := approvalKey(1)
	next := "sha256:" + strings.Repeat("e2", 32)
	keys := &fakeRecordKeys{cells: []string{testCell, next}}
	keys.setKeys(t, 1, key.Public())
	feed := newFakeFeed()
	_, a := signedMint(t, key, testCell, "a")
	_, b := signedMint(t, key, next, "b")
	_, c := signedMint(t, key, "sha256:"+strings.Repeat("f3", 32), "c")
	for _, r := range []TokenRecord{a, b, c} {
		feed.put(r)
	}
	var logs bytes.Buffer
	m := gatedMirror(t, feed, keys, &logs)
	for _, tc := range []struct {
		rec   TokenRecord
		found bool
	}{{a, true}, {b, true}, {c, false}} {
		if _, found, _ := m.LookupToken(tc.rec.ID); found != tc.found {
			t.Fatalf("record %s: found %v", tc.rec.Name, found)
		}
	}
}

// The verdicts follow the copy: a deleted token's goes with it, and a page
// walk keeps only the ids it brought.
func TestRecordGateForgetsDeletedTokens(t *testing.T) {
	key := approvalKey(1)
	keys := &fakeRecordKeys{cells: []string{testCell}}
	keys.setKeys(t, 1, key.Public())
	feed := newFakeFeed()
	_, a := signedMint(t, key, testCell, "a")
	_, b := signedMint(t, key, testCell, "b")
	_, c := signedMint(t, key, testCell, "c")
	for _, r := range []TokenRecord{a, b, c} {
		feed.put(r)
	}
	var logs bytes.Buffer
	m := gatedMirror(t, feed, keys, &logs)
	for _, r := range []TokenRecord{a, b, c} {
		m.LookupToken(r.ID)
	}
	verdicts := func() int {
		m.gate.mu.Lock()
		defer m.gate.mu.Unlock()
		return len(m.gate.verdicts)
	}
	if n := verdicts(); n != 3 {
		t.Fatalf("%d verdicts", n)
	}
	feed.del(a.ID)
	mustSync(t, m)
	if n := verdicts(); n != 2 {
		t.Fatalf("after a delete: %d verdicts", n)
	}
	feed.del(b.ID)
	feed.overflow()
	if err := m.Sync(t.Context()); err == nil {
		t.Fatal("an overflowed ring did not ask for a page walk")
	}
	mustSync(t, m)
	if n := verdicts(); n != 1 {
		t.Fatalf("after a page walk: %d verdicts", n)
	}
	m.gate.forget() // no ids: nothing
	var none *recordGate
	none.forget("x")
	none.retain(nil)
	// A gate with no logger counts and logs nothing.
	before := refusedCount(RecordRefusedRevoked)
	newRecordGate(keys, nil).refuse(a, RecordRefusedRevoked, nil)
	if refusedCount(RecordRefusedRevoked) != before+1 {
		t.Fatal("a refusal with no logger was not counted")
	}
}

// The first lookup on a node that just started, before its first key read
// ended. That read brings the approval key and the gateways' signed list
// together, and the list is asked after it, so a token the list revokes is
// refused on its first call, not only from its second (review P2-4). A
// token it does not revoke is taken on that same call.
func TestRecordGateFirstLookupAfterBoot(t *testing.T) {
	key := approvalKey(1)
	for _, revoked := range []bool{true, false} {
		feed := newFakeFeed()
		_, rec := signedMint(t, key, testCell, "ci")
		rec = feed.put(rec)
		keys := &fakeRecordKeys{cells: []string{testCell}, next: []crypto.PublicKey{key.Public()}, noList: true, listNext: true}
		if revoked {
			keys.revokeNext = []string{rec.ID}
		}
		var logs bytes.Buffer
		m := gatedMirror(t, feed, keys, &logs)
		before := refusedCount(RecordRefusedRevoked)
		_, found, _ := m.LookupToken(rec.ID)
		counted := refusedCount(RecordRefusedRevoked) - before
		if found == revoked || keys.refreshes != 1 || (counted == 1) != revoked {
			t.Fatalf("revoked by the first read %v: found %v, refreshes %d, revoked counted %d", revoked, found, keys.refreshes, counted)
		}
	}
}

// Until a node has read a signed revoked list it cannot tell "nothing
// revoked" from "not read yet", so a record that would pass is refused as
// no_revoked_list, after one read (review P3-34). With no approval key at
// all the reason is no_keys, not unknown_key (P3-35). Both are logged as
// an outage, not as the cell serving a bad record. A record with something
// wrong with it keeps its own reason. Once the node can check, the record
// passes.
func TestRecordGateFailsClosedUntilItCanCheck(t *testing.T) {
	key := approvalKey(1)
	cases := []struct {
		name             string
		haveKeys, noList bool
		unsigned         bool
		reason           string
		refreshes        int
	}{
		{"keys, no list", true, true, false, RecordRefusedNoRevokedList, 1},
		{"keys, no list, an unsigned record", true, true, true, RecordRefusedUnsigned, 0},
		{"no keys", false, false, false, RecordRefusedNoKeys, 1},
		{"no keys, no list", false, true, false, RecordRefusedNoKeys, 1},
		{"no keys, an unsigned record", false, false, true, RecordRefusedUnsigned, 0},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			keys := &fakeRecordKeys{cells: []string{testCell}, noList: tc.noList}
			if tc.haveKeys {
				keys.setKeys(t, 1, key.Public())
			}
			feed := newFakeFeed()
			_, rec := signedMint(t, key, testCell, "ci")
			if tc.unsigned {
				_, rec = mint(t, "plain", "payments", controlplane.RoleRunner)
			}
			rec = feed.put(rec)
			var logs bytes.Buffer
			m := gatedMirror(t, feed, keys, &logs)
			before := refusedCount(tc.reason)
			if _, found, _ := m.LookupToken(rec.ID); found || refusedCount(tc.reason) != before+1 || keys.refreshes != tc.refreshes {
				t.Fatalf("found %v, %s counted %d, refreshes %d", found, tc.reason, refusedCount(tc.reason)-before, keys.refreshes)
			}
			outage := tc.reason == RecordRefusedNoKeys || tc.reason == RecordRefusedNoRevokedList
			if strings.Contains(logs.String(), "SandboxdTokenRecordsUnchecked") != outage ||
				strings.Contains(logs.String(), "SandboxdTokenRecordRefused") == outage {
				t.Fatalf("the log for %s:\n%s", tc.reason, logs.String())
			}
			if tc.unsigned {
				return
			}
			keys.setKeys(t, 2, key.Public())
			keys.mu.Lock()
			keys.noList = false
			keys.mu.Unlock()
			if _, found, _ := m.LookupToken(rec.ID); !found {
				t.Fatal("the record stayed refused once the node could check it")
			}
		})
	}
}

// "Could not check" never reads as "this token is bad" (#2004 lab, retry
// 1: a new remote cell's worker, its mount not yet holding the gateways'
// root, answered 401 to a good token for about a minute). A record the
// gate could not check (no_keys, no_revoked_list) is refused as stale:
// 503, retry, on every route and on a forwarded call's catch-up. It is
// still refused and still counted, so SandboxdTokenRecordsUnchecked still
// fires. A record that is bad, or revoked by a list the node holds, keeps
// its 401. Once the node can check, a good token is taken and a token the
// first list revokes gets 401: in the window it is 503, never 200.
func TestRecordGateUncheckedIsRetryable(t *testing.T) {
	key := approvalKey(1)
	const (
		taken = iota
		stale
		refused
	)
	cases := []struct {
		name string
		// haveKeys: an approval key read. noList: no revoked list read.
		// revokedHeld: the list read names the token.
		haveKeys, noList, revokedHeld bool
		record                        string // "", "unsigned" or "broken"
		perm                          controlplane.Permission
		// forwarded: a peer forwarded the call. late: the record reaches
		// the copy only with the catch-up poll.
		forwarded, late bool
		want            int
		reason          string // the refusal counted
		catchUp         catchUpCounts
		// then: the node can check (a key and a list read; with
		// listRevokes the list names the token), and the next call gets
		// thenWant.
		listRevokes bool
		thenWant    int
	}{
		{name: "no approval key: a good token is 503", noList: true, want: stale, reason: RecordRefusedNoKeys, thenWant: taken},
		{name: "a key but no revoked list: a good token is 503", haveKeys: true, noList: true, want: stale, reason: RecordRefusedNoRevokedList, thenWant: taken},
		{name: "no revoked list yet, a token the first list revokes: 503, then 401, never 200", haveKeys: true, noList: true, want: stale, reason: RecordRefusedNoRevokedList, listRevokes: true, thenWant: refused},
		{name: "no approval key, a list that revokes it: 401", revokedHeld: true, want: refused, reason: RecordRefusedRevoked},
		{name: "no approval key, an unsigned record: 401", noList: true, record: "unsigned", want: refused, reason: RecordRefusedUnsigned},
		{name: "a key and a list: a broken signature is 401", haveKeys: true, record: "broken", want: refused, reason: RecordRefusedSignature},
		{name: "metrics.read, no approval key: 503, not a stale accept", noList: true, perm: controlplane.PermMetricsRead, want: stale, reason: RecordRefusedNoKeys, thenWant: taken},
		{name: "forwarded, held but not checkable: 503 with no poll", noList: true, forwarded: true, want: stale, reason: RecordRefusedNoKeys, thenWant: taken},
		{name: "forwarded, the record comes with the catch-up poll and cannot be checked: 503", noList: true, forwarded: true, late: true, want: stale, reason: RecordRefusedNoKeys,
			catchUp: catchUpCounts{ok: 1, unchecked: 1}, thenWant: taken},
		{name: "forwarded, a broken record comes with the catch-up poll: 401", haveKeys: true, record: "broken", forwarded: true, late: true, want: refused, reason: RecordRefusedSignature,
			catchUp: catchUpCounts{ok: 1, unknown: 1}},
		{name: "a key and a list: a good token is taken", haveKeys: true, want: taken},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			keys := &fakeRecordKeys{cells: []string{testCell}, noList: tc.noList}
			if tc.haveKeys {
				keys.setKeys(t, 1, key.Public())
			}
			tok, rec := signedMint(t, key, testCell, "ci")
			switch tc.record {
			case "unsigned":
				tok, rec = mint(t, "plain", "payments", controlplane.RoleRunner)
			case "broken":
				rec.Signed = bytes.Clone(rec.Signed)
				rec.Signed[len(rec.Signed)-1] ^= 1
			}
			if tc.revokedHeld {
				keys.revoke(rec.ID)
			}
			feed := newFakeFeed()
			if !tc.late {
				rec = feed.put(rec)
			}
			clock := &sleepClock{mirrorClock: mirrorClock{now: testNow}}
			var logs bytes.Buffer
			m := NewTokenMirror(feed, MirrorConfig{Now: clock.Now, Sleep: clock.Sleep, CatchUpWait: time.Second, RecordKeys: keys,
				Logger: slog.New(slog.NewTextHandler(&logs, nil))})
			mustSync(t, m)
			if tc.late {
				feed.put(rec)
			}
			a := NewTokenAuthenticator(m, nil).CatchUpOnForward(testForwarded)
			a.now = clock.Now
			perm := tc.perm
			if perm == "" {
				perm = controlplane.PermSandboxWrite
			}
			call := func() error {
				r := httptest.NewRequest("POST", "/v1/sandboxes", nil)
				r = r.WithContext(controlplane.ContextWithRoutePermission(r.Context(), perm))
				if tc.forwarded {
					r.Header.Set(testForwardHeader, "1")
				}
				_, matched, err := a.Authenticate(r, tok.Plaintext())
				if !matched {
					t.Fatal("an avm_ bearer is always matched")
				}
				return err
			}
			check := func(when string, err error, want int) {
				t.Helper()
				switch want {
				case taken:
					if err != nil {
						t.Fatalf("%s: err = %v, want the token taken", when, err)
					}
				case stale:
					if !errors.Is(err, controlplane.ErrIdentityStale) {
						t.Fatalf("%s: err = %v, want ErrIdentityStale (503)", when, err)
					}
				default:
					wantReason(t, err, controlplane.RejectUnknownOrRevoked)
				}
			}
			before, counts := refusedCount(tc.reason), readCatchUpCounts()
			check("first call", call(), tc.want)
			if got := refusedCount(tc.reason) - before; tc.reason != "" && got < 1 {
				t.Fatalf("%s counted %d times, want at least once (the alert reads it)", tc.reason, got)
			}
			if got := readCatchUpCounts().minus(counts); got != tc.catchUp {
				t.Fatalf("catch-up metrics moved by %+v, want %+v", got, tc.catchUp)
			}
			if outage := uncheckedReason(tc.reason); outage && !strings.Contains(logs.String(), "SandboxdTokenRecordsUnchecked") {
				t.Fatalf("no outage log line:\n%s", logs.String())
			}
			if tc.want != stale {
				return
			}
			keys.setKeys(t, 2, key.Public())
			keys.mu.Lock()
			keys.noList = false
			keys.mu.Unlock()
			if tc.listRevokes {
				keys.revoke(rec.ID)
			}
			if tc.late {
				mustSync(t, m)
			}
			check("once the node can check", call(), tc.thenWant)
		})
	}
}

// A stale copy still answers (a stale metrics read takes it), so the gate
// runs on it too: an unsigned record is not found there either (review
// P3-33).
func TestRecordGateRunsOnAStaleCopy(t *testing.T) {
	key := approvalKey(1)
	keys := &fakeRecordKeys{cells: []string{testCell}}
	keys.setKeys(t, 1, key.Public())
	feed := newFakeFeed()
	_, unsigned := mint(t, "plain", "payments", controlplane.RoleRunner)
	unsigned = feed.put(unsigned)
	_, good := signedMint(t, key, testCell, "ci")
	good = feed.put(good)
	clock := &mirrorClock{now: testNow}
	m := NewTokenMirror(feed, MirrorConfig{Now: clock.Now, RecordKeys: keys})
	mustSync(t, m)
	clock.advance(DefaultMaxStale + time.Second)
	if _, found, fresh := m.LookupToken(unsigned.ID); found || fresh {
		t.Fatalf("an unsigned record on a stale copy: found %v, fresh %v", found, fresh)
	}
	if _, found, fresh := m.LookupToken(good.ID); !found || fresh {
		t.Fatalf("a good record on a stale copy: found %v, fresh %v", found, fresh)
	}
}

// A cached verdict holds for one record as it stands. The cell may serve
// any bytes under a version, so each field changed at the same Version
// checks the record again, and the change fails it. The fields come from
// TokenRecord itself: a field added later fails here until it has a
// change below and sameRecord compares it (review P3-32).
func TestRecordGateCacheComparesEveryField(t *testing.T) {
	key := approvalKey(1)
	keys := &fakeRecordKeys{cells: []string{testCell}}
	keys.setKeys(t, 1, key.Public())
	feed := newFakeFeed()
	_, rec := signedMint(t, key, testCell, "ci")
	rec = feed.put(rec)
	var logs bytes.Buffer
	m := gatedMirror(t, feed, keys, &logs)
	if _, found, _ := m.LookupToken(rec.ID); !found {
		t.Fatal("a good record was refused")
	}
	typ := reflect.TypeFor[TokenRecord]()
	for i := range typ.NumField() {
		f := typ.Field(i)
		if f.Name == "Version" || f.Name == "ID" {
			// The version is what stays the same here; the id is the
			// lookup key, so the copy never serves another under it.
			continue
		}
		changed := rec.Clone()
		v := reflect.ValueOf(&changed).Elem().Field(i)
		switch x := v.Addr().Interface().(type) {
		case *string:
			*x += "x"
		case *controlplane.Role:
			*x = controlplane.RoleAdmin
		case *time.Time:
			*x = x.Add(time.Hour)
		case *[]byte:
			*x = append(*x, 1)
		default:
			t.Fatalf("TokenRecord.%s (%s) has no change here: add one, and compare it in sameRecord", f.Name, f.Type)
		}
		if reflect.DeepEqual(changed, rec) {
			t.Fatalf("the change to %s changed nothing", f.Name)
		}
		m.mu.Lock()
		m.rows[rec.ID] = changed
		m.mu.Unlock()
		_, found, _ := m.LookupToken(rec.ID)
		if f.Name == "FirstUsedAt" {
			// The cell writes the first use after the gateway signed
			// (#2309), so it is not in the signature: the record is
			// checked again, and passes.
			m.gate.mu.Lock()
			checked := m.gate.verdicts[rec.ID].rec
			m.gate.mu.Unlock()
			if !found || !checked.FirstUsedAt.Equal(changed.FirstUsedAt) {
				t.Errorf("a record with another first use: found %v, checked again %v", found, checked.FirstUsedAt.Equal(changed.FirstUsedAt))
			}
		} else if found {
			t.Errorf("a record with another %s under its version took the cached verdict", f.Name)
		}
		m.mu.Lock()
		m.rows[rec.ID] = rec
		m.mu.Unlock()
		if _, found, _ := m.LookupToken(rec.ID); !found {
			t.Fatalf("the record back as signed was refused after the %s change", f.Name)
		}
	}
}
