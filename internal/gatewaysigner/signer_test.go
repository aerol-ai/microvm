package gatewaysigner

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"encoding/base64"
	"errors"
	"fmt"
	"net/http"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/aerol-ai/microvm/pkg/sandboxtoken"
	"github.com/aerol-ai/microvm/pkg/secrets"
	"github.com/aerol-ai/microvm/pkg/signedkey"
	"github.com/aerol-ai/microvm/pkg/signing"
)

const testMaxTTL = 24 * time.Hour

// testClock is a clock the tests move by hand.
type testClock struct {
	mu sync.Mutex
	t  time.Time
}

func (c *testClock) now() time.Time { c.mu.Lock(); defer c.mu.Unlock(); return c.t }
func (c *testClock) add(d time.Duration) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.t = c.t.Add(d)
}

// signerOn is one gateway's signer on the fake API, with its own clock.
func signerOn(t *testing.T, f *fakeAPI, ring *secrets.Cipher, clock *testClock) *Signer {
	t.Helper()
	g, err := NewSigner(gateway(t, f, ring), testMaxTTL)
	if err != nil {
		t.Fatal(err)
	}
	g.now = clock.now
	return g
}

func newClock() *testClock { return &testClock{t: time.Unix(1_900_000_000, 0)} }

// emptySecret is the Secret as the chart makes it.
func emptySecret() *fakeAPI { return &fakeAPI{exists: true} }

func (f *fakeAPI) writes() int { f.mu.Lock(); defer f.mu.Unlock(); return f.version }

// verifyEntries checks entries as a worker does, under ring's verify keys,
// and returns them by key id.
func verifyEntries(t *testing.T, ring *secrets.Cipher, entries [][]byte) map[uint32]signedkey.Entry {
	t.Helper()
	ks, err := signing.NewKeySet(ring.RingVerifyKeys()...)
	if err != nil {
		t.Fatal(err)
	}
	out := map[uint32]signedkey.Entry{}
	for _, raw := range entries {
		e, _, err := signedkey.Verify(ks, signedkey.UseSandboxToken, raw)
		if err != nil {
			t.Fatalf("an entry does not verify: %v", err)
		}
		kid, ok := e.TokenKeyID()
		if !ok {
			t.Fatalf("entry %q has no token key id", e.KeyID)
		}
		out[kid] = e
	}
	return out
}

// mustSync is a pass that must succeed.
func mustSync(t *testing.T, g *Signer, published uint64, known bool) Status {
	t.Helper()
	st, err := g.Sync(context.Background(), published, known)
	if err != nil {
		t.Fatalf("Sync(%d, %v) = %v", published, known, err)
	}
	return st
}

func currentID(t *testing.T, g *Signer) uint32 {
	t.Helper()
	kid, _, err := g.SandboxTokenSigner()
	if err != nil {
		t.Fatalf("SandboxTokenSigner = %v", err)
	}
	return kid
}

// A new cell: the cell has answered and holds nothing, so the first
// gateway makes generation 1, signs with key 1, and its entries verify.
func TestSignerFirstState(t *testing.T) {
	ring, f := dataRing(t), emptySecret()
	g := signerOn(t, f, ring, newClock())
	if st := g.Status(); st.Phase != PhaseStarting || st.Signing {
		t.Fatalf("before a read: %+v", st)
	}
	st := mustSync(t, g, 0, true)
	if st.Phase != PhaseReady || !st.Signing || st.Generation != 1 || st.Reset != "" || f.writes() != 1 {
		t.Fatalf("Status = %+v, writes %d", st, f.writes())
	}
	if kid := currentID(t, g); kid != TokenKeyIDBit|1 {
		t.Fatalf("current key = %d", kid)
	}
	gen, entries, err := g.Entries()
	if err != nil || gen != 1 || len(entries) != 1 {
		t.Fatalf("Entries = %d, %d, %v", gen, len(entries), err)
	}
	got := verifyEntries(t, ring, entries)
	e := got[TokenKeyIDBit|1]
	_, priv, _ := g.SandboxTokenSigner()
	if e.Generation != 1 || !e.NotAfter.IsZero() || !bytes.Equal(e.Public.(ed25519.PublicKey), priv.Public().(ed25519.PublicKey)) {
		t.Fatalf("entry = %+v", e)
	}
	// A second pass reads the same state and writes nothing.
	if st := mustSync(t, g, 1, true); st.Generation != 1 || f.writes() != 1 {
		t.Fatalf("second pass: %+v, writes %d", st, f.writes())
	}
}

// Condition 4, and R1-P2-2: an empty Secret, with no word from the cell on
// which generation it holds, makes no seed and signs nothing, so a wiped
// Secret during a link cut can never start again below what workers hold.
func TestSignerWaitsForTheCell(t *testing.T) {
	ring, f := dataRing(t), emptySecret()
	g := signerOn(t, f, ring, newClock())
	st := mustSync(t, g, 0, false)
	if st.Phase != PhaseWaitingForCell || st.Signing || f.writes() != 0 {
		t.Fatalf("Status = %+v, writes %d", st, f.writes())
	}
	if _, _, err := g.SandboxTokenSigner(); !errors.Is(err, ErrNotSigning) {
		t.Fatalf("SandboxTokenSigner = %v", err)
	}
	if _, _, err := g.Entries(); !errors.Is(err, ErrNotSigning) {
		t.Fatalf("Entries = %v", err)
	}
	// A generation verified from another gateway is word enough.
	if st := mustSync(t, g, 2, false); st.Generation != 3 || st.Reset != ResetWiped {
		t.Fatalf("with a verified generation: %+v", st)
	}
}

// The start race: gateways that start together on an empty Secret end
// with one state, written once, and sign with the same key.
func TestSignerStartRace(t *testing.T) {
	ring, f := dataRing(t), emptySecret()
	const n = 4
	gs := make([]*Signer, n)
	for i := range gs {
		gs[i] = signerOn(t, f, ring, newClock())
	}
	var wg sync.WaitGroup
	for _, g := range gs {
		wg.Add(1)
		go func() {
			defer wg.Done()
			if _, err := g.Sync(context.Background(), 0, true); err != nil {
				t.Error(err)
			}
		}()
	}
	wg.Wait()
	if f.writes() != 1 {
		t.Fatalf("%d writes, want 1", f.writes())
	}
	_, want, _ := gs[0].SandboxTokenSigner()
	for i, g := range gs {
		_, got, err := g.SandboxTokenSigner()
		if err != nil || !bytes.Equal(got, want) {
			t.Fatalf("gateway %d signs with another key (%v)", i, err)
		}
	}
}

// Condition 4: a gateway that cannot read the Secret, for any reason,
// signs nothing and makes no seed.
func TestSignerReadFailures(t *testing.T) {
	cases := map[string]struct {
		api  *fakeAPI
		want Phase
	}{
		"no Secret":             {&fakeAPI{}, PhaseNoSecret},
		"not allowed":           {&fakeAPI{exists: true, code: http.StatusForbidden}, PhaseDenied},
		"API server error":      {&fakeAPI{exists: true, code: http.StatusInternalServerError}, PhaseUnreachable},
		"a state it can't open": {&fakeAPI{exists: true, data: map[string]any{SecretDataKey: "bm90IGEgc3RhdGU="}}, PhaseUnreadable},
	}
	for name, tc := range cases {
		t.Run(name, func(t *testing.T) {
			g := signerOn(t, tc.api, dataRing(t), newClock())
			st, err := g.Sync(context.Background(), 0, true)
			if err == nil || st.Phase != tc.want || st.Signing || st.Err == "" || tc.api.writes() != 0 {
				t.Fatalf("Sync = %+v, %v, writes %d", st, err, tc.api.writes())
			}
			if _, _, err := g.SandboxTokenSigner(); !errors.Is(err, ErrNotSigning) {
				t.Fatalf("SandboxTokenSigner = %v", err)
			}
		})
	}
}

// A short API-server outage does not stop tokens: the gateway signs with
// the state it read for FreshFor, then stops, and starts again once a
// read works.
func TestSignerKeepsSigningThroughAShortOutage(t *testing.T) {
	ring, f, clock := dataRing(t), emptySecret(), newClock()
	g := signerOn(t, f, ring, clock)
	mustSync(t, g, 0, true)
	f.set(func(f *fakeAPI) { f.code = http.StatusServiceUnavailable })
	clock.add(FreshFor - time.Second)
	st, err := g.Sync(context.Background(), 1, true)
	if err == nil || st.Phase != PhaseUnreachable || !st.Signing {
		t.Fatalf("inside the window: %+v, %v", st, err)
	}
	if _, _, err := g.SandboxTokenSigner(); err != nil {
		t.Fatalf("inside the window: %v", err)
	}
	clock.add(2 * time.Second)
	if st := g.Status(); st.Signing {
		t.Fatalf("past the window: %+v", st)
	}
	if _, _, err := g.SandboxTokenSigner(); !errors.Is(err, ErrNotSigning) {
		t.Fatalf("past the window: %v", err)
	}
	// Entries stay: they are public, and a worker checks each one.
	if _, _, err := g.Entries(); err != nil {
		t.Fatalf("past the window: Entries = %v", err)
	}
	f.set(func(f *fakeAPI) { f.code = 0 })
	if st := mustSync(t, g, 1, true); !st.Signing || st.Phase != PhaseReady {
		t.Fatalf("after: %+v", st)
	}
}

// R1-P2-2: a wiped Secret. The read that shows it empty stops the gateway
// signing with the state it held, even inside FreshFor; it writes a new
// state above the published generation, with a key id never used before,
// and reports the reset.
func TestSignerWipedSecret(t *testing.T) {
	ring, f, clock := dataRing(t), emptySecret(), newClock()
	g := signerOn(t, f, ring, clock)
	mustSync(t, g, 0, true)
	old := currentID(t, g)

	f.set(func(f *fakeAPI) { f.data, f.putCode = nil, http.StatusInternalServerError })
	clock.add(time.Second)
	if _, err := g.Sync(context.Background(), 7, true); err == nil {
		t.Fatal("a failed write passed")
	}
	if st := g.Status(); st.Signing || st.Reset != "" {
		t.Fatalf("an empty Secret whose new state was not written: %+v", st)
	}
	if _, _, err := g.SandboxTokenSigner(); !errors.Is(err, ErrNotSigning) {
		t.Fatalf("signed with the state the Secret lost: %v", err)
	}
	if _, _, err := g.Entries(); !errors.Is(err, ErrNotSigning) {
		t.Fatalf("published the state the Secret lost: %v", err)
	}

	f.set(func(f *fakeAPI) { f.putCode = 0 })
	st := mustSync(t, g, 7, true)
	if st.Generation != 8 || st.Reset != ResetWiped || st.ResetAt != clock.now() || !st.Signing {
		t.Fatalf("after the reset: %+v", st)
	}
	if kid := currentID(t, g); kid != TokenKeyIDBit|8 || kid == old {
		t.Fatalf("new key id %d (old %d)", kid, old)
	}
}

// R1-P2-2: a Secret rolled back to an older state (a backup restore). The
// gateway stops signing with it at once and writes a rotation above the
// published generation; the restored keys only retire.
func TestSignerRolledBackSecret(t *testing.T) {
	ring, f, clock := dataRing(t), emptySecret(), newClock()
	g := signerOn(t, f, ring, clock)
	mustSync(t, g, 0, true) // generation 1

	f.set(func(f *fakeAPI) { f.putCode = http.StatusInternalServerError })
	if _, err := g.Sync(context.Background(), 5, true); err == nil {
		t.Fatal("a failed write passed")
	}
	if _, _, err := g.SandboxTokenSigner(); !errors.Is(err, ErrNotSigning) {
		t.Fatalf("signed with a rolled-back state: %v", err)
	}

	f.set(func(f *fakeAPI) { f.putCode = 0 })
	st := mustSync(t, g, 5, true)
	if st.Generation != 6 || st.Reset != ResetRolledBack || !st.Signing {
		t.Fatalf("after: %+v", st)
	}
	_, entries, err := g.Entries()
	if err != nil {
		t.Fatal(err)
	}
	got := verifyEntries(t, ring, entries)
	restored, cur := got[TokenKeyIDBit|1], got[TokenKeyIDBit|6]
	if len(got) != 2 || cur.Generation != 6 || !cur.NotAfter.IsZero() ||
		!restored.NotAfter.Equal(clock.now().Add(SignLead+testMaxTTL+sandboxtoken.ClockSkew)) {
		t.Fatalf("entries = %+v", got)
	}
}

// A data-ring promote is a rotation: a new token key at a new generation,
// the state sealed again by the new ring key, and the entries signed by
// it, so they still verify once the old ring key is retired. The old token
// key keeps checking tokens it signed until they expire.
func TestSignerRotatesOnRingPromote(t *testing.T) {
	ring, f, clock := dataRing(t), emptySecret(), newClock()
	g := signerOn(t, f, ring, clock)
	mustSync(t, g, 0, true)
	if err := ring.SetRing([]secrets.RingKey{{ID: 0}, {ID: 1, Key: key(3), Current: true}}); err != nil {
		t.Fatal(err)
	}
	// Before the pass, the entries are already signed by the new ring key.
	_, before, err := g.Entries()
	if err != nil {
		t.Fatal(err)
	}
	clock.add(time.Minute)
	st := mustSync(t, g, 1, true)
	if st.Generation != 2 || st.Reset != "" || f.writes() != 2 || g.loaded.RingKeyID != 1 {
		t.Fatalf("after the promote: %+v, writes %d, ring key %d", st, f.writes(), g.loaded.RingKeyID)
	}
	// The old key signs for SignLead, while every node reads the new one.
	if kid := currentID(t, g); kid != TokenKeyIDBit|1 {
		t.Fatalf("in the lead the signing key = %d", kid)
	}
	clock.add(SignLead - time.Second)
	if kid := currentID(t, g); kid != TokenKeyIDBit|1 {
		t.Fatalf("just before the lead ends the signing key = %d", kid)
	}
	clock.add(time.Second)
	if kid := currentID(t, g); kid != TokenKeyIDBit|2 {
		t.Fatalf("current key = %d", kid)
	}
	_, entries, err := g.Entries()
	if err != nil {
		t.Fatal(err)
	}
	if err := ring.SetRing([]secrets.RingKey{{ID: 1, Current: true}}); err != nil {
		t.Fatal(err)
	}
	got := verifyEntries(t, ring, entries)
	if old := got[TokenKeyIDBit|1]; len(got) != 2 || !old.NotAfter.Equal(clock.now().Add(testMaxTTL+sandboxtoken.ClockSkew)) {
		t.Fatalf("entries after retire = %+v", got)
	}
	verifyEntries(t, ring, before)
	// The next pass finds nothing to do.
	if mustSync(t, g, 2, true); f.writes() != 2 {
		t.Fatalf("writes = %d", f.writes())
	}
}

// Each gateway takes a ring promote at its own ring re-read, minutes
// apart. A gateway that still has the old key current reads a Secret the
// promoted gateway sealed under the new key: it signs with that state and
// never rotates it back, so the two never rotate against each other and
// no key that signed live tokens is dropped (#2031 review F1).
func TestSignerPromoteTakenAtDifferentTimes(t *testing.T) {
	f, clock := emptySecret(), newClock()
	behind := ringOf(t, secrets.RingKey{ID: 0, Key: key(1), Current: true}, secrets.RingKey{ID: 1, Key: key(3)})
	promoted := ringOf(t, secrets.RingKey{ID: 0, Key: key(1)}, secrets.RingKey{ID: 1, Key: key(3), Current: true})
	b := signerOn(t, f, behind, clock)
	mustSync(t, b, 0, true) // generation 1, sealed under key 0
	first := currentID(t, b)
	a := signerOn(t, f, promoted, clock)
	if st := mustSync(t, a, 1, true); st.Generation != 2 || a.loaded.RingKeyID != 1 {
		t.Fatalf("the promoted gateway: %+v, ring key %d", st, a.loaded.RingKeyID)
	}
	for i := range 8 {
		clock.add(15 * time.Second)
		g := b
		if i%2 == 1 {
			g = a
		}
		if st := mustSync(t, g, 2, true); st.Generation != 2 || !st.Signing {
			t.Fatalf("pass %d: %+v", i, st)
		}
	}
	if f.writes() != 2 || b.loaded.RingKeyID != 1 {
		t.Fatalf("writes %d, the gateway behind holds ring key %d", f.writes(), b.loaded.RingKeyID)
	}
	if ka, kb := currentID(t, a), currentID(t, b); ka != kb {
		t.Fatalf("the gateways sign with %d and %d", ka, kb)
	}
	_, entries, err := b.Entries()
	if err != nil {
		t.Fatal(err)
	}
	if got := verifyEntries(t, behind, entries); len(got) != 2 || got[first].Public == nil {
		t.Fatalf("the first key is gone: %+v", got)
	}
}

// A state from a newer build is signed with but never written over, not
// even for a ring promote: that build rotates it.
func TestSignerNewerState(t *testing.T) {
	ring, f := dataRing(t), emptySecret()
	plain := fmt.Sprintf(`{"version":%d,"generation":4,"token_keys":[{"id":1073741826,"seed":"CAgICAgICAgICAgICAgICAgICAgICAgICAgICAgICAg=","created":1800080000}],"later":1}`, StateVersion+1)
	sealed, err := ring.EncryptWithAAD([]byte(plain), stateAAD("aerolvm/t-gateway-signer"))
	if err != nil {
		t.Fatal(err)
	}
	f.set(func(f *fakeAPI) { f.data = map[string]any{SecretDataKey: base64.StdEncoding.EncodeToString(sealed)} })
	if err := ring.SetRing([]secrets.RingKey{{ID: 0}, {ID: 1, Key: key(3), Current: true}}); err != nil {
		t.Fatal(err)
	}
	g := signerOn(t, f, ring, newClock())
	if st := mustSync(t, g, 4, true); st.Generation != 4 || !st.Signing || f.writes() != 0 {
		t.Fatalf("Status = %+v, writes %d", st, f.writes())
	}
	if kid := currentID(t, g); kid != TokenKeyIDBit|2 {
		t.Fatalf("current key = %d", kid)
	}
}

// Entries leave out a key whose end has passed, and are signed again when
// the ring's current key changes, with no new read.
func TestSignerEntries(t *testing.T) {
	ring, f, clock := dataRing(t), emptySecret(), newClock()
	g := signerOn(t, f, ring, clock)
	mustSync(t, g, 0, true)
	if err := ring.SetRing([]secrets.RingKey{{ID: 0}, {ID: 1, Key: key(3), Current: true}}); err != nil {
		t.Fatal(err)
	}
	mustSync(t, g, 1, true) // generation 2: key 1 retires
	_, a, _ := g.Entries()
	_, b, _ := g.Entries()
	if len(a) != 2 || !bytes.Equal(a[0], b[0]) || !bytes.Equal(a[1], b[1]) {
		t.Fatal("two reads of one generation differ")
	}
	a[0][0] ^= 1 // a caller's copy is its own
	if _, c, _ := g.Entries(); bytes.Equal(a[0], c[0]) {
		t.Fatal("a caller changed the cached entry")
	}
	clock.add(SignLead + testMaxTTL + sandboxtoken.ClockSkew)
	_, c, err := g.Entries()
	if err != nil || len(c) != 1 {
		t.Fatalf("after key 1 ended: %d entries, %v", len(c), err)
	}
	if _, ok := verifyEntries(t, ring, c)[TokenKeyIDBit|2]; !ok {
		t.Fatal("the current key's entry is gone")
	}
}

// A token the gateway signs carries its current key id and checks under
// the key its entry publishes.
func TestSignerSignsTokens(t *testing.T) {
	ring, f, clock := dataRing(t), emptySecret(), newClock()
	g := signerOn(t, f, ring, clock)
	mustSync(t, g, 0, true)
	_, entries, _ := g.Entries()
	keys := entryKeys(verifyEntries(t, ring, entries))
	now := clock.now()
	raw, c, err := g.Sign(sandboxtoken.Claims{TokenID: "stk_00112233445566778899aabbccddeeff", SandboxID: "sb-1", Owner: "o", IssuedAt: now.Unix(), ExpiresAt: now.Add(time.Hour).Unix()})
	if err != nil || c.KeyID != TokenKeyIDBit|1 {
		t.Fatalf("Sign = %+v, %v", c, err)
	}
	if _, err := sandboxtoken.Verify(keys, raw, now, testMaxTTL); err != nil {
		t.Fatalf("Verify = %v", err)
	}
}

type entryKeys map[uint32]signedkey.Entry

func (k entryKeys) SandboxTokenVerifyKey(kid uint32) (ed25519.PublicKey, bool) {
	e, ok := k[kid]
	if !ok {
		return nil, false
	}
	pub, ok := e.Public.(ed25519.PublicKey)
	return pub, ok
}

// A rotation keeps at most MaxTokenKeys: keys that have ended go first,
// then the ones that end soonest.
func TestRotateBoundsTheKeys(t *testing.T) {
	now := time.Unix(1_900_000_000, 0)
	st := State{Version: StateVersion, Generation: 9, TokenKeys: []TokenKey{
		{ID: TokenKeyIDBit | 3, Seed: key(3), Created: 1, NotAfter: now.Unix() - 1}, // ended
		{ID: TokenKeyIDBit | 4, Seed: key(4), Created: 1, NotAfter: now.Unix() + 10},
		{ID: TokenKeyIDBit | 5, Seed: key(5), Created: 1, NotAfter: now.Unix() + 20},
		{ID: TokenKeyIDBit | 9, Seed: key(9), Created: 1},
	}}
	next, err := rotate(st, 10, now, testMaxTTL, bytes.NewReader(key(10)))
	if err != nil {
		t.Fatal(err)
	}
	var ids []uint32
	for _, k := range next.TokenKeys {
		ids = append(ids, k.ID&^TokenKeyIDBit)
	}
	if len(ids) != MaxTokenKeys || ids[0] != 9 || ids[1] != 5 || ids[2] != 4 || ids[3] != 10 {
		t.Fatalf("kept keys %v", ids)
	}
	st.TokenKeys = append(st.TokenKeys[1:], TokenKey{ID: TokenKeyIDBit | 6, Seed: key(6), Created: 1, NotAfter: now.Unix() + 5})
	next, err = rotate(st, 10, now, testMaxTTL, bytes.NewReader(key(10)))
	if err != nil {
		t.Fatal(err)
	}
	for _, k := range next.TokenKeys {
		if k.ID == TokenKeyIDBit|6 {
			t.Fatalf("the key that ends first stayed: %v", next.TokenKeys)
		}
	}
	// An ended key leaves the state, and its seed the Secret, even with
	// room to spare.
	st.TokenKeys = []TokenKey{
		{ID: TokenKeyIDBit | 3, Seed: key(3), Created: 1, NotAfter: now.Unix() - 1},
		{ID: TokenKeyIDBit | 9, Seed: key(9), Created: 1},
	}
	next, err = rotate(st, 10, now, testMaxTTL, bytes.NewReader(key(10)))
	if err != nil {
		t.Fatal(err)
	}
	if len(next.TokenKeys) != 2 || next.TokenKeys[0].ID != TokenKeyIDBit|9 || next.TokenKeys[1].ID != TokenKeyIDBit|10 {
		t.Fatalf("after an ended key: %v", next.TokenKeys)
	}
}

// A key id is the generation that made it, so a generation past the id
// range, or one a key already has, makes none.
func TestKeyIDs(t *testing.T) {
	now := time.Unix(1_900_000_000, 0)
	if _, err := firstState(uint64(TokenKeyIDBit), now, bytes.NewReader(key(1))); !errors.Is(err, ErrInvalid) {
		t.Fatalf("generation 1<<30: %v", err)
	}
	if _, err := keyIDFor(0); !errors.Is(err, ErrInvalid) {
		t.Fatalf("generation 0: %v", err)
	}
	if _, err := rotate(goodState(), 2, now, testMaxTTL, bytes.NewReader(key(1))); !errors.Is(err, ErrInvalid) {
		t.Fatalf("a used id: %v", err)
	}
	if _, err := rotate(goodState(), uint64(TokenKeyIDBit), now, testMaxTTL, bytes.NewReader(key(1))); !errors.Is(err, ErrInvalid) {
		t.Fatalf("rotate past the range: %v", err)
	}
	if _, err := firstState(1, now, bytes.NewReader(nil)); err == nil {
		t.Fatal("a state with no randomness")
	}
	if _, err := rotate(goodState(), 5, now, testMaxTTL, bytes.NewReader(nil)); err == nil {
		t.Fatal("a rotation with no randomness")
	}
}

// A pass whose new key cannot be made writes nothing and signs nothing.
func TestSignerNoRandomness(t *testing.T) {
	ring := dataRing(t)
	for name, setup := range map[string]func(*fakeAPI, *Signer){
		"first state": func(*fakeAPI, *Signer) {},
		"rolled back": func(f *fakeAPI, g *Signer) { g.rand = nil; mustSync(t, g, 0, true) },
	} {
		t.Run(name, func(t *testing.T) {
			f := emptySecret()
			g := signerOn(t, f, ring, newClock())
			setup(f, g)
			before := f.writes()
			g.rand = bytes.NewReader(nil)
			if _, err := g.Sync(context.Background(), 4, true); err == nil || f.writes() != before {
				t.Fatalf("Sync = %v, writes %d", err, f.writes())
			}
			if g.Status().Signing {
				t.Fatal("signs")
			}
		})
	}
	// A ring promote whose new key cannot be made keeps signing with the
	// state the Secret holds.
	f := emptySecret()
	g := signerOn(t, f, ring, newClock())
	mustSync(t, g, 0, true)
	if err := ring.SetRing([]secrets.RingKey{{ID: 0}, {ID: 1, Key: key(3), Current: true}}); err != nil {
		t.Fatal(err)
	}
	g.rand = bytes.NewReader(nil)
	if _, err := g.Sync(context.Background(), 1, true); err == nil || f.writes() != 1 || !g.Status().Signing {
		t.Fatalf("Sync = %v, writes %d, %+v", err, f.writes(), g.Status())
	}
}

// A ring with no signing key (revoked) makes no entries.
func TestSignerEntriesNeedTheRing(t *testing.T) {
	ring, f := dataRing(t), emptySecret()
	g := signerOn(t, f, ring, newClock())
	mustSync(t, g, 0, true)
	ring.Revoke()
	if _, _, err := g.Entries(); err == nil {
		t.Fatal("entries with a revoked ring")
	}
}

func TestNewSignerRefuses(t *testing.T) {
	if _, err := NewSigner(nil, time.Hour); err == nil {
		t.Fatal("no store")
	}
	if _, err := NewSigner(&Store{}, 0); err == nil {
		t.Fatal("no lifetime")
	}
	// The production clock and randomness.
	g, err := NewSigner(gateway(t, emptySecret(), dataRing(t)), time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	if st := mustSync(t, g, 0, true); !st.Signing {
		t.Fatalf("Status = %+v", st)
	}
}

// Every failure names its phase.
func TestPhaseOf(t *testing.T) {
	for err, want := range map[error]Phase{
		ErrNoSecret:              PhaseNoSecret,
		ErrDenied:                PhaseDenied,
		ErrUnreadable:            PhaseUnreadable,
		ErrNewerState:            PhaseUnreadable,
		ErrInvalid:               PhaseUnreadable,
		ErrGeneration:            PhaseUnreadable,
		errors.New("connection"): PhaseUnreachable,
	} {
		if got := phaseOf(err); got != want {
			t.Errorf("phaseOf(%v) = %s, want %s", err, got, want)
		}
	}
	if len(Phases) != 7 {
		t.Fatalf("Phases = %v", Phases)
	}

}

// signingKey: the current key once it is SignLead old; before that the
// newest key on its way out that has not ended; the current key when
// there is none.
func TestSigningKey(t *testing.T) {
	now := time.Unix(2_000_000_000, 0)
	lead := int64(SignLead / time.Second)
	cur := TokenKey{ID: TokenKeyIDBit | 4, Created: now.Unix() - 10}
	older := TokenKey{ID: TokenKeyIDBit | 2, Created: now.Unix() - 900, NotAfter: now.Unix() + 60}
	newer := TokenKey{ID: TokenKeyIDBit | 3, Created: now.Unix() - 100, NotAfter: now.Unix() + 60}
	ended := TokenKey{ID: TokenKeyIDBit | 3, Created: now.Unix() - 100, NotAfter: now.Unix()}
	aged := cur
	aged.Created = now.Unix() - lead
	cases := []struct {
		name string
		keys []TokenKey
		want uint32
		ok   bool
	}{
		{"no key", nil, 0, false},
		{"only a new key", []TokenKey{cur}, cur.ID, true},
		{"the newest key on its way out", []TokenKey{older, newer, cur}, newer.ID, true},
		{"one that ended is passed over", []TokenKey{older, ended, cur}, older.ID, true},
		{"all ended", []TokenKey{ended, cur}, cur.ID, true},
		{"the lead is over", []TokenKey{older, newer, aged}, aged.ID, true},
	}
	for _, tc := range cases {
		k, ok := signingKey(State{TokenKeys: tc.keys}, now)
		if ok != tc.ok || k.ID != tc.want {
			t.Errorf("%s: %d %v, want %d %v", tc.name, k.ID, ok, tc.want, tc.ok)
		}
	}
}

// SealedWith, for a ring retire: nothing before a read; nothing sealed in
// an empty Secret while the cell has not answered; the ring key and
// generation of the last good read, the old key until a pass after a
// promote, the new one after it; nothing to go by once reads have failed
// for FreshFor.
func TestSignerSealedWith(t *testing.T) {
	ring, f, clock := dataRing(t), emptySecret(), newClock()
	g := signerOn(t, f, ring, clock)
	if _, _, _, err := g.SealedWith(); !errors.Is(err, ErrNotSigning) {
		t.Fatalf("before a read: %v", err)
	}
	mustSync(t, g, 0, false)
	if id, gen, sealed, err := g.SealedWith(); err != nil || sealed || id != 0 || gen != 0 {
		t.Fatalf("an empty Secret: %d %d %v %v", id, gen, sealed, err)
	}
	mustSync(t, g, 0, true)
	if id, gen, sealed, err := g.SealedWith(); err != nil || !sealed || id != 0 || gen != 1 {
		t.Fatalf("after the first write: %d %d %v %v", id, gen, sealed, err)
	}
	if err := ring.SetRing([]secrets.RingKey{{ID: 0}, {ID: 1, Key: key(3), Current: true}}); err != nil {
		t.Fatal(err)
	}
	if id, _, _, _ := g.SealedWith(); id != 0 {
		t.Fatalf("before the pass after the promote: ring key %d", id)
	}
	mustSync(t, g, 1, true)
	if id, gen, sealed, err := g.SealedWith(); err != nil || !sealed || id != 1 || gen != 2 {
		t.Fatalf("after the pass: %d %d %v %v", id, gen, sealed, err)
	}
	f.set(func(f *fakeAPI) { f.code = http.StatusInternalServerError })
	clock.add(FreshFor + time.Second)
	if _, err := g.Sync(context.Background(), 2, true); err == nil {
		t.Fatal("a failed read passed")
	}
	if _, _, _, err := g.SealedWith(); !errors.Is(err, ErrNotSigning) || !strings.Contains(err.Error(), string(PhaseUnreachable)) {
		t.Fatalf("after reads failed: %v", err)
	}
}
