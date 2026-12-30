package gatewaysigner

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/rsa"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"maps"
	"math/big"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/aerol-ai/microvm/internal/cloudidentity"
	"github.com/aerol-ai/microvm/internal/cluster"
	"github.com/aerol-ai/microvm/pkg/secrets"
	"github.com/aerol-ai/microvm/pkg/signedkey"
)

const testLead = 15 * time.Minute

// RSA keys are slow to make, so the tests share a few, handed out in turn:
// keys made one after another in a test are different keys.
var (
	rsaOnce sync.Once
	rsaPool []*rsa.PrivateKey
	rsaErr  error
	rsaMu   sync.Mutex
	rsaNext int
)

func rsaKeys(t *testing.T) []*rsa.PrivateKey {
	t.Helper()
	rsaOnce.Do(func() {
		for range 12 {
			k, err := rsa.GenerateKey(rand.Reader, cloudidentity.KeyBits)
			if err != nil {
				rsaErr = err
				return
			}
			rsaPool = append(rsaPool, k)
		}
	})
	if rsaErr != nil {
		t.Fatal(rsaErr)
	}
	return rsaPool
}

func nextRSA(t *testing.T) func() (*rsa.PrivateKey, error) {
	keys := rsaKeys(t)
	return func() (*rsa.PrivateKey, error) {
		rsaMu.Lock()
		defer rsaMu.Unlock()
		rsaNext++
		return keys[rsaNext%len(keys)], nil
	}
}

// identityOn has g keep the identity keys, with keys from the pool.
func identityOn(t *testing.T, g *Signer) *Signer {
	t.Helper()
	g.newRSA = nextRSA(t)
	if err := g.EnableIdentity(testLead); err != nil {
		t.Fatal(err)
	}
	return g
}

// identityRecord is a record of key from the pool, as the signer makes it.
func identityRecord(t *testing.T, at time.Time, lead time.Duration) cloudidentity.KeyRecord {
	t.Helper()
	g := &Signer{newRSA: nextRSA(t)}
	rec, err := g.newIdentityKey(at, lead)
	if err != nil {
		t.Fatal(err)
	}
	return rec
}

// recordFor is key's record, as the signer makes it.
func recordFor(t *testing.T, key *rsa.PrivateKey, at time.Time, lead time.Duration) cloudidentity.KeyRecord {
	t.Helper()
	g := &Signer{newRSA: func() (*rsa.PrivateKey, error) { return key, nil }}
	rec, err := g.newIdentityKey(at, lead)
	if err != nil {
		t.Fatal(err)
	}
	return rec
}

// exponent3Key is an RSA key of cloudidentity.KeyBits with public exponent
// 3, which crypto/rsa never makes and signedkey.Encode refuses.
func exponent3Key(t *testing.T) *rsa.PrivateKey {
	t.Helper()
	e, one := big.NewInt(3), big.NewInt(1)
	prime := func() *big.Int {
		for {
			p, err := rand.Prime(rand.Reader, cloudidentity.KeyBits/2)
			if err != nil {
				t.Fatal(err)
			}
			if new(big.Int).Mod(new(big.Int).Sub(p, one), e).Sign() != 0 {
				return p
			}
		}
	}
	for {
		p, q := prime(), prime()
		n := new(big.Int).Mul(p, q)
		if p.Cmp(q) == 0 || n.BitLen() != cloudidentity.KeyBits {
			continue
		}
		phi := new(big.Int).Mul(new(big.Int).Sub(p, one), new(big.Int).Sub(q, one))
		k := &rsa.PrivateKey{PublicKey: rsa.PublicKey{N: n, E: 3}, D: new(big.Int).ModInverse(e, phi), Primes: []*big.Int{p, q}}
		k.Precompute()
		if err := k.Validate(); err != nil {
			t.Fatal(err)
		}
		return k
	}
}

// identityEntries checks entries as a worker does and returns the
// cloud-identity ones by kid. Token entries are counted, not returned.
func identityEntries(t *testing.T, g *Signer, gen uint64, entries [][]byte) (map[string]signedkey.Entry, int) {
	t.Helper()
	ks := rootSet(t, g)
	out, tokens := map[string]signedkey.Entry{}, 0
	for _, raw := range entries {
		if _, _, err := signedkey.Verify(ks, signedkey.UseSandboxToken, raw); err == nil {
			tokens++
			continue
		}
		if e, _, err := signedkey.Verify(ks, signedkey.UseApproval, raw); err == nil {
			// The approval key's entry (Phase 4i): skipped by its use, so
			// an entry of any other use still fails below. signer_test.go
			// checks the rest of it.
			if e.Generation != gen {
				t.Fatalf("approval entry %s at generation %d, want %d", e.KeyID, e.Generation, gen)
			}
			continue
		}
		e, _, err := signedkey.Verify(ks, signedkey.UseCloudIdentity, raw)
		if err != nil {
			t.Fatalf("an entry does not verify: %v", err)
		}
		if e.Generation != gen {
			// The generation ties the entry to its record (review F3).
			t.Fatalf("identity entry %s at generation %d, want %d", e.KeyID, e.Generation, gen)
		}
		out[e.KeyID] = e
	}
	return out, tokens
}

// stored is the state in the fake Secret now.
func stored(t *testing.T, f *fakeAPI, ring *secrets.Cipher) State {
	t.Helper()
	f.mu.Lock()
	raw, _ := f.data[SecretDataKey].(string)
	f.mu.Unlock()
	sealed, err := base64.StdEncoding.DecodeString(raw)
	if err != nil {
		t.Fatal(err)
	}
	st, _, err := Open(ring, "aerolvm/t-gateway-signer", sealed)
	if err != nil {
		t.Fatal(err)
	}
	return st
}

// put seals st into the fake Secret as it is, as another gateway's write
// would, an older build's included.
func put(t *testing.T, f *fakeAPI, ring *secrets.Cipher, st State) {
	t.Helper()
	if err := st.Validate(); err != nil {
		t.Fatal(err)
	}
	plain, err := json.Marshal(st)
	if err != nil {
		t.Fatal(err)
	}
	sealed, err := ring.EncryptWithAAD(plain, stateAAD("aerolvm/t-gateway-signer"))
	if err != nil {
		t.Fatal(err)
	}
	f.set(func(f *fakeAPI) {
		f.data = map[string]any{SecretDataKey: base64.StdEncoding.EncodeToString(sealed)}
		f.version++
	})
}

// A new cell: the first pass makes the first identity key, active at once,
// and a next key, in the same write as the first token key. The JWKS view
// holds no private key, the entries publish both public keys under the
// data ring, and a second pass writes nothing.
func TestIdentityFirstKeys(t *testing.T) {
	ring, f, clock := dataRing(t), emptySecret(), newClock()
	g := identityOn(t, signerOn(t, f, ring, clock))
	if _, _, err := g.IdentitySigner(); !errors.Is(err, ErrNotSigning) {
		t.Fatalf("IdentitySigner before a read = %v", err)
	}
	if _, err := g.IdentityKeys(); !errors.Is(err, ErrNotSigning) {
		t.Fatalf("IdentityKeys before a read = %v", err)
	}
	if st := mustSync(t, g, 0, true); st.Generation != 1 || f.writes() != 1 {
		t.Fatalf("Status = %+v, writes %d", st, f.writes())
	}
	st := stored(t, f, ring)
	if st.Version != StateVersion || st.IdentityKeys == nil || len(st.IdentityKeys.Keys) != 2 || st.IdentityAutoPromote != "" {
		t.Fatalf("stored state = %v", st.LogValue())
	}
	active, _ := st.IdentityKeys.Active()
	next, ok := st.IdentityKeys.Pending()
	if !ok || next.NotBeforeUnixNano != clock.now().Add(testLead).UnixNano() || active.CreatedUnixNano != clock.now().UnixNano() {
		t.Fatalf("active %s, next %s from %d", active.ID, next.ID, next.NotBeforeUnixNano)
	}
	kid, key, err := g.IdentitySigner()
	if err != nil || kid != active.ID || active.CheckPrivate(key) != nil {
		t.Fatalf("IdentitySigner = %s, %v", kid, err)
	}
	// The second call takes the parsed key.
	if _, again, _ := g.IdentitySigner(); again != key {
		t.Fatal("IdentitySigner parsed the key again")
	}
	view, err := g.IdentityKeys()
	if err != nil || len(view.Keys) != 2 {
		t.Fatalf("IdentityKeys = %d keys, %v", len(view.Keys), err)
	}
	for _, k := range view.Keys {
		if k.SealedPrivate != nil {
			t.Fatalf("the view holds key %s's private key", k.ID)
		}
	}
	if err := view.Validate(); err == nil {
		t.Fatal("the view validates: it could be written back")
	}
	gen, entries, err := g.Entries()
	if err != nil || gen != 1 {
		t.Fatalf("Entries = %d, %v", gen, err)
	}
	ids, tokens := identityEntries(t, g, gen, entries)
	if tokens != 1 || len(ids) != 2 {
		t.Fatalf("entries: %d token, %d identity", tokens, len(ids))
	}
	for _, rec := range []cloudidentity.KeyRecord{active, next} {
		e := ids[rec.ID]
		pub, _ := rec.PublicKey()
		if e.Generation != 1 || !e.NotAfter.IsZero() || !pub.Equal(e.Public) {
			t.Fatalf("entry for %s = %+v", rec.ID, e)
		}
	}
	if st := mustSync(t, g, 1, true); st.Generation != 1 || f.writes() != 1 {
		t.Fatalf("second pass: %+v, writes %d", st, f.writes())
	}
	// A next key nobody asked to promote stays the next key after its lead:
	// only the customer's rotation, or a ring promote, makes it sign.
	clock.add(testLead + time.Minute)
	if mustSync(t, g, 1, true); f.writes() != 1 {
		t.Fatalf("a pass promoted the next key on its own: writes %d", f.writes())
	}
	// A gateway that cannot read the Secret past FreshFor neither signs nor
	// serves the JWKS.
	f.set(func(f *fakeAPI) { f.code = 500 })
	clock.add(FreshFor + time.Second)
	if _, err := g.Sync(context.Background(), 1, true); err == nil {
		t.Fatal("a failed read passed")
	}
	if _, _, err := g.IdentitySigner(); !errors.Is(err, ErrNotSigning) {
		t.Fatalf("IdentitySigner after FreshFor = %v", err)
	}
	if _, err := g.IdentityKeys(); !errors.Is(err, ErrNotSigning) {
		t.Fatalf("IdentityKeys after FreshFor = %v", err)
	}
}

// A newer build's state is that build's to change: a gateway that keeps
// the identity keys signs with it and writes nothing, even when the state
// holds no identity key.
func TestIdentityLeavesANewerState(t *testing.T) {
	ring, f, clock := dataRing(t), emptySecret(), newClock()
	plain := fmt.Sprintf(`{"version":%d,"generation":4,"root":{"seed":"KCgoKCgoKCgoKCgoKCgoKCgoKCgoKCgoKCgoKCgoKCg=","created":1800000000},"token_keys":[{"id":1073741826,"seed":"CAgICAgICAgICAgICAgICAgICAgICAgICAgICAgICAg=","created":1800080000}]}`, StateVersion+1)
	sealed, err := ring.EncryptWithAAD([]byte(plain), stateAAD("aerolvm/t-gateway-signer"))
	if err != nil {
		t.Fatal(err)
	}
	f.set(func(f *fakeAPI) { f.data = map[string]any{SecretDataKey: base64.StdEncoding.EncodeToString(sealed)} })
	g := identityOn(t, signerOn(t, f, ring, clock))
	if st := mustSync(t, g, 4, true); !st.Signing || f.writes() != 0 {
		t.Fatalf("Status = %+v, writes %d", st, f.writes())
	}
}

// The customer's rotation after a ring promote makes the promote's next key
// active before the pass would, and the pass then has nothing left to do.
func TestRotateIdentityAfterARingPromote(t *testing.T) {
	ring, f, clock := dataRing(t), emptySecret(), newClock()
	g := identityOn(t, signerOn(t, f, ring, clock))
	mustSync(t, g, 0, true)
	if err := ring.SetRing([]secrets.RingKey{{ID: 0}, {ID: 1, Key: key(3), Current: true}}); err != nil {
		t.Fatal(err)
	}
	mustSync(t, g, 1, true)
	promoted := stored(t, f, ring)
	clock.add(testLead)
	view, rotated, err := g.RotateIdentity(context.Background(), "")
	active, _ := view.Active()
	if err != nil || !rotated || active.ID != promoted.IdentityAutoPromote {
		t.Fatalf("rotation = %s, %v, %v", active.ID, rotated, err)
	}
	if got := stored(t, f, ring); got.IdentityAutoPromote != "" {
		t.Fatalf("the promote is still asked for: %q", got.IdentityAutoPromote)
	}
	writes := f.writes()
	if mustSync(t, g, promoted.Generation+1, true); f.writes() != writes {
		t.Fatal("the pass rotated again")
	}
}

// A clone's identity keys are its own.
func TestStateCloneIdentity(t *testing.T) {
	now := time.Unix(1_900_000_000, 0)
	s := goodStateV2()
	set, err := (cloudidentity.KeySet{}).Rotate(identityRecord(t, now, 0), now)
	if err != nil {
		t.Fatal(err)
	}
	s.IdentityKeys = &set
	c := s.clone()
	c.IdentityKeys.Keys[0].ID = "changed"
	c.IdentityKeys.Keys[0].SealedPrivate[0] ^= 0xff
	if s.IdentityKeys.Keys[0].ID == "changed" || s.IdentityKeys.Keys[0].SealedPrivate[0] == c.IdentityKeys.Keys[0].SealedPrivate[0] {
		t.Fatal("the clone shares the identity keys")
	}
}

// A gateway that does not keep the identity keys makes none, signs no
// identity token, and refuses a rotation. One that does keeps a lead
// within cloudidentity's bounds.
func TestIdentityOff(t *testing.T) {
	ring, f := dataRing(t), emptySecret()
	g := signerOn(t, f, ring, newClock())
	mustSync(t, g, 0, true)
	if st := stored(t, f, ring); st.IdentityKeys != nil {
		t.Fatal("a gateway that does not keep them made identity keys")
	}
	if _, _, err := g.IdentitySigner(); !errors.Is(err, ErrNoIdentityKey) {
		t.Fatalf("IdentitySigner = %v", err)
	}
	if _, err := g.IdentityKeys(); !errors.Is(err, ErrNoIdentityKey) {
		t.Fatalf("IdentityKeys = %v", err)
	}
	if _, _, err := g.RotateIdentity(context.Background(), ""); !errors.Is(err, ErrIdentityOff) {
		t.Fatalf("RotateIdentity = %v", err)
	}
	for _, lead := range []time.Duration{0, cloudidentity.MinNextKeyLead - time.Second, cloudidentity.MaxNextKeyLead + time.Second} {
		if err := g.EnableIdentity(lead); err == nil {
			t.Fatalf("EnableIdentity(%s) took it", lead)
		}
	}
	for _, lead := range []time.Duration{cloudidentity.MinNextKeyLead, cloudidentity.MaxNextKeyLead} {
		if err := g.EnableIdentity(lead); err != nil {
			t.Fatalf("EnableIdentity(%s) = %v", lead, err)
		}
	}
}

// A version 2 state, sealed under the current ring key: a gateway that
// keeps the identity keys adds them in one write at the next generation,
// with the root (#2004) that version lacks, and the token keys and
// everything else stay as they were. No token key rotates for it.
func TestIdentityAddedToAnOlderState(t *testing.T) {
	ring, f, clock := dataRing(t), emptySecret(), newClock()
	old := goodStateV2()
	old.Version, old.Root = 2, nil
	put(t, f, ring, old)
	g := identityOn(t, signerOn(t, f, ring, clock))
	before := f.writes()
	if st := mustSync(t, g, old.Generation, true); st.Generation != old.Generation+1 || f.writes() != before+1 {
		t.Fatalf("Status = %+v, writes %d", st, f.writes())
	}
	got := stored(t, f, ring)
	if got.Version != StateVersion || got.IdentityKeys == nil || len(got.IdentityKeys.Keys) != 2 {
		t.Fatalf("stored = %v", got.LogValue())
	}
	want := old.clone()
	want.Version, want.Generation, want.IdentityKeys, want.Root = StateVersion, old.Generation+1, got.IdentityKeys, got.Root
	if fmt.Sprint(got.LogValue()) != fmt.Sprint(want.LogValue()) || got.Root == nil || !bytes.Equal(got.TokenKeys[1].Seed, old.TokenKeys[1].Seed) ||
		got.Identity.Version != old.Identity.Version || len(got.Revoked) != len(old.Revoked) {
		t.Fatalf("the write changed more than the identity keys: %v", got.LogValue())
	}
}

// The same older state, met by a ring promote: the rotation that reseals
// it adds the first identity keys, with nothing to promote.
func TestIdentityAddedAtARingPromote(t *testing.T) {
	ring, f, clock := dataRing(t), emptySecret(), newClock()
	old := goodStateV2()
	old.Version, old.Root = 2, nil
	put(t, f, ring, old)
	if err := ring.SetRing([]secrets.RingKey{{ID: 0}, {ID: 1, Key: key(3), Current: true}}); err != nil {
		t.Fatal(err)
	}
	g := identityOn(t, signerOn(t, f, ring, clock))
	mustSync(t, g, old.Generation, true)
	got := stored(t, f, ring)
	if got.IdentityKeys == nil || len(got.IdentityKeys.Keys) != 2 || got.IdentityAutoPromote != "" || got.TokenKeys[len(got.TokenKeys)-1].ID != TokenKeyIDBit|uint32(old.Generation+1) {
		t.Fatalf("stored = %v, promote %q", got.LogValue(), got.IdentityAutoPromote)
	}
}

// A state with no approval key (a build before Phase 4i wrote it), sealed
// under the current ring key: the pass adds the approval key by a
// token-key rotation, and the identity keys take their usual step in the
// same write. The ring key is the same, so they are not rekeyed for it: a
// version 3 state keeps its active and next keys, with no promote put in;
// a version 1 state gets its first ones. A rekey an earlier promote left
// owed still runs first, and a write that fails keeps it owed.
func TestApprovalKeyAddedWithIdentity(t *testing.T) {
	ring := dataRing(t)
	clock := newClock()
	withKeys := func(rekey bool) State {
		f := emptySecret()
		mustSync(t, identityOn(t, signerOn(t, f, ring, clock)), 0, true)
		st := stored(t, f, ring)
		st.ApprovalKeys, st.IdentityRekey = nil, rekey
		return st
	}
	v1 := goodState()
	v1.Version, v1.Root = 1, nil
	for _, tc := range []struct {
		name string
		old  State
	}{
		{"version 3 with identity keys", withKeys(false)},
		{"version 3 with a rekey owed", withKeys(true)},
		{"version 1", v1},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := emptySecret()
			plain, err := json.Marshal(tc.old)
			if err != nil {
				t.Fatal(err)
			}
			// Seal writes only this build's version; an older build sealed these.
			sealed, err := ring.EncryptWithAAD(plain, stateAAD("aerolvm/t-gateway-signer"))
			if err != nil {
				t.Fatal(err)
			}
			f.set(func(f *fakeAPI) { f.data = map[string]any{SecretDataKey: base64.StdEncoding.EncodeToString(sealed)} })
			g := identityOn(t, signerOn(t, f, ring, clock))
			if tc.old.IdentityRekey {
				f.set(func(f *fakeAPI) { f.putCode = 500 })
				_, _ = g.Sync(context.Background(), tc.old.Generation, true)
				f.set(func(f *fakeAPI) { f.putCode = 0 })
				if st := stored(t, f, ring); !st.IdentityRekey || len(st.ApprovalKeys) != 0 || f.writes() != 0 {
					t.Fatalf("a write that failed changed the Secret: %v, writes %d", st.LogValue(), f.writes())
				}
			}
			gen := tc.old.Generation + 1
			if st := mustSync(t, g, tc.old.Generation, true); st.Generation != gen || f.writes() != 1 {
				t.Fatalf("Status = %+v, writes %d", st, f.writes())
			}
			got := stored(t, f, ring)
			if a, ok := got.CurrentApproval(); !ok || a.ID != TokenKeyIDBit|uint32(gen) ||
				got.TokenKeys[len(got.TokenKeys)-1].ID != TokenKeyIDBit|uint32(gen) || got.Version != StateVersion {
				t.Fatalf("stored = %v", got.LogValue())
			}
			if got.IdentityKeys == nil || got.IdentityRekey {
				t.Fatalf("identity keys: %v", got.LogValue())
			}
			active, _ := got.IdentityKeys.Active()
			next, ok := got.IdentityKeys.Pending()
			if tc.old.IdentityKeys == nil {
				if len(got.IdentityKeys.Keys) != 2 || !ok || got.IdentityAutoPromote != "" {
					t.Fatalf("first identity keys: %v, promote %q", got.LogValue(), got.IdentityAutoPromote)
				}
				return
			}
			oldActive, _ := tc.old.IdentityKeys.Active()
			oldNext, _ := tc.old.IdentityKeys.Pending()
			if !ok || active.ID != oldActive.ID {
				t.Fatalf("the identity keys: active %s, next %s %t", active.ID, next.ID, ok)
			}
			if tc.old.IdentityRekey {
				// The rekey: a new next key, made active on its own after
				// the lead.
				if next.ID == oldNext.ID || got.IdentityAutoPromote != next.ID {
					t.Fatalf("the rekey: next %s (old %s), promote %q", next.ID, oldNext.ID, got.IdentityAutoPromote)
				}
			} else if next.ID != oldNext.ID || len(got.IdentityKeys.Keys) != 2 || got.IdentityAutoPromote != "" {
				t.Fatalf("the identity keys changed: next %s, promote %q", next.ID, got.IdentityAutoPromote)
			}
		})
	}
}

// A gateway's own key maker: RSA-2048 from the system's random source.
func TestNewIdentityKey(t *testing.T) {
	now := time.Unix(1_900_000_000, 0)
	rec, err := (&Signer{}).newIdentityKey(now, testLead)
	if err != nil {
		t.Fatal(err)
	}
	key, err := cloudidentity.ParsePrivateKey(rec.SealedPrivate)
	if err != nil || rec.CheckPrivate(key) != nil || key.N.BitLen() != cloudidentity.KeyBits || rec.Seal != IdentitySeal ||
		rec.NotBeforeUnixNano != now.Add(testLead).UnixNano() || rec.CreatedUnixNano != now.UnixNano() {
		t.Fatalf("record %s: %v", rec.ID, err)
	}
}

// A ring promote: the token key rotates at once; the identity keys get a
// new next key in place of the one the old ring key could open, and the
// gateways make it active on their own once its lead has passed. The old
// active key signs until then, and stays in the JWKS and the entries for
// its window after.
func TestIdentityRingPromote(t *testing.T) {
	ring, f, clock := dataRing(t), emptySecret(), newClock()
	g := identityOn(t, signerOn(t, f, ring, clock))
	mustSync(t, g, 0, true)
	first := stored(t, f, ring)
	oldActive, _ := first.IdentityKeys.Active()
	oldNext, _ := first.IdentityKeys.Pending()

	if err := ring.SetRing([]secrets.RingKey{{ID: 0}, {ID: 1, Key: key(3), Current: true}}); err != nil {
		t.Fatal(err)
	}
	clock.add(time.Minute)
	mustSync(t, g, 1, true)
	promoted := stored(t, f, ring)
	next, _ := promoted.IdentityKeys.Pending()
	if active, _ := promoted.IdentityKeys.Active(); active.ID != oldActive.ID || next.ID == oldNext.ID || promoted.IdentityAutoPromote != next.ID {
		t.Fatalf("after the promote: active %s, next %s, promote %q", active.ID, next.ID, promoted.IdentityAutoPromote)
	}
	if next.NotBeforeUnixNano != clock.now().Add(testLead).UnixNano() || len(promoted.IdentityKeys.Keys) != 2 {
		t.Fatalf("next key from %d, %d keys", next.NotBeforeUnixNano, len(promoted.IdentityKeys.Keys))
	}
	if kid, _, _ := g.IdentitySigner(); kid != oldActive.ID {
		t.Fatalf("signs with %s before the lead passed", kid)
	}

	// Before the lead: nothing to write.
	writes := f.writes()
	clock.add(testLead - time.Second)
	mustSync(t, g, promoted.Generation, true)
	if f.writes() != writes {
		t.Fatal("a pass wrote before the lead passed")
	}
	// After it: the pass makes it active and puts a new next key in.
	clock.add(time.Second)
	mustSync(t, g, promoted.Generation, true)
	done := stored(t, f, ring)
	active, _ := done.IdentityKeys.Active()
	after, ok := done.IdentityKeys.Pending()
	if active.ID != next.ID || !ok || after.ID == next.ID || done.IdentityAutoPromote != "" || done.Generation != promoted.Generation+1 {
		t.Fatalf("after the lead: active %s, next %s, promote %q, generation %d", active.ID, after.ID, done.IdentityAutoPromote, done.Generation)
	}
	if kid, _, _ := g.IdentitySigner(); kid != next.ID {
		t.Fatalf("signs with %s after the lead", kid)
	}
	// The token keys did not rotate for it.
	if len(done.TokenKeys) != len(promoted.TokenKeys) || done.TokenKeys[len(done.TokenKeys)-1].ID != promoted.TokenKeys[len(promoted.TokenKeys)-1].ID {
		t.Fatal("the identity promote rotated a token key")
	}
	gen, entries, err := g.Entries()
	if err != nil {
		t.Fatal(err)
	}
	ids, _ := identityEntries(t, g, gen, entries)
	retired := ids[oldActive.ID]
	if len(ids) != 3 || !retired.NotAfter.Equal(clock.now().Add(cloudidentity.RetiredKeyPublishedFor).Truncate(time.Second)) {
		t.Fatalf("entries: %d, retired key ends %s", len(ids), retired.NotAfter)
	}
	// The retired key leaves the entries when its window ends.
	clock.add(cloudidentity.RetiredKeyPublishedFor)
	gen, entries, _ = g.Entries()
	if ids, _ := identityEntries(t, g, gen, entries); len(ids) != 2 || ids[oldActive.ID].KeyID != "" {
		t.Fatalf("entries after the window: %d", len(ids))
	}
}

// CheckIdentityPromote: after a ring promote the gateways' own promote of
// the next key waits, past its lead, until the check (the one the
// customer's rotation asks too) lets the key through. Nothing is written while it waits, the active
// key signs on, and Status names the key. The token keys never wait.
func TestIdentityRingPromoteHeld(t *testing.T) {
	ring, f, clock := dataRing(t), emptySecret(), newClock()
	g := identityOn(t, signerOn(t, f, ring, clock))
	seen := map[string]bool{}
	asked := 0
	g.CheckIdentityPromote(func(kid string) error {
		asked++
		if !seen[kid] {
			return errors.New("not in the cloud's copy of the JWKS yet")
		}
		return nil
	})
	mustSync(t, g, 0, true)
	first := stored(t, f, ring)
	oldActive, _ := first.IdentityKeys.Active()
	if err := ring.SetRing([]secrets.RingKey{{ID: 0}, {ID: 1, Key: key(3), Current: true}}); err != nil {
		t.Fatal(err)
	}
	clock.add(time.Minute)
	mustSync(t, g, 1, true)
	promoted := stored(t, f, ring)
	next, _ := promoted.IdentityKeys.Pending()
	if promoted.IdentityAutoPromote != next.ID {
		t.Fatalf("after the ring promote: promote %q, next %s", promoted.IdentityAutoPromote, next.ID)
	}

	// Within the lead the check is not asked: the lead decides alone.
	clock.add(testLead - time.Second)
	if st := mustSync(t, g, promoted.Generation, true); st.IdentityPromoteHeld != "" || asked != 0 {
		t.Fatalf("within the lead: held %q, asked %d times", st.IdentityPromoteHeld, asked)
	}

	// Past it, with the key not in the cloud's copy: held.
	writes := f.writes()
	clock.add(time.Second)
	for range 2 {
		if st := mustSync(t, g, promoted.Generation, true); st.IdentityPromoteHeld != next.ID {
			t.Fatalf("past the lead, not ready: held %q, want %s", st.IdentityPromoteHeld, next.ID)
		}
	}
	if f.writes() != writes || asked != 2 {
		t.Fatalf("a held promote wrote %d times, asked %d times", f.writes()-writes, asked)
	}
	if kid, _, _ := g.IdentitySigner(); kid != oldActive.ID {
		t.Fatalf("signs with %s while the promote is held", kid)
	}
	if st := g.Status(); st.IdentityPromoteHeld != next.ID {
		t.Fatalf("Status held %q", st.IdentityPromoteHeld)
	}

	// Ready: the next pass promotes, as without the hold.
	seen[next.ID] = true
	st := mustSync(t, g, promoted.Generation, true)
	done := stored(t, f, ring)
	active, _ := done.IdentityKeys.Active()
	if active.ID != next.ID || done.IdentityAutoPromote != "" || st.IdentityPromoteHeld != "" {
		t.Fatalf("once ready: active %s, promote %q, held %q", active.ID, done.IdentityAutoPromote, st.IdentityPromoteHeld)
	}
	if kid, _, _ := g.IdentitySigner(); kid != next.ID {
		t.Fatalf("signs with %s after the promote", kid)
	}
}

// heldAfterRingPromote is a gateway whose own promote, after a ring
// promote, is held: the lead has passed and the check refuses every key.
// It returns the state the ring promote wrote and the held key's id.
func heldAfterRingPromote(t *testing.T) (*Signer, *fakeAPI, *secrets.Cipher, *testClock, State, string) {
	t.Helper()
	ring, f, clock := dataRing(t), emptySecret(), newClock()
	g := identityOn(t, signerOn(t, f, ring, clock))
	g.CheckIdentityPromote(func(string) error { return errors.New("not in the cloud's copy of the JWKS yet") })
	mustSync(t, g, 0, true)
	if err := ring.SetRing([]secrets.RingKey{{ID: 0}, {ID: 1, Key: key(3), Current: true}}); err != nil {
		t.Fatal(err)
	}
	clock.add(time.Minute)
	mustSync(t, g, 1, true)
	promoted := stored(t, f, ring)
	next, _ := promoted.IdentityKeys.Pending()
	clock.add(testLead)
	if st := mustSync(t, g, promoted.Generation, true); st.IdentityPromoteHeld != next.ID {
		t.Fatalf("held %q, want %s", st.IdentityPromoteHeld, next.ID)
	}
	return g, f, ring, clock, promoted, next.ID
}

// Each pass says afresh whether the own promote is held (#2707 review
// P3-2). A pass that never gets to the identity step clears it, so the
// hold's alert does not blame the issuer bucket for a Secret this gateway
// cannot read, and Status never names a next key a rotation replaced. The
// next pass that gets to the step holds again, on the key it finds then.
func TestIdentityPromoteHeldEachPass(t *testing.T) {
	t.Run("a failed read", func(t *testing.T) {
		g, f, _, _, promoted, next := heldAfterRingPromote(t)
		f.set(func(f *fakeAPI) { f.code = 500 })
		st, err := g.Sync(t.Context(), promoted.Generation, true)
		if err == nil || st.Phase != PhaseUnreachable || st.IdentityPromoteHeld != "" || g.Status().IdentityPromoteHeld != "" {
			t.Fatalf("a failed read: %v, phase %s, held %q", err, st.Phase, st.IdentityPromoteHeld)
		}
		f.set(func(f *fakeAPI) { f.code = 0 })
		if st := mustSync(t, g, promoted.Generation, true); st.IdentityPromoteHeld != next {
			t.Fatalf("read again: held %q, want %s", st.IdentityPromoteHeld, next)
		}
	})
	t.Run("a newer build's Secret", func(t *testing.T) {
		g, f, ring, _, promoted, _ := heldAfterRingPromote(t)
		newer := stored(t, f, ring)
		newer.Version = StateVersion + 1
		plain, err := json.Marshal(newer)
		if err != nil {
			t.Fatal(err)
		}
		sealed, err := ring.EncryptWithAAD(plain, stateAAD("aerolvm/t-gateway-signer"))
		if err != nil {
			t.Fatal(err)
		}
		f.set(func(f *fakeAPI) { f.data = map[string]any{SecretDataKey: base64.StdEncoding.EncodeToString(sealed)} })
		w := f.writes()
		if st := mustSync(t, g, promoted.Generation, true); st.IdentityPromoteHeld != "" || f.writes() != w {
			t.Fatalf("a newer build's Secret: held %q, writes %d", st.IdentityPromoteHeld, f.writes()-w)
		}
	})
	t.Run("a second ring promote", func(t *testing.T) {
		g, f, ring, clock, promoted, next := heldAfterRingPromote(t)
		if err := ring.SetRing([]secrets.RingKey{{ID: 0}, {ID: 1, Key: key(3)}, {ID: 2, Key: key(4), Current: true}}); err != nil {
			t.Fatal(err)
		}
		clock.add(time.Minute)
		st := mustSync(t, g, promoted.Generation, true)
		again := stored(t, f, ring)
		renext, _ := again.IdentityKeys.Pending()
		if renext.ID == next || again.IdentityAutoPromote != renext.ID {
			t.Fatalf("the second promote: next %s (was %s), promote %q", renext.ID, next, again.IdentityAutoPromote)
		}
		if st.IdentityPromoteHeld != "" {
			t.Fatalf("right after the second promote: held %q, a key it replaced", st.IdentityPromoteHeld)
		}
		// Past the new key's lead, the hold names it.
		clock.add(testLead)
		if st := mustSync(t, g, again.Generation, true); st.IdentityPromoteHeld != renext.ID {
			t.Fatalf("past the new lead: held %q, want %s", st.IdentityPromoteHeld, renext.ID)
		}
	})
}

// A rolled-back Secret is replaced as before, and its identity keys are
// handled as after a ring promote: whatever the lost state retired may be
// back, so a new next key takes over after its lead. A wiped Secret starts
// with new keys, the first active at once.
func TestIdentityResets(t *testing.T) {
	ring, f, clock := dataRing(t), emptySecret(), newClock()
	g := identityOn(t, signerOn(t, f, ring, clock))
	mustSync(t, g, 0, true)
	first := stored(t, f, ring)
	oldActive, _ := first.IdentityKeys.Active()

	if st := mustSync(t, g, 5, true); st.Reset != ResetRolledBack || st.Generation != 6 {
		t.Fatalf("Status = %+v", st)
	}
	back := stored(t, f, ring)
	next, _ := back.IdentityKeys.Pending()
	if active, _ := back.IdentityKeys.Active(); active.ID != oldActive.ID || back.IdentityAutoPromote != next.ID {
		t.Fatalf("after the rollback: active %s, promote %q, next %s", active.ID, back.IdentityAutoPromote, next.ID)
	}

	f.set(func(f *fakeAPI) { f.data = nil })
	if st := mustSync(t, g, 6, true); st.Reset != ResetWiped || st.Generation != 7 {
		t.Fatalf("Status = %+v", st)
	}
	wiped := stored(t, f, ring)
	if active, _ := wiped.IdentityKeys.Active(); active.ID == oldActive.ID || active.ID == next.ID || wiped.IdentityAutoPromote != "" {
		t.Fatalf("after the wipe: active %s, promote %q", active.ID, wiped.IdentityAutoPromote)
	}
}

// A ring promote or a rolled-back Secret taken by a gateway that does not
// keep the identity keys (a part 5a gateway, or a part 5b gateway with
// identity off) owes the rekey in the Secret (review F1). That gateway's
// later passes leave it owed; no rotation runs meanwhile; the next
// gateway that keeps the keys puts a new next key in, clears it in the
// same write, and makes the new key active after its lead. Neither key
// the earlier ring key could open signs again. A failed rekey write leaves
// it owed.
func TestIdentityRekeyOwed(t *testing.T) {
	for _, trigger := range []string{"ring promote", "rolled-back Secret"} {
		t.Run(trigger, func(t *testing.T) {
			ctx := context.Background()
			ring, f, clock := dataRing(t), emptySecret(), newClock()
			on := identityOn(t, signerOn(t, f, ring, clock))
			off := signerOn(t, f, ring, clock)
			mustSync(t, on, 0, true)
			first := stored(t, f, ring)
			oldActive, _ := first.IdentityKeys.Active()
			oldNext, _ := first.IdentityKeys.Pending()

			clock.add(time.Minute)
			if trigger == "ring promote" {
				if err := ring.SetRing([]secrets.RingKey{{ID: 0}, {ID: 1, Key: key(3), Current: true}}); err != nil {
					t.Fatal(err)
				}
				mustSync(t, off, first.Generation, true)
			} else if st := mustSync(t, off, first.Generation+4, true); st.Reset != ResetRolledBack {
				t.Fatalf("Status = %+v", st)
			}
			owed := stored(t, f, ring)
			active, _ := owed.IdentityKeys.Active()
			next, _ := owed.IdentityKeys.Pending()
			if !owed.IdentityRekey || active.ID != oldActive.ID || next.ID != oldNext.ID || owed.IdentityAutoPromote != "" {
				t.Fatalf("after the %s: rekey %t, active %s, next %s, promote %q", trigger, owed.IdentityRekey, active.ID, next.ID, owed.IdentityAutoPromote)
			}
			clock.add(testLead)
			mustSync(t, off, owed.Generation, true)
			if !stored(t, f, ring).IdentityRekey {
				t.Fatal("a gateway without the keys cleared the rekey")
			}
			if _, _, err := on.RotateIdentity(ctx, ""); !errors.Is(err, ErrNotSigning) {
				t.Fatalf("a rotation with a rekey owed = %v", err)
			}

			f.set(func(f *fakeAPI) { f.putCode = 500 })
			_, _ = on.Sync(ctx, owed.Generation, true)
			f.set(func(f *fakeAPI) { f.putCode = 0 })
			if !stored(t, f, ring).IdentityRekey {
				t.Fatal("the rekey was cleared by a write that failed")
			}

			mustSync(t, on, owed.Generation, true)
			rekeyed := stored(t, f, ring)
			active, _ = rekeyed.IdentityKeys.Active()
			newNext, ok := rekeyed.IdentityKeys.Pending()
			if rekeyed.IdentityRekey || !ok || newNext.ID == oldNext.ID || active.ID != oldActive.ID || rekeyed.IdentityAutoPromote != newNext.ID ||
				rekeyed.Generation != owed.Generation+1 {
				t.Fatalf("the rekey: rekey %t, active %s, next %s (old %s), promote %q, generation %d",
					rekeyed.IdentityRekey, active.ID, newNext.ID, oldNext.ID, rekeyed.IdentityAutoPromote, rekeyed.Generation)
			}
			for _, k := range rekeyed.IdentityKeys.Published(clock.now()) {
				if k.ID == oldNext.ID {
					t.Fatal("the old next key is still in the JWKS")
				}
			}

			clock.add(testLead)
			mustSync(t, on, rekeyed.Generation, true)
			done := stored(t, f, ring)
			if active, _ := done.IdentityKeys.Active(); active.ID != newNext.ID {
				t.Fatalf("after the lead the active key is %s, want %s", active.ID, newNext.ID)
			}
			// The customer's rotation runs again, and never on an old key.
			set, _, err := on.RotateIdentity(ctx, "")
			if active, _ := set.Active(); !errors.Is(err, cloudidentity.ErrNextKeyNotReady) || active.ID == oldNext.ID || active.ID == oldActive.ID {
				t.Fatalf("the rotation after: %s, %v", active.ID, err)
			}
		})
	}
}

// Two gateways that keep the keys and race on an owed rekey write once:
// the loser reads the winner's rekeyed state and finds nothing to do.
func TestIdentityRekeyRace(t *testing.T) {
	ctx := context.Background()
	ring, f, clock := dataRing(t), emptySecret(), newClock()
	a := identityOn(t, signerOn(t, f, ring, clock))
	b := identityOn(t, signerOn(t, f, ring, clock))
	off := signerOn(t, f, ring, clock)
	mustSync(t, a, 0, true)
	if err := ring.SetRing([]secrets.RingKey{{ID: 0}, {ID: 1, Key: key(3), Current: true}}); err != nil {
		t.Fatal(err)
	}
	mustSync(t, off, 1, true)
	owed := stored(t, f, ring)
	snapshot := func() map[string]any {
		f.mu.Lock()
		defer f.mu.Unlock()
		return maps.Clone(f.data)
	}
	flagged := snapshot()

	// a wins: its rekeyed state lands between b's read and b's write.
	mustSync(t, a, owed.Generation, true)
	won := stored(t, f, ring)
	winner := snapshot()
	f.set(func(f *fakeAPI) { f.data, f.version = flagged, f.version+1 })
	fired := false
	f.set(func(f *fakeAPI) {
		f.onPut = func() {
			if !fired {
				fired = true
				f.data = winner
				f.version++
			}
		}
	})
	if _, err := b.Sync(ctx, owed.Generation, true); err != nil {
		t.Fatal(err)
	}
	f.set(func(f *fakeAPI) { f.onPut = nil })
	got := stored(t, f, ring)
	wantNext, _ := won.IdentityKeys.Pending()
	gotNext, _ := got.IdentityKeys.Pending()
	if !fired || got.Generation != won.Generation || gotNext.ID != wantNext.ID || got.IdentityRekey {
		t.Fatalf("the race: fired %t, generation %d (want %d), next %s (want %s), rekey %t",
			fired, got.Generation, won.Generation, gotNext.ID, wantNext.ID, got.IdentityRekey)
	}
}

// The customer's rotation, by the servers' rules: too early it answers
// ErrNextKeyNotReady and writes nothing; after the lead it makes the next
// key active, puts a new one in, and a retry naming the replaced key
// changes nothing.
func TestRotateIdentity(t *testing.T) {
	ctx := context.Background()
	ring, f, clock := dataRing(t), emptySecret(), newClock()
	g := identityOn(t, signerOn(t, f, ring, clock))
	mustSync(t, g, 0, true)
	first := stored(t, f, ring)
	active, _ := first.IdentityKeys.Active()
	next, _ := first.IdentityKeys.Pending()
	writes := f.writes()

	view, rotated, err := g.RotateIdentity(ctx, "")
	if !errors.Is(err, cloudidentity.ErrNextKeyNotReady) || rotated || f.writes() != writes || len(view.Keys) != 2 || view.Keys[0].SealedPrivate != nil {
		t.Fatalf("early rotation = %d keys, %v, %v, writes %d", len(view.Keys), rotated, err, f.writes())
	}
	if !strings.Contains(err.Error(), next.ID) || !strings.Contains(err.Error(), "in 15m0s") {
		t.Fatalf("early rotation says %q", err)
	}

	clock.add(testLead)
	view, rotated, err = g.RotateIdentity(ctx, " "+active.ID+" ")
	if err != nil || !rotated || f.writes() != writes+1 {
		t.Fatalf("rotation = %v, %v, writes %d", rotated, err, f.writes())
	}
	now, _ := view.Active()
	if now.ID != next.ID || now.SealedPrivate != nil || len(view.Published(clock.now())) != 3 {
		t.Fatalf("after: active %s, %d published", now.ID, len(view.Published(clock.now())))
	}
	if kid, _, _ := g.IdentitySigner(); kid != next.ID {
		t.Fatalf("signs with %s", kid)
	}
	// A retry for the key already replaced answers with the set as it is.
	if _, rotated, err := g.RotateIdentity(ctx, active.ID); err != nil || rotated || f.writes() != writes+1 {
		t.Fatalf("retry = %v, %v, writes %d", rotated, err, f.writes())
	}
}

// CheckIdentityPromote: the rotation asks the check after its own read of
// the Secret, on the very key it is about to make active. It does so also
// when the gateway's own view is older than FreshFor, so IdentityKeys
// answers no keys and a caller's earlier check saw nothing. A refusal
// writes nothing; once the check answers nil, the rotation goes through.
func TestRotateIdentityAsksThePromoteCheck(t *testing.T) {
	ctx := context.Background()
	ring, f, clock := dataRing(t), emptySecret(), newClock()
	g := identityOn(t, signerOn(t, f, ring, clock))
	// The same clock, set the way a caller's tests set it.
	g.UseClock(clock.now)
	mustSync(t, g, 0, true)
	first := stored(t, f, ring)
	active, _ := first.IdentityKeys.Active()
	next, _ := first.IdentityKeys.Pending()
	notYet := errors.New("not in the cloud's copy of the JWKS yet")
	var asked []string
	ready := false
	g.CheckIdentityPromote(func(kid string) error {
		asked = append(asked, kid)
		if !ready {
			return notYet
		}
		return nil
	})
	writes := f.writes()

	// Within the lead the lead answers: the check is not asked.
	if _, _, err := g.RotateIdentity(ctx, ""); !errors.Is(err, cloudidentity.ErrNextKeyNotReady) || len(asked) != 0 {
		t.Fatalf("within the lead: %v, asked %v", err, asked)
	}

	// Past the lead, with no pass since: the view is stale, the rotation
	// reads the Secret itself, and the check refuses.
	clock.add(testLead)
	if _, err := g.IdentityKeys(); err == nil {
		t.Fatal("the gateway's view is still fresh; the case needs it past FreshFor")
	}
	view, rotated, err := g.RotateIdentity(ctx, "")
	if !errors.Is(err, notYet) || rotated || f.writes() != writes || !slices.Equal(asked, []string{next.ID}) {
		t.Fatalf("refused rotation = %v, %v, writes %d, asked %v", rotated, err, f.writes()-writes, asked)
	}
	if a, _ := view.Active(); a.ID != active.ID {
		t.Fatalf("the refused rotation answers active %s, want %s", a.ID, active.ID)
	}
	if got := stored(t, f, ring); got.Generation != first.Generation {
		t.Fatalf("the Secret moved to generation %d", got.Generation)
	}

	// The check answers nil: the rotation goes through.
	ready = true
	if _, rotated, err := g.RotateIdentity(ctx, active.ID); err != nil || !rotated || f.writes() != writes+1 {
		t.Fatalf("rotation once ready = %v, %v, writes %d", rotated, err, f.writes()-writes)
	}
	if kid, _, _ := g.IdentitySigner(); kid != next.ID {
		t.Fatalf("signs with %s, want %s", kid, next.ID)
	}
}

// Two gateways rotate at once: the loser's write meets the winner's, it
// reads the winner's state, finds the key it meant to replace gone, and
// answers with that state. The keys rotate once.
func TestRotateIdentityRace(t *testing.T) {
	ctx := context.Background()
	ring, f, clock := dataRing(t), emptySecret(), newClock()
	g := identityOn(t, signerOn(t, f, ring, clock))
	mustSync(t, g, 0, true)
	clock.add(testLead)
	st := stored(t, f, ring)
	winner := st.clone()
	set, err := st.IdentityKeys.Promote(identityRecord(t, clock.now(), testLead), clock.now())
	if err != nil {
		t.Fatal(err)
	}
	winner.IdentityKeys, winner.Generation = &set, st.Generation+1
	sealed, _, err := Seal(ring, "aerolvm/t-gateway-signer", winner)
	if err != nil {
		t.Fatal(err)
	}
	once := sync.Once{}
	f.set(func(f *fakeAPI) {
		f.onPut = func() {
			once.Do(func() {
				f.data = map[string]any{SecretDataKey: base64.StdEncoding.EncodeToString(sealed)}
				f.version++
			})
		}
	})
	view, rotated, err := g.RotateIdentity(ctx, "")
	won, _ := set.Active()
	if got, _ := view.Active(); err != nil || rotated || got.ID != won.ID {
		t.Fatalf("loser = %s, %v, %v", got.ID, rotated, err)
	}
	if done := stored(t, f, ring); done.Generation != winner.Generation {
		t.Fatalf("the loser wrote too: generation %d", done.Generation)
	}
}

// A rotation waits for the pass where the pass has work first, and answers
// for a set with no next key by putting one in.
func TestRotateIdentityRefusals(t *testing.T) {
	ctx := context.Background()
	ring, f, clock := dataRing(t), emptySecret(), newClock()
	g := identityOn(t, signerOn(t, f, ring, clock))
	if _, _, err := g.RotateIdentity(ctx, ""); !errors.Is(err, ErrNotSigning) {
		t.Fatalf("on an empty Secret = %v", err)
	}
	mustSync(t, g, 0, true)

	// A state this gateway has not made identity keys for yet.
	plain := goodStateV2()
	plain.Version, plain.Generation = StateVersion, 9
	put(t, f, ring, plain)
	if _, _, err := g.RotateIdentity(ctx, ""); !errors.Is(err, ErrNoIdentityKey) {
		t.Fatalf("with no identity keys = %v", err)
	}

	// A set with only its active key: the rotation puts a next key in.
	only := plain.clone()
	set, err := (cloudidentity.KeySet{}).Rotate(identityRecord(t, clock.now(), 0), clock.now())
	if err != nil {
		t.Fatal(err)
	}
	only.IdentityKeys, only.Generation = &set, 10
	put(t, f, ring, only)
	view, rotated, err := g.RotateIdentity(ctx, "")
	if !errors.Is(err, cloudidentity.ErrNextKeyNotReady) || rotated || len(view.Keys) != 2 || stored(t, f, ring).Generation != 11 {
		t.Fatalf("with no next key = %d keys, %v, %v", len(view.Keys), rotated, err)
	}

	// Below the published generation: the pass replaces it first.
	mustSync(t, g, 20, true)
	put(t, f, ring, only)
	if _, _, err := g.RotateIdentity(ctx, ""); !errors.Is(err, ErrNotSigning) {
		t.Fatalf("on a rolled-back Secret = %v", err)
	}
	// A ring promote this gateway has not written yet.
	mustSync(t, g, 20, true)
	if err := ring.SetRing([]secrets.RingKey{{ID: 0}, {ID: 1, Key: key(3), Current: true}}); err != nil {
		t.Fatal(err)
	}
	if _, _, err := g.RotateIdentity(ctx, ""); !errors.Is(err, ErrNotSigning) {
		t.Fatalf("before a ring promote's pass = %v", err)
	}
	// A read that fails.
	f.set(func(f *fakeAPI) { f.code = 500 })
	if _, _, err := g.RotateIdentity(ctx, ""); err == nil || g.Status().Phase != PhaseUnreachable {
		t.Fatalf("on a failed read = %v, %s", err, g.Status().Phase)
	}
}

// A set at cloudidentity.MaxKeys: the customer's rotation is refused, as
// on a server; the pass's own promote and a ring promote's new next key
// wait for retired keys to leave the JWKS, and sandbox tokens keep
// signing and rotating meanwhile.
func TestIdentityKeysAtTheBound(t *testing.T) {
	ctx := context.Background()
	ring, f, clock := dataRing(t), emptySecret(), newClock()
	g := identityOn(t, signerOn(t, f, ring, clock))
	mustSync(t, g, 0, true)
	full := func(withNext bool) State {
		now := clock.now()
		set := cloudidentity.KeySet{}
		for range cloudidentity.MaxKeys - 2 {
			var err error
			if set, err = set.Rotate(identityRecord(t, now, 0), now); err != nil {
				t.Fatal(err)
			}
		}
		var err error
		if set, err = set.Rotate(identityRecord(t, now, 0), now); err != nil {
			t.Fatal(err)
		}
		if withNext {
			set, err = set.WithPending(identityRecord(t, now.Add(-testLead), testLead), now)
		} else {
			set, err = set.Rotate(identityRecord(t, now, 0), now)
		}
		if err != nil || len(set.Keys) != cloudidentity.MaxKeys {
			t.Fatalf("%d keys, %v", len(set.Keys), err)
		}
		st := stored(t, f, ring)
		st.IdentityKeys, st.Generation, st.IdentityAutoPromote = &set, st.Generation+1, ""
		if next, ok := set.Pending(); ok {
			st.IdentityAutoPromote = next.ID
		}
		return st
	}

	withNext := full(true)
	put(t, f, ring, withNext)
	if _, _, err := g.RotateIdentity(ctx, ""); !errors.Is(err, cloudidentity.ErrTooManyKeys) {
		t.Fatalf("rotation at the bound = %v", err)
	}
	writes := f.writes()
	if st := mustSync(t, g, withNext.Generation, true); !st.Signing || f.writes() != writes {
		t.Fatalf("the pass at the bound: %+v, writes %d", st, f.writes())
	}

	noNext := full(false)
	put(t, f, ring, noNext)
	if err := ring.SetRing([]secrets.RingKey{{ID: 0}, {ID: 1, Key: key(3), Current: true}}); err != nil {
		t.Fatal(err)
	}
	mustSync(t, g, noNext.Generation, true)
	got := stored(t, f, ring)
	if len(got.TokenKeys) != len(noNext.TokenKeys)+1 || got.IdentityAutoPromote != "" || len(got.IdentityKeys.Keys) != cloudidentity.MaxKeys || !got.IdentityRekey {
		t.Fatalf("ring promote at the bound: %d token keys, promote %q, %d identity keys, rekey %t", len(got.TokenKeys), got.IdentityAutoPromote, len(got.IdentityKeys.Keys), got.IdentityRekey)
	}
	before, _ := got.IdentityKeys.Active()
	// The rekey is owed: no rotation, and the pass waits for room.
	if _, _, err := g.RotateIdentity(ctx, ""); !errors.Is(err, ErrNotSigning) {
		t.Fatalf("a rotation with a rekey owed = %v", err)
	}
	writes = f.writes()
	if mustSync(t, g, got.Generation, true); f.writes() != writes {
		t.Fatal("a rekey written with no room")
	}
	// Once the retired keys leave the JWKS, the pass puts the next key in
	// and asks for its promote, so the key from before the ring promote
	// stops signing on its own (review F2).
	clock.add(cloudidentity.RetiredKeyPublishedFor)
	mustSync(t, g, got.Generation, true)
	done := stored(t, f, ring)
	next, ok := done.IdentityKeys.Pending()
	if len(done.IdentityKeys.Keys) != 2 || !ok || done.IdentityAutoPromote != next.ID || done.IdentityRekey {
		t.Fatalf("after the window: %d keys, promote %q, rekey %t", len(done.IdentityKeys.Keys), done.IdentityAutoPromote, done.IdentityRekey)
	}
	clock.add(testLead)
	mustSync(t, g, done.Generation, true)
	if active, _ := stored(t, f, ring).IdentityKeys.Active(); active.ID != next.ID || active.ID == before.ID {
		t.Fatalf("after the lead the active key is %s, want %s", active.ID, next.ID)
	}
}

// A key that cannot be made stops the write that needed it, as a token
// key does, and the gateway signs on with what it read.
func TestIdentityKeyFailures(t *testing.T) {
	ring, f, clock := dataRing(t), emptySecret(), newClock()
	g := identityOn(t, signerOn(t, f, ring, clock))
	g.newRSA = func() (*rsa.PrivateKey, error) { return nil, errors.New("no entropy") }
	if _, err := g.Sync(context.Background(), 0, true); err == nil || f.writes() != 0 {
		t.Fatalf("first pass with no key = %v, writes %d", err, f.writes())
	}
	identityOn(t, g)
	mustSync(t, g, 0, true)
	clock.add(testLead)
	weak, err := rsa.GenerateKey(rand.Reader, 1024)
	if err != nil {
		t.Fatal(err)
	}
	g.newRSA = func() (*rsa.PrivateKey, error) { return weak, nil }
	if _, _, err := g.RotateIdentity(context.Background(), ""); !errors.Is(err, cloudidentity.ErrWeakKey) {
		t.Fatalf("rotation with a weak key = %v", err)
	}
	if err := ring.SetRing([]secrets.RingKey{{ID: 0}, {ID: 1, Key: key(3), Current: true}}); err != nil {
		t.Fatal(err)
	}
	if st, err := g.Sync(context.Background(), 1, true); !errors.Is(err, cloudidentity.ErrWeakKey) || !st.Signing {
		t.Fatalf("ring promote with a weak key = %+v, %v", st, err)
	}
	// A pass that would add the next key fails the same way.
	st := stored(t, f, ring)
	active, _ := st.IdentityKeys.Active()
	set := cloudidentity.KeySet{Keys: []cloudidentity.KeyRecord{active}}
	st.IdentityKeys, st.Generation = &set, st.Generation+1
	put(t, f, ring, st)
	if _, err := g.Sync(context.Background(), st.Generation, true); !errors.Is(err, cloudidentity.ErrWeakKey) {
		t.Fatalf("next key with a weak key = %v", err)
	}
}

// What the signer holds must be what it read: a record it cannot parse
// fails the call that needs it, never signs or publishes a wrong key.
func TestIdentityHeldRecordBroken(t *testing.T) {
	ring, f, clock := dataRing(t), emptySecret(), newClock()
	g := identityOn(t, signerOn(t, f, ring, clock))
	mustSync(t, g, 0, true)
	g.mu.Lock()
	broken := g.loaded.State.clone()
	broken.IdentityKeys.Keys[0].SealedPrivate = []byte("not DER")
	broken.IdentityKeys.Keys[0].PublicJWK = []byte("{}")
	g.loaded.State, g.entries = broken, entryCache{}
	g.mu.Unlock()
	if _, _, err := g.IdentitySigner(); err == nil {
		t.Fatal("IdentitySigner took a broken key")
	}
	if _, _, err := g.Entries(); err == nil {
		t.Fatal("Entries published a broken key")
	}
}

// The identity keys' rules in a state.
func TestStateIdentityRules(t *testing.T) {
	now := time.Unix(1_900_000_000, 0)
	good := func() State {
		s := goodStateV2()
		set, err := (cloudidentity.KeySet{}).Rotate(identityRecord(t, now, 0), now)
		if err == nil {
			set, err = set.WithPending(identityRecord(t, now, testLead), now)
		}
		if err != nil {
			t.Fatal(err)
		}
		s.IdentityKeys = &set
		next, _ := set.Pending()
		s.IdentityAutoPromote = next.ID
		return s
	}
	if err := good().Validate(); err != nil {
		t.Fatalf("good state: %v", err)
	}
	with := func(f func(*State)) State { s := good(); f(&s); return s }
	other := identityRecord(t, now, 0)
	bad := map[string]State{
		"version 2 with identity keys":   with(func(s *State) { s.Version = 2 }),
		"version 2 with a promote":       with(func(s *State) { s.Version, s.IdentityKeys = 2, nil }),
		"a promote with no keys":         with(func(s *State) { s.IdentityKeys = nil }),
		"a set the servers would refuse": with(func(s *State) { s.IdentityKeys.Keys = append(s.IdentityKeys.Keys, s.IdentityKeys.Keys[0]) }),
		"a set with no key":              with(func(s *State) { s.IdentityKeys.Keys, s.IdentityAutoPromote = nil, "" }),
		"a set generation":               with(func(s *State) { s.IdentityKeys.Generation = 1 }),
		"a server seal":                  with(func(s *State) { s.IdentityKeys.Keys[0].Seal = cloudidentity.SealServer }),
		"another key's private half":     with(func(s *State) { s.IdentityKeys.Keys[0].SealedPrivate = other.SealedPrivate }),
		"a private half that is not DER": with(func(s *State) { s.IdentityKeys.Keys[1].SealedPrivate = []byte("x") }),
		"a promote of the active key":    with(func(s *State) { a, _ := s.IdentityKeys.Active(); s.IdentityAutoPromote = a.ID }),
		"version 2 with a rekey owed": with(func(s *State) {
			s.Version, s.IdentityKeys, s.IdentityAutoPromote, s.IdentityRekey = 2, nil, "", true
		}),
		"a rekey owed with no keys": with(func(s *State) { s.IdentityKeys, s.IdentityAutoPromote, s.IdentityRekey = nil, "", true }),
		"a key no entry can carry": with(func(s *State) {
			// Exponent 3: the servers' set rules take it, an entry does not.
			s.IdentityKeys.Keys[1] = recordFor(t, exponent3Key(t), now, testLead)
			s.IdentityAutoPromote = s.IdentityKeys.Keys[1].ID
		}),
	}
	for name, s := range bad {
		if err := s.Validate(); !errors.Is(err, ErrInvalid) {
			t.Errorf("%s: Validate = %v", name, err)
		}
	}
	// A version 3 state with identity keys seals and opens whole.
	ring := dataRing(t)
	s := good()
	sealed, _, err := Seal(ring, testWhere, s)
	if err != nil {
		t.Fatal(err)
	}
	got, _, err := Open(ring, testWhere, sealed)
	if err != nil || got.IdentityAutoPromote != s.IdentityAutoPromote || len(got.IdentityKeys.Keys) != 2 ||
		!bytes.Equal(got.IdentityKeys.Keys[1].SealedPrivate, s.IdentityKeys.Keys[1].SealedPrivate) {
		t.Fatalf("Open = %v, %v", got.LogValue(), err)
	}
}

// No log line or formatted error carries an identity private key.
func TestStateIdentityNotPrinted(t *testing.T) {
	now := time.Unix(1_900_000_000, 0)
	s := goodStateV2()
	set, err := (cloudidentity.KeySet{}).Rotate(identityRecord(t, now, 0), now)
	if err != nil {
		t.Fatal(err)
	}
	s.IdentityKeys = &set
	der := set.Keys[0].SealedPrivate
	var logged bytes.Buffer
	slog.New(slog.NewJSONHandler(&logged, nil)).Info("state", "state", s)
	for _, out := range []string{fmt.Sprintf("%v", s), fmt.Sprintf("%+v", s), fmt.Sprintf("%#v", s), logged.String()} {
		if strings.Contains(out, base64.StdEncoding.EncodeToString(der)) || strings.Contains(out, fmt.Sprint(der[:16])) || strings.Contains(out, fmt.Sprintf("%#v", der[:4])) {
			t.Fatalf("a private key in %q", out)
		}
	}
	if !strings.Contains(logged.String(), set.Keys[0].ID) {
		t.Fatalf("the log has no identity key id: %s", logged.String())
	}
}

// The largest state fits the Secret with every identity key too, and one
// generation's entries fit what the cell takes (internal/cluster
// maxGatewayKeyEntries, 16).
func TestIdentityBounds(t *testing.T) {
	if n := MaxTokenKeys + MaxApprovalKeys + cloudidentity.MaxKeys; n > cluster.MaxGatewayKeyEntries {
		t.Fatalf("a state publishes up to %d entries, over the cell's %d", n, cluster.MaxGatewayKeyEntries)
	}
}
