package gatewaysigner

import (
	"bytes"
	"context"
	"crypto/ed25519"
	cryptorand "crypto/rand"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"reflect"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/aerol-ai/microvm/internal/cloudidentity"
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

// verifyEntries checks entries as a worker does, under g's root, and
// returns the sandbox-token ones by key id (entriesOf).
func verifyEntries(t *testing.T, g *Signer, entries [][]byte) map[uint32]signedkey.Entry {
	t.Helper()
	return entriesOf(t, g, entries, signedkey.UseSandboxToken)
}

// rootSet is the key set a worker that mounts g's root checks with.
func rootSet(t *testing.T, g *Signer) signing.KeySet {
	t.Helper()
	root, ok := g.Root()
	if !ok {
		t.Fatal("the gateway holds no root")
	}
	ks, err := RootKeySet(root)
	if err != nil {
		t.Fatal(err)
	}
	return ks
}

// entriesOf checks every entry under its own use, as a worker does, and
// returns the ones of use by key id.
func entriesOf(t *testing.T, g *Signer, entries [][]byte, use signedkey.Use) map[uint32]signedkey.Entry {
	t.Helper()
	ks := rootSet(t, g)
	out := map[uint32]signedkey.Entry{}
	for _, raw := range entries {
		e, _, err := signedkey.Verify(ks, signedkey.UseSandboxToken, raw)
		if errors.Is(err, signedkey.ErrWrongUse) {
			e, _, err = signedkey.Verify(ks, signedkey.UseApproval, raw)
		}
		if err != nil {
			t.Fatalf("an entry does not verify: %v", err)
		}
		kid, err := strconv.ParseUint(e.KeyID, 10, 32)
		if err != nil || uint32(kid)&TokenKeyIDBit == 0 {
			t.Fatalf("entry %q has no gateway key id", e.KeyID)
		}
		if e.Use == use {
			out[uint32(kid)] = e
		}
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
// gateway makes generation 1, signs with token key 1 and approval key 1,
// and its entries verify, each under its own use.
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
	if err != nil || gen != 1 || len(entries) != 2 {
		t.Fatalf("Entries = %d, %d, %v", gen, len(entries), err)
	}
	got := verifyEntries(t, g, entries)
	e := got[TokenKeyIDBit|1]
	_, priv, _ := g.SandboxTokenSigner()
	if e.Generation != 1 || !e.NotAfter.IsZero() || !bytes.Equal(e.Public.(ed25519.PublicKey), priv.Public().(ed25519.PublicKey)) {
		t.Fatalf("entry = %+v", e)
	}
	a := entriesOf(t, g, entries, signedkey.UseApproval)[TokenKeyIDBit|1]
	kid, apriv, err := g.ApprovalSigner()
	if err != nil || kid != TokenKeyIDBit|1 || a.Generation != 1 || !a.NotAfter.IsZero() ||
		!bytes.Equal(a.Public.(ed25519.PublicKey), apriv.Public().(ed25519.PublicKey)) || apriv.Equal(priv) {
		t.Fatalf("approval entry = %+v, signer %d, %v", a, kid, err)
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
// published generation. The new key signs at once, and with no published
// set to say the restored key lives, that key ends (#2033).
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
	got := verifyEntries(t, g, entries)
	if cur := got[TokenKeyIDBit|6]; len(got) != 1 || cur.Generation != 6 || !cur.NotAfter.IsZero() {
		t.Fatalf("entries = %+v", got)
	}
	if kid := currentID(t, g); kid != TokenKeyIDBit|6 {
		t.Fatalf("right after the reset the signing key = %d", kid)
	}
}

// #2033: after a rolled-back read no restored key signs again, and none
// lives past the end the published set gives it. The gateway made
// generation 1 (key 1) and generation 2 (a ring promote: key 2, key 1 on
// its way out). The Secret goes back to generation 1, and the cell has
// published generation 5, whose set says how each key ends.
func TestSignerRolledBackKeysKeepTheirPublishedEnd(t *testing.T) {
	key1, key2 := TokenKeyIDBit|1, TokenKeyIDBit|2
	lastToken := func(now time.Time) int64 { return now.Add(testMaxTTL + sandboxtoken.ClockSkew).Unix() }
	cases := []struct {
		name string
		// set is the published set at generation pubGen, built from the
		// keys the gateway held at generation 2 (pub1: key 1's public).
		pubGen uint64
		set    func(pub1 ed25519.PublicKey, now time.Time) map[uint32]PublishedKey
		// want1 is key 1's end after the pass, 0 when it is dropped.
		want1 func(now time.Time) int64
	}{
		{"no set: the restored key ends", 5,
			func(ed25519.PublicKey, time.Time) map[uint32]PublishedKey { return nil },
			func(time.Time) int64 { return 0 }},
		{"rotated away and ended: not in the set", 5,
			func(ed25519.PublicKey, time.Time) map[uint32]PublishedKey {
				return map[uint32]PublishedKey{key2: {Public: ed25519.PublicKey(make([]byte, 32))}}
			},
			func(time.Time) int64 { return 0 }},
		{"rotated away, in its tail: keeps that end", 5,
			func(pub1 ed25519.PublicKey, now time.Time) map[uint32]PublishedKey {
				return map[uint32]PublishedKey{key1: {Public: pub1, NotAfter: now.Add(time.Hour)}}
			},
			func(now time.Time) int64 { return now.Add(time.Hour).Unix() }},
		{"rotated away, ended already: dropped", 5,
			func(pub1 ed25519.PublicKey, now time.Time) map[uint32]PublishedKey {
				return map[uint32]PublishedKey{key1: {Public: pub1, NotAfter: now.Add(-time.Second)}}
			},
			func(time.Time) int64 { return 0 }},
		{"still current in the set: its last token, no lead", 5,
			func(pub1 ed25519.PublicKey, _ time.Time) map[uint32]PublishedKey {
				return map[uint32]PublishedKey{key1: {Public: pub1}}
			},
			lastToken},
		{"another key under its id: dropped", 5,
			func(ed25519.PublicKey, time.Time) map[uint32]PublishedKey {
				return map[uint32]PublishedKey{key1: {Public: ed25519.PublicKey(make([]byte, 32))}}
			},
			func(time.Time) int64 { return 0 }},
		// The floor is this gateway's own generation 2. A set at 1, the
		// restored state's own generation, was made from that state, so
		// its ends hold (#2419). A set older than the restored state says
		// nothing.
		{"a set at the restored state's generation: its last token", 1,
			func(pub1 ed25519.PublicKey, _ time.Time) map[uint32]PublishedKey {
				return map[uint32]PublishedKey{key1: {Public: pub1}}
			},
			lastToken},
		{"a set older than the restored state: dropped", 0,
			func(pub1 ed25519.PublicKey, _ time.Time) map[uint32]PublishedKey {
				return map[uint32]PublishedKey{key1: {Public: pub1}}
			},
			func(time.Time) int64 { return 0 }},
		{"a set at the restored state's generation from another history: dropped", 1,
			func(ed25519.PublicKey, time.Time) map[uint32]PublishedKey {
				return map[uint32]PublishedKey{key1: {Public: ed25519.PublicKey(make([]byte, 32))}}
			},
			func(time.Time) int64 { return 0 }},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			ring, f, clock := dataRing(t), emptySecret(), newClock()
			g := signerOn(t, f, ring, clock)
			mustSync(t, g, 0, true) // generation 1: key 1
			var backup map[string]any
			f.set(func(f *fakeAPI) { backup = f.data })
			pub1 := ed25519.NewKeyFromSeed(g.loaded.State.TokenKeys[0].Seed).Public().(ed25519.PublicKey)
			clock.add(time.Hour)
			if err := ring.SetRing([]secrets.RingKey{{ID: 0, Key: key(1)}, {ID: 1, Key: key(3), Current: true}}); err != nil {
				t.Fatal(err)
			}
			mustSync(t, g, 1, true) // generation 2: key 2, key 1 on its way out
			clock.add(time.Hour)
			f.set(func(f *fakeAPI) { f.data = backup })

			now := clock.now()
			p := Published{Generation: tc.pubGen, Known: true, TokenKeys: tc.set(pub1, now)}
			st, err := g.SyncPublished(context.Background(), p)
			wantGen := max(tc.pubGen, 2) + 1
			if err != nil || st.Reset != ResetRolledBack || st.Generation != wantGen || !st.Signing {
				t.Fatalf("pass = %+v, %v", st, err)
			}
			// A second gateway whose clock is ClockSkew behind reads the
			// reset and signs with the new key too, not a restored one in
			// what its clock still sees as the lead (#2411 review R4).
			behind := signerOn(t, f, ring, &testClock{t: now.Add(-sandboxtoken.ClockSkew)})
			mustSync(t, behind, wantGen, true)
			if kid := currentID(t, behind); kid != TokenKeyIDBit|uint32(wantGen) {
				t.Fatalf("a gateway %s behind signs with key %d", sandboxtoken.ClockSkew, kid)
			}
			// The new key signs at once and through what would be its lead.
			for _, d := range []time.Duration{0, SignLead / 2, SignLead} {
				if kid := currentID(t, g); kid != TokenKeyIDBit|uint32(wantGen) {
					t.Fatalf("%s after the reset the signing key = %d", d, kid)
				}
				clock.add(SignLead / 2)
			}
			var got1 int64
			for _, k := range g.loaded.State.TokenKeys {
				if k.ID == key1 {
					got1 = k.NotAfter
				}
			}
			if want := tc.want1(now); got1 != want {
				t.Fatalf("key 1 ends at %d, want %d (0: dropped)", got1, want)
			}
		})
	}
}

// #2419: the Secret is restored to exactly the generation the cell
// published, while this gateway has written one more (a revoke, which
// rotates no token key). The published set was made from the backup's own
// state, so every restored key keeps the end it had there: the key that
// was current gets its last token's end, the one on its way out keeps
// its end. Before, both ended at once and their tokens stopped working.
// The reset still puts back the revoke made after the backup, so a gateway
// started after it lists it too.
func TestSignerRestoreAtThePublishedGeneration(t *testing.T) {
	ring, f, clock := dataRing(t), emptySecret(), newClock()
	g := signerOn(t, f, ring, clock)
	ctx := context.Background()
	mustSync(t, g, 0, true) // generation 1: key 1
	clock.add(time.Hour)
	if err := ring.SetRing([]secrets.RingKey{{ID: 0, Key: key(1)}, {ID: 1, Key: key(3), Current: true}}); err != nil {
		t.Fatal(err)
	}
	mustSync(t, g, 1, true) // generation 2: key 2, key 1 on its way out
	// The backup, and the set the cell publishes from it: what every
	// worker holds.
	var backup map[string]any
	f.set(func(f *fakeAPI) { backup = f.data })
	backupKeys := append([]TokenKey(nil), g.loaded.State.TokenKeys...)
	set := map[uint32]PublishedKey{}
	for _, k := range backupKeys {
		pk := PublishedKey{Public: ed25519.NewKeyFromSeed(k.Seed).Public().(ed25519.PublicKey)}
		if k.NotAfter != 0 {
			pk.NotAfter = time.Unix(k.NotAfter, 0)
		}
		set[k.ID] = pk
	}
	if len(set) != 2 {
		t.Fatalf("generation 2 holds %d token keys, want 2", len(set))
	}
	exp := clock.now().Unix() + 3600
	after := testID(7)
	if changed, err := g.Revoke(ctx, map[string]int64{after: exp}); err != nil || !changed {
		t.Fatalf("Revoke = %v, %v", changed, err) // generation 3
	}
	union, err := g.RevokedSince(nil)
	if err != nil {
		t.Fatal(err)
	}
	clock.add(time.Minute)
	f.set(func(f *fakeAPI) { f.data = backup })

	now := clock.now()
	st, err := g.SyncPublished(ctx, Published{Generation: 2, Known: true, TokenKeys: set, Revoked: union.Revoked})
	if err != nil || st.Reset != ResetRolledBack || st.Generation != 4 || st.RevokedPutBack != 1 || st.ResetPending != 4 {
		t.Fatalf("pass = %+v, %v", st, err)
	}
	ends := map[uint32]int64{}
	for _, k := range g.loaded.State.TokenKeys {
		ends[k.ID] = k.NotAfter
	}
	for _, k := range backupKeys {
		want := k.NotAfter
		if want == 0 {
			want = now.Add(testMaxTTL + sandboxtoken.ClockSkew).Unix()
		}
		if got, ok := ends[k.ID]; !ok || got != want {
			t.Fatalf("restored key %d ends at %d (held %v), want %d: its end at generation 2", k.ID, got, ok, want)
		}
	}
	if kid := currentID(t, g); kid != TokenKeyIDBit|4 {
		t.Fatalf("the signing key after the reset = %d, want the new one", kid)
	}
	fresh := signerOn(t, f, ring, clock)
	mustSync(t, fresh, 4, true)
	listed, err := fresh.RevokedSince(nil)
	if err != nil || listed.Revoked[after] != exp {
		t.Fatalf("a gateway started after the reset lists %v, %v; want the revoke made after the backup", listed.Revoked, err)
	}
}

// #2411 review: a restored key keeps the earlier of its own end and the
// published end. A published end later than its own never moves it later;
// an earlier one cuts it. The key current in both the backup and the set
// gets its last token's end.
func TestSignerRestoredKeyNeverEndsLater(t *testing.T) {
	key1, key2 := TokenKeyIDBit|1, TokenKeyIDBit|2
	for _, tc := range []struct {
		name  string
		pubAt func(now time.Time) time.Time // key 1's published end
		want  func(own int64, now time.Time) int64
	}{
		{"published end later than its own: its own", func(now time.Time) time.Time { return now.Add(48 * time.Hour) },
			func(own int64, _ time.Time) int64 { return own }},
		{"published end earlier than its own: the published one", func(now time.Time) time.Time { return now.Add(time.Minute) },
			func(_ int64, now time.Time) int64 { return now.Add(time.Minute).Unix() }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			ring, f, clock := dataRing(t), emptySecret(), newClock()
			g := signerOn(t, f, ring, clock)
			mustSync(t, g, 0, true) // generation 1: key 1
			if err := ring.SetRing([]secrets.RingKey{{ID: 0, Key: key(1)}, {ID: 1, Key: key(3), Current: true}}); err != nil {
				t.Fatal(err)
			}
			mustSync(t, g, 1, true) // generation 2: key 2, key 1 on its way out
			var own1 int64
			var pub1, pub2 ed25519.PublicKey
			for _, k := range g.loaded.State.TokenKeys {
				pub := ed25519.NewKeyFromSeed(k.Seed).Public().(ed25519.PublicKey)
				switch k.ID {
				case key1:
					own1, pub1 = k.NotAfter, pub
				case key2:
					pub2 = pub
				}
			}
			if own1 == 0 {
				t.Fatal("key 1 has no end at generation 2")
			}
			var backup map[string]any
			f.set(func(f *fakeAPI) { backup = f.data })
			if _, err := g.Revoke(context.Background(), map[string]int64{testID(2): clock.now().Add(time.Hour).Unix()}); err != nil {
				t.Fatal(err)
			}
			clock.add(time.Minute)
			f.set(func(f *fakeAPI) { f.data = backup })
			now := clock.now()
			p := Published{Generation: 5, Known: true, TokenKeys: map[uint32]PublishedKey{
				key1: {Public: pub1, NotAfter: tc.pubAt(now)},
				key2: {Public: pub2},
			}}
			st, err := g.SyncPublished(context.Background(), p)
			if err != nil || st.Reset != ResetRolledBack || st.Generation != 6 {
				t.Fatalf("pass = %+v, %v", st, err)
			}
			got := map[uint32]int64{}
			for _, k := range g.loaded.State.TokenKeys {
				got[k.ID] = k.NotAfter
			}
			if want := tc.want(own1, now); got[key1] != want {
				t.Fatalf("key 1 ends at %d, want %d (own %d)", got[key1], want, own1)
			}
			if want := now.Add(testMaxTTL + sandboxtoken.ClockSkew).Unix(); got[key2] != want {
				t.Fatalf("key 2 (current in the backup and the set) ends at %d, want %d", got[key2], want)
			}
			if kid := currentID(t, g); kid != TokenKeyIDBit|6 {
				t.Fatalf("signing key %d", kid)
			}
		})
	}
}

// hangFirst hangs the first call of method on f until release is closed,
// and closes entered when it starts.
func hangFirst(f *fakeAPI, method string) (entered, release chan struct{}) {
	entered, release = make(chan struct{}), make(chan struct{})
	var first atomic.Bool
	f.set(func(f *fakeAPI) {
		f.onCall = func(m string) {
			if m == method && first.CompareAndSwap(false, true) {
				close(entered)
				<-release
			}
		}
	})
	return entered, release
}

// #2411 review: two gateways. A's pass writes (its first identity key)
// and its PUT hangs; B revokes meanwhile and wins. A's PUT gets 409, A
// reads B's state again and writes on top of it: the revoke is kept, A's
// write lands once, and nobody reports a reset.
func TestSignerTwoGatewaysAPassLosesToARevoke(t *testing.T) {
	ring, f, clock := dataRing(t), emptySecret(), newClock()
	b := signerOn(t, f, ring, clock)
	mustSync(t, b, 0, true) // generation 1, no identity keys
	a := identityOn(t, signerOn(t, f, ring, clock))

	entered, release := hangFirst(f, http.MethodPut)
	done := make(chan error, 1)
	var st Status
	go func() {
		var err error
		st, err = a.Sync(context.Background(), 1, true)
		done <- err
	}()
	<-entered
	if changed, err := b.Revoke(context.Background(), map[string]int64{testID(7): clock.now().Add(time.Hour).Unix()}); err != nil || !changed {
		close(release)
		t.Fatalf("B's revoke while A's write waits: %v, %v", changed, err)
	}
	close(release)
	if err := <-done; err != nil {
		t.Fatalf("A's pass: %v", err)
	}
	if st.Generation != 3 || st.Reset != "" || !st.Signing {
		t.Fatalf("A after the race: %+v, want generation 3, no reset", st)
	}
	if got := f.writes(); got != 3 {
		t.Fatalf("writes = %d, want 3 (generation 1, B's revoke, A's write)", got)
	}
	a.mu.Lock()
	held := a.loaded.State
	a.mu.Unlock()
	if _, ok := held.Revoked[testID(7)]; !ok || held.IdentityKeys == nil {
		t.Fatalf("A's written state lost B's revoke or its own identity key: revoked %v, identity %v", held.Revoked, held.IdentityKeys != nil)
	}
	// B's next pass takes A's state as it is.
	if bs := mustSync(t, b, 3, true); bs.Generation != 3 || bs.Reset != "" {
		t.Fatalf("B after: %+v", bs)
	}
}

// #2411 review: two gateways find the same rolled-back Secret. A's reset
// write hangs; B writes its reset first. A's PUT gets 409, and A takes
// B's reset as it is: one reset, not two, and both sign with B's new key.
func TestSignerTwoGatewaysOneReset(t *testing.T) {
	ring, f, clock := dataRing(t), emptySecret(), newClock()
	a := signerOn(t, f, ring, clock)
	mustSync(t, a, 0, true) // generation 1
	var backup map[string]any
	f.set(func(f *fakeAPI) { backup = f.data })
	if _, err := a.Revoke(context.Background(), map[string]int64{testID(1): clock.now().Add(time.Hour).Unix()}); err != nil {
		t.Fatal(err)
	}
	b := signerOn(t, f, ring, clock)
	mustSync(t, b, 2, true) // B reads generation 2
	mustSync(t, a, 2, true)
	f.set(func(f *fakeAPI) { f.data = backup })

	entered, release := hangFirst(f, http.MethodPut)
	done := make(chan error, 1)
	var st Status
	go func() {
		var err error
		st, err = a.Sync(context.Background(), 2, true)
		done <- err
	}()
	<-entered
	bs := mustSync(t, b, 2, true)
	close(release)
	if err := <-done; err != nil {
		t.Fatalf("A's pass: %v", err)
	}
	if bs.Reset != ResetRolledBack || bs.Generation != 3 {
		t.Fatalf("B: %+v", bs)
	}
	if st.Generation != 3 || st.Reset != "" || !st.Signing {
		t.Fatalf("A after losing the race: %+v, want B's generation 3 and no reset of its own", st)
	}
	if ka, kb := currentID(t, a), currentID(t, b); ka != kb || ka != TokenKeyIDBit|3 {
		t.Fatalf("A signs with %d, B with %d", ka, kb)
	}
	if got := f.writes(); got != 3 {
		t.Fatalf("writes = %d, want 3 (generation 1, the revoke, B's reset): A wrote a second reset", got)
	}
}

// #2033: a rolled-back reset puts back the revokes made after the backup
// that the gateway verified (Published.Revoked), so a gateway that starts
// after the restore serves them too. With none verified, the backup's
// list is all the Secret holds. A wiped Secret puts nothing back, even
// with a union: its new approval key ends every earlier API token. The
// list is signed with the root the Secret holds after the reset: the
// backup's, which is the root from before, or the wipe's new one, which
// the old root does not check (#2004).
func TestSignerRolledBackKeepsRevokes(t *testing.T) {
	before, after := testID(1), testID(2)
	for _, tc := range []struct {
		name     string
		verified bool
		// wipe empties the Secret where the others restore the backup.
		wipe      bool
		wantReset Reset
		wantBack  int
		// listed is what a gateway started after the reset serves.
		listed []string
	}{
		{"restored: the gateway verified the revoke", true, false, ResetRolledBack, 1, []string{before, after}},
		{"restored: nothing verified", false, false, ResetRolledBack, 0, []string{before}},
		{"wiped: the gateway verified both revokes", true, true, ResetWiped, 0, nil},
	} {
		t.Run(tc.name, func(t *testing.T) {
			ring, f, clock := dataRing(t), emptySecret(), newClock()
			g := signerOn(t, f, ring, clock)
			ctx := context.Background()
			mustSync(t, g, 0, true) // generation 1
			oldRoot, ok := g.Root()
			if !ok {
				t.Fatal("no root after the first pass")
			}
			exp := clock.now().Unix() + 3600
			revoke := func(id string) {
				t.Helper()
				if changed, err := g.Revoke(ctx, map[string]int64{id: exp}); err != nil || !changed {
					t.Fatalf("Revoke(%s) = %v, %v", id, changed, err)
				}
			}
			revoke(before) // generation 2, the backup
			var backup map[string]any
			f.set(func(f *fakeAPI) { backup = f.data })
			revoke(after) // generation 3
			l, err := g.RevokedSince(nil)
			if err != nil {
				t.Fatal(err)
			}
			if tc.wipe {
				f.set(func(f *fakeAPI) { f.data = nil })
			} else {
				f.set(func(f *fakeAPI) { f.data = backup })
			}

			p := Published{Generation: 3, Known: true}
			if tc.verified {
				p.Revoked = l.Revoked
			}
			st, err := g.SyncPublished(ctx, p)
			if err != nil || st.Reset != tc.wantReset || st.Generation != 4 || st.RevokedPutBack != tc.wantBack || st.RevokedLost != 0 {
				t.Fatalf("pass = %+v, %v", st, err)
			}
			fresh := signerOn(t, f, ring, clock)
			mustSync(t, fresh, 4, true)
			got, err := fresh.RevokedSince(nil)
			want := map[string]int64{}
			for _, id := range tc.listed {
				want[id] = exp
			}
			if err != nil || got.Signed == nil || len(got.Revoked) != len(want) {
				t.Fatalf("a gateway started after the reset lists %v, %v; want %v", got.Revoked, err, want)
			}
			for id, e := range want {
				if got.Revoked[id] != e {
					t.Fatalf("a gateway started after the reset lists %v; want %v", got.Revoked, want)
				}
			}
			newRoot, ok := fresh.Root()
			if !ok || newRoot.Equal(oldRoot) == tc.wipe {
				t.Fatalf("the root after the reset: held %v, the same as before %v; wiped %v", ok, newRoot.Equal(oldRoot), tc.wipe)
			}
			for _, k := range []struct {
				name  string
				root  ed25519.PublicKey
				check bool
			}{{"the root after the reset", newRoot, true}, {"the root before it", oldRoot, !tc.wipe}} {
				ks, err := signing.NewKeySet(k.root)
				if err != nil {
					t.Fatal(err)
				}
				if _, err := VerifyRevoked(ks, got.Revoked, got.Signed); (err == nil) != k.check {
					t.Fatalf("%s checks the list: %v, want %v", k.name, err, k.check)
				}
			}
		})
	}
}

// A reset's counts are its own: a wipe after a rolled-back reset that left
// revokes out (the list was full) reports 0 put back and 0 lost, not the
// earlier reset's numbers.
func TestSignerWipeAfterALossyResetCountsNothing(t *testing.T) {
	ring, f, clock := dataRing(t), emptySecret(), newClock()
	g := signerOn(t, f, ring, clock)
	st := goodState()
	st.ApprovalKeys = []ApprovalKey{{ID: TokenKeyIDBit | 3, Seed: key(10), Created: 1_800_000_000}}
	st.Revoked = map[string]int64{}
	exp := clock.now().Unix() + 3600
	for i := range MaxListed {
		st.Revoked[testID(i)] = exp
	}
	sealed, _, err := Seal(ring, "aerolvm/t-gateway-signer", st)
	if err != nil {
		t.Fatal(err)
	}
	f.set(func(f *fakeAPI) { f.data = map[string]any{SecretDataKey: base64.StdEncoding.EncodeToString(sealed)} })
	mustSync(t, g, 4, true) // generation 4, the list full

	// The cell published generation 6: the Secret is rolled back, and the
	// union's one extra revoke does not fit.
	p := Published{Generation: 6, Known: true, Revoked: map[string]int64{testID(MaxListed): exp}}
	rb, err := g.SyncPublished(context.Background(), p)
	if err != nil || rb.Reset != ResetRolledBack || rb.Generation != 7 || rb.RevokedPutBack != 0 || rb.RevokedLost != 1 {
		t.Fatalf("the rolled-back reset: %+v, %v", rb, err)
	}
	clock.add(time.Second)
	f.set(func(f *fakeAPI) { f.data = nil })
	wiped := mustSync(t, g, 7, true)
	if wiped.Reset != ResetWiped || wiped.Generation != 8 || wiped.RevokedPutBack != 0 || wiped.RevokedLost != 0 {
		t.Fatalf("the wipe after it: %+v", wiped)
	}
}

// #2425: a gateway that started after the restore wrote the rolled-back
// reset, from a union with none of the revokes made after the backup. A
// gateway that ran across the restore holds them in its union, and adds
// the ones the list lacks at its next pass, while the reset is pending:
// a gateway that starts after that serves them too. Creates still wait
// for the operator. Once the operator acknowledged the reset, a pass adds
// nothing (only an approval-key rotation or an acknowledgement clears it).
func TestSignerPendingResetTakesAnOlderGatewaysRevokes(t *testing.T) {
	type pass struct {
		gw int // which older gateway
		// union is its revokes made after the backup (testID numbers).
		union []int
		// putBack is its PendingPutBack after the pass.
		putBack int
	}
	for _, tc := range []struct {
		name    string
		passes  []pass
		acked   bool
		promote bool // a ring promote before the passes: each is a rotation
		// listed is the revokes made after the backup that a gateway
		// started at the end serves.
		listed []int
	}{
		{"an older gateway adds what the reset left out", []pass{{0, []int{2}, 1}}, false, false, []int{2}},
		{"a second older gateway adds only what is still missing", []pass{{0, []int{2}, 1}, {1, []int{2, 3}, 1}}, false, false, []int{2, 3}},
		{"a gateway's passes add up", []pass{{0, []int{2}, 1}, {0, []int{2, 3}, 2}}, false, false, []int{2, 3}},
		{"in a ring promote's rotation too", []pass{{0, []int{2, 3}, 2}}, false, true, []int{2, 3}},
		{"nothing after the operator acknowledged the reset", []pass{{0, []int{2, 3}, 0}}, true, false, nil},
	} {
		t.Run(tc.name, func(t *testing.T) {
			ring, f, clock := dataRing(t), emptySecret(), newClock()
			ctx := context.Background()
			first := signerOn(t, f, ring, clock)
			mustSync(t, first, 0, true) // generation 1
			exp := clock.now().Unix() + 3600
			ids := func(ns ...int) map[string]int64 {
				m := map[string]int64{testID(1): exp} // revoked before the backup
				for _, n := range ns {
					m[testID(n)] = exp
				}
				return m
			}
			if changed, err := first.Revoke(ctx, ids()); err != nil || !changed {
				t.Fatalf("Revoke = %v, %v", changed, err)
			}
			var backup map[string]any // generation 2
			f.set(func(f *fakeAPI) { backup = f.data })
			if changed, err := first.Revoke(ctx, ids(2, 3)); err != nil || !changed {
				t.Fatalf("Revoke = %v, %v", changed, err)
			}
			// The older gateways read generation 3 before the restore.
			var older []*Signer
			for _, ps := range tc.passes {
				for len(older) <= ps.gw {
					g := signerOn(t, f, ring, clock)
					if st := mustSync(t, g, 3, true); st.Generation != 3 {
						t.Fatalf("older gateway %d: %+v", len(older), st)
					}
					older = append(older, g)
				}
			}
			f.set(func(f *fakeAPI) { f.data = backup })

			// The newer gateway knows only the backup's list.
			newer := signerOn(t, f, ring, clock)
			rb, err := newer.SyncPublished(ctx, Published{Generation: 3, Known: true, Revoked: ids()})
			if err != nil || rb.Reset != ResetRolledBack || rb.Generation != 4 || rb.RevokedPutBack != 0 || rb.ResetPending != 4 {
				t.Fatalf("the newer gateway's reset: %+v, %v", rb, err)
			}
			wantPending := uint64(4)
			if tc.acked {
				if ack, err := newer.AckReset(ctx, 4); err != nil || !ack.Acked {
					t.Fatalf("AckReset = %+v, %v", ack, err)
				}
				wantPending = 0
			}
			if tc.promote {
				if err := ring.SetRing([]secrets.RingKey{{ID: 0}, {ID: 1, Key: key(3), Current: true}}); err != nil {
					t.Fatal(err)
				}
			}
			for i, ps := range tc.passes {
				w := f.writes()
				st, err := older[ps.gw].SyncPublished(ctx, Published{Generation: 3, Known: true, Revoked: ids(ps.union...)})
				if err != nil || st.Reset != "" || st.ResetPending != wantPending || st.PendingPutBack != ps.putBack || st.PendingLost != 0 {
					t.Fatalf("pass %d, older gateway %d: %+v, %v", i, ps.gw, st, err)
				}
				if tc.promote && older[ps.gw].loaded.RingKeyID != 1 {
					t.Fatalf("pass %d: no rotation (ring key %d, %d writes)", i, older[ps.gw].loaded.RingKeyID, f.writes()-w)
				}
			}
			// A pass that finds nothing missing writes nothing.
			w := f.writes()
			if _, err := older[0].SyncPublished(ctx, Published{Generation: 3, Known: true, Revoked: ids(tc.listed...)}); err != nil || f.writes() != w {
				t.Fatalf("a pass with nothing missing: %v, %d writes", err, f.writes()-w)
			}

			last := signerOn(t, f, ring, clock)
			if st := mustSync(t, last, 3, true); st.ResetPending != wantPending {
				t.Fatalf("a gateway started at the end: %+v; want the reset pending at %d", st, wantPending)
			}
			got, err := last.RevokedSince(nil)
			if err != nil {
				t.Fatal(err)
			}
			if want := ids(tc.listed...); !reflect.DeepEqual(got.Revoked, want) {
				t.Fatalf("a gateway started at the end lists %v, want %v", got.Revoked, want)
			}
			if err := last.AddMade(ctx, testID(9), exp); tc.acked == errors.Is(err, ErrResetPending) {
				t.Fatalf("a create at the end: %v; the reset acknowledged %v", err, tc.acked)
			}
		})
	}
}

// #2425: when the list is full, a pass while the reset is pending puts
// back nothing and counts what it left out (PendingLost). The counts
// belong to that reset: once it is acknowledged, they start again at 0.
func TestSignerPendingResetListFull(t *testing.T) {
	ring, f, clock := dataRing(t), emptySecret(), newClock()
	g := signerOn(t, f, ring, clock)
	ctx := context.Background()
	st := goodState()
	st.ApprovalKeys = []ApprovalKey{{ID: TokenKeyIDBit | 3, Seed: key(10), Created: 1_800_000_000}}
	st.ResetPending = st.Generation
	st.Revoked = map[string]int64{}
	exp := clock.now().Unix() + 3600
	for i := range MaxListed {
		st.Revoked[testID(i)] = exp
	}
	sealed, _, err := Seal(ring, "aerolvm/t-gateway-signer", st)
	if err != nil {
		t.Fatal(err)
	}
	f.set(func(f *fakeAPI) { f.data = map[string]any{SecretDataKey: base64.StdEncoding.EncodeToString(sealed)} })
	p := Published{Generation: st.Generation, Known: true, Revoked: map[string]int64{testID(MaxListed): exp}}
	got, err := g.SyncPublished(ctx, p)
	if err != nil || got.ResetPending != st.Generation || got.PendingPutBack != 0 || got.PendingLost != 1 {
		t.Fatalf("a pass with a full list: %+v, %v", got, err)
	}
	if l, err := g.RevokedSince(nil); err != nil || len(l.Revoked) != MaxListed {
		t.Fatalf("the list holds %d (%v), want %d", len(l.Revoked), err, MaxListed)
	}
	if ack, err := g.AckReset(ctx, got.ResetPending); err != nil || !ack.Acked {
		t.Fatalf("AckReset = %+v, %v", ack, err)
	}
	if got := g.Status(); got.ResetPending != 0 || got.PendingPutBack != 0 || got.PendingLost != 0 {
		t.Fatalf("after the acknowledgement: %+v", got)
	}
}

// pendingCell is a cell right after a restore (#2425): testID(1) was
// revoked before the backup (generation 2), testID(2) and testID(3) after
// it (generation 3), which the older gateways read. Then the backup is
// restored, and a newer gateway that read none of it writes the reset,
// pending at generation 4.
type pendingCell struct {
	f     *fakeAPI
	ring  *secrets.Cipher
	clock *testClock
	newer *Signer
	older []*Signer
	exp   int64
}

func newPendingCell(t *testing.T, older int) pendingCell {
	t.Helper()
	c := pendingCell{ring: dataRing(t), f: emptySecret(), clock: newClock()}
	ctx := context.Background()
	first := signerOn(t, c.f, c.ring, c.clock)
	mustSync(t, first, 0, true)
	c.exp = c.clock.now().Unix() + 3600
	if changed, err := first.Revoke(ctx, c.ids()); err != nil || !changed {
		t.Fatalf("Revoke = %v, %v", changed, err)
	}
	var backup map[string]any
	c.f.set(func(f *fakeAPI) { backup = f.data })
	if changed, err := first.Revoke(ctx, c.ids(2, 3)); err != nil || !changed {
		t.Fatalf("Revoke = %v, %v", changed, err)
	}
	for range older {
		g := signerOn(t, c.f, c.ring, c.clock)
		if st := mustSync(t, g, 3, true); st.Generation != 3 {
			t.Fatalf("an older gateway: %+v", st)
		}
		c.older = append(c.older, g)
	}
	c.f.set(func(f *fakeAPI) { f.data = backup })
	c.newer = signerOn(t, c.f, c.ring, c.clock)
	rb, err := c.newer.SyncPublished(ctx, Published{Generation: 3, Known: true, Revoked: c.ids()})
	if err != nil || rb.Reset != ResetRolledBack || rb.ResetPending != 4 {
		t.Fatalf("the newer gateway's reset: %+v, %v", rb, err)
	}
	return c
}

// ids is testID(1), revoked before the backup, and testID(n) for each n.
func (c pendingCell) ids(ns ...int) map[string]int64 {
	m := map[string]int64{testID(1): c.exp}
	for _, n := range ns {
		m[testID(n)] = c.exp
	}
	return m
}

// listed is what a gateway started now serves, and the reset it finds
// pending.
func (c pendingCell) listed(t *testing.T) (map[string]int64, uint64) {
	t.Helper()
	last := signerOn(t, c.f, c.ring, c.clock)
	st := mustSync(t, last, 3, true)
	got, err := last.RevokedSince(nil)
	if err != nil {
		t.Fatal(err)
	}
	return got.Revoked, st.ResetPending
}

// beforeFirstPut runs fn once, just before the next PUT reaches the API:
// a write that lands between a pass's read and its own write.
func (c pendingCell) beforeFirstPut(fn func()) {
	var fired atomic.Bool
	c.f.set(func(f *fakeAPI) {
		f.onCall = func(method string) {
			if method == http.MethodPut && fired.CompareAndSwap(false, true) {
				fn()
			}
		}
	})
}

// #2425: a pass while the reset is pending only adds. A revoke made at the
// newer gateway after the reset, and the one from before the backup, are
// both missing from this gateway's union, and both stay listed.
func TestSignerPendingResetKeepsWhatTheUnionLacks(t *testing.T) {
	c := newPendingCell(t, 1)
	ctx := context.Background()
	if changed, err := c.newer.Revoke(ctx, c.ids(5)); err != nil || !changed {
		t.Fatalf("a revoke after the reset = %v, %v", changed, err)
	}
	st, err := c.older[0].SyncPublished(ctx, Published{Generation: 3, Known: true, Revoked: map[string]int64{testID(2): c.exp}})
	if err != nil || st.PendingPutBack != 1 {
		t.Fatalf("the older gateway's pass: %+v, %v", st, err)
	}
	if got, pending := c.listed(t); pending != 4 || !reflect.DeepEqual(got, c.ids(2, 5)) {
		t.Fatalf("a gateway started at the end: reset pending %d, lists %v; want 4 and %v", pending, got, c.ids(2, 5))
	}
}

// #2425: two older gateways pass at once. The second one's whole pass
// lands between the first one's read and its write, so the first one's
// write conflicts: it reads again and adds only what is still missing. No
// revoke is lost, and each gateway counts only the one it put back.
func TestSignerPendingResetTwoGatewaysAtOnce(t *testing.T) {
	c := newPendingCell(t, 2)
	ctx := context.Background()
	var inner Status
	var innerErr error
	c.beforeFirstPut(func() {
		inner, innerErr = c.older[1].SyncPublished(ctx, Published{Generation: 3, Known: true, Revoked: c.ids(3)})
	})
	outer, err := c.older[0].SyncPublished(ctx, Published{Generation: 3, Known: true, Revoked: c.ids(2)})
	c.f.set(func(f *fakeAPI) { f.onCall = nil })
	if innerErr != nil || inner.PendingPutBack != 1 {
		t.Fatalf("the pass in between: %+v, %v", inner, innerErr)
	}
	if err != nil || outer.PendingPutBack != 1 {
		t.Fatalf("the pass whose write conflicted: %+v, %v; want 1 put back", outer, err)
	}
	if got, pending := c.listed(t); pending != 4 || !reflect.DeepEqual(got, c.ids(2, 3)) {
		t.Fatalf("a gateway started at the end: reset pending %d, lists %v; want 4 and %v", pending, got, c.ids(2, 3))
	}
}

// noTagReader is random, except that it fails the 8-byte read a revoked
// list's tag takes (revokedTag), and only that one.
type noTagReader struct{}

var errNoTag = errors.New("no tag")

func (noTagReader) Read(p []byte) (int, error) {
	if len(p) == 8 {
		return 0, errNoTag
	}
	return cryptorand.Read(p)
}

// #2425: when the tag for the revokes a pass puts back cannot be drawn,
// the pass fails and writes nothing, on each path that puts them back: a
// pending reset's approval-key path, its ring promote's rotation, and the
// rolled-back reset itself. The next pass tries again.
func TestSignerPutBackTagFails(t *testing.T) {
	for _, tc := range []struct {
		name  string
		reset bool // the failing gateway writes the reset itself
		// promote: a ring promote before the failing pass.
		promote bool
	}{
		{"a pending reset's approval-key path", false, false},
		{"a pending reset's ring promote", false, true},
		{"the rolled-back reset", true, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			ring, f, clock := dataRing(t), emptySecret(), newClock()
			ctx := context.Background()
			first := signerOn(t, f, ring, clock)
			mustSync(t, first, 0, true) // generation 1
			exp := clock.now().Unix() + 3600
			var backup map[string]any
			f.set(func(f *fakeAPI) { backup = f.data })
			if changed, err := first.Revoke(ctx, map[string]int64{testID(2): exp}); err != nil || !changed {
				t.Fatalf("Revoke = %v, %v", changed, err)
			}
			older := signerOn(t, f, ring, clock)
			mustSync(t, older, 2, true)
			f.set(func(f *fakeAPI) { f.data = backup })
			p := Published{Generation: 2, Known: true, Revoked: map[string]int64{testID(2): exp}}
			if !tc.reset {
				newer := signerOn(t, f, ring, clock)
				if rb, err := newer.SyncPublished(ctx, Published{Generation: 2, Known: true}); err != nil || rb.Reset != ResetRolledBack || rb.ResetPending == 0 {
					t.Fatalf("the newer gateway's reset: %+v, %v", rb, err)
				}
			}
			if tc.promote {
				if err := ring.SetRing([]secrets.RingKey{{ID: 0}, {ID: 1, Key: key(3), Current: true}}); err != nil {
					t.Fatal(err)
				}
			}
			w := f.writes()
			older.rand = noTagReader{}
			if st, err := older.SyncPublished(ctx, p); !errors.Is(err, errNoTag) || st.Phase == PhaseReady || st.PendingPutBack != 0 || f.writes() != w {
				t.Fatalf("the pass with no tag: %+v, %v, %d writes", st, err, f.writes()-w)
			}
			older.rand = nil
			st, err := older.SyncPublished(ctx, p)
			if err != nil || st.Phase != PhaseReady || st.RevokedPutBack+st.PendingPutBack != 1 {
				t.Fatalf("the next pass: %+v, %v", st, err)
			}
		})
	}
}

// #2033: a pass does not hold the lock signing needs while it waits on the
// API server. One read, then one write (a ring promote's rotation) hangs;
// while each waits, the signing calls answer at once from the state held.
func TestSignerSignsWhileAPassWaits(t *testing.T) {
	for _, hang := range []string{http.MethodGet, http.MethodPut} {
		t.Run(hang, func(t *testing.T) {
			ring, f, clock := dataRing(t), emptySecret(), newClock()
			g := signerOn(t, f, ring, clock)
			mustSync(t, g, 0, true)
			want := currentID(t, g)
			if hang == http.MethodPut {
				if err := ring.SetRing([]secrets.RingKey{{ID: 0, Key: key(1)}, {ID: 1, Key: key(3), Current: true}}); err != nil {
					t.Fatal(err)
				}
			}
			entered, release := make(chan struct{}), make(chan struct{})
			// Only the pass's first call of that method hangs (see
			// TestSignerWritesWaitForAPass for why not a sync.Once).
			var first atomic.Bool
			f.set(func(f *fakeAPI) {
				f.onCall = func(method string) {
					if method == hang && first.CompareAndSwap(false, true) {
						close(entered)
						<-release
					}
				}
			})
			released := false
			t.Cleanup(func() {
				if !released {
					close(release)
				}
			})
			done := make(chan error, 1)
			go func() { _, err := g.Sync(context.Background(), 1, true); done <- err }()
			<-entered

			answers := func(name string, call func() error) {
				t.Helper()
				out := make(chan error, 1)
				go func() { out <- call() }()
				select {
				case err := <-out:
					if err != nil {
						t.Fatalf("%s while the pass waits: %v", name, err)
					}
				case <-time.After(2 * time.Second):
					t.Fatalf("%s waited on the pass's %s", name, hang)
				}
			}
			answers("SandboxTokenSigner", func() error {
				kid, _, err := g.SandboxTokenSigner()
				if err == nil && kid != want {
					err = fmt.Errorf("key %d, want %d", kid, want)
				}
				return err
			})
			answers("Entries", func() error { _, _, err := g.Entries(); return err })
			answers("Status", func() error {
				if st := g.Status(); !st.Signing {
					return fmt.Errorf("not signing: %+v", st)
				}
				return nil
			})

			released = true
			close(release)
			if err := <-done; err != nil {
				t.Fatalf("the pass: %v", err)
			}
		})
	}
}

// #2033: one write path at a time. A write started while a pass waits on
// its read runs after the pass, so the pass never reads a Secret the write
// changed after it and takes it for a rolled-back one. Both other write
// paths: a list change (made.go change) and an identity rotation.
func TestSignerWritesWaitForAPass(t *testing.T) {
	for _, tc := range []struct {
		name     string
		identity bool
		write    func(g *Signer, now time.Time) error
		wantGen  uint64
	}{
		{name: "a revoke", wantGen: 2, write: func(g *Signer, now time.Time) error {
			_, err := g.Revoke(context.Background(), map[string]int64{testID(0): now.Add(time.Hour).Unix()})
			return err
		}},
		// The next identity key is not ready yet, so nothing is written:
		// the rotation still waits for the pass before it reads.
		{name: "an identity rotation", identity: true, wantGen: 1, write: func(g *Signer, _ time.Time) error {
			if _, _, err := g.RotateIdentity(context.Background(), ""); !errors.Is(err, cloudidentity.ErrNextKeyNotReady) {
				return fmt.Errorf("want ErrNextKeyNotReady, got %v", err)
			}
			return nil
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			ring, f, clock := dataRing(t), emptySecret(), newClock()
			g := signerOn(t, f, ring, clock)
			if tc.identity {
				g = identityOn(t, g)
			}
			mustSync(t, g, 0, true)
			entered, release := make(chan struct{}), make(chan struct{})
			// Only the pass's read hangs. Not a sync.Once: its Do would
			// hold the write's read until the first one returns, and the
			// write would wait on the fake server, not on the signer.
			var first atomic.Bool
			f.set(func(f *fakeAPI) {
				f.onCall = func(method string) {
					if method == http.MethodGet && first.CompareAndSwap(false, true) {
						close(entered)
						<-release
					}
				}
			})
			done := make(chan error, 1)
			go func() { _, err := g.Sync(context.Background(), 1, true); done <- err }()
			<-entered
			wrote := make(chan error, 1)
			go func() { wrote <- tc.write(g, clock.now()) }()
			select {
			case err := <-wrote:
				close(release)
				t.Fatalf("%s ran while a pass waited on its read: %v", tc.name, err)
			case <-time.After(200 * time.Millisecond):
			}
			close(release)
			if err := <-done; err != nil {
				t.Fatalf("the pass: %v", err)
			}
			if err := <-wrote; err != nil {
				t.Fatalf("%s: %v", tc.name, err)
			}
			if st := g.Status(); st.Reset != "" || st.Generation != tc.wantGen {
				t.Fatalf("after both: %+v, want generation %d", st, tc.wantGen)
			}
		})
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
	got := verifyEntries(t, g, entries)
	if old := got[TokenKeyIDBit|1]; len(got) != 2 || !old.NotAfter.Equal(clock.now().Add(testMaxTTL+sandboxtoken.ClockSkew)) {
		t.Fatalf("entries after retire = %+v", got)
	}
	verifyEntries(t, g, before)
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
	if got := verifyEntries(t, b, entries); len(got) != 2 || got[first].Public == nil {
		t.Fatalf("the first key is gone: %+v", got)
	}
}

// A state from a newer build is signed with but never written over, not
// even for a ring promote: that build rotates it.
func TestSignerNewerState(t *testing.T) {
	ring, f := dataRing(t), emptySecret()
	plain := fmt.Sprintf(`{"version":%d,"generation":4,"root":{"seed":"KCgoKCgoKCgoKCgoKCgoKCgoKCgoKCgoKCgoKCgoKCg=","created":1800000000},"token_keys":[{"id":1073741826,"seed":"CAgICAgICAgICAgICAgICAgICAgICAgICAgICAgICAg=","created":1800080000}],"later":1}`, StateVersion+1)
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
	// Token keys 1 (ending) and 2, and approval key 1, which a ring
	// promote leaves as it is.
	if len(a) != 3 || !bytes.Equal(a[0], b[0]) || !bytes.Equal(a[1], b[1]) || !bytes.Equal(a[2], b[2]) {
		t.Fatal("two reads of one generation differ")
	}
	a[0][0] ^= 1 // a caller's copy is its own
	if _, c, _ := g.Entries(); bytes.Equal(a[0], c[0]) {
		t.Fatal("a caller changed the cached entry")
	}
	clock.add(SignLead + testMaxTTL + sandboxtoken.ClockSkew)
	_, c, err := g.Entries()
	if err != nil || len(c) != 2 {
		t.Fatalf("after key 1 ended: %d entries, %v", len(c), err)
	}
	if _, ok := entriesOf(t, g, c, signedkey.UseApproval)[TokenKeyIDBit|1]; !ok {
		t.Fatal("the approval key's entry is gone")
	}
	if _, ok := verifyEntries(t, g, c)[TokenKeyIDBit|2]; !ok {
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
	keys := entryKeys(verifyEntries(t, g, entries))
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
	}, Root: &RootKey{Seed: key(40), Created: 1}}
	st.ApprovalKeys = []ApprovalKey{{ID: TokenKeyIDBit | 9, Seed: key(19), Created: 1}}
	next, err := rotate(st, 10, now, testMaxTTL, bytes.NewReader(key(10)))
	if err != nil {
		t.Fatal(err)
	}
	// A rotation is of the token keys: the root goes forward (#2004).
	if next.Root == nil || !bytes.Equal(next.Root.Seed, key(40)) {
		t.Fatalf("the rotation changed the root: %v", next.Root)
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

// A revoked ring makes no entries and signs no revoked list, though the
// root, not the ring, signs them (#2004): the customer's revoke still
// stops the cell. Entries signed before the revoke are not served from
// the cache either.
func TestSignerEntriesNeedTheRing(t *testing.T) {
	ring, f := dataRing(t), emptySecret()
	g := signerOn(t, f, ring, newClock())
	mustSync(t, g, 0, true)
	if _, _, err := g.Entries(); err != nil {
		t.Fatal(err)
	}
	ring.Revoke()
	if _, _, err := g.Entries(); !errors.Is(err, secrets.ErrKeyRevoked) {
		t.Fatalf("entries with a revoked ring: %v", err)
	}
	if l, err := g.RevokedSince(nil); !errors.Is(err, secrets.ErrKeyRevoked) || l.Signed != nil {
		t.Fatalf("a revoked list with a revoked ring: %+v, %v", l, err)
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

// A rotation writes the state it read forward: the approval keys, the
// identity floor and the revoked list are the customer's, not the ring's,
// so a ring promote or a rolled-back Secret never drops them. A dropped
// approval key would stop every signed token record and approval from
// checking; a dropped revoked list would bring revoked tokens back.
func TestSignerRotationKeepsTheApprovalState(t *testing.T) {
	v2 := func(clock *testClock) State {
		now := clock.now().Unix()
		s := goodState()
		s.TokenKeys = []TokenKey{{ID: TokenKeyIDBit | 4, Seed: key(8), Created: now - 3600}}
		s.ApprovalKeys = []ApprovalKey{{ID: TokenKeyIDBit | 2, Seed: key(9), Created: now - 7200}}
		s.Identity = &IdentityFloor{Version: 7, ContentSHA256: key(11), Approval: []byte("signed approval"), HelmSHA256: key(12)}
		s.Revoked = map[string]int64{"tok_0123456789ab": now + 86400}
		return s
	}
	for _, tc := range []struct {
		name      string
		published uint64
		promote   bool
		gen       uint64
	}{
		{"a ring promote", 4, true, 5},
		{"a rolled-back Secret", 9, false, 10},
	} {
		t.Run(tc.name, func(t *testing.T) {
			ring, f, clock := dataRing(t), emptySecret(), newClock()
			want := v2(clock)
			sealed, _, err := Seal(ring, "aerolvm/t-gateway-signer", want)
			if err != nil {
				t.Fatal(err)
			}
			f.set(func(f *fakeAPI) { f.data = map[string]any{SecretDataKey: base64.StdEncoding.EncodeToString(sealed)} })
			if tc.promote {
				if err := ring.SetRing([]secrets.RingKey{{ID: 0}, {ID: 1, Key: key(3), Current: true}}); err != nil {
					t.Fatal(err)
				}
			}
			g := signerOn(t, f, ring, clock)
			if st := mustSync(t, g, tc.published, true); st.Generation != tc.gen || f.writes() != 1 {
				t.Fatalf("Sync = %+v, writes %d", st, f.writes())
			}
			got := g.loaded.State
			if !reflect.DeepEqual(got.ApprovalKeys, want.ApprovalKeys) || !reflect.DeepEqual(got.Identity, want.Identity) ||
				!reflect.DeepEqual(got.Revoked, want.Revoked) {
				t.Fatalf("the rotation wrote approval keys %v, identity %+v, revoked %v; want %v, %+v, %v",
					got.ApprovalKeys, got.Identity, got.Revoked, want.ApprovalKeys, want.Identity, want.Revoked)
			}
		})
	}
}

// A state's clone is its own: a change to the clone's lists, floor or
// revoked list leaves the state it came from as it was. rotate writes the
// clone, while the signer may still hold the state it read.
func TestStateCloneSharesNothing(t *testing.T) {
	st, want := goodStateV2(), goodStateV2()
	st.Made = map[string]int64{"tok_00000000000a": 1_830_000_000}
	want.Made = map[string]int64{"tok_00000000000a": 1_830_000_000}
	c := st.clone()
	if !reflect.DeepEqual(c, st) {
		t.Fatalf("clone = %+v", c)
	}
	c.TokenKeys[0].NotAfter = 1
	c.ApprovalKeys[0].Created = 2
	c.Identity.Version = 99
	c.Revoked["tok_0123456789ab"] = 3
	c.Revoked["tok_0000000000aa"] = 4
	c.Made["tok_00000000000b"] = 5
	if !reflect.DeepEqual(st, want) {
		t.Fatalf("a change to the clone changed the state: %+v", st)
	}
	if empty := (State{Version: 1, Generation: 1}).clone(); empty.Identity != nil || empty.Revoked != nil || empty.ApprovalKeys != nil || empty.Made != nil {
		t.Fatalf("clone of a state with no version 2 fields = %+v", empty)
	}
}

// A state a version 1 build wrote has no approval key. The pass adds one by
// a rotation, the Secret first, so the new key's entry is published under
// a new generation before anything it signs is sent. A newer build's state
// is never written over, so a gateway with one and no approval key signs
// no records.
func TestSignerAddsAnApprovalKey(t *testing.T) {
	ring, f, clock := dataRing(t), emptySecret(), newClock()
	v1 := goodState()
	v1.Version, v1.Root = 1, nil
	plain, err := json.Marshal(v1)
	if err != nil {
		t.Fatal(err)
	}
	// Seal writes only this build's version; a version 1 build sealed this.
	sealed, err := ring.EncryptWithAAD(plain, stateAAD("aerolvm/t-gateway-signer"))
	if err != nil {
		t.Fatal(err)
	}
	f.set(func(f *fakeAPI) { f.data = map[string]any{SecretDataKey: base64.StdEncoding.EncodeToString(sealed)} })
	g := signerOn(t, f, ring, clock)
	if st := mustSync(t, g, 4, true); st.Generation != 5 || f.writes() != 1 {
		t.Fatalf("Sync = %+v, writes %d", st, f.writes())
	}
	got := g.loaded.State
	a, ok := got.CurrentApproval()
	if got.Version != StateVersion || !ok || a.ID != TokenKeyIDBit|5 || len(got.ApprovalKeys) != 1 {
		t.Fatalf("state = %+v", got)
	}
	kid, _, err := g.ApprovalSigner()
	_, entries, _ := g.Entries()
	if err != nil || kid != a.ID || len(entriesOf(t, g, entries, signedkey.UseApproval)) != 1 {
		t.Fatalf("ApprovalSigner = %d, %v; entries %d", kid, err, len(entries))
	}
	// The next pass has what it needs: no write.
	if st := mustSync(t, g, 5, true); st.Generation != 5 || f.writes() != 1 {
		t.Fatalf("second pass: %+v, writes %d", st, f.writes())
	}

	newer := fmt.Sprintf(`{"version":%d,"generation":4,"root":{"seed":"KCgoKCgoKCgoKCgoKCgoKCgoKCgoKCgoKCgoKCgoKCg=","created":1800000000},"token_keys":[{"id":1073741826,"seed":"CAgICAgICAgICAgICAgICAgICAgICAgICAgICAgICAg=","created":1800080000}]}`, StateVersion+1)
	sealed, err = ring.EncryptWithAAD([]byte(newer), stateAAD("aerolvm/t-gateway-signer"))
	if err != nil {
		t.Fatal(err)
	}
	f2 := emptySecret()
	f2.set(func(f *fakeAPI) { f.data = map[string]any{SecretDataKey: base64.StdEncoding.EncodeToString(sealed)} })
	g2 := signerOn(t, f2, ring, clock)
	mustSync(t, g2, 4, true)
	if _, _, err := g2.ApprovalSigner(); !errors.Is(err, ErrNotSigning) || f2.writes() != 0 {
		t.Fatalf("a newer state with no approval key: %v, writes %d", err, f2.writes())
	}
}

// The approval key signs only while the gateway signs, by the token key's
// lead rule: a new current key waits SignLead, and the key on its way out
// signs meanwhile.
func TestSignerApprovalSigner(t *testing.T) {
	ring, f, clock := dataRing(t), emptySecret(), newClock()
	g := signerOn(t, f, ring, clock)
	if _, _, err := g.ApprovalSigner(); !errors.Is(err, ErrNotSigning) {
		t.Fatalf("before a read: %v", err)
	}
	now := clock.now().Unix()
	st := goodState()
	st.TokenKeys = []TokenKey{{ID: TokenKeyIDBit | 4, Seed: key(8), Created: now - 3600}}
	st.ApprovalKeys = []ApprovalKey{
		{ID: TokenKeyIDBit | 2, Seed: key(9), Created: now - 7200, NotAfter: now + 86400},
		{ID: TokenKeyIDBit | 3, Seed: key(10), Created: now - 30},
	}
	sealed, _, err := Seal(ring, "aerolvm/t-gateway-signer", st)
	if err != nil {
		t.Fatal(err)
	}
	f.set(func(f *fakeAPI) { f.data = map[string]any{SecretDataKey: base64.StdEncoding.EncodeToString(sealed)} })
	mustSync(t, g, 4, true)
	if kid, _, err := g.ApprovalSigner(); err != nil || kid != TokenKeyIDBit|2 {
		t.Fatalf("in the lead: %d, %v", kid, err)
	}
	clock.add(SignLead)
	kid, priv, err := g.ApprovalSigner()
	if err != nil || kid != TokenKeyIDBit|3 || !priv.Equal(ed25519.NewKeyFromSeed(key(10))) {
		t.Fatalf("after the lead: %d, %v", kid, err)
	}
	// No good read for longer than FreshFor: no signing.
	f.set(func(f *fakeAPI) { f.code = http.StatusInternalServerError })
	clock.add(FreshFor + time.Second)
	if _, err := g.Sync(context.Background(), 4, true); err == nil {
		t.Fatal("a failed read passed")
	}
	if _, _, err := g.ApprovalSigner(); !errors.Is(err, ErrNotSigning) {
		t.Fatalf("after FreshFor: %v", err)
	}
}

// The revoked list is served from the last good read, even past FreshFor:
// a list read before an outage still names tokens the customer revoked.
// Each answer comes signed by the data ring: the full list to a reader
// with no mark, nothing to one at the head, the changes to one the log
// holds. One answer is signed once per generation and ring key, and a
// caller's copy is its own. A Secret found empty drops it.
func TestSignerRevoked(t *testing.T) {
	ring, f, clock := dataRing(t), emptySecret(), newClock()
	g := signerOn(t, f, ring, clock)
	if l, err := g.RevokedSince(nil); !errors.Is(err, ErrNotSigning) || l.Revoked != nil {
		t.Fatalf("before a read: %+v, %v", l, err)
	}
	st := goodState()
	st.ApprovalKeys = []ApprovalKey{{ID: TokenKeyIDBit | 3, Seed: key(10), Created: 1_800_000_000}}
	st.Revoked = map[string]int64{"tok_0123456789ab": clock.now().Unix() + 3600}
	st, _, _ = st.addRevoked(map[string]int64{"tok_0123456789ac": clock.now().Unix() + 3600}, 7)
	st, _, _ = st.addRevoked(map[string]int64{"tok_0123456789ad": clock.now().Unix() + 3600}, 8)
	put := func(st State) {
		t.Helper()
		sealed, _, err := Seal(ring, "aerolvm/t-gateway-signer", st)
		if err != nil {
			t.Fatal(err)
		}
		f.set(func(f *fakeAPI) {
			f.code, f.data = 0, map[string]any{SecretDataKey: base64.StdEncoding.EncodeToString(sealed)}
		})
	}
	put(st)
	mustSync(t, g, 4, true)
	verify := func(l RevokedList) RevokedAnswer {
		t.Helper()
		a, err := VerifyRevoked(rootSet(t, g), l.Revoked, l.Signed)
		if err != nil || a != l.RevokedAnswer {
			t.Fatalf("%+v does not verify: %+v, %v", l, a, err)
		}
		return a
	}
	head, first := st.RevokedHead(), st.RevokedLog[0].RevokedMark
	l, err := g.RevokedSince(nil)
	if err != nil || !reflect.DeepEqual(l.Revoked, st.Revoked) || verify(l) != (RevokedAnswer{Full: true, To: head}) {
		t.Fatalf("no mark: %+v, %v", l, err)
	}
	if l, err := g.RevokedSince(&head); err != nil || l.Signed != nil || l.Revoked != nil {
		t.Fatalf("at the head: %+v, %v", l, err)
	}
	changes, err := g.RevokedSince(&first)
	if err != nil || len(changes.Revoked) != 1 || verify(changes) != (RevokedAnswer{From: first, To: head}) {
		t.Fatalf("from the first change: %+v, %v", changes, err)
	}
	again, _ := g.RevokedSince(nil)
	if !bytes.Equal(again.Signed, l.Signed) {
		t.Fatal("two reads of one answer signed twice")
	}
	l.Revoked["tok_0000000000aa"] = 1
	l.Signed[0] ^= 1
	f.set(func(f *fakeAPI) { f.code = http.StatusInternalServerError })
	clock.add(FreshFor + time.Minute)
	if _, err := g.Sync(context.Background(), 4, true); err == nil {
		t.Fatal("a failed read passed")
	}
	l, err = g.RevokedSince(nil)
	if err != nil || !reflect.DeepEqual(l.Revoked, st.Revoked) || !bytes.Equal(l.Signed, again.Signed) {
		t.Fatalf("after FreshFor, or after a caller's change: %+v, %v", l, err)
	}
	// A ring promote leaves the root as it is (#2004): the same answer and
	// the same signature, which the root still checks.
	if err := ring.SetRing([]secrets.RingKey{{ID: 0}, {ID: 1, Key: key(3), Current: true}}); err != nil {
		t.Fatal(err)
	}
	if l, err = g.RevokedSince(nil); err != nil || !bytes.Equal(l.Signed, again.Signed) {
		t.Fatalf("after a promote: %v, a new signature", err)
	}
	verify(l)
	// A new generation is signed again, never answered with the last
	// generation's signature: a prune changes the list under one head.
	st5 := st.clone()
	st5.Generation = 5
	delete(st5.Revoked, "tok_0123456789ab")
	put(st5)
	mustSync(t, g, 5, true)
	l5, err := g.RevokedSince(nil)
	if err != nil || len(l5.Revoked) != 2 || verify(l5).To != head {
		t.Fatalf("generation 5 = %+v, %v", l5, err)
	}
	// A wiped Secret, and no word from the cell yet: the gateway drops
	// what it held and has no list to serve.
	f.set(func(f *fakeAPI) { f.code, f.data = 0, nil })
	if st := mustSync(t, g, 0, false); st.Phase != PhaseWaitingForCell {
		t.Fatalf("after a wipe: %+v", st)
	}
	if l, err := g.RevokedSince(nil); !errors.Is(err, ErrNotSigning) {
		t.Fatalf("after a wipe: %+v, %v", l, err)
	}
}

// A revoke is one change at the list's next version, written to the
// Secret before the gateway signs with it, and the next reader gets only
// that change. A version 3 state gets a root at the pass, written back as
// this build's version (#2004). Sent again
// it writes nothing; a lost race reads again. A Secret the next pass must
// change first is left alone.
func TestSignerRevoke(t *testing.T) {
	ring, f, clock := dataRing(t), emptySecret(), newClock()
	g := signerOn(t, f, ring, clock)
	ctx := context.Background()
	exp := clock.now().Unix() + 3600
	if _, err := g.Revoke(ctx, map[string]int64{testID(1): exp}); !errors.Is(err, ErrNotSigning) || f.writes() != 0 {
		t.Fatalf("an empty Secret: %v, %d writes", err, f.writes())
	}
	st := goodState()
	st.Version, st.Root = 3, nil
	st.ApprovalKeys = []ApprovalKey{{ID: TokenKeyIDBit | 3, Seed: key(10), Created: 1_800_000_000}}
	st.Revoked = map[string]int64{testID(0): exp}
	plain, err := json.Marshal(st)
	if err != nil {
		t.Fatal(err)
	}
	// Seal writes only this build's version; an older build wrote this.
	sealed, err := ring.EncryptWithAAD(plain, stateAAD("aerolvm/t-gateway-signer"))
	if err != nil {
		t.Fatal(err)
	}
	f.set(func(f *fakeAPI) { f.data = map[string]any{SecretDataKey: base64.StdEncoding.EncodeToString(sealed)} })
	mustSync(t, g, 4, true)
	// The pass gives it a root (#2004), and changes nothing else: it is
	// written back as this build's version at the next generation.
	before := f.writes()
	if rooted := stored(t, f, ring); before != 1 || rooted.Version != StateVersion || rooted.Generation != 5 || rooted.Root == nil ||
		!reflect.DeepEqual(rooted.TokenKeys, st.TokenKeys) || !reflect.DeepEqual(rooted.Revoked, st.Revoked) {
		t.Fatalf("a version 3 state with nothing to change: %d writes, %v", before, rooted.LogValue())
	}
	load := func() State {
		t.Helper()
		l, err := gateway(t, f, ring).Load(ctx)
		if err != nil {
			t.Fatal(err)
		}
		return l.State
	}
	// Eight zero bytes: the tag is still not 0.
	g.rand = bytes.NewReader(make([]byte, 8))
	if changed, err := g.Revoke(ctx, map[string]int64{testID(1): exp, testID(0): exp}); err != nil || !changed || f.writes() != before+1 {
		t.Fatalf("Revoke = %v, %v, %d writes", changed, err, f.writes()-before)
	}
	got := load()
	first := RevokedMark{Version: 1, Tag: 1}
	if got.Version != StateVersion || got.Generation != 6 || len(got.Revoked) != 2 || got.RevokedHead() != first {
		t.Fatalf("the Secret after a revoke: %+v", got)
	}
	if l, err := g.RevokedSince(nil); err != nil || l.To != first || len(l.Revoked) != 2 {
		t.Fatalf("the gateway does not sign with what it wrote: %+v, %v", l, err)
	}
	g.rand = nil
	if changed, err := g.Revoke(ctx, map[string]int64{testID(1): exp}); err != nil || changed || f.writes() != before+1 {
		t.Fatalf("the same revoke again: %v, %v, %d writes", changed, err, f.writes()-before)
	}
	// Another gateway writes between this one's read and its write.
	raced := false
	f.set(func(f *fakeAPI) {
		f.onPut = func() {
			if !raced {
				raced = true
				f.version++
			}
		}
	})
	if changed, err := g.Revoke(ctx, map[string]int64{testID(2): exp}); err != nil || !changed || !raced {
		t.Fatalf("after a lost race: %v, %v", changed, err)
	}
	f.set(func(f *fakeAPI) { f.onPut = nil })
	if l, err := g.RevokedSince(&first); err != nil || l.Full || l.From != first || len(l.Revoked) != 1 {
		t.Fatalf("the second revoke's change: %+v, %v", l, err)
	}
	for name, tc := range map[string]struct {
		add  map[string]int64
		rand io.Reader
		code int
		want error
	}{
		"not a token id": {map[string]int64{"nope": exp}, nil, 0, ErrInvalid},
		"no randomness":  {map[string]int64{testID(3): exp}, bytes.NewReader(nil), 0, io.EOF},
		"a failed read":  {map[string]int64{testID(3): exp}, nil, http.StatusForbidden, ErrDenied},
	} {
		w := f.writes()
		g.rand = tc.rand
		f.set(func(f *fakeAPI) { f.code = tc.code })
		if _, err := g.Revoke(ctx, tc.add); !errors.Is(err, tc.want) || f.writes() != w {
			t.Errorf("%s: %v, %d writes", name, err, f.writes()-w)
		}
	}
	g.rand = nil
	f.set(func(f *fakeAPI) { f.code = 0 })
	// A Secret put back below the generation the cell published (4): the
	// next pass writes a rotation above it. The Secret it held comes back
	// after, so the ring key case below meets only its own refusal.
	w := f.writes()
	older := goodState()
	older.Generation = 3
	sealedOld, _, err := Seal(ring, "aerolvm/t-gateway-signer", older)
	if err != nil {
		t.Fatal(err)
	}
	var held map[string]any
	f.set(func(f *fakeAPI) {
		held = f.data
		f.data = map[string]any{SecretDataKey: base64.StdEncoding.EncodeToString(sealedOld)}
	})
	if _, err := g.Revoke(ctx, map[string]int64{testID(3): exp}); !errors.Is(err, ErrNotSigning) || f.writes() != w {
		t.Fatalf("a Secret below the published generation: %v, %d writes", err, f.writes()-w)
	}
	f.set(func(f *fakeAPI) { f.data = held })
	// A ring promote this gateway took before its pass did: the Secret is
	// still sealed under the old key.
	if err := ring.SetRing([]secrets.RingKey{{ID: 0}, {ID: 1, Key: key(3), Current: true}}); err != nil {
		t.Fatal(err)
	}
	if _, err := g.Revoke(ctx, map[string]int64{testID(3): exp}); !errors.Is(err, ErrNotSigning) || f.writes() != w {
		t.Fatalf("a Secret under the old ring key: %v, %d writes", err, f.writes()-w)
	}
	// A newer build's state is that build's to write.
	newer := fmt.Sprintf(`{"version":%d,"generation":9,"root":{"seed":"KCgoKCgoKCgoKCgoKCgoKCgoKCgoKCgoKCgoKCgoKCg=","created":1800000000},"token_keys":[{"id":1073741826,"seed":"CAgICAgICAgICAgICAgICAgICAgICAgICAgICAgICAg=","created":1800080000}]}`, StateVersion+1)
	raw, err := ring.EncryptWithAAD([]byte(newer), stateAAD("aerolvm/t-gateway-signer"))
	if err != nil {
		t.Fatal(err)
	}
	f.set(func(f *fakeAPI) { f.data = map[string]any{SecretDataKey: base64.StdEncoding.EncodeToString(raw)} })
	if _, err := g.Revoke(ctx, map[string]int64{testID(3): exp}); !errors.Is(err, ErrNewerState) || f.writes() != w {
		t.Fatalf("a newer state: %v, %d writes", err, f.writes()-w)
	}
}

// A revoke past MaxListed is refused (ErrListFull) and writes nothing: the
// Secret stays one every gateway can read. The create cap keeps the lists
// at MaxRevoked, so only tokens a Secret restore left out of the made list
// take them past it, and only a run of such restores to MaxListed.
func TestSignerRevokeAtTheBound(t *testing.T) {
	ring, f, clock := dataRing(t), emptySecret(), newClock()
	g := signerOn(t, f, ring, clock)
	st := goodState()
	st.ApprovalKeys = []ApprovalKey{{ID: TokenKeyIDBit | 3, Seed: key(10), Created: 1_800_000_000}}
	st.Revoked = map[string]int64{}
	exp := clock.now().Unix() + 3600
	for i := range MaxListed {
		st.Revoked[testID(i)] = exp
	}
	sealed, _, err := Seal(ring, "aerolvm/t-gateway-signer", st)
	if err != nil {
		t.Fatal(err)
	}
	f.set(func(f *fakeAPI) { f.data = map[string]any{SecretDataKey: base64.StdEncoding.EncodeToString(sealed)} })
	mustSync(t, g, 4, true)
	w := f.writes()
	if _, err := g.Revoke(context.Background(), map[string]int64{testID(MaxListed): exp}); !errors.Is(err, ErrListFull) || f.writes() != w {
		t.Fatalf("a revoke past the bound: %v, %d writes", err, f.writes()-w)
	}
	// A listed token at a later expiry still fits.
	if changed, err := g.Revoke(context.Background(), map[string]int64{testID(0): exp + 1}); err != nil || !changed {
		t.Fatalf("a later expiry at the bound: %v, %v", changed, err)
	}
}

// A gateway that cannot read the Secret past FreshFor sends nothing to a
// reader ahead of its head, so readers that alternate between it and a
// fresh gateway do not fetch the full list at each read. It still sends
// the full list to a reader with no mark or one behind it, and the
// changes from a mark it holds. While fresh, a reader ahead of it gets the
// full list: that reader may be on a line a restore replaced.
func TestSignerRevokedStale(t *testing.T) {
	ring, f, clock := dataRing(t), emptySecret(), newClock()
	g := signerOn(t, f, ring, clock)
	st := goodState()
	st.ApprovalKeys = []ApprovalKey{{ID: TokenKeyIDBit | 3, Seed: key(10), Created: 1_800_000_000}}
	exp := clock.now().Unix() + 3600
	st, _, _ = st.addRevoked(map[string]int64{testID(1): exp}, 5)
	st, _, _ = st.addRevoked(map[string]int64{testID(2): exp}, 6)
	sealed, _, err := Seal(ring, "aerolvm/t-gateway-signer", st)
	if err != nil {
		t.Fatal(err)
	}
	f.set(func(f *fakeAPI) { f.data = map[string]any{SecretDataKey: base64.StdEncoding.EncodeToString(sealed)} })
	mustSync(t, g, 4, true)
	head, first := st.RevokedHead(), st.RevokedLog[0].RevokedMark
	ahead, behind := RevokedMark{Version: head.Version + 1, Tag: 9}, RevokedMark{Version: 1, Tag: 9}
	check := func(when string, after *RevokedMark, want RevokedAnswer) {
		t.Helper()
		l, err := g.RevokedSince(after)
		if err != nil || l.RevokedAnswer != want || (l.Signed == nil) != (want == RevokedAnswer{}) {
			t.Fatalf("%s, after %v: %+v, %v; want %+v", when, after, l.RevokedAnswer, err, want)
		}
	}
	full := RevokedAnswer{Full: true, To: head}
	check("fresh", &ahead, full)
	f.set(func(f *fakeAPI) { f.code = http.StatusInternalServerError })
	clock.add(FreshFor + time.Minute)
	if _, err := g.Sync(context.Background(), 4, true); err == nil {
		t.Fatal("a failed read passed")
	}
	check("stale", &ahead, RevokedAnswer{})
	check("stale", &behind, full)
	// The head's number on another line is not ahead.
	check("stale", &RevokedMark{Version: head.Version, Tag: 9}, full)
	check("stale", nil, full)
	check("stale", &first, RevokedAnswer{From: first, To: head})
}

// A signer keeps at most maxRevokedSignatures answers per generation, so
// readers spread over every mark of a full log cannot grow it; every
// answer still verifies after the cache is cleared.
func TestSignerRevokedCacheBound(t *testing.T) {
	ring, f, clock := dataRing(t), emptySecret(), newClock()
	g := signerOn(t, f, ring, clock)
	st := goodState()
	st.ApprovalKeys = []ApprovalKey{{ID: TokenKeyIDBit | 3, Seed: key(10), Created: 1_800_000_000}}
	for i := range maxRevokedSignatures + 4 {
		st, _, _ = st.addRevoked(map[string]int64{fmt.Sprintf("tok_%012d", i): clock.now().Unix() + 3600}, uint64(i+1))
	}
	sealed, _, err := Seal(ring, "aerolvm/t-gateway-signer", st)
	if err != nil {
		t.Fatal(err)
	}
	f.set(func(f *fakeAPI) { f.data = map[string]any{SecretDataKey: base64.StdEncoding.EncodeToString(sealed)} })
	mustSync(t, g, 4, true)
	ks := rootSet(t, g)
	for _, c := range st.RevokedLog[:len(st.RevokedLog)-1] {
		l, err := g.RevokedSince(&c.RevokedMark)
		if err != nil {
			t.Fatal(err)
		}
		if a, err := VerifyRevoked(ks, l.Revoked, l.Signed); err != nil || a.From != c.RevokedMark {
			t.Fatalf("from %+v: %+v, %v", c.RevokedMark, a, err)
		}
		if n := len(g.revoked.signed); n > maxRevokedSignatures {
			t.Fatalf("%d signatures kept", n)
		}
	}
}

// A rotation keeps a live approval key on its way out, drops one that has
// ended, and adds a current key when none is left. A key it cannot make
// fails the whole write.
func TestRotateApprovalKeys(t *testing.T) {
	now := time.Unix(1_900_000_000, 0)
	st := goodState()
	st.ApprovalKeys = []ApprovalKey{
		{ID: TokenKeyIDBit | 1, Seed: key(9), Created: 1, NotAfter: now.Unix()}, // ended now
		{ID: TokenKeyIDBit | 3, Seed: key(10), Created: 2},
	}
	next, err := rotate(st, 5, now, testMaxTTL, bytes.NewReader(key(5)))
	if err != nil || len(next.ApprovalKeys) != 1 || next.ApprovalKeys[0].ID != TokenKeyIDBit|3 {
		t.Fatalf("rotate = %v, %v", next.ApprovalKeys, err)
	}
	st.ApprovalKeys = []ApprovalKey{{ID: TokenKeyIDBit | 1, Seed: key(9), Created: 1, NotAfter: now.Unix() + 60}}
	next, err = rotate(st, 5, now, testMaxTTL, bytes.NewReader(append(key(5), key(6)...)))
	if err != nil || len(next.ApprovalKeys) != 2 || next.ApprovalKeys[1].ID != TokenKeyIDBit|5 || next.ApprovalKeys[1].NotAfter != 0 {
		t.Fatalf("rotate with no current approval key = %v, %v", next.ApprovalKeys, err)
	}
	// One key's worth of randomness: the token key is made, the approval
	// key is not, and nothing is returned.
	if _, err := rotate(goodState(), 5, now, testMaxTTL, bytes.NewReader(key(5))); err == nil {
		t.Fatal("a rotation that could not make its approval key")
	}
	if _, err := firstState(1, now, bytes.NewReader(key(1))); err == nil {
		t.Fatal("a first state that could not make its approval key")
	}
}

// #2088 r1 P2-2: a revoke first drops the tokens PruneGrace past their
// expiry, so a list full of dead entries still takes a live one. A token
// within the grace stays. Two passes a day apart drop nothing: only a
// revoke writes the list.
func TestSignerRevokeDrainsTheList(t *testing.T) {
	ring, f, clock := dataRing(t), emptySecret(), newClock()
	g := signerOn(t, f, ring, clock)
	st := goodState()
	st.ApprovalKeys = []ApprovalKey{{ID: TokenKeyIDBit | 3, Seed: key(10), Created: 1_800_000_000}}
	st.Revoked = map[string]int64{}
	for i := range MaxListed {
		st.Revoked[testID(i)] = clock.now().Unix() - 3600
	}
	sealed, _, err := Seal(ring, "aerolvm/t-gateway-signer", st)
	if err != nil {
		t.Fatal(err)
	}
	f.set(func(f *fakeAPI) { f.data = map[string]any{SecretDataKey: base64.StdEncoding.EncodeToString(sealed)} })
	mustSync(t, g, 4, true)
	clock.add(24 * time.Hour)
	mustSync(t, g, 4, true)
	// The list is at its bound, every token in it long expired: a token
	// that expires now still goes in, and stays through the grace.
	inGrace := testID(MaxListed)
	if changed, err := g.Revoke(context.Background(), map[string]int64{inGrace: clock.now().Unix()}); err != nil || !changed {
		t.Fatalf("a revoke at the bound of dead entries: %v, %v", changed, err)
	}
	clock.add(PruneGrace - time.Second)
	live := testID(MaxListed + 1)
	w := f.writes()
	if changed, err := g.Revoke(context.Background(), map[string]int64{live: clock.now().Unix() + 3600}); err != nil || !changed || f.writes() != w+1 {
		t.Fatalf("a live token: %v, %v, %d writes", changed, err, f.writes()-w)
	}
	l, err := gateway(t, f, ring).Load(context.Background())
	if err != nil || len(l.State.Revoked) != 2 || l.State.Revoked[inGrace] == 0 || l.State.Revoked[live] == 0 {
		t.Fatalf("the list after the revokes: %d tokens, %v", len(l.State.Revoked), err)
	}
}

// #2088 r1 P2-1: a revoke on a Secret restored below the generation the
// cell holds is refused, so the next pass still sees the rollback and
// rotates above it (ResetRolledBack).
func TestSignerRevokeWaitsForARollback(t *testing.T) {
	ring, f, clock := dataRing(t), emptySecret(), newClock()
	g := signerOn(t, f, ring, clock)
	st := goodState()
	st.Generation = 5
	st.ApprovalKeys = []ApprovalKey{{ID: TokenKeyIDBit | 3, Seed: key(10), Created: 1_800_000_000}}
	sealed, _, err := Seal(ring, "aerolvm/t-gateway-signer", st)
	if err != nil {
		t.Fatal(err)
	}
	f.set(func(f *fakeAPI) { f.data = map[string]any{SecretDataKey: base64.StdEncoding.EncodeToString(sealed)} })
	mustSync(t, g, 5, true)
	old := st.clone()
	old.Generation = 4
	sealedOld, _, err := Seal(ring, "aerolvm/t-gateway-signer", old)
	if err != nil {
		t.Fatal(err)
	}
	f.set(func(f *fakeAPI) { f.data = map[string]any{SecretDataKey: base64.StdEncoding.EncodeToString(sealedOld)} })
	w := f.writes()
	if _, err := g.Revoke(context.Background(), map[string]int64{testID(1): clock.now().Unix() + 3600}); !errors.Is(err, ErrNotSigning) || f.writes() != w {
		t.Fatalf("a revoke on the rolled-back Secret: %v, %d writes", err, f.writes()-w)
	}
	if s := mustSync(t, g, 5, true); s.Reset != ResetRolledBack || s.Generation != 6 {
		t.Fatalf("the pass after it: reset %q, generation %d", s.Reset, s.Generation)
	}
}
