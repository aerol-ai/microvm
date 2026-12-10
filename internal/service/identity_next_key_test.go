package service

import (
	"context"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/aerol-ai/microvm/internal/cloudidentity"
)

// Regression tests for the next signing key (identity.go): published in
// the JWKS before it signs, made active only by a rotation at or after its
// lead time, and written in a cluster only once every member knows it
// (CLAUDE.md "Cluster mode is fragile").

// In a cluster, no node writes a next key while a member runs a build that
// does not know it: a rotation makes a key that signs at once, as before.
// Once the gate opens the leader's upkeep publishes one, and a rotation
// waits its lead out. A node whose view of the gate is shut again still
// waits: the set holds a next key, which the FSM took only at that
// version.
func TestIdentityNextKeyWaitsForEveryClusterMember(t *testing.T) {
	shared := newFakeIdentityCluster()
	h := clusterIdentityNode(t, shared, nil)
	h.svc.cfg.IdentityKeyLead = cloudidentity.DefaultNextKeyLead
	now := time.Unix(1_800_000_000, 0)
	h.svc.identity.now = func() time.Time { return now }
	ctx := adminCtx()
	if err := h.svc.EnsureIdentityKeysReady(ctx); err != nil {
		t.Fatal(err)
	}
	if set := shared.keySet(); len(set.Keys) != 1 || set.HasPending() {
		t.Fatalf("a cluster node's start = %d keys, want the first key only: the leader adds the next key", len(set.Keys))
	}
	first, _ := shared.keySet().Active()

	// A member on an older build.
	if added, err := h.svc.ensureIdentityNextKey(ctx); err != nil || added {
		t.Fatalf("next key with the gate shut = %v %v", added, err)
	}
	out, err := h.svc.RotateIdentityKey(ctx, "")
	if err != nil || out.ActiveKeyID == first.ID || out.NextKeyID != "" || shared.keySet().HasPending() {
		t.Fatalf("rotation with the gate shut = %+v %v, want a new active key and no next key", out, err)
	}
	second := out.ActiveKeyID

	// Every member knows it.
	shared.setPendingKeys(true)
	if added, err := h.svc.ensureIdentityNextKey(ctx); err != nil || !added {
		t.Fatalf("next key with the gate open = %v %v", added, err)
	}
	gen := shared.keySet().Generation
	if added, err := h.svc.ensureIdentityNextKey(ctx); err != nil || added || shared.keySet().Generation != gen {
		t.Fatalf("a second upkeep pass wrote: %v %v", added, err)
	}
	next, _ := shared.keySet().Pending()
	if !strings.Contains(string(h.jwks(t)), next.ID) {
		t.Fatal("the next key is not in the JWKS")
	}
	if _, err := h.svc.RotateIdentityKey(ctx, ""); !errors.Is(err, cloudidentity.ErrNextKeyNotReady) {
		t.Fatalf("rotation inside the lead = %v", err)
	}
	shared.setPendingKeys(false)
	if _, err := h.svc.RotateIdentityKey(ctx, ""); !errors.Is(err, cloudidentity.ErrNextKeyNotReady) {
		t.Fatalf("rotation with the gate shut again = %v, want it to wait as well", err)
	}
	if active, _ := shared.keySet().Active(); active.ID != second {
		t.Fatalf("active = %s, want %s", active.ID, second)
	}
	now = now.Add(cloudidentity.DefaultNextKeyLead)
	out, err = h.svc.RotateIdentityKey(ctx, "")
	if err != nil || out.ActiveKeyID != next.ID || out.NextKeyID == "" || out.NextKeyID == next.ID {
		t.Fatalf("rotation after the lead = %+v %v", out, err)
	}
}

// The switch to server signing goes through the next key once every member
// knows it: the leader publishes a key only servers hold (replacing a next
// key sealed with the ring, which workers hold), the ring-sealed key keeps
// signing on servers for the lead time, and then the servers' key takes
// over. Before the gate opens the switch is at once, as before
// (TestIdentityOnceServersSign).
func TestServerSigningSwitchPublishesTheServersKeyFirst(t *testing.T) {
	h, worker, srv, _ := identityPair(t)
	h.svc.cfg.IdentityKeyLead = cloudidentity.DefaultNextKeyLead
	now := time.Now()
	h.svc.identity.now = func() time.Time { return now }
	ctx := context.Background()
	if err := h.svc.EnsureIdentityKeysReady(ctx); err != nil {
		t.Fatal(err)
	}
	set, _ := h.st.ReadIdentityKeys(ctx)
	ring, _ := set.Active()
	if err := h.svc.UpkeepServerIdentityKeys(ctx); err != nil {
		t.Fatal(err)
	}
	if again, _ := h.st.ReadIdentityKeys(ctx); again.Generation != set.Generation {
		t.Fatal("the upkeep wrote a next key with the gate shut")
	}
	srv.mu.Lock()
	srv.pendingKeys = true
	srv.mu.Unlock()
	if err := h.svc.UpkeepServerIdentityKeys(ctx); err != nil {
		t.Fatal(err)
	}
	set, _ = h.st.ReadIdentityKeys(ctx)
	ringNext, ok := set.Pending()
	if !ok || ringNext.Seal != "" {
		t.Fatalf("the next key before servers sign = %+v %v, want one sealed with the ring", ringNext, ok)
	}

	turnOnServerSigning(t, h.svc, time.Now())
	if err := h.svc.UpkeepServerIdentityKeys(ctx); err != nil {
		t.Fatal(err)
	}
	set, _ = h.st.ReadIdentityKeys(ctx)
	active, _ := set.Active()
	serversNext, _ := set.Pending()
	if active.ID != ring.ID || serversNext.Seal != cloudidentity.SealServer || serversNext.ID == ringNext.ID || len(set.Keys) != 2 {
		t.Fatalf("after the switch: active %s, next %s sealed %q, %d keys; want the ring key still active and a servers' next key in place of the ring's",
			active.ID, serversNext.ID, serversNext.Seal, len(set.Keys))
	}
	jwks := string(h.jwks(t))
	if !strings.Contains(jwks, serversNext.ID) || strings.Contains(jwks, ringNext.ID) {
		t.Fatal("the JWKS does not list the servers' next key, or still lists the ring's")
	}
	if signer, err := h.svc.currentIdentitySigner(ctx); err != nil || signer.signer.KeyID != ring.ID {
		t.Fatalf("signing inside the lead with %s (%v), want the ring key", signer.signer.KeyID, err)
	}
	gen := set.Generation
	if err := h.svc.UpkeepServerIdentityKeys(ctx); err != nil {
		t.Fatal(err)
	}
	if again, _ := h.st.ReadIdentityKeys(ctx); again.Generation != gen {
		t.Fatal("an upkeep pass inside the lead wrote")
	}

	now = now.Add(cloudidentity.DefaultNextKeyLead)
	if err := h.svc.UpkeepServerIdentityKeys(ctx); err != nil {
		t.Fatal(err)
	}
	set, _ = h.st.ReadIdentityKeys(ctx)
	active, _ = set.Active()
	after, _ := set.Pending()
	if active.ID != serversNext.ID || active.Seal != cloudidentity.SealServer || after.Seal != cloudidentity.SealServer || after.ID == serversNext.ID {
		t.Fatalf("after the lead: active %s sealed %q, next sealed %q", active.ID, active.Seal, after.Seal)
	}
	if !strings.Contains(string(h.jwks(t)), ring.ID) {
		t.Fatal("the ring key left the JWKS at once; it stays for its two hours")
	}
	if _, err := worker.openIdentityKey(active); err == nil {
		t.Fatal("a worker opened the servers' key")
	}
	h.svc.identity.signer.Store(nil)
	if signer, err := h.svc.currentIdentitySigner(ctx); err != nil || signer.signer.KeyID != serversNext.ID {
		t.Fatalf("signing after the lead with %s (%v)", signer.signer.KeyID, err)
	}

	// Only the leader keeps the keys, and a worker never adds one.
	if added, err := worker.ensureIdentityNextKey(ctx); added || err != nil {
		t.Fatalf("a worker's next key = %v %v", added, err)
	}
	last, _ := h.st.ReadIdentityKeys(ctx)
	srv.leader = false
	now = now.Add(cloudidentity.DefaultNextKeyLead)
	if err := h.svc.UpkeepServerIdentityKeys(ctx); err != nil {
		t.Fatal(err)
	}
	if again, _ := h.st.ReadIdentityKeys(ctx); again.Generation != last.Generation {
		t.Fatal("a server that is not the leader kept the keys")
	}
	srv.leader = true
	h.svc.identity.backend = &failingKeyReads{identityBackend: h.st}
	if err := h.svc.UpkeepServerIdentityKeys(ctx); err == nil {
		t.Fatal("an upkeep that cannot read the keys = nil")
	}
	h.svc.identity.backend = h.st
}

// A lost seed keeps today's rule: no server can open the active key, so
// nothing can sign, and a new key signs at once. The next key, sealed with
// the same seed, is replaced in the same write.
func TestUpkeepLostSeedMakesAKeyThatSignsAtOnce(t *testing.T) {
	h, _, srv, _ := identityPair(t)
	srv.mu.Lock()
	srv.pendingKeys = true
	srv.mu.Unlock()
	ctx := context.Background()
	if err := h.svc.EnsureIdentityKeysReady(ctx); err != nil {
		t.Fatal(err)
	}
	turnOnServerSigning(t, h.svc, time.Now())
	// The harness lead is a nanosecond: the first pass publishes the
	// servers' next key, the second makes it active.
	for i := 0; i < 2; i++ {
		if err := h.svc.UpkeepServerIdentityKeys(ctx); err != nil {
			t.Fatal(err)
		}
		time.Sleep(time.Millisecond)
	}
	set, _ := h.st.ReadIdentityKeys(ctx)
	sealed, _ := set.Active()
	sealedNext, ok := set.Pending()
	if sealed.Seal != cloudidentity.SealServer || !ok || sealedNext.Seal != cloudidentity.SealServer {
		t.Fatalf("before the seed is lost: %+v", set.Keys)
	}
	srv.mu.Lock()
	srv.rec = nil
	srv.mu.Unlock()
	turnOnServerSigning(t, h.svc, time.Now())
	if err := h.svc.UpkeepServerIdentityKeys(ctx); err != nil {
		t.Fatal(err)
	}
	after, _ := h.st.ReadIdentityKeys(ctx)
	active, _ := after.Active()
	next, _ := after.Pending()
	if active.ID == sealed.ID || active.ID == sealedNext.ID || next.ID == sealedNext.ID {
		t.Fatalf("not replaced: active %s, next %s", active.ID, next.ID)
	}
	for _, k := range []cloudidentity.KeyRecord{active, next} {
		if _, err := h.svc.openIdentityKey(k); err != nil {
			t.Fatalf("key %s does not open: %v", k.ID, err)
		}
	}
	if !strings.Contains(string(h.jwks(t)), sealed.ID) {
		t.Fatal("the lost key left the JWKS at once; tokens it signed still verify for two hours")
	}
	if err := h.svc.UpkeepServerIdentityKeys(ctx); err != nil {
		t.Fatal(err)
	}
	if again, _ := h.st.ReadIdentityKeys(ctx); again.Generation != after.Generation {
		t.Fatal("keys that open were replaced")
	}
}

// A rotation never makes a next key active that this node cannot open, or
// whose time lies further ahead than any lead allows: it publishes a new
// one in its place and waits that one's lead out. A set with no next key at
// all (written before next keys) is the same.
func TestRotateIdentityKeyPublishesAMissingNextKey(t *testing.T) {
	h := newIdentityHarness(t)
	h.svc.cfg.IdentityKeyLead = cloudidentity.DefaultNextKeyLead
	now := time.Unix(1_800_000_000, 0)
	h.svc.identity.now = func() time.Time { return now }
	ctx := adminCtx()
	if err := h.svc.EnsureIdentityKeysReady(ctx); err != nil {
		t.Fatal(err)
	}
	set, _ := h.st.ReadIdentityKeys(ctx)
	active, _ := set.Active()
	foreign, err := cloudidentity.NewKeyRecord(mustRSAKey(t), now, newTestCipher(t).EncryptWithAAD)
	if err != nil {
		t.Fatal(err)
	}
	foreign.NotBeforeUnixNano = now.Add(-time.Hour).UnixNano()
	withForeign, err := set.WithPending(foreign, now)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := h.st.WriteIdentityKeys(ctx, set.Generation, withForeign.Keys); err != nil {
		t.Fatal(err)
	}
	// A next key that opens, stamped by a node whose clock ran a day and
	// more ahead: it would hold every rotation off until then.
	farAhead, err := cloudidentity.NewKeyRecord(mustRSAKey(t), now, h.svc.cipher.EncryptWithAAD)
	if err != nil {
		t.Fatal(err)
	}
	farAhead.NotBeforeUnixNano = now.Add(cloudidentity.MaxNextKeyLead + time.Hour).UnixNano()
	withFarAhead, err := set.WithPending(farAhead, now)
	if err != nil {
		t.Fatal(err)
	}
	for name, keys := range map[string][]cloudidentity.KeyRecord{
		"a next key this node cannot open":       withForeign.Keys,
		"no next key":                            {active},
		"a next key further ahead than any lead": withFarAhead.Keys,
	} {
		cur, _ := h.st.ReadIdentityKeys(ctx)
		if _, err := h.st.WriteIdentityKeys(ctx, cur.Generation, keys); err != nil {
			t.Fatal(err)
		}
		h.svc.identity.signer.Store(nil)
		_, err := h.svc.RotateIdentityKey(ctx, "")
		if !errors.Is(err, cloudidentity.ErrNextKeyNotReady) {
			t.Fatalf("%s: rotation = %v, want ErrNextKeyNotReady", name, err)
		}
		got, _ := h.st.ReadIdentityKeys(ctx)
		stillActive, _ := got.Active()
		next, ok := got.Pending()
		if stillActive.ID != active.ID || !ok || next.ID == foreign.ID || next.ID == farAhead.ID || next.NotBeforeUnixNano != now.Add(cloudidentity.DefaultNextKeyLead).UnixNano() {
			t.Fatalf("%s: active %s, next %s (not before %d); want the same active key and a new next key", name, stillActive.ID, next.ID, next.NotBeforeUnixNano)
		}
		if signer, _ := h.svc.currentIdentitySigner(ctx); signer.signer.KeyID != active.ID {
			t.Fatalf("%s: signing with %s", name, signer.signer.KeyID)
		}
	}
}

// A next key that cannot be read, made or written fails the call and
// writes nothing that signs: the start still latches (the key that signs
// exists), a rotation answers the error, and a full key set refuses a new
// next key as it refuses a rotation.
func TestIdentityNextKeyFailures(t *testing.T) {
	h := newIdentityHarness(t)
	h.svc.cfg.IdentityKeyLead = cloudidentity.DefaultNextKeyLead
	ctx := adminCtx()
	if err := h.svc.EnsureIdentityKeysReady(ctx); err != nil {
		t.Fatal(err)
	}
	set, _ := h.st.ReadIdentityKeys(ctx)
	active, _ := set.Active()
	onlyActive := func() {
		t.Helper()
		cur, _ := h.st.ReadIdentityKeys(ctx)
		if _, err := h.st.WriteIdentityKeys(ctx, cur.Generation, []cloudidentity.KeyRecord{active}); err != nil {
			t.Fatal(err)
		}
	}
	onlyActive()
	// No key can be made on a node with no server key to seal it.
	cipher := h.svc.cipher
	for _, tc := range []struct {
		name     string
		backend  identityBackend
		noCipher bool
	}{
		{"the key set cannot be read", &failingKeyReads{identityBackend: h.st}, false},
		{"no key can be made", h.st, true},
		{"the write fails", &racingIdentityBackend{identityBackend: h.st, before: func() {}, fail: errors.New("disk full")}, false},
	} {
		h.svc.identity.backend = tc.backend
		if tc.noCipher {
			h.svc.cipher = nil
		}
		added, err := h.svc.ensureIdentityNextKey(ctx)
		if added || !errors.Is(err, ErrIdentityUnavailable) {
			t.Errorf("%s: next key = %v %v", tc.name, added, err)
		}
		h.svc.identity.backend, h.svc.cipher = nil, cipher
		if got, _ := h.st.ReadIdentityKeys(ctx); got.HasPending() {
			t.Fatalf("%s: a next key was written", tc.name)
		}
	}
	// A rotation that cannot make the next key, or a new key at once,
	// fails and changes nothing.
	before, _ := h.st.ReadIdentityKeys(ctx)
	h.svc.cipher = nil
	for name, now := range map[string]bool{"publish the next key": false, "a key at once": true} {
		if _, _, _, err := h.svc.rotateIdentityKey(ctx, "", now); !errors.Is(err, ErrIdentityUnavailable) {
			t.Errorf("rotation (%s) with no key to make = %v", name, err)
		}
	}
	h.svc.cipher = cipher
	if got, _ := h.st.ReadIdentityKeys(ctx); got.Generation != before.Generation {
		t.Fatal("a failed rotation wrote")
	}

	// The start logs a next key it could not write, and still latches.
	onlyActive()
	h.svc.identity.keysReady.Store(false)
	h.svc.identity.backend = &racingIdentityBackend{identityBackend: h.st, before: func() {}, fail: errors.New("disk full")}
	if err := h.svc.EnsureIdentityKeysReady(ctx); err != nil || !h.svc.identity.keysReady.Load() {
		t.Fatalf("start with a failed next key = %v, latched %v", err, h.svc.identity.keysReady.Load())
	}
	h.svc.identity.backend = nil

	// A full key set (the active key and seven retired keys inside their
	// window) has no room for a next key.
	full := []cloudidentity.KeyRecord{}
	now := time.Now()
	for i := 0; i < cloudidentity.MaxKeys-1; i++ {
		rec, err := cloudidentity.NewKeyRecord(mustRSAKey(t), now, h.svc.cipher.EncryptWithAAD)
		if err != nil {
			t.Fatal(err)
		}
		rec.RetiredUnixNano = now.UnixNano()
		full = append(full, rec)
	}
	cur, _ := h.st.ReadIdentityKeys(ctx)
	if _, err := h.st.WriteIdentityKeys(ctx, cur.Generation, append(full, active)); err != nil {
		t.Fatal(err)
	}
	if _, err := h.svc.ensureIdentityNextKey(ctx); !errors.Is(err, cloudidentity.ErrTooManyKeys) {
		t.Errorf("next key in a full set = %v", err)
	}
	if _, err := h.svc.RotateIdentityKey(ctx, ""); !errors.Is(err, cloudidentity.ErrTooManyKeys) {
		t.Errorf("rotation in a full set = %v", err)
	}
	if _, _, _, err := h.svc.rotateIdentityKey(ctx, "", true); !errors.Is(err, cloudidentity.ErrTooManyKeys) {
		t.Errorf("rotation at once in a full set = %v", err)
	}
}

// With the longest lead, a node whose clock is a little behind the one that
// added the next key reads its time as more than a day ahead. Inside
// identityNextKeyClockSkew it keeps the key; past it the key is read as
// stamped by a clock that jumped, and replaced.
func TestNextKeyAtTheLongestLeadAllowsClockSkew(t *testing.T) {
	h := newIdentityHarness(t)
	h.svc.cfg.IdentityKeyLead = cloudidentity.MaxNextKeyLead
	start := time.Unix(1_800_000_000, 0)
	now := start
	h.svc.identity.now = func() time.Time { return now }
	ctx := adminCtx()
	if err := h.svc.EnsureIdentityKeysReady(ctx); err != nil {
		t.Fatal(err)
	}
	set, _ := h.st.ReadIdentityKeys(ctx)
	next, ok := set.Pending()
	if !ok || next.NotBeforeUnixNano != start.Add(cloudidentity.MaxNextKeyLead).UnixNano() {
		t.Fatalf("next key = %+v %v", next.ID, ok)
	}
	for _, tc := range []struct {
		name    string
		behind  time.Duration
		replace bool
	}{
		{"a clock two minutes behind", 2 * time.Minute, false},
		{"a clock just inside the skew", identityNextKeyClockSkew, false},
		{"a clock ten minutes behind", 10 * time.Minute, true},
	} {
		now = start.Add(-tc.behind)
		before, _ := h.st.ReadIdentityKeys(ctx)
		added, err := h.svc.ensureIdentityNextKey(ctx)
		if err != nil || added != tc.replace {
			t.Fatalf("%s: replaced = %v %v, want %v", tc.name, added, err, tc.replace)
		}
		if !tc.replace {
			if _, err := h.svc.RotateIdentityKey(ctx, ""); !errors.Is(err, cloudidentity.ErrNextKeyNotReady) || !strings.Contains(err.Error(), next.ID) {
				t.Fatalf("%s: rotation = %v, want it to wait for %s", tc.name, err, next.ID)
			}
			if after, _ := h.st.ReadIdentityKeys(ctx); after.Generation != before.Generation {
				t.Fatalf("%s: the next key was replaced", tc.name)
			}
		}
	}
}
