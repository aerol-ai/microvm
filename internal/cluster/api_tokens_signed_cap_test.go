package cluster

import (
	"context"
	"errors"
	"fmt"
	"testing"
	"time"

	"github.com/aerol-ai/microvm/internal/identity"
)

// Regression tests for the leader's cap on live signed API token records
// (#2099 review P3-19; CLAUDE.md "Cluster mode is fragile"). The leader
// counts the live records a remote cell's gateways signed before it
// proposes a new one, and refuses it at MaxLiveSignedTokens with no log
// entry. Nothing changes in the apply, so the log replays the same on
// every build. Unsigned records, revokes and a retry of a stored record
// are never capped.

// fillTokens puts n records straight into f's token state, as applied
// entries would: signed or not, live or expired at now. Going around Raft
// keeps the test fast at the cap's size.
func fillTokens(f *placementFSM, from, n int, signed bool, expires time.Time) {
	s := f.apiTokens()
	s.mu.Lock()
	defer s.mu.Unlock()
	for i := from; i < from+n; i++ {
		rec := identity.TokenRecord{ID: fmt.Sprintf("tok_%012d", i), Name: fmt.Sprintf("t%d", i), ExpiresAt: expires}
		if signed {
			rec.Signed = []byte("sig")
		}
		s.byID[rec.ID] = &rec
		s.byName[rec.NameKey()] = rec.ID
	}
}

// TestSignedTokenCap is the rule on one FSM: only live signed records
// count, and only a new signed record is refused.
func TestSignedTokenCap(t *testing.T) {
	now := time.Now()
	live, expired := now.Add(time.Hour), now.Add(-time.Minute)
	signedNew := identity.TokenRecord{ID: "tok_new000000001", Signed: []byte("sig"), ExpiresAt: live}
	unsignedNew := identity.TokenRecord{ID: "tok_new000000002", ExpiresAt: live}
	held := identity.TokenRecord{ID: fmt.Sprintf("tok_%012d", 0), Signed: []byte("sig"), ExpiresAt: live}
	for _, tc := range []struct {
		name                             string
		liveSigned, expiredSigned, plain int
		rec                              identity.TokenRecord
		refused                          bool
	}{
		{"one below the cap", MaxLiveSignedTokens - 1, 0, 0, signedNew, false},
		{"at the cap", MaxLiveSignedTokens, 0, 0, signedNew, true},
		{"at the cap, an unsigned record", MaxLiveSignedTokens, 0, 0, unsignedNew, false},
		{"at the cap, a retry of a stored record", MaxLiveSignedTokens, 0, 0, held, false},
		{"expired records do not count", MaxLiveSignedTokens - 1, 50, 0, signedNew, false},
		{"unsigned records do not count", MaxLiveSignedTokens - 1, 0, 50, signedNew, false},
	} {
		f := newPlacementFSM()
		fillTokens(f, 0, tc.liveSigned, true, live)
		fillTokens(f, tc.liveSigned, tc.expiredSigned, true, expired)
		fillTokens(f, tc.liveSigned+tc.expiredSigned, tc.plain, false, live)
		err := (&Cluster{fsm: f}).checkSignedTokenCap(tc.rec, now)
		if tc.refused != errors.Is(err, ErrAPITokenSignedLimit) || !tc.refused && err != nil {
			t.Errorf("%s: %v", tc.name, err)
		}
	}
}

// TestSignedTokenCapOnTheLeader: through WriteAPIToken, a signed create
// at the cap is refused before the proposal, so it takes no log entry; a
// revoke makes room again. The verdict survives the forwarding hops.
func TestSignedTokenCapOnTheLeader(t *testing.T) {
	if testing.Short() {
		t.Skip("starts a raft node")
	}
	c, cleanup := newTestCluster(t, "signed-cap", true, nil)
	defer cleanup()
	waitForLeader(t, c, 10*time.Second)
	ctx := context.Background()
	c.reconcileActiveVersion(ctx)
	fillTokens(c.fsm, 0, MaxLiveSignedTokens-1, true, time.Now().Add(time.Hour))
	last := signedRecord(t, "last", "sig")
	if _, err := c.WriteAPIToken(ctx, APITokenWriteRequest{Token: last}); err != nil {
		t.Fatalf("the last one under the cap: %v", err)
	}
	before, err := c.raft.logStore.LastIndex()
	if err != nil {
		t.Fatal(err)
	}
	over := signedRecord(t, "over", "sig")
	if _, err := c.WriteAPIToken(ctx, APITokenWriteRequest{Token: over}); !errors.Is(err, ErrAPITokenSignedLimit) {
		t.Fatalf("over the cap: %v", err)
	}
	if after, _ := c.raft.logStore.LastIndex(); after != before {
		t.Fatalf("a refused create took %d log entries", after-before)
	}
	if _, found, _ := c.LookupToken(over.ID); found {
		t.Fatal("a refused create was stored")
	}
	if _, err := c.WriteAPIToken(ctx, APITokenWriteRequest{Token: last}); err != nil {
		t.Fatalf("a retry of a stored create at the cap: %v", err)
	}
	if _, err := c.WriteAPIToken(ctx, APITokenWriteRequest{Token: newTokenRecord(t, "own", "payments", "runner")}); err != nil {
		t.Fatalf("an unsigned create at the cap: %v", err)
	}
	if _, err := c.WriteAPIToken(ctx, APITokenWriteRequest{Delete: true, ID: last.ID, SignedOnly: true}); err != nil {
		t.Fatal(err)
	}
	if _, err := c.WriteAPIToken(ctx, APITokenWriteRequest{Token: over}); err != nil {
		t.Fatalf("after a revoke: %v", err)
	}

	out := APITokenWriteOutcome(fmt.Errorf("%w: 20000 live", ErrAPITokenSignedLimit))
	if out.Code != apiTokenCodeSignedLimit || !errors.Is(out.err(), ErrAPITokenSignedLimit) {
		t.Fatalf("outcome %+v, back %v", out, out.err())
	}
}
