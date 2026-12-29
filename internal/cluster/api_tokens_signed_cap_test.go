package cluster

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"testing"
	"time"

	"github.com/hashicorp/raft"

	"github.com/aerol-ai/microvm/internal/identity"
	"github.com/aerol-ai/microvm/pkg/controlplane"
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
		s.signed += signedCount(&rec)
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

// signedSum is apiTokenState.signed worked out again from the table.
func signedSum(s *apiTokenState) int {
	s.mu.RLock()
	defer s.mu.RUnlock()
	n := 0
	for _, rec := range s.byID {
		if len(rec.Signed) > 0 {
			n++
		}
	}
	return n
}

// TestSignedTokenCapReadsTheCount (#2162): below the cap the check reads
// the running count and no record; at the cap it counts the live records,
// so a record that expired before the sweep took it never holds a create
// back. Each case sets the count by hand to tell the two apart: a table
// with max live signed records and a count one short is "not full", which
// only a check that did not scan can answer.
func TestSignedTokenCapReadsTheCount(t *testing.T) {
	const max = 100
	now := time.Now()
	live, expired := now.Add(time.Hour), now.Add(-time.Minute)
	for _, tc := range []struct {
		name                string
		liveSigned, expSign int
		count               int
		wantN               int
		wantFull            bool
	}{
		{"below the cap: the count, no scan", max, 0, max - 1, max - 1, false},
		{"empty", 0, 0, 0, 0, false},
		{"at the cap: a scan", max, 0, max, max, true},
		{"at the cap, one expired: the scan finds room", max - 1, 1, max, max - 1, false},
		{"over the cap, a sweep owed: still full", max, 10, max + 10, max, true},
	} {
		f := newPlacementFSM()
		fillTokens(f, 0, tc.liveSigned, true, live)
		fillTokens(f, tc.liveSigned, tc.expSign, true, expired)
		s := f.apiTokens()
		s.signed = tc.count
		n, full := s.liveSignedAtCap(now, max)
		if n != tc.wantN || full != tc.wantFull {
			t.Errorf("%s: (%d, %v), want (%d, %v)", tc.name, n, full, tc.wantN, tc.wantFull)
		}
	}
}

// TestSignedTokenCountReplay (#2162): the running count of signed records
// matches a recount after each write a signed record meets (a create, a
// retry, a refused create, a first use, a revoke, the sweep's delete), on
// a full replay and after a snapshot cut at every index. The count is not
// in the snapshot, so a restore counts again and a replay from there
// lands on the same number as the node that never restarted.
func TestSignedTokenCountReplay(t *testing.T) {
	a := signedRecord(t, "a", "sig-a")
	b := signedRecord(t, "b", "sig-b")
	c := signedRecord(t, "c", "sig-c")
	plain := newTokenRecord(t, "plain", "payments", controlplane.RoleRunner)
	taken := signedRecord(t, "a", "sig-other") // a's name: refused
	log := []command{
		{Op: opSetActiveVersion, ActiveVersion: &ActiveVersionCommand{FV: signedTokensFSMOpsVersion - 1}},
		{Op: opPutAPIToken, APIToken: &a}, // refused: below the version
		// The active version moves by compare-and-set: ExpectFV is the one
		// before, or the write is refused and every later put with it.
		{Op: opSetActiveVersion, ActiveVersion: &ActiveVersionCommand{FV: apiTokenFirstUseFSMOpsVersion, ExpectFV: signedTokensFSMOpsVersion - 1}},
		{Op: opPutAPIToken, APIToken: &a},
		{Op: opPutAPIToken, APIToken: &a}, // a retry
		{Op: opPutAPIToken, APIToken: &b},
		{Op: opPutAPIToken, APIToken: &plain},
		{Op: opPutAPIToken, APIToken: &taken},
		{Op: opPutAPIToken, APIToken: &c},
		{Op: opMarkAPITokenFirstUse, APITokenFirstUse: &APITokenFirstUse{ID: a.ID, SecretHash: a.SecretHash, AtUnixNano: 7}},
		{Op: opDeleteAPIToken, APITokenID: b.ID},
		{Op: opDeleteAPIToken, APITokenID: b.ID},                        // already gone
		{Op: opDeleteAPIToken, APITokenID: c.ID, APITokenExpired: true}, // the sweep
		{Op: opDeleteAPIToken, APITokenID: plain.ID},
	}
	// wantAfter[i] is the count once entry i has applied.
	wantAfter := []int{0, 0, 0, 1, 1, 2, 2, 2, 3, 3, 2, 2, 1, 1}
	run := func(f *placementFSM, from, to int) {
		t.Helper()
		for i := from; i < to; i++ {
			cmd := log[i]
			cmd.StampUnixNano = tokenTestEpoch.UnixNano()
			data, err := encodeCommand(cmd)
			if err != nil {
				t.Fatal(err)
			}
			f.Apply(&raft.Log{Index: uint64(i + 1), Data: data})
			if s := f.apiTokens(); s.signed != signedSum(s) || s.signed != wantAfter[i] {
				t.Fatalf("after entry %d: count %d, recount %d, want %d", i, s.signed, signedSum(s), wantAfter[i])
			}
		}
	}
	full := newPlacementFSM()
	run(full, 0, len(log))
	if got, _ := full.apiTokens().lookup(a.ID); got.FirstUsedAt.IsZero() {
		t.Fatal("the first use did not land, so the replay misses that write")
	}
	for cut := 0; cut <= len(log); cut++ {
		head := newPlacementFSM()
		run(head, 0, cut)
		snap, err := head.Snapshot()
		if err != nil {
			t.Fatal(err)
		}
		sink := &memSnapshotSink{}
		if err := snap.Persist(sink); err != nil {
			t.Fatal(err)
		}
		resumed := newPlacementFSM()
		resumed.apiTokens().signed = 99 // a stale count the restore must replace
		if err := resumed.Restore(io.NopCloser(bytes.NewReader(sink.Bytes()))); err != nil {
			t.Fatal(err)
		}
		if s := resumed.apiTokens(); s.signed != signedSum(s) {
			t.Fatalf("cut at %d: restored count %d, recount %d", cut, s.signed, signedSum(s))
		}
		run(resumed, cut, len(log))
		if got, want := resumed.apiTokens().signed, full.apiTokens().signed; got != want {
			t.Fatalf("cut at %d: count %d, the full replay's %d", cut, got, want)
		}
	}
}
