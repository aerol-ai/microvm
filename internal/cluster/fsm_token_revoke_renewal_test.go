package cluster

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"
	"time"

	"github.com/hashicorp/raft"

	"github.com/aerol-ai/microvm/internal/identity"
	"github.com/aerol-ai/microvm/pkg/controlplane"
	"github.com/aerol-ai/microvm/pkg/identitywire"
)

// Regression tests for a revoke that ends the renewal still pending (the
// #2318 review's P2; CLAUDE.md "Cluster mode is fragile"): a revoke deletes
// the token's unused successor in the same apply, a used one stays, the
// expiry sweep leaves it, and a log from before the gate replays the same.

// sweep is the expiry sweep's delete of id.
func (l *tokenLog) sweep(id string) any {
	return l.apply(command{Op: opDeleteAPIToken, APITokenID: id, APITokenExpired: true})
}

func TestFSMTokenRevokeEndsPendingRenewal(t *testing.T) {
	type state struct{ old, next bool }
	for _, tc := range []struct {
		name string
		// steps run after the old token and its successor are stored; the
		// last one's answer is checked.
		steps     func(l *tokenLog, old, next identity.TokenRecord) any
		ended     bool // the answer names the successor
		unchanged bool // the last step changed nothing
		want      state
	}{
		{name: "a revoke ends the unused successor", ended: true,
			steps: func(l *tokenLog, old, _ identity.TokenRecord) any { return l.del(old.ID) }},
		{name: "the sweep leaves it", want: state{next: true},
			steps: func(l *tokenLog, old, _ identity.TokenRecord) any { return l.sweep(old.ID) }},
		{name: "a revoke after the sweep still ends it", ended: true,
			steps: func(l *tokenLog, old, _ identity.TokenRecord) any { l.sweep(old.ID); return l.del(old.ID) }},
		{name: "a used successor stays", unchanged: true, want: state{next: true},
			steps: func(l *tokenLog, old, next identity.TokenRecord) any {
				l.mark(next.ID, tokenTestEpoch)
				return l.del(old.ID)
			}},
		{name: "a revoke of the successor leaves the old token", want: state{old: true},
			steps: func(l *tokenLog, _, next identity.TokenRecord) any { return l.del(next.ID) }},
		{name: "a second revoke changes nothing", unchanged: true,
			steps: func(l *tokenLog, old, _ identity.TokenRecord) any { l.del(old.ID); return l.del(old.ID) }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			l := newTokenLog(t)
			l.setActive(apiTokenFirstUseFSMOpsVersion, 0)
			old := enrollmentRecord(t, "cell-a-enrollment")
			next := successorOf(t, old, tokenTestEpoch)
			l.put(old)
			l.put(next)
			s := l.fsm.apiTokens()
			before := s.last
			res := tc.steps(l, old, next)
			if err := asApplyErr(res); err != nil {
				t.Fatal(err)
			}
			got, _ := res.(apiTokenApplyResult)
			if (got.Ended == next.ID) != tc.ended || (!tc.ended && res != nil) {
				t.Fatalf("answer %#v, want the successor ended: %v", res, tc.ended)
			}
			if l.fsm.applyUnchanged != tc.unchanged {
				t.Fatalf("unchanged = %v, want %v", l.fsm.applyUnchanged, tc.unchanged)
			}
			_, hasOld := s.lookup(old.ID)
			_, hasNext := s.lookup(next.ID)
			if (state{hasOld, hasNext}) != tc.want {
				t.Fatalf("old %v, successor %v; want %+v", hasOld, hasNext, tc.want)
			}
			if s.bytes != tokenBytesSum(s) {
				t.Fatalf("byte count %d, want %d", s.bytes, tokenBytesSum(s))
			}
			if !tc.ended {
				return
			}
			// The successor's delete is in the feed, at the revoke's index,
			// so every mirror drops it.
			ch, _ := s.changesSince(before)
			last := ch.Changes[len(ch.Changes)-1]
			if last.ID != next.ID || !last.Deleted || last.Index != s.last {
				t.Fatalf("the feed after the revoke: %+v", ch.Changes)
			}
		})
	}
}

// Only the successor that names the token is ended: a record under the
// derived id that renews nothing stays, and a token with no renewal
// revokes as before.
func TestFSMTokenRevokeEndsOnlyItsOwnSuccessor(t *testing.T) {
	l := newTokenLog(t)
	l.setActive(apiTokenFirstUseFSMOpsVersion, 0)
	old := enrollmentRecord(t, "cell-a-enrollment")
	holder := newTokenRecord(t, "holder", controlplane.FleetTeam, controlplane.RoleViewer)
	holder.ID, _ = identitywire.RenewalTokenID(old.ID)
	l.put(old)
	l.put(holder)
	if res := l.del(old.ID); res != nil {
		t.Fatalf("a revoke with no successor answered %#v", res)
	}
	if _, ok := l.fsm.apiTokens().lookup(holder.ID); !ok {
		t.Fatal("a revoke removed a record under the derived id that renews nothing")
	}
	for _, id := range []string{"tok_abcdefghijkl", "not-a-token-id"} {
		if res := l.del(id); res != nil || !l.fsm.applyUnchanged {
			t.Fatalf("a revoke of no token %q: %#v, unchanged %v", id, res, l.fsm.applyUnchanged)
		}
	}
}

// Replay safety: a log with a delete from before the gate, the sweep's and
// a revoke's after it, replayed in full and from a snapshot at every cut,
// ends the same.
func TestFSMTokenRevokeRenewalReplay(t *testing.T) {
	old := enrollmentRecord(t, "cell-a-enrollment")
	ci := newTokenRecord(t, "ci", "payments", controlplane.RoleRunner)
	next := successorOf(t, old, tokenTestEpoch)
	old2 := enrollmentRecord(t, "cell-b-enrollment")
	next2 := successorOf(t, old2, tokenTestEpoch)
	log := []command{
		{Op: opPutAPIToken, APIToken: &old},
		{Op: opPutAPIToken, APIToken: &ci},
		{Op: opPutAPIToken, APIToken: &next}, // refused: below the version
		{Op: opDeleteAPIToken, APITokenID: ci.ID},
		{Op: opSetActiveVersion, ActiveVersion: &ActiveVersionCommand{FV: apiTokenFirstUseFSMOpsVersion}},
		{Op: opPutAPIToken, APIToken: &next},
		{Op: opDeleteAPIToken, APITokenID: old.ID, APITokenExpired: true}, // the sweep: next stays
		{Op: opPutAPIToken, APIToken: &old2},
		{Op: opPutAPIToken, APIToken: &next2},
		{Op: opDeleteAPIToken, APITokenID: old2.ID}, // a revoke: next2 ends
	}
	run := func(f *placementFSM, from, to int) {
		for i := from; i < to; i++ {
			cmd := log[i]
			cmd.StampUnixNano = tokenTestEpoch.UnixNano()
			data, err := encodeCommand(cmd)
			if err != nil {
				t.Fatal(err)
			}
			f.Apply(&raft.Log{Index: uint64(i + 1), Data: data})
		}
	}
	full := newPlacementFSM()
	run(full, 0, len(log))
	want := full.apiTokens().all()
	if len(want) != 1 || want[0].ID != next.ID {
		t.Fatalf("full replay = %+v, want only the swept token's successor", want)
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
		if err := resumed.Restore(io.NopCloser(bytes.NewReader(sink.Bytes()))); err != nil {
			t.Fatal(err)
		}
		run(resumed, cut, len(log))
		got := resumed.apiTokens().all()
		if len(got) != len(want) || got[0].ID != want[0].ID || got[0].Version != want[0].Version || got[0].RenewedFrom != want[0].RenewedFrom {
			t.Fatalf("cut at %d: %+v, want %+v", cut, got, want)
		}
		if s := resumed.apiTokens(); s.bytes != tokenBytesSum(s) {
			t.Fatalf("cut at %d: byte count %d, want %d", cut, s.bytes, tokenBytesSum(s))
		}
	}
}

// Only the leader's own sweep marks a delete expired. A request decoded
// from the wire (a gateway's or a peer's write) never carries the mark,
// whatever its body says, so it is a revoke and ends the renewal; the raw
// forward refuses a command that carries it.
func TestAPITokenExpiredDeleteNotFromTheWire(t *testing.T) {
	var req APITokenWriteRequest
	body := `{"delete":true,"id":"tok_abcdefghijkl","expired":true,"Expired":true,"api_token_expired":true}`
	if err := json.Unmarshal([]byte(body), &req); err != nil {
		t.Fatal(err)
	}
	if req.expired {
		t.Fatal("a decoded request carries the sweep's mark")
	}
	if raw, _ := json.Marshal(APITokenWriteRequest{Delete: true, ID: "tok_abcdefghijkl", expired: true}); bytes.Contains(raw, []byte("expired")) {
		t.Fatalf("a forwarded request carries the sweep's mark: %s", raw)
	}
}

// The sweep never forwards its delete: on a follower (the lead moved
// mid-sweep) it is refused before any hop, so the new leader never reads
// it as a revoke.
func TestAPITokenSweepDeleteNeverForwards(t *testing.T) {
	follower, leaderID := newEgressInmemFollower(t)
	var forwards atomic.Int32
	leader := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		forwards.Add(1)
		w.Header().Set("Content-Type", "application/json")
		_, _ = io.WriteString(w, `{}`)
	}))
	defer leader.Close()
	index := newGossipMemberIndex()
	index.upsert(Member{NodeID: leaderID, InternalURL: leader.URL, Alive: true, FSMOpsVersion: fsmOpsVersion})
	c := &Cluster{nodeID: "eg-raft-follower", raft: &raftNode{raft: follower}, internalClient: leader.Client(),
		patToken: "pat", gossip: &gossipNode{memberIndex: index}, fsm: newPlacementFSM()}
	c.fsm.activeFV.Store(apiTokenFirstUseFSMOpsVersion)
	if _, err := c.WriteAPIToken(context.Background(), APITokenWriteRequest{Delete: true, ID: "tok_abcdefghijkl", expired: true}); !errors.Is(err, ErrNotLeader) || forwards.Load() != 0 {
		t.Fatalf("the sweep's delete on a follower: %v, %d forwards", err, forwards.Load())
	}
	// A revoke still forwards.
	if _, err := c.WriteAPIToken(context.Background(), APITokenWriteRequest{Delete: true, ID: "tok_abcdefghijkl"}); err != nil || forwards.Load() != 1 {
		t.Fatalf("a revoke on a follower: %v, %d forwards", err, forwards.Load())
	}
}

// On a real leader: a revoke decoded from the wire ends the pending
// renewal and names it; the sweep leaves a successor; the raw forward
// refuses the sweep's mark.
func TestWriteAPITokenRevokeEndsPendingRenewal(t *testing.T) {
	if testing.Short() {
		t.Skip("starts a raft node")
	}
	c, cleanup := newTestCluster(t, "tok-revoke-renewal", true, nil)
	defer cleanup()
	waitForLeader(t, c, 10*time.Second)
	ctx := context.Background()
	c.reconcileActiveVersion(ctx)
	now := time.Now().UTC().Truncate(time.Second)
	renewed := func(name string) (identity.TokenRecord, identity.TokenRecord) {
		old := enrollmentRecord(t, name)
		old.CreatedAt, old.ExpiresAt = now, now.Add(time.Hour)
		next := successorOf(t, old, now)
		next.ExpiresAt = now.Add(24 * time.Hour)
		for _, rec := range []identity.TokenRecord{old, next} {
			if _, err := c.WriteAPIToken(ctx, APITokenWriteRequest{Token: rec}); err != nil {
				t.Fatal(err)
			}
		}
		return old, next
	}
	old, next := renewed("cell-a-enrollment")
	var req APITokenWriteRequest
	if err := json.Unmarshal([]byte(`{"delete":true,"id":"`+old.ID+`","expired":true,"api_token_expired":true}`), &req); err != nil {
		t.Fatal(err)
	}
	resp, err := c.WriteAPIToken(ctx, req)
	if err != nil || resp.EndedRenewal != next.ID {
		t.Fatalf("revoke = %+v, %v; want the successor ended", resp, err)
	}
	if _, found, _ := c.LookupToken(next.ID); found {
		t.Fatal("the unused successor survived the revoke")
	}
	// The sweep, past the old token's expiry, leaves the successor.
	old, next = renewed("cell-b-enrollment")
	if n, err := c.SweepExpiredAPITokens(ctx, old.ExpiresAt.Add(time.Second)); err != nil || n != 1 {
		t.Fatalf("sweep = %d, %v", n, err)
	}
	if _, found, _ := c.LookupToken(old.ID); found {
		t.Fatal("the sweep left the expired token")
	}
	if _, found, _ := c.LookupToken(next.ID); !found {
		t.Fatal("the sweep ended the successor")
	}
	payload, err := encodeCommand(command{Op: opDeleteAPIToken, APITokenID: next.ID, APITokenExpired: true})
	if err != nil {
		t.Fatal(err)
	}
	if err := c.ApplyEncoded(ctx, payload); !errors.Is(err, errAPITokenExpiredNotForwardable) {
		t.Fatalf("raw forward of the sweep's mark = %v", err)
	}
}
