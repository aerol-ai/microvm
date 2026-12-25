package cluster

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"
	"time"

	"github.com/hashicorp/raft"

	"github.com/aerol-ai/microvm/pkg/controlplane"
)

// Regression tests for a revoke a remote cell's gateway sends as itself
// (plans/managed-sandbox-plane.md Phase 4i part 3b-3; CLAUDE.md "Cluster
// mode is fragile"): it removes only a record with the customer's
// signature. The server that takes it refuses an id it holds unsigned
// before it forwards, the leader checks again before it proposes, an
// absent id takes no log entry, and a server's own revoke is unchanged.

// TestSignedOnlyDelete is the rule on one FSM.
func TestSignedOnlyDelete(t *testing.T) {
	l := newTokenLog(t)
	l.setActive(signedTokensFSMOpsVersion, 0)
	signed := signedRecord(t, "ci", "sig")
	unsigned := newTokenRecord(t, "kube-operator", "payments", controlplane.RoleRunner)
	for _, rec := range []any{l.put(signed), l.put(unsigned)} {
		if err, ok := rec.(error); ok {
			t.Fatal(err)
		}
	}
	c := &Cluster{fsm: l.fsm}
	for _, tc := range []struct {
		name   string
		c      *Cluster
		req    APITokenWriteRequest
		absent bool
		err    bool
	}{
		{"a create", c, APITokenWriteRequest{Token: unsigned, SignedOnly: true}, false, false},
		{"a server's revoke of an unsigned record", c, APITokenWriteRequest{Delete: true, ID: unsigned.ID}, false, false},
		{"a gateway's revoke of a signed record", c, APITokenWriteRequest{Delete: true, ID: signed.ID, SignedOnly: true}, false, false},
		{"a gateway's revoke of an unsigned record", c, APITokenWriteRequest{Delete: true, ID: unsigned.ID, SignedOnly: true}, false, true},
		{"a gateway's revoke of an absent record", c, APITokenWriteRequest{Delete: true, ID: "tok_0123456789ab", SignedOnly: true}, true, false},
		{"no placement state", &Cluster{}, APITokenWriteRequest{Delete: true, ID: signed.ID, SignedOnly: true}, false, true},
	} {
		absent, err := tc.c.signedOnlyDelete(tc.req)
		if absent != tc.absent || (err != nil) != tc.err {
			t.Errorf("%s: absent %v, err %v", tc.name, absent, err)
		}
		if err != nil && tc.c == c && !errors.Is(err, ErrAPITokenCellOwn) {
			t.Errorf("%s: %v, want ErrAPITokenCellOwn", tc.name, err)
		}
	}
}

// apiTokenDeletesInLog counts opDeleteAPIToken in c's Raft log.
func apiTokenDeletesInLog(t *testing.T, c *Cluster) int {
	t.Helper()
	first, err := c.raft.logStore.FirstIndex()
	if err != nil {
		t.Fatal(err)
	}
	last, err := c.raft.logStore.LastIndex()
	if err != nil {
		t.Fatal(err)
	}
	n := 0
	for i := max(first, 1); i <= last; i++ {
		var entry raft.Log
		if err := c.raft.logStore.GetLog(i, &entry); err != nil || entry.Type != raft.LogCommand {
			continue
		}
		if cmd, err := decodeCommand(entry.Data); err == nil && cmd.Op == opDeleteAPIToken {
			n++
		}
	}
	return n
}

// TestSignedOnlyDeleteOnTheLeader: on a real leader, a gateway's revoke of
// an unsigned record is refused and takes no log entry, one of a signed
// record removes it, the same revoke again takes no entry, and a server's
// own revoke of an unsigned record works as before. An absent id is read
// again after a barrier, a slow one too, and a barrier past the caller's
// deadline proposes nothing.
func TestSignedOnlyDeleteOnTheLeader(t *testing.T) {
	if testing.Short() {
		t.Skip("starts a raft node")
	}
	c, cleanup := newTestCluster(t, "signed-del", true, nil)
	defer cleanup()
	waitForLeader(t, c, 10*time.Second)
	ctx := context.Background()
	c.reconcileActiveVersion(ctx)
	signed := signedRecord(t, "ci", "sig")
	unsigned := newTokenRecord(t, "kube-operator", "payments", controlplane.RoleRunner)
	for _, rec := range []APITokenWriteRequest{{Token: signed}, {Token: unsigned}} {
		if _, err := c.WriteAPIToken(ctx, rec); err != nil {
			t.Fatal(err)
		}
	}
	gatewayRevoke := func(id string) error {
		_, err := c.WriteAPIToken(ctx, APITokenWriteRequest{Delete: true, ID: id, SignedOnly: true})
		return err
	}
	if err := gatewayRevoke(unsigned.ID); !errors.Is(err, ErrAPITokenCellOwn) {
		t.Fatalf("an unsigned record: %v", err)
	}
	if _, found, _ := c.LookupToken(unsigned.ID); !found || apiTokenDeletesInLog(t, c) != 0 {
		t.Fatalf("a refused revoke removed the record (%v) or took %d log entries", !found, apiTokenDeletesInLog(t, c))
	}
	if err := gatewayRevoke(signed.ID); err != nil {
		t.Fatalf("a signed record: %v", err)
	}
	if _, found, _ := c.LookupToken(signed.ID); found || apiTokenDeletesInLog(t, c) != 1 {
		t.Fatalf("after the revoke: found %v, %d deletes in the log", found, apiTokenDeletesInLog(t, c))
	}
	if err := gatewayRevoke(signed.ID); err != nil || apiTokenDeletesInLog(t, c) != 1 {
		t.Fatalf("the same revoke again: %v, %d deletes in the log", err, apiTokenDeletesInLog(t, c))
	}
	if _, err := c.WriteAPIToken(ctx, APITokenWriteRequest{Delete: true, ID: unsigned.ID}); err != nil {
		t.Fatalf("a server's own revoke: %v", err)
	}
	if _, found, _ := c.LookupToken(unsigned.ID); found {
		t.Fatal("a server's own revoke left the record")
	}
	// A record committed but not yet applied on the leader reads as
	// absent. The leader reads it again after a barrier, so the revoke
	// removes a record the barrier brought in. Absent after the barrier
	// takes no entry, and a barrier that fails proposes nothing.
	late := signedRecord(t, "late", "sig")
	barriers := 0
	c.barrierHook = func(timeout time.Duration) error {
		barriers++
		if barriers == 1 {
			if _, err := c.WriteAPIToken(ctx, APITokenWriteRequest{Token: late}); err != nil {
				return err
			}
		}
		return c.verifyLeaderAndBarrier(timeout)
	}
	deletes := apiTokenDeletesInLog(t, c)
	if err := gatewayRevoke(late.ID); err != nil || barriers != 1 {
		t.Fatalf("a record the barrier brought in: %v, %d barriers", err, barriers)
	}
	if _, found, _ := c.LookupToken(late.ID); found || apiTokenDeletesInLog(t, c) != deletes+1 {
		t.Fatalf("after the barrier: found %v, %d new deletes in the log", found, apiTokenDeletesInLog(t, c)-deletes)
	}
	if err := gatewayRevoke(late.ID); err != nil || barriers != 2 || apiTokenDeletesInLog(t, c) != deletes+1 {
		t.Fatalf("absent after the barrier: %v, %d barriers, %d new deletes", err, barriers, apiTokenDeletesInLog(t, c)-deletes)
	}
	c.barrierHook = func(time.Duration) error { return errors.New("barrier down") }
	if err := gatewayRevoke("tok_0123456789ab"); err == nil || apiTokenDeletesInLog(t, c) != deletes+1 {
		t.Fatalf("a failed barrier: %v, %d new deletes", err, apiTokenDeletesInLog(t, c)-deletes)
	}
	// A slow apply: the record lands only as a slow barrier ends. The
	// revoke waits for it and still removes the record.
	slow := signedRecord(t, "slow", "sig")
	c.barrierHook = func(timeout time.Duration) error {
		time.Sleep(300 * time.Millisecond)
		if _, err := c.WriteAPIToken(ctx, APITokenWriteRequest{Token: slow}); err != nil {
			return err
		}
		return c.verifyLeaderAndBarrier(timeout)
	}
	start := time.Now()
	if err := gatewayRevoke(slow.ID); err != nil || time.Since(start) < 300*time.Millisecond {
		t.Fatalf("a slow apply: %v after %v", err, time.Since(start))
	}
	if _, found, _ := c.LookupToken(slow.ID); found || apiTokenDeletesInLog(t, c) != deletes+2 {
		t.Fatalf("after a slow apply: found %v, %d new deletes", found, apiTokenDeletesInLog(t, c)-deletes)
	}
	// A barrier slower than the caller's deadline fails closed: an error,
	// and nothing proposed.
	release := make(chan struct{})
	c.barrierHook = func(time.Duration) error {
		<-release
		return nil
	}
	short, cancel := context.WithTimeout(ctx, 100*time.Millisecond)
	_, err := c.WriteAPIToken(short, APITokenWriteRequest{Delete: true, ID: "tok_0123456789ac", SignedOnly: true})
	cancel()
	close(release)
	if !errors.Is(err, context.DeadlineExceeded) || apiTokenDeletesInLog(t, c) != deletes+2 {
		t.Fatalf("past the deadline: %v, %d new deletes", err, apiTokenDeletesInLog(t, c)-deletes)
	}
}

// TestSignedOnlyDeleteBeforeForward: a follower refuses an id it holds
// unsigned before it forwards, and forwards every other gateway revoke
// with the mark kept, so the leader checks it too. The leader is a stub
// that keeps what reaches it.
func TestSignedOnlyDeleteBeforeForward(t *testing.T) {
	follower, leaderID := newEgressInmemFollower(t)
	l := newTokenLog(t)
	l.setActive(signedTokensFSMOpsVersion, 0)
	signed := signedRecord(t, "ci", "sig")
	unsigned := newTokenRecord(t, "kube-operator", "payments", controlplane.RoleRunner)
	l.put(signed)
	l.put(unsigned)
	for _, tc := range []struct {
		name      string
		id        string
		forwarded bool
	}{
		{"held unsigned", unsigned.ID, false},
		{"held signed", signed.ID, true},
		{"not held here", "tok_0123456789ab", true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var forwards atomic.Int32
			var got atomic.Value
			leader := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				var req APITokenWriteRequest
				if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
					http.Error(w, err.Error(), http.StatusBadRequest)
					return
				}
				forwards.Add(1)
				got.Store(req)
				w.Header().Set("Content-Type", "application/json")
				_, _ = io.WriteString(w, `{}`)
			}))
			defer leader.Close()
			index := newGossipMemberIndex()
			index.upsert(Member{NodeID: leaderID, InternalURL: leader.URL, Alive: true, FSMOpsVersion: fsmOpsVersion})
			c := &Cluster{nodeID: "eg-raft-follower", raft: &raftNode{raft: follower}, internalClient: leader.Client(),
				patToken: "pat", gossip: &gossipNode{memberIndex: index}, fsm: l.fsm}
			_, err := c.WriteAPIToken(context.Background(), APITokenWriteRequest{Delete: true, ID: tc.id, SignedOnly: true})
			if (forwards.Load() == 1) != tc.forwarded {
				t.Fatalf("forwarded = %v (err %v), want %v", forwards.Load() == 1, err, tc.forwarded)
			}
			if !tc.forwarded {
				if !errors.Is(err, ErrAPITokenCellOwn) {
					t.Fatalf("held back: %v", err)
				}
				return
			}
			if req := got.Load().(APITokenWriteRequest); err != nil || !req.SignedOnly || !req.Delete || req.ID != tc.id {
				t.Fatalf("forwarded %+v, %v: the mark must travel", req, err)
			}
		})
	}
}

// TestSignedOnlyDeleteNeedsALeaderThatReadsTheMark (#2110 review P3-45):
// in a rolling upgrade, a leader on a build before signed tokens drops the
// mark and would remove one of the cell's own records. A follower sends a
// gateway's revoke on only while every server reads the mark: by the
// active version once set, by gossip before. A server's own revoke goes
// on as before.
func TestSignedOnlyDeleteNeedsALeaderThatReadsTheMark(t *testing.T) {
	follower, leaderID := newEgressInmemFollower(t)
	for _, tc := range []struct {
		name      string
		active    int // 0: not set
		leaderFV  int // 0: not in gossip
		marked    bool
		forwarded bool
	}{
		{"a leader before signed tokens", 0, signedTokensFSMOpsVersion - 1, true, false},
		{"a leader gossip has not seen", 0, 0, true, false},
		{"a leader that reads the mark", 0, signedTokensFSMOpsVersion, true, true},
		{"an active version before signed tokens", signedTokensFSMOpsVersion - 1, fsmOpsVersion, true, false},
		{"an active version with signed tokens", signedTokensFSMOpsVersion, signedTokensFSMOpsVersion - 1, true, true},
		{"a server's own revoke, old leader", 0, signedTokensFSMOpsVersion - 1, false, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			l := newTokenLog(t)
			if tc.active > 0 {
				l.setActive(tc.active, 0)
			}
			var forwards atomic.Int32
			leader := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				forwards.Add(1)
				w.Header().Set("Content-Type", "application/json")
				_, _ = io.WriteString(w, `{}`)
			}))
			defer leader.Close()
			index := newGossipMemberIndex()
			if tc.leaderFV > 0 {
				index.upsert(Member{NodeID: leaderID, InternalURL: leader.URL, Alive: true, FSMOpsVersion: tc.leaderFV})
			} else {
				index.upsert(Member{NodeID: "someone-else", InternalURL: leader.URL, Alive: true, FSMOpsVersion: fsmOpsVersion})
			}
			c := &Cluster{nodeID: "eg-raft-follower", raft: &raftNode{raft: follower}, internalClient: leader.Client(),
				patToken: "pat", gossip: &gossipNode{memberIndex: index}, fsm: l.fsm}
			_, err := c.WriteAPIToken(context.Background(), APITokenWriteRequest{Delete: true, ID: "tok_0123456789ab", SignedOnly: tc.marked})
			if (forwards.Load() == 1) != tc.forwarded {
				t.Fatalf("forwarded = %v (err %v), want %v", forwards.Load() == 1, err, tc.forwarded)
			}
			if !tc.forwarded && !errors.Is(err, ErrClusterVersion) {
				t.Fatalf("held back with %v, want ErrClusterVersion", err)
			}
		})
	}
}

// TestTokenDeleteForwardKeepsItsProposer (#2171 review P2-1): a follower
// names itself on its own revoke before it forwards, and keeps the
// gateway a route named, so the leader does not name the follower or
// itself for a customer's revoke.
func TestTokenDeleteForwardKeepsItsProposer(t *testing.T) {
	follower, leaderID := newEgressInmemFollower(t)
	l := newTokenLog(t)
	l.setActive(signedTokensFSMOpsVersion, 0)
	for _, tc := range []struct {
		name   string
		req    APITokenWriteRequest
		wantBy string
	}{
		{"the follower's own revoke", APITokenWriteRequest{Delete: true, ID: "tok_0123456789ab"}, "server:eg-raft-follower"},
		{"a gateway's revoke", APITokenWriteRequest{Delete: true, ID: "tok_0123456789ab", SignedOnly: true, ProposedBy: "node:gw-1"}, "node:gw-1"},
		{"a create", APITokenWriteRequest{Token: newTokenRecord(t, "ci", "payments", controlplane.RoleRunner)}, ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var got atomic.Value
			leader := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				var req APITokenWriteRequest
				if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
					http.Error(w, err.Error(), http.StatusBadRequest)
					return
				}
				got.Store(req)
				w.Header().Set("Content-Type", "application/json")
				_, _ = io.WriteString(w, `{}`)
			}))
			defer leader.Close()
			index := newGossipMemberIndex()
			index.upsert(Member{NodeID: leaderID, InternalURL: leader.URL, Alive: true, FSMOpsVersion: fsmOpsVersion})
			c := &Cluster{nodeID: "eg-raft-follower", raft: &raftNode{raft: follower}, internalClient: leader.Client(),
				patToken: "pat", gossip: &gossipNode{memberIndex: index}, fsm: l.fsm}
			if _, err := c.WriteAPIToken(context.Background(), tc.req); err != nil {
				t.Fatalf("write: %v", err)
			}
			req, ok := got.Load().(APITokenWriteRequest)
			if !ok || req.ProposedBy != tc.wantBy {
				t.Fatalf("forwarded %+v, want proposed_by %q", req, tc.wantBy)
			}
		})
	}
}

// The verdict survives the forwarding hops like the others.
func TestAPITokenWriteOutcomeCellOwn(t *testing.T) {
	out := APITokenWriteOutcome(fmt.Errorf("%w: token tok_0123456789ab", ErrAPITokenCellOwn))
	if out.Code != apiTokenCodeCellOwn || !errors.Is(out.err(), ErrAPITokenCellOwn) {
		t.Fatalf("outcome %+v, back %v", out, out.err())
	}
}
