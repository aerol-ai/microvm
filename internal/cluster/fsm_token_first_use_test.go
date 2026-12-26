package cluster

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/hashicorp/raft"

	"github.com/aerol-ai/microvm/internal/identity"
	"github.com/aerol-ai/microvm/pkg/controlplane"
	"github.com/aerol-ai/microvm/pkg/identitywire"
)

// Regression tests for a token's first use (#2309) and the enrollment
// credential's renewal (#2300) in the FSM (CLAUDE.md "Cluster mode is
// fragile"): both wait for the active version, the mark writes once, a
// successor's first use revokes its old token in the same apply, a
// renewal gets the one successor, a replace takes only an unused one, and
// a full replay and every snapshot cut end the same.

// mark is a first use made with the secret the token holds now (any hash
// for a token that is not stored).
func (l *tokenLog) mark(id string, at time.Time) any {
	return l.markWith(id, l.hashOf(id), at)
}

func (l *tokenLog) markWith(id string, hash []byte, at time.Time) any {
	return l.apply(command{Op: opMarkAPITokenFirstUse, APITokenFirstUse: &APITokenFirstUse{ID: id, SecretHash: hash, AtUnixNano: at.UnixNano()}})
}

func (l *tokenLog) hashOf(id string) []byte {
	if rec, ok := l.fsm.apiTokens().lookup(id); ok {
		return rec.SecretHash
	}
	return anyHash
}

// anyHash is a SHA-256 no token holds.
var anyHash = bytes.Repeat([]byte{7}, 32)

func (l *tokenLog) putReplacing(rec identity.TokenRecord, replace []byte) any {
	return l.apply(command{Op: opPutAPIToken, APIToken: &rec, APITokenReplaceHash: replace})
}

// enrollmentRecord is an enrollment credential.
func enrollmentRecord(t testing.TB, name string) identity.TokenRecord {
	return newTokenRecord(t, name, controlplane.FleetTeam, controlplane.RoleEnrollment)
}

// successorOf is old's successor with a fresh secret hash, made at
// created.
func successorOf(t testing.TB, old identity.TokenRecord, created time.Time) identity.TokenRecord {
	next := newTokenRecord(t, "x", controlplane.FleetTeam, old.Role)
	id, _ := identitywire.RenewalTokenID(old.ID)
	next.ID, next.Name, next.OwnerRef, next.CreatedBy, next.RenewedFrom = id, identitywire.RenewalTokenName(old.Name, id), old.OwnerRef, old.ID, old.ID
	next.CreatedAt, next.ExpiresAt = created, created.Add(90*24*time.Hour)
	return next
}

// tokenBytesSum is the encoded size of every token, worked out again.
func tokenBytesSum(s *apiTokenState) int64 {
	s.mu.RLock()
	defer s.mu.RUnlock()
	var n int64
	for _, rec := range s.byID {
		n += int64(apiTokenEncodedSize(rec))
	}
	return n
}

// Below the active version neither a mark nor a successor is taken; at it
// both are. An ordinary create is taken at every version.
func TestFSMTokenFirstUseNeedsTheActiveVersion(t *testing.T) {
	for _, active := range []int{0, apiTokenFirstUseFSMOpsVersion - 1, apiTokenFirstUseFSMOpsVersion} {
		t.Run(fmt.Sprint(active), func(t *testing.T) {
			l := newTokenLog(t)
			if active > 0 {
				l.setActive(active, 0)
			}
			old := enrollmentRecord(t, "cell-a")
			if err := asApplyErr(l.put(old)); err != nil {
				t.Fatalf("an ordinary create at %d: %v", active, err)
			}
			next := successorOf(t, old, tokenTestEpoch)
			putErr, markErr := asApplyErr(l.put(next)), asApplyErr(l.mark(old.ID, tokenTestEpoch))
			got, _ := l.fsm.apiTokens().lookup(old.ID)
			_, stored := l.fsm.apiTokens().lookup(next.ID)
			if active < apiTokenFirstUseFSMOpsVersion {
				if !errors.Is(putErr, ErrClusterVersion) || !errors.Is(markErr, ErrClusterVersion) || stored || !got.FirstUsedAt.IsZero() {
					t.Fatalf("below the version: put %v, mark %v, stored %v, used %v", putErr, markErr, stored, got.FirstUsedAt)
				}
				return
			}
			if putErr != nil || markErr != nil || !stored || !got.FirstUsedAt.Equal(tokenTestEpoch) {
				t.Fatalf("at the version: put %v, mark %v, stored %v, used %v", putErr, markErr, stored, got.FirstUsedAt)
			}
		})
	}
}

// The mark writes the first use once, with the entry's time, and moves the
// record's version so the mirrors take it. A second mark (a replay, a
// second server) and a mark of no token change nothing.
func TestFSMTokenFirstUseMark(t *testing.T) {
	l := newTokenLog(t)
	l.setActive(apiTokenFirstUseFSMOpsVersion, 0) // 1
	rec := newTokenRecord(t, "ci", "payments", controlplane.RoleRunner)
	l.put(rec) // 2
	first := tokenTestEpoch.Add(time.Minute)
	if res, ok := l.mark(rec.ID, first).(apiTokenApplyResult); !ok || res.Retry || !res.Token.FirstUsedAt.Equal(first) { // 3
		t.Fatalf("the mark answered %+v", res)
	}
	s := l.fsm.apiTokens()
	got, _ := s.lookup(rec.ID)
	if !got.FirstUsedAt.Equal(first) || got.Version != 3 || s.last != 3 {
		t.Fatalf("after the mark: %+v, last %d", got, s.last)
	}
	if s.bytes != tokenBytesSum(s) {
		t.Fatalf("byte count %d, want %d", s.bytes, tokenBytesSum(s))
	}
	ch, _ := s.changesSince(2)
	if len(ch.Changes) != 1 || ch.Changes[0].Token == nil || !ch.Changes[0].Token.FirstUsedAt.Equal(first) {
		t.Fatalf("the feed: %+v", ch.Changes)
	}
	for name, cmd := range map[string]command{
		"a later mark": {Op: opMarkAPITokenFirstUse, APITokenFirstUse: &APITokenFirstUse{ID: rec.ID, SecretHash: rec.SecretHash, AtUnixNano: first.Add(time.Hour).UnixNano()}},
		"no token":     {Op: opMarkAPITokenFirstUse, APITokenFirstUse: &APITokenFirstUse{ID: "tok_abcdefghijkl", SecretHash: anyHash, AtUnixNano: first.UnixNano()}},
	} {
		if res := l.apply(cmd); res != nil || !l.fsm.applyUnchanged {
			t.Errorf("%s: %v, unchanged %v", name, res, l.fsm.applyUnchanged)
		}
	}
	if got, _ := s.lookup(rec.ID); !got.FirstUsedAt.Equal(first) || got.Version != 3 || s.last != 3 {
		t.Fatalf("a mark after the first changed the record: %+v, last %d", got, s.last)
	}
	for name, mark := range map[string]*APITokenFirstUse{
		"no payload":   nil,
		"a bad id":     {ID: "tok_x", SecretHash: rec.SecretHash, AtUnixNano: 1},
		"no time":      {ID: rec.ID, SecretHash: rec.SecretHash},
		"no hash":      {ID: rec.ID, AtUnixNano: 1},
		"a short hash": {ID: rec.ID, SecretHash: rec.SecretHash[:16], AtUnixNano: 1},
	} {
		if err := asApplyErr(l.apply(command{Op: opMarkAPITokenFirstUse, APITokenFirstUse: mark})); !errors.Is(err, ErrAPITokenFirstUseShape) {
			t.Errorf("%s: %v", name, err)
		}
	}
	// Only the mark writes a first use: a create that arrives used is
	// refused.
	used := newTokenRecord(t, "used", "payments", controlplane.RoleRunner)
	used.FirstUsedAt = first
	if err := asApplyErr(l.put(used)); !errors.Is(err, identity.ErrInvalidTokenRecord) {
		t.Fatalf("a used create: %v", err)
	}
}

// The renewal: one successor per token. A retry or a renewal at the same
// time is answered with the stored one; a replace takes only the unused
// one whose hash it names; the successor's first use deletes the old token
// in the same apply, both at its index in the feed; after that the old
// token renews nothing.
func TestFSMTokenRenewal(t *testing.T) {
	l := newTokenLog(t)
	l.setActive(apiTokenFirstUseFSMOpsVersion, 0) // 1
	old := enrollmentRecord(t, "cell-a-enrollment")
	l.put(old) // 2
	s := l.fsm.apiTokens()
	next := successorOf(t, old, tokenTestEpoch)
	if res, ok := l.put(next).(apiTokenApplyResult); !ok || res.Retry || res.Token.Version != 3 { // 3
		t.Fatalf("first renewal = %+v", l.put(next))
	}
	// A retry, and a renewal that ran at the same time with its own hash:
	// both answered with the stored successor, no change.
	other := successorOf(t, old, tokenTestEpoch.Add(time.Minute))
	for name, rec := range map[string]identity.TokenRecord{"a retry": next, "a racing renewal": other} {
		res, ok := l.put(rec).(apiTokenApplyResult)
		if !ok || !res.Retry || !bytes.Equal(res.Token.SecretHash, next.SecretHash) || s.last != 3 {
			t.Fatalf("%s = %+v, last %d", name, res, s.last)
		}
	}
	// A replace that names another hash is a retry too.
	if res, ok := l.putReplacing(other, []byte("not it")).(apiTokenApplyResult); !ok || !res.Retry || !bytes.Equal(res.Token.SecretHash, next.SecretHash) {
		t.Fatalf("replace with the wrong hash = %+v", res)
	}
	// The key-ring gap: the stored hash, unused: replaced under the same id.
	res, ok := l.putReplacing(other, next.SecretHash).(apiTokenApplyResult)
	if !ok || res.Retry || !bytes.Equal(res.Token.SecretHash, other.SecretHash) || res.Token.ID != next.ID {
		t.Fatalf("replace = %+v", res)
	}
	replacedAt := s.last
	if got, _ := s.lookup(next.ID); !bytes.Equal(got.SecretHash, other.SecretHash) || got.Version != replacedAt || len(s.all()) != 2 || s.bytes != tokenBytesSum(s) {
		t.Fatalf("after the replace: %+v, %d tokens, bytes %d want %d", got, len(s.all()), s.bytes, tokenBytesSum(s))
	}
	// The successor's first use deletes the old token in the same apply.
	if err := asApplyErr(l.mark(next.ID, tokenTestEpoch.Add(time.Hour))); err != nil {
		t.Fatal(err)
	}
	markedAt := s.last
	if _, found := s.lookup(old.ID); found {
		t.Fatal("the old token survived its successor's first use")
	}
	if got, _ := s.lookup(next.ID); got.FirstUsedAt.IsZero() || len(s.all()) != 1 || s.bytes != tokenBytesSum(s) {
		t.Fatalf("after the mark: %+v, %d tokens", got, len(s.all()))
	}
	ch, _ := s.changesSince(replacedAt)
	if len(ch.Changes) != 2 || ch.Next != markedAt {
		t.Fatalf("the feed after the mark: %+v", ch)
	}
	for _, c := range ch.Changes {
		if c.Index != markedAt || (c.ID == old.ID) != c.Deleted {
			t.Fatalf("change %+v: both at the mark's index, the old token deleted", c)
		}
	}
	// The old token is gone: it renews nothing, and the used successor is
	// never replaced.
	for name, cmd := range map[string]any{
		"a renewal": l.put(successorOf(t, old, tokenTestEpoch)),
		"a replace": l.putReplacing(other, other.SecretHash),
	} {
		if err := asApplyErr(cmd); !errors.Is(err, identity.ErrRenewedTokenGone) {
			t.Errorf("%s after the first use: %v", name, err)
		}
	}
}

// What the apply refuses of a successor, writing nothing.
func TestFSMTokenRenewalRefuses(t *testing.T) {
	l := newTokenLog(t)
	l.setActive(apiTokenFirstUseFSMOpsVersion, 0)
	old := enrollmentRecord(t, "cell-a-enrollment")
	runner := newTokenRecord(t, "ci", "payments", controlplane.RoleRunner)
	l.put(old)
	l.put(runner)
	s := l.fsm.apiTokens()
	wide := successorOf(t, old, tokenTestEpoch)
	wide.Role = controlplane.RoleAdmin
	signed := successorOf(t, old, tokenTestEpoch)
	signed.Signed = []byte("sig")
	for name, rec := range map[string]identity.TokenRecord{
		"a wider role":             wide,
		"a runner token's renewal": successorOf(t, runner, tokenTestEpoch),
	} {
		if err := asApplyErr(l.put(rec)); !errors.Is(err, identity.ErrTokenRenewal) {
			t.Errorf("%s: %v", name, err)
		}
	}
	if err := asApplyErr(l.put(signed)); err == nil {
		t.Error("a signed successor was taken")
	}
	if err := asApplyErr(l.putReplacing(newTokenRecord(t, "y", "payments", controlplane.RoleRunner), []byte("h"))); !errors.Is(err, identity.ErrInvalidTokenRecord) {
		t.Errorf("a replace of no successor: %v", err)
	}
	// A taken name.
	next := successorOf(t, old, tokenTestEpoch)
	squat := newTokenRecord(t, next.Name, controlplane.FleetTeam, controlplane.RoleViewer)
	l.put(squat)
	if err := asApplyErr(l.put(next)); !errors.Is(err, ErrAPITokenNameTaken) {
		t.Fatalf("a taken name: %v", err)
	}
	l.del(squat.ID)
	// The successor's id held by a token that renews nothing, and a plain
	// create on a successor's id.
	holder := newTokenRecord(t, "holder", controlplane.FleetTeam, controlplane.RoleViewer)
	holder.ID = next.ID
	l.put(holder)
	if err := asApplyErr(l.putReplacing(next, holder.SecretHash)); !errors.Is(err, ErrAPITokenIDTaken) {
		t.Fatalf("an id held by another token: %v", err)
	}
	l.del(holder.ID)
	l.put(next)
	plain := next.Clone()
	plain.RenewedFrom = ""
	if err := asApplyErr(l.put(plain)); !errors.Is(err, ErrAPITokenIDTaken) {
		t.Fatalf("a plain create on a successor's id: %v", err)
	}
	// The replace takes the name check too: a successor named apart from
	// the stored one cannot take another token's name.
	other := newTokenRecord(t, "other", controlplane.FleetTeam, controlplane.RoleViewer)
	l.put(other)
	rename := successorOf(t, old, tokenTestEpoch)
	rename.Name = other.Name
	if err := asApplyErr(l.putReplacing(rename, next.SecretHash)); !errors.Is(err, ErrAPITokenNameTaken) {
		t.Fatalf("a replace onto a taken name: %v", err)
	}
	if got, _ := s.lookup(next.ID); !bytes.Equal(got.SecretHash, next.SecretHash) {
		t.Fatal("a refused replace changed the successor")
	}
}

// A used successor is never replaced, even in a state the log never makes
// (its first use deletes the old token at the same index), as a hand-built
// snapshot could hold it: the old token stored and its successor used.
func TestFSMTokenRenewalNeverReplacesAUsedSuccessor(t *testing.T) {
	l := newTokenLog(t)
	l.setActive(apiTokenFirstUseFSMOpsVersion, 0)
	old := enrollmentRecord(t, "cell-a-enrollment")
	next := successorOf(t, old, tokenTestEpoch)
	l.put(old)
	l.put(next)
	s := l.fsm.apiTokens()
	s.mu.Lock()
	s.byID[next.ID].FirstUsedAt = tokenTestEpoch
	s.mu.Unlock()
	res, ok := l.putReplacing(successorOf(t, old, tokenTestEpoch.Add(time.Minute)), next.SecretHash).(apiTokenApplyResult)
	if !ok || !res.Retry || !bytes.Equal(res.Token.SecretHash, next.SecretHash) {
		t.Fatalf("a replace of a used successor = %#v; want it as stored", res)
	}
}

// The mark takes only the secret the record holds: after a key-ring-gap
// replace, a mark from a call made with the replaced secret (it left
// before the replace and landed after) writes nothing, and the old token
// stays; the replacement's own first use then revokes it.
func TestFSMTokenFirstUseNeedsItsSecret(t *testing.T) {
	l := newTokenLog(t)
	l.setActive(apiTokenFirstUseFSMOpsVersion, 0)
	old := enrollmentRecord(t, "cell-a-enrollment")
	next := successorOf(t, old, tokenTestEpoch)
	other := successorOf(t, old, tokenTestEpoch.Add(time.Minute))
	l.put(old)
	l.put(next)
	l.putReplacing(other, next.SecretHash)
	s := l.fsm.apiTokens()
	if res := l.markWith(next.ID, next.SecretHash, tokenTestEpoch); res != nil || !l.fsm.applyUnchanged {
		t.Fatalf("a mark from the replaced secret = %#v", res)
	}
	if got, _ := s.lookup(next.ID); !got.FirstUsedAt.IsZero() {
		t.Fatal("a mark from the replaced secret wrote a first use")
	}
	if _, ok := s.lookup(old.ID); !ok {
		t.Fatal("a mark from the replaced secret revoked the old token")
	}
	if res, ok := l.markWith(next.ID, other.SecretHash, tokenTestEpoch).(apiTokenApplyResult); !ok || res.Token.FirstUsedAt.IsZero() {
		t.Fatalf("the replacement's mark = %#v", res)
	}
	if _, ok := s.lookup(old.ID); ok {
		t.Fatal("the replacement's first use left the old token")
	}
}

// Replay safety: a full replay, and a snapshot at every cut followed by
// the rest of the log, hold the same tokens with the same versions, first
// uses and hashes.
func TestFSMTokenFirstUseReplay(t *testing.T) {
	old := enrollmentRecord(t, "cell-a-enrollment")
	ci := newTokenRecord(t, "ci", "payments", controlplane.RoleRunner)
	next := successorOf(t, old, tokenTestEpoch)
	other := successorOf(t, old, tokenTestEpoch.Add(time.Minute))
	at := func(d time.Duration) *APITokenFirstUse {
		return &APITokenFirstUse{ID: next.ID, SecretHash: other.SecretHash, AtUnixNano: tokenTestEpoch.Add(d).UnixNano()}
	}
	log := []command{
		{Op: opPutAPIToken, APIToken: &old},
		{Op: opPutAPIToken, APIToken: &ci},
		{Op: opPutAPIToken, APIToken: &next}, // refused: below the version
		{Op: opMarkAPITokenFirstUse, APITokenFirstUse: &APITokenFirstUse{ID: ci.ID, SecretHash: ci.SecretHash, AtUnixNano: 7}}, // refused too
		{Op: opSetActiveVersion, ActiveVersion: &ActiveVersionCommand{FV: apiTokenFirstUseFSMOpsVersion}},
		{Op: opPutAPIToken, APIToken: &next},
		{Op: opPutAPIToken, APIToken: &other}, // a racing renewal: answered
		{Op: opPutAPIToken, APIToken: &other, APITokenReplaceHash: next.SecretHash},
		{Op: opMarkAPITokenFirstUse, APITokenFirstUse: &APITokenFirstUse{ID: next.ID, SecretHash: next.SecretHash, AtUnixNano: 8}}, // the replaced secret: nothing
		{Op: opMarkAPITokenFirstUse, APITokenFirstUse: &APITokenFirstUse{ID: ci.ID, SecretHash: ci.SecretHash, AtUnixNano: 9}},
		{Op: opMarkAPITokenFirstUse, APITokenFirstUse: at(time.Hour)},
		{Op: opMarkAPITokenFirstUse, APITokenFirstUse: at(2 * time.Hour)}, // a second server's mark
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
	if len(want) != 2 || want[0].ID == old.ID || want[1].ID == old.ID {
		t.Fatalf("full replay = %+v, want ci and the successor", want)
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
		if len(got) != len(want) {
			t.Fatalf("cut at %d: %d tokens, want %d", cut, len(got), len(want))
		}
		for i := range want {
			if got[i].ID != want[i].ID || got[i].Version != want[i].Version || !got[i].FirstUsedAt.Equal(want[i].FirstUsedAt) ||
				got[i].RenewedFrom != want[i].RenewedFrom || !bytes.Equal(got[i].SecretHash, want[i].SecretHash) {
				t.Fatalf("cut at %d: %+v, want %+v", cut, got[i], want[i])
			}
		}
		if s := resumed.apiTokens(); s.bytes != tokenBytesSum(s) {
			t.Fatalf("cut at %d: byte count %d, want %d", cut, s.bytes, tokenBytesSum(s))
		}
	}
}

// A page of the feed never ends between two changes of one index: the
// mark and the old token's delete share the mark's index, and a poll
// resumes after it.
func TestAPITokenChangesKeepOneIndexOnOnePage(t *testing.T) {
	l := newTokenLog(t)
	l.setActive(apiTokenFirstUseFSMOpsVersion, 0)
	old := enrollmentRecord(t, "cell-a-enrollment")
	next := successorOf(t, old, tokenTestEpoch)
	l.put(old)
	l.put(next)
	before := l.fsm.apiTokens().last
	l.mark(next.ID, tokenTestEpoch)
	saved := apiTokenPageByteBudget
	apiTokenPageByteBudget = 1
	defer func() { apiTokenPageByteBudget = saved }()
	ch, _ := l.fsm.apiTokens().changesSince(before)
	if len(ch.Changes) != 2 || ch.More {
		t.Fatalf("one index over a page break: %+v", ch)
	}
}

// The old token's delete carries the proposer, so a gateway reads it as
// the cell's own change.
func TestFSMTokenFirstUseDeleteNamesItsProposer(t *testing.T) {
	l := newTokenLog(t)
	l.setActive(apiTokenFirstUseFSMOpsVersion, 0)
	old := enrollmentRecord(t, "cell-a-enrollment")
	next := successorOf(t, old, tokenTestEpoch)
	l.put(old)
	l.put(next)
	before := l.fsm.apiTokens().last
	l.apply(command{Op: opMarkAPITokenFirstUse, Proposer: ServerProposer("srv-1"),
		APITokenFirstUse: &APITokenFirstUse{ID: next.ID, SecretHash: next.SecretHash, AtUnixNano: tokenTestEpoch.UnixNano()}})
	ch, _ := l.fsm.apiTokens().changesSince(before)
	for _, c := range ch.Changes {
		if c.ID == old.ID && c.Proposer != "server:srv-1" {
			t.Fatalf("the delete's proposer = %q", c.Proposer)
		}
	}
}

// The write path's own checks: the shape of a first use, and the gate
// every server runs before it proposes or forwards one.
func TestAPITokenFirstUseWriteChecks(t *testing.T) {
	mark := &APITokenFirstUse{ID: "tok_abcdefghijkl", SecretHash: anyHash, AtUnixNano: 1}
	old := enrollmentRecord(t, "e")
	used := newTokenRecord(t, "u", "payments", controlplane.RoleRunner)
	used.FirstUsedAt = tokenTestEpoch
	for name, tc := range map[string]struct {
		req   APITokenWriteRequest
		shape error
		gated bool
	}{
		"a mark":                    {APITokenWriteRequest{FirstUse: mark}, nil, true},
		"a mark and a revoke":       {APITokenWriteRequest{FirstUse: mark, Delete: true, ID: mark.ID}, ErrAPITokenFirstUseShape, true},
		"a mark and a create":       {APITokenWriteRequest{FirstUse: mark, Token: old}, ErrAPITokenFirstUseShape, true},
		"a mark and an uncarry":     {APITokenWriteRequest{FirstUse: mark, Uncarry: &TokenUncarryRequest{All: true}}, ErrAPITokenFirstUseShape, true},
		"a mark and a replace":      {APITokenWriteRequest{FirstUse: mark, ReplaceHash: []byte("h")}, ErrAPITokenFirstUseShape, true},
		"a mark with no time":       {APITokenWriteRequest{FirstUse: &APITokenFirstUse{ID: mark.ID, SecretHash: anyHash}}, ErrAPITokenFirstUseShape, true},
		"a mark with no hash":       {APITokenWriteRequest{FirstUse: &APITokenFirstUse{ID: mark.ID, AtUnixNano: 1}}, ErrAPITokenFirstUseShape, true},
		"a mark of a bad id":        {APITokenWriteRequest{FirstUse: &APITokenFirstUse{ID: "x", SecretHash: anyHash, AtUnixNano: 1}}, ErrAPITokenFirstUseShape, true},
		"a used create":             {APITokenWriteRequest{Token: used}, identity.ErrInvalidTokenRecord, false},
		"a replace of no successor": {APITokenWriteRequest{Token: old, ReplaceHash: []byte("h")}, identity.ErrInvalidTokenRecord, true},
		"a successor":               {APITokenWriteRequest{Token: successorOf(t, old, tokenTestEpoch)}, nil, true},
		"an ordinary create":        {APITokenWriteRequest{Token: old}, nil, false},
		"a revoke":                  {APITokenWriteRequest{Delete: true, ID: old.ID}, nil, false},
	} {
		if err := firstUseShape(tc.req); !errors.Is(err, tc.shape) || (tc.shape == nil) != (err == nil) {
			t.Errorf("%s: shape %v, want %v", name, err, tc.shape)
		}
		for _, active := range []int64{apiTokenFirstUseFSMOpsVersion - 1, apiTokenFirstUseFSMOpsVersion} {
			c := &Cluster{fsm: newPlacementFSM()}
			c.fsm.activeFV.Store(active)
			err := c.apiTokenFirstUseWriteAllowed(tc.req)
			if held := tc.gated && active < apiTokenFirstUseFSMOpsVersion; held != errors.Is(err, ErrClusterVersion) || (!held && err != nil) {
				t.Errorf("%s at %d: gate %v", name, active, err)
			}
		}
	}
	if err := uncarryShape(APITokenWriteRequest{Uncarry: &TokenUncarryRequest{All: true}, ReplaceHash: []byte("h")}); !errors.Is(err, identity.ErrTokenUncarryInvalid) {
		t.Fatalf("an uncarry with a replace: %v", err)
	}
}

// The gate runs on a follower before it forwards, and a follower's mark
// names it as the proposer. The leader is a stub that keeps what reaches
// it.
func TestAPITokenFirstUseGateBeforeForward(t *testing.T) {
	follower, leaderID := newEgressInmemFollower(t)
	for _, tc := range []struct {
		name      string
		active    int64
		forwarded bool
	}{
		{"active below", apiTokenFirstUseFSMOpsVersion - 1, false},
		{"active at the version", apiTokenFirstUseFSMOpsVersion, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var forwards atomic.Int32
			var body atomic.Value
			leader := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if r.URL.Path != PublicInternalAPITokenWritePath {
					http.NotFound(w, r)
					return
				}
				forwards.Add(1)
				raw, _ := io.ReadAll(r.Body)
				body.Store(string(raw))
				w.Header().Set("Content-Type", "application/json")
				_, _ = io.WriteString(w, `{}`)
			}))
			defer leader.Close()
			index := newGossipMemberIndex()
			index.upsert(Member{NodeID: leaderID, InternalURL: leader.URL, Alive: true, FSMOpsVersion: fsmOpsVersion})
			c := &Cluster{nodeID: "eg-raft-follower", raft: &raftNode{raft: follower}, internalClient: leader.Client(),
				patToken: "pat", gossip: &gossipNode{memberIndex: index}, fsm: newPlacementFSM()}
			c.fsm.activeFV.Store(tc.active)
			_, _, err := c.MarkAPITokenFirstUse(context.Background(), "tok_abcdefghijkl", anyHash, tokenTestEpoch)
			if got := forwards.Load() == 1; got != tc.forwarded {
				t.Fatalf("forwarded = %v (err %v), want %v", got, err, tc.forwarded)
			}
			if !tc.forwarded {
				if !errors.Is(err, ErrClusterVersion) {
					t.Fatalf("held-back mark: %v", err)
				}
				return
			}
			if sent, _ := body.Load().(string); err != nil || !strings.Contains(sent, `"proposed_by":"server:eg-raft-follower"`) || !strings.Contains(sent, `"first_use":`) || !strings.Contains(sent, `"secret_hash":`) {
				t.Fatalf("forwarded %q, %v", sent, err)
			}
		})
	}
}

// On a real leader: the active version written, a renewal, a retry and the
// successor's first use through the write path; the mark is refused on the
// raw forward route.
func TestWriteAPITokenRenewalAndFirstUse(t *testing.T) {
	if testing.Short() {
		t.Skip("starts a raft node")
	}
	c, cleanup := newTestCluster(t, "tok-first-use", true, nil)
	defer cleanup()
	waitForLeader(t, c, 10*time.Second)
	ctx := context.Background()
	c.reconcileActiveVersion(ctx)
	if got := c.ActiveFSMOpsVersion(); got < apiTokenFirstUseFSMOpsVersion {
		t.Fatalf("active version after the leader's write = %d", got)
	}
	now := time.Now().UTC().Truncate(time.Second)
	old := enrollmentRecord(t, "cell-a-enrollment")
	old.CreatedAt, old.ExpiresAt = now, now.Add(24*time.Hour)
	if _, err := c.WriteAPIToken(ctx, APITokenWriteRequest{Token: old}); err != nil {
		t.Fatal(err)
	}
	next := successorOf(t, old, now)
	next.ExpiresAt = now.Add(24 * time.Hour)
	resp, err := c.WriteAPIToken(ctx, APITokenWriteRequest{Token: next})
	if err != nil || !bytes.Equal(resp.Token.SecretHash, next.SecretHash) {
		t.Fatalf("renewal = %+v, %v", resp.Token, err)
	}
	racing := successorOf(t, old, now.Add(time.Second))
	racing.ExpiresAt = next.ExpiresAt
	if resp, err := c.WriteAPIToken(ctx, APITokenWriteRequest{Token: racing}); err != nil || !bytes.Equal(resp.Token.SecretHash, next.SecretHash) {
		t.Fatalf("a racing renewal = %+v, %v; want the stored successor", resp.Token, err)
	}
	// A mark from a secret the successor does not hold (a replace since
	// the call) writes nothing.
	if rec, marked, err := c.MarkAPITokenFirstUse(ctx, next.ID, anyHash, now); err != nil || marked || rec.ID != "" {
		t.Fatalf("a mark from another secret = %+v %v, %v", rec, marked, err)
	}
	if rec, marked, err := c.MarkAPITokenFirstUse(ctx, next.ID, next.SecretHash, now); err != nil || !marked || rec.ID != next.ID || !rec.FirstUsedAt.Equal(now) {
		t.Fatalf("the mark = %+v %v, %v", rec, marked, err)
	}
	// A second mark, as from another server: no error, and not the one
	// that wrote it.
	if rec, marked, err := c.MarkAPITokenFirstUse(ctx, next.ID, next.SecretHash, now.Add(time.Second)); err != nil || marked || rec.ID != "" {
		t.Fatalf("a second mark = %+v %v, %v", rec, marked, err)
	}
	if _, found, _ := c.LookupToken(old.ID); found {
		t.Fatal("the old token survived its successor's first use")
	}
	if got, found, _ := c.LookupToken(next.ID); !found || !got.FirstUsedAt.Equal(now) {
		t.Fatalf("the successor = %+v %v", got, found)
	}
	if _, err := c.WriteAPIToken(ctx, APITokenWriteRequest{Token: next}); !errors.Is(err, identity.ErrRenewedTokenGone) {
		t.Fatalf("a renewal after the first use: %v", err)
	}
	payload, err := encodeCommand(command{Op: opMarkAPITokenFirstUse, APITokenFirstUse: &APITokenFirstUse{ID: next.ID, SecretHash: next.SecretHash, AtUnixNano: 1}})
	if err != nil {
		t.Fatal(err)
	}
	if err := c.ApplyEncoded(ctx, payload); !errors.Is(err, errAPITokenFirstUseNotForwardable) {
		t.Fatalf("raw forward = %v", err)
	}
	// A first use of the wrong shape is refused before any apply, and the
	// apply refuses one that skipped that check.
	if _, err := c.WriteAPIToken(ctx, APITokenWriteRequest{FirstUse: &APITokenFirstUse{ID: next.ID, SecretHash: next.SecretHash}}); !errors.Is(err, ErrAPITokenFirstUseShape) {
		t.Fatalf("a first use with no time = %v", err)
	}
	if _, err := c.markAPITokenFirstUse(ctx, APITokenWriteRequest{FirstUse: &APITokenFirstUse{ID: "nope"}}, now); !errors.Is(err, ErrAPITokenFirstUseShape) {
		t.Fatalf("a bad first use at the apply = %v", err)
	}
}

// The new refusals survive the forwarding hops as their sentinels.
func TestAPITokenWriteOutcomeFirstUseCodes(t *testing.T) {
	for _, sentinel := range []error{identity.ErrRenewedTokenGone, identity.ErrTokenRenewal, ErrAPITokenFirstUseShape} {
		out := APITokenWriteOutcome(fmt.Errorf("%w: detail", sentinel))
		if out.Code == "" || !errors.Is(out.err(), sentinel) {
			t.Errorf("%v: outcome %+v, back %v", sentinel, out, out.err())
		}
	}
}

// The page budget counts the two new fields.
func TestAPITokenEncodedSizeCountsFirstUse(t *testing.T) {
	rec := enrollmentRecord(t, "e")
	plain := apiTokenEncodedSize(&rec)
	rec.FirstUsedAt = tokenTestEpoch
	used := apiTokenEncodedSize(&rec)
	rec.RenewedFrom = "tok_abcdefghijkl"
	if used <= plain || apiTokenEncodedSize(&rec) <= used {
		t.Fatalf("sizes %d, %d, %d: each field adds to the budget", plain, used, apiTokenEncodedSize(&rec))
	}
}
