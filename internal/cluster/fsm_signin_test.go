package cluster

import (
	"bytes"
	"context"
	"crypto/sha256"
	"errors"
	"io"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/hashicorp/raft"

	"github.com/aerol-ai/microvm/internal/config"
	"github.com/aerol-ai/microvm/internal/identity"
	"github.com/aerol-ai/microvm/pkg/signing"
)

// Regression tests for a split cell's sign-in state in the FSM (CLAUDE.md
// "Cluster mode is fragile"): proposals that never change and expire by
// the entry's stamp, approvals ordered by the version they were made
// against, both carried by snapshots and replayed alike, and proposed
// only by the leader's own paths in a cell that serves the link.

const hr = int64(time.Hour)

// t0 is a stamp far from zero, so an expiry is never near it by accident.
const t0 = 1000 * hr

func sha(b []byte) []byte { s := sha256.Sum256(b); return s[:] }

func putProposal(id string, base uint64, content, proposer string) command {
	return command{Op: opSignInProposal, SignInProposal: &SignInProposalWrite{ID: id, BaseVersion: base, Content: []byte(content), Proposer: proposer}}
}

func withdrawProposal(id string) command {
	return command{Op: opSignInProposal, SignInProposal: &SignInProposalWrite{ID: id, Withdraw: true}}
}

// sweepWithdraw is the sweep's withdraw: only what has expired goes.
func sweepWithdraw(id string) command {
	return command{Op: opSignInProposal, SignInProposal: &SignInProposalWrite{ID: id, Withdraw: true, IfExpired: true}}
}

// approveProposal approves proposal id as version, with the hash of
// content (the content the gateway showed its admin).
func approveProposal(id string, version uint64, content, approval string) command {
	return command{Op: opApproveSignIn, SignInApprove: &SignInApproveWrite{ProposalID: id, Version: version, ContentSHA256: sha([]byte(content)), Approval: []byte(approval)}}
}

func approveHelm(version uint64, content, approval string) command {
	return command{Op: opApproveSignIn, SignInApprove: &SignInApproveWrite{Content: []byte(content), Version: version, ContentSHA256: sha([]byte(content)), Approval: []byte(approval)}}
}

// on gives an approval the file it was made against, by hash.
func on(base string, cmd command) command {
	cmd.SignInApprove.BaseSHA256 = sha([]byte(base))
	return cmd
}

func applySignInAt(t *testing.T, f *placementFSM, idx uint64, stamp int64, cmd command) any {
	t.Helper()
	cmd.StampUnixNano = stamp
	data, err := encodeCommand(cmd)
	if err != nil {
		t.Fatal(err)
	}
	return f.Apply(&raft.Log{Index: idx, Data: data})
}

func proposalIDs(s SignInState) []string {
	out := []string{}
	for _, p := range s.Proposals {
		out = append(out, p.ID)
	}
	return out
}

// A proposal never changes under its id: a retry is answered with it as
// it stands, anything else is refused. Its expiry comes from the entry's
// stamp, and a withdraw is idempotent.
func TestFSMSignInProposals(t *testing.T) {
	f := newPlacementFSM()
	steps := []struct {
		name    string
		cmd     command
		stamp   int64
		err     error
		changed bool
		ids     []string
	}{
		{"a new proposal", putProposal("p1", 0, "file-a", "console:alice"), t0, nil, true, []string{"p1"}},
		{"a retry", putProposal("p1", 0, "file-a", "console:alice"), t0 + hr, nil, false, []string{"p1"}},
		{"other content", putProposal("p1", 0, "file-b", "console:alice"), t0 + hr, ErrSignInProposalExists, false, []string{"p1"}},
		{"another proposer", putProposal("p1", 0, "file-a", "console:bob"), t0 + hr, ErrSignInProposalExists, false, []string{"p1"}},
		{"another base", putProposal("p1", 1, "file-a", "console:alice"), t0 + hr, ErrSignInProposalExists, false, []string{"p1"}},
		{"a base past the current version", putProposal("p2", 1, "file-a", "console:alice"), t0 + hr, ErrSignInInvalid, false, []string{"p1"}},
		{"a second proposal", putProposal("p2", 0, "file-b", "console:alice"), t0 + hr, nil, true, []string{"p1", "p2"}},
		{"a withdraw", withdrawProposal("p1"), t0 + 2*hr, nil, true, []string{"p2"}},
		{"a withdraw again", withdrawProposal("p1"), t0 + 2*hr, nil, false, []string{"p2"}},
		{"the id again, other content", putProposal("p1", 0, "file-c", "console:bob"), t0 + 3*hr, nil, true, []string{"p1", "p2"}},
	}
	for i, s := range steps {
		res := applySignInAt(t, f, uint64(i+1), s.stamp, s.cmd)
		err, _ := res.(error)
		if !errors.Is(err, s.err) {
			t.Fatalf("%s: %v, want %v", s.name, err, s.err)
		}
		if out, _ := res.(signInApplyResult); err == nil && out.Changed != s.changed {
			t.Fatalf("%s: changed = %v, want %v", s.name, out.Changed, s.changed)
		}
		if got := proposalIDs(f.signInView()); !reflect.DeepEqual(got, s.ids) {
			t.Fatalf("%s: proposals %v, want %v", s.name, got, s.ids)
		}
	}
	view := f.signInView()
	p1, p2 := view.Proposals[0], view.Proposals[1]
	if string(p1.Content) != "file-c" || p1.Proposer != "console:bob" || p1.CreatedUnixNano != t0+3*hr ||
		p1.ExpiresUnixNano != t0+3*hr+int64(SignInProposalTTL) || !bytes.Equal(p1.ContentSHA256, sha([]byte("file-c"))) {
		t.Fatalf("p1 = %+v", p1)
	}
	// The retry kept the first stamp: the console cannot stretch a
	// proposal's life by sending it again.
	if p2.CreatedUnixNano != t0+hr || p2.ExpiresUnixNano != t0+hr+int64(SignInProposalTTL) {
		t.Fatalf("p2 = %+v", p2)
	}
}

// P3-22: the sweep reads an id as expired, then a new proposal takes the
// id before the sweep's withdraw is applied. The withdraw keeps the new
// one, and still drops every proposal expired by its stamp.
func TestFSMSignInSweepKeepsANewProposal(t *testing.T) {
	f := newPlacementFSM()
	ttl := int64(SignInProposalTTL)
	steps := []struct {
		name    string
		cmd     command
		stamp   int64
		changed bool
		ids     []string
	}{
		{"p1", putProposal("p1", 0, "file-a", "console:alice"), t0, true, []string{"p1"}},
		{"p2", putProposal("p2", 0, "file-b", "console:alice"), t0 + hr, true, []string{"p1", "p2"}},
		{"p1 again, after it expired", putProposal("p1", 0, "file-c", "console:bob"), t0 + ttl, true, []string{"p1", "p2"}},
		{"the sweep's withdraw of p1, which is new now", sweepWithdraw("p1"), t0 + ttl, false, []string{"p1", "p2"}},
		{"the sweep's withdraw of p1, at p2's expiry", sweepWithdraw("p1"), t0 + hr + ttl, true, []string{"p1"}},
		{"the sweep's withdraw of p1, at its expiry", sweepWithdraw("p1"), t0 + 2*ttl, true, []string{}},
	}
	for i, s := range steps {
		res := applySignInAt(t, f, uint64(i+1), s.stamp, s.cmd)
		out, ok := res.(signInApplyResult)
		if !ok || out.Changed != s.changed {
			t.Fatalf("%s: %v, want changed %v", s.name, res, s.changed)
		}
		if got := proposalIDs(f.signInView()); !reflect.DeepEqual(got, s.ids) {
			t.Fatalf("%s: proposals %v, want %v", s.name, got, s.ids)
		}
	}
}

// At most MaxSignInProposals wait. An expired one frees its room at the
// next write, by that write's stamp, and its id may be used again.
func TestFSMSignInProposalCap(t *testing.T) {
	f := newPlacementFSM()
	idx := uint64(0)
	put := func(id string, stamp int64) error {
		idx++
		err, _ := applySignInAt(t, f, idx, stamp, putProposal(id, 0, "file-"+id, "console:alice")).(error)
		return err
	}
	for i := range MaxSignInProposals {
		if err := put(string(rune('a'+i)), t0+int64(i)); err != nil {
			t.Fatal(err)
		}
	}
	if err := put("late", t0+hr); !errors.Is(err, ErrSignInTooMany) {
		t.Fatalf("one past the cap = %v", err)
	}
	// "a" (stamped t0) is expired at t0+72h; the rest are not yet.
	expiry := t0 + int64(SignInProposalTTL)
	if err := put("late", expiry); err != nil {
		t.Fatalf("after one expired = %v", err)
	}
	if got := proposalIDs(f.signInView()); len(got) != MaxSignInProposals || got[0] != "b" {
		t.Fatalf("proposals = %v", got)
	}
	// An expired proposal's id takes new content: it is a new proposal.
	if err := put("b", expiry+1); err != nil {
		t.Fatalf("an expired id = %v", err)
	}
	for _, p := range f.signInView().Proposals {
		if p.ID == "b" && p.CreatedUnixNano != expiry+1 {
			t.Fatalf("the expired b was kept: %+v", p)
		}
	}
}

// An approval makes a file current only against the current version, so
// approving an older proposal after a newer one was applied is refused,
// on every replica alike. The same approval sent again is answered with
// the file it made.
func TestFSMSignInApprovals(t *testing.T) {
	f := newPlacementFSM()
	idx := uint64(0)
	apply := func(stamp int64, cmd command) (signInApplyResult, error) {
		idx++
		res := applySignInAt(t, f, idx, stamp, cmd)
		err, _ := res.(error)
		out, _ := res.(signInApplyResult)
		return out, err
	}
	for _, id := range []string{"p1", "p2"} {
		if _, err := apply(t0, putProposal(id, 0, "file-"+id, "console:alice")); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := apply(t0, putProposal("p4", 0, "file-p4", "console:alice")); err != nil {
		t.Fatal(err)
	}
	// Version 0 is the Helm file the cell was installed with, which no
	// approval covers: an approval of base 0 names no base file.
	if _, err := apply(t0+hr, on("helm-0", approveProposal("p2", 1, "file-p2", "sig-2"))); !errors.Is(err, ErrSignInMismatch) {
		t.Fatalf("a base hash for base 0 = %v, want ErrSignInMismatch", err)
	}
	if cur := f.signInView().Current; cur != nil {
		t.Fatalf("a refused approval made %+v current", cur)
	}
	steps := []struct {
		name    string
		cmd     command
		stamp   int64
		err     error
		version uint64
	}{
		{"p2 against version 0", approveProposal("p2", 1, "file-p2", "sig-2"), t0 + hr, nil, 1},
		{"the same approval again", approveProposal("p2", 1, "file-p2", "sig-2"), t0 + 2*hr, nil, 1},
		{"p1 after p2", approveProposal("p1", 1, "file-p1", "sig-1"), t0 + 2*hr, ErrSignInStale, 1},
		{"p2 again, another signature", approveProposal("p2", 1, "file-p2", "sig-2b"), t0 + 2*hr, ErrSignInUnknown, 1},
		{"a proposal never made", approveProposal("p9", 2, "x", "sig"), t0 + 2*hr, ErrSignInUnknown, 1},
		{"p3 against version 1, made", putProposal("p3", 1, "file-p3", "console:alice"), t0 + 2*hr, nil, 1},
		{"p3 as version 3", approveProposal("p3", 3, "file-p3", "sig-3"), t0 + 2*hr, ErrSignInMismatch, 1},
		{"p3 with no base hash", approveProposal("p3", 2, "file-p3", "sig-3"), t0 + 2*hr, ErrSignInMismatch, 1},
		{"p3 on another file at version 1", on("forked", approveProposal("p3", 2, "file-p3", "sig-3")), t0 + 2*hr, ErrSignInStale, 1},
		{"p3 with another hash", on("file-p2", approveProposal("p3", 2, "swapped", "sig-3")), t0 + 2*hr, ErrSignInMismatch, 1},
		{"p3", on("file-p2", approveProposal("p3", 2, "file-p3", "sig-3")), t0 + 2*hr, nil, 2},
		{"a Helm file as version 3", on("file-p3", approveHelm(3, "helm-file", "sig-h")), t0 + 3*hr, nil, 3},
		{"the Helm file again", on("file-p3", approveHelm(3, "helm-file", "sig-h")), t0 + 3*hr, nil, 3},
		{"another Helm file as version 3", approveHelm(3, "helm-2", "sig-h2"), t0 + 3*hr, ErrSignInStale, 3},
		{"a Helm file far ahead", approveHelm(9, "helm-2", "sig-h2"), t0 + 3*hr, ErrSignInStale, 3},
		{"p4, made against version 0", approveProposal("p4", 1, "file-p4", "sig-4"), t0 + 3*hr, ErrSignInStale, 3},
		{"a proposal behind the current version", putProposal("p7", 2, "file-p7", "console:alice"), t0 + 3*hr, ErrSignInStale, 3},
		{"p4's retry, stored before the cell moved on", putProposal("p4", 0, "file-p4", "console:alice"), t0 + 3*hr, nil, 3},
		{"p5 against version 3, made", putProposal("p5", 3, "file-p5", "console:alice"), t0 + 3*hr, nil, 3},
		{"p5 at its expiry", approveProposal("p5", 4, "file-p5", "sig-5"), t0 + 3*hr + int64(SignInProposalTTL), ErrSignInExpired, 3},
	}
	for _, s := range steps {
		_, err := apply(s.stamp, s.cmd)
		if !errors.Is(err, s.err) {
			t.Fatalf("%s: %v, want %v", s.name, err, s.err)
		}
		if got := f.signInView().Current; got == nil || got.Version != s.version {
			t.Fatalf("%s: current = %+v, want version %d", s.name, got, s.version)
		}
	}
	cur := f.signInView().Current
	if string(cur.Content) != "helm-file" || cur.ProposalID != "" || string(cur.Approval) != "sig-h" || cur.AppliedUnixNano != t0+3*hr {
		t.Fatalf("current = %+v", cur)
	}
	// An applied proposal leaves the list; one approved a moment before
	// its expiry is taken.
	if _, err := apply(t0+4*hr, putProposal("p6", 3, "file-p6", "console:alice")); err != nil {
		t.Fatal(err)
	}
	if _, err := apply(t0+4*hr+int64(SignInProposalTTL)-1, on("helm-file", approveProposal("p6", 4, "file-p6", "sig-6"))); err != nil {
		t.Fatalf("p6 just before its expiry = %v", err)
	}
	for _, p := range f.signInView().Proposals {
		if p.ID == "p6" || p.ID == "p4" {
			t.Fatalf("%s still waits after the approval at its stamp", p.ID)
		}
	}
}

// A write of the wrong shape is refused before it changes anything, in
// the apply and before the proposal alike (both run the same check).
func TestFSMSignInRefusesShapes(t *testing.T) {
	big := strings.Repeat("x", identity.MaxFileBytes+1)
	hash := sha([]byte("f"))
	for _, tc := range []struct {
		name string
		cmd  command
	}{
		{"no proposal", command{Op: opSignInProposal}},
		{"no id", putProposal("", 0, "f", "p")},
		{"a long id", putProposal(strings.Repeat("a", maxSignInIDLen+1), 0, "f", "p")},
		{"an id with a slash", putProposal("a/b", 0, "f", "p")},
		{"a withdraw with a bad id", withdrawProposal("a b")},
		{"no content", putProposal("p", 0, "", "p")},
		{"too much content", putProposal("p", 0, big, "p")},
		{"no proposer", putProposal("p", 0, "f", "")},
		{"a long proposer", putProposal("p", 0, "f", strings.Repeat("p", maxSignInProposerLen+1))},
		{"a proposer with a control byte", putProposal("p", 0, "f", "console:\x1b[2Jalice")},
		{"a proposer with DEL", putProposal("p", 0, "f", "console:\x7f")},
		{"a proposer with a C1 control", putProposal("p", 0, "f", "console:\u0085x")},
		{"a proposer with a line separator", putProposal("p", 0, "f", "console:\u2028x")},
		{"a proposer with a bidi override", putProposal("p", 0, "f", "console:\u202ex")},
		{"a proposer with a zero-width space", putProposal("p", 0, "f", "console:\u200bx")},
		{"a proposer with a variation selector", putProposal("p", 0, "f", "console:x\ufe0f")},
		{"a proposer with a tag character", putProposal("p", 0, "f", "console:\U000E0041")},
		{"a proposer in private use", putProposal("p", 0, "f", "console:\ue000")},
		{"a proposer with a noncharacter", putProposal("p", 0, "f", "console:\uffff")},
		{"no approval", command{Op: opApproveSignIn}},
		{"neither a proposal nor a file", command{Op: opApproveSignIn, SignInApprove: &SignInApproveWrite{Version: 1, ContentSHA256: hash, Approval: []byte("s")}}},
		{"both a proposal and a file", command{Op: opApproveSignIn, SignInApprove: &SignInApproveWrite{ProposalID: "p", Content: []byte("f"), Version: 1, ContentSHA256: hash, Approval: []byte("s")}}},
		{"a bad proposal id", approveProposal("a b", 1, "f", "s")},
		{"a Helm file too big", approveHelm(1, big, "s")},
		{"version 0", approveProposal("p", 0, "f", "s")},
		{"a short hash", command{Op: opApproveSignIn, SignInApprove: &SignInApproveWrite{ProposalID: "p", Version: 1, ContentSHA256: hash[:31], Approval: []byte("s")}}},
		{"no signature", approveProposal("p", 1, "f", "")},
		{"a short base hash", command{Op: opApproveSignIn, SignInApprove: &SignInApproveWrite{ProposalID: "p", Version: 2, BaseSHA256: hash[:31], ContentSHA256: hash, Approval: []byte("s")}}},
		{"a signature too big", approveProposal("p", 1, "f", strings.Repeat("s", signing.MaxSignedSize+1))},
	} {
		f := newPlacementFSM()
		if err, _ := applySignInAt(t, f, 1, t0, tc.cmd).(error); !errors.Is(err, ErrSignInInvalid) {
			t.Errorf("%s = %v, want ErrSignInInvalid", tc.name, err)
		}
		if f.signInSnapshotLocked() != nil {
			t.Errorf("%s: a refused write changed the state", tc.name)
		}
	}
	// Names in any script are taken (P3-30): the rule refuses only what
	// prints wrong or not at all.
	for script, name := range realNames {
		f := newPlacementFSM()
		if err, _ := applySignInAt(t, f, 1, t0, putProposal("p", 0, "f", "console:"+name)).(error); err != nil {
			t.Errorf("a proposer named in %s = %v", script, err)
		}
	}
	// A lone 0x9B (a terminal's CSI) is invalid UTF-8. JSON carries it to
	// the apply as U+FFFD, which prints safely; the leader refuses it
	// before it proposes.
	if err := checkSignInProposal(&SignInProposalWrite{ID: "p", Content: []byte("f"), Proposer: "console:\x9b2J"}); !errors.Is(err, ErrSignInInvalid) {
		t.Fatalf("a proposer with a lone 0x9b = %v, want ErrSignInInvalid", err)
	}
	// The bounds themselves are taken.
	f := newPlacementFSM()
	edge := putProposal(strings.Repeat("a", maxSignInIDLen), 0, strings.Repeat("x", identity.MaxFileBytes), strings.Repeat("p", maxSignInProposerLen))
	if err, _ := applySignInAt(t, f, 1, t0, edge).(error); err != nil {
		t.Fatalf("a proposal at every bound = %v", err)
	}
	if err, _ := applySignInAt(t, f, 3, t0, putProposal("named", 0, "f", "console:José Müller 王")).(error); err != nil {
		t.Fatalf("a proposer in another script = %v", err)
	}
	if err, _ := applySignInAt(t, f, 2, t0, approveProposal(strings.Repeat("a", maxSignInIDLen), 1, strings.Repeat("x", identity.MaxFileBytes), strings.Repeat("s", signing.MaxSignedSize))).(error); err != nil {
		t.Fatalf("an approval at every bound = %v", err)
	}
}

func signInSnapshot(t *testing.T, f *placementFSM) []byte {
	t.Helper()
	return gwKeysSnapshot(t, f)
}

// A snapshot carries the current file and the proposals. One from a build
// before them has none, and a restore drops what the apply would refuse.
func TestFSMSignInSnapshotRestore(t *testing.T) {
	f := newPlacementFSM()
	if f.signInSnapshotLocked() != nil {
		t.Fatal("an empty FSM snapshots sign-in state")
	}
	applySignInAt(t, f, 1, t0, putProposal("p1", 0, "file-p1", "console:alice"))
	applySignInAt(t, f, 2, t0, putProposal("p2", 0, "file-p2", "console:alice"))
	applySignInAt(t, f, 3, t0+hr, approveProposal("p1", 1, "file-p1", "sig-1"))
	want := f.signInView()
	restored := gwKeysRestore(t, signInSnapshot(t, f))
	if got := restored.signInView(); !reflect.DeepEqual(got, want) {
		t.Fatalf("restored = %+v, want %+v", got, want)
	}
	// A reader's copy is its own.
	view := restored.signInView()
	view.Current.Content[0], view.Current.Approval[0], view.Proposals[0].Content[0] = 'x', 'x', 'x'
	if got := restored.signInView(); !reflect.DeepEqual(got, want) {
		t.Fatalf("a reader's copy shares the state's bytes: %+v", got)
	}
	// So is the restored state: a change to the snapshot's copy does not
	// reach it.
	in := f.signInSnapshotLocked()
	restored.restoreSignInLocked(in)
	in.Current.Content[0], in.Proposals[0].Content[0] = 'x', 'x'
	if got := restored.signInView(); !reflect.DeepEqual(got, want) {
		t.Fatalf("the restored state shares the snapshot's bytes: %+v", got)
	}

	good := f.signInSnapshotLocked()
	for name, mutate := range map[string]func(*SignInState){
		"a current file with another hash":   func(s *SignInState) { s.Current.ContentSHA256 = sha([]byte("other")) },
		"a current file at version 0":        func(s *SignInState) { s.Current.Version = 0 },
		"a current file with no content":     func(s *SignInState) { s.Current.Content, s.Current.ContentSHA256 = nil, sha(nil) },
		"a current file with no approval":    func(s *SignInState) { s.Current.Approval = nil },
		"a current file with a big approval": func(s *SignInState) { s.Current.Approval = make([]byte, signing.MaxSignedSize+1) },
	} {
		bad := cloneSignInState(good)
		mutate(bad)
		restored.restoreSignInLocked(bad)
		if got := restored.signInView(); got.Current != nil || len(got.Proposals) != 1 {
			t.Errorf("%s: restored %+v", name, got)
		}
	}
	for name, mutate := range map[string]func(*SignInProposal){
		"a proposal with another hash": func(p *SignInProposal) { p.ContentSHA256 = sha([]byte("other")) },
		"a proposal with a bad id":     func(p *SignInProposal) { p.ID = "a b" },
		"a proposal with no proposer":  func(p *SignInProposal) { p.Proposer = "" },
	} {
		bad := cloneSignInState(good)
		mutate(&bad.Proposals[0])
		restored.restoreSignInLocked(bad)
		if got := restored.signInView(); got.Current == nil || len(got.Proposals) != 0 {
			t.Errorf("%s: restored %+v", name, got)
		}
	}
	many := &SignInState{}
	for i := range MaxSignInProposals + 2 {
		id := string(rune('a' + i))
		many.Proposals = append(many.Proposals, SignInProposal{ID: id, Content: []byte(id), ContentSHA256: sha([]byte(id)), Proposer: "c"})
	}
	restored.restoreSignInLocked(many)
	if got := restored.signInView(); len(got.Proposals) != MaxSignInProposals {
		t.Fatalf("a snapshot past the cap restored %d proposals", len(got.Proposals))
	}

	// Restoring a snapshot with no sign-in state (one from before the
	// field, which decodes it as nil) clears what the FSM held.
	if err := restored.Restore(io.NopCloser(bytes.NewReader(signInSnapshot(t, newPlacementFSM())))); err != nil {
		t.Fatal(err)
	}
	if got := restored.signInView(); got.Current != nil || len(got.Proposals) != 0 {
		t.Fatalf("a restore with no state kept %+v", got)
	}
	// A state that emptied again snapshots as none.
	applySignInAt(t, restored, 10, t0, putProposal("p", 0, "f", "c"))
	applySignInAt(t, restored, 11, t0, withdrawProposal("p"))
	if restored.signInSnapshotLocked() != nil {
		t.Fatal("an emptied state snapshots")
	}
}

func cloneSignInState(s *SignInState) *SignInState {
	out := &SignInState{Current: cloneSignInFile(s.Current)}
	for i := range s.Proposals {
		out.Proposals = append(out.Proposals, *cloneSignInProposal(&s.Proposals[i]))
	}
	return out
}

// Replay safety: a log of proposals, approvals, retries and refusals ends
// in the same state replayed in full, or from a snapshot at any cut with
// the rest of the log after it.
func TestFSMSignInReplay(t *testing.T) {
	type entry struct {
		stamp int64
		cmd   command
	}
	log := []entry{
		{t0, putProposal("p1", 0, "file-p1", "console:alice")},
		{t0, putProposal("p2", 0, "file-p2", "console:alice")},
		{t0, putProposal("p1", 0, "file-p1", "console:alice")}, // a retry
		{t0 + hr, approveProposal("p2", 1, "file-p2", "sig-2")},
		{t0 + hr, approveProposal("p1", 1, "file-p1", "sig-1")}, // stale
		{t0 + hr, approveProposal("p2", 1, "file-p2", "sig-2")}, // a retry
		{t0 + hr, putProposal("p3", 1, "file-p3", "console:bob")},
		{t0 + hr, putProposal("p4", 1, "file-p4", "console:bob")},
		{t0 + 2*hr, withdrawProposal("p3")},
		{t0 + 2*hr, on("file-p2", approveHelm(2, "helm", "sig-h"))},
		{t0 + 2*hr, putProposal("p5", 2, "file-p5", "console:bob")},
		{t0 + hr + int64(SignInProposalTTL), approveProposal("p4", 2, "file-p4", "sig-4")}, // expired
		{t0 + 2*hr + int64(SignInProposalTTL), withdrawProposal("p9")},                     // a sweep: drops every expired one
		{t0 + 3*hr + int64(SignInProposalTTL), putProposal("p6", 2, "file-p6", "console:bob")},
	}
	full := newPlacementFSM()
	for i, e := range log {
		applySignInAt(t, full, uint64(i+1), e.stamp, e.cmd)
	}
	want := full.signInView()
	if want.Current == nil || want.Current.Version != 2 || !reflect.DeepEqual(proposalIDs(want), []string{"p6"}) {
		t.Fatalf("full replay = %+v", want)
	}
	for cut := 0; cut <= len(log); cut++ {
		head := newPlacementFSM()
		for i := range cut {
			applySignInAt(t, head, uint64(i+1), log[i].stamp, log[i].cmd)
		}
		resumed := gwKeysRestore(t, signInSnapshot(t, head))
		for i := cut; i < len(log); i++ {
			applySignInAt(t, resumed, uint64(i+1), log[i].stamp, log[i].cmd)
		}
		if got := resumed.signInView(); !reflect.DeepEqual(got, want) {
			t.Fatalf("cut at %d: %+v, want %+v", cut, got, want)
		}
	}
}

// signInOpsInLog counts ops 60 and 61 in c's Raft log.
func signInOpsInLog(t *testing.T, c *Cluster) int {
	t.Helper()
	return len(signInOpsLogged(t, c))
}

// signInOpsLogged is every op 60 and 61 in c's log, in order.
func signInOpsLogged(t *testing.T, c *Cluster) []command {
	t.Helper()
	first, err := c.raft.logStore.FirstIndex()
	if err != nil {
		t.Fatal(err)
	}
	last, err := c.raft.logStore.LastIndex()
	if err != nil {
		t.Fatal(err)
	}
	var out []command
	for i := max(first, 1); i <= last; i++ {
		var entry raft.Log
		if err := c.raft.logStore.GetLog(i, &entry); err != nil || entry.Type != raft.LogCommand {
			continue
		}
		if cmd, err := decodeCommand(entry.Data); err == nil && (cmd.Op == opSignInProposal || cmd.Op == opApproveSignIn) {
			out = append(out, cmd)
		}
	}
	return out
}

// The write path on a leader: a cell with no link (a flat cluster)
// proposes nothing; with the link, a write lands once, and a retry or a
// malformed write adds nothing to the log; the sweep withdraws expired
// proposals in one entry; a server on an older build holds every new
// write back; and no peer can forward either op raw.
func TestWriteSignIn(t *testing.T) {
	if testing.Short() {
		t.Skip("starts a raft node")
	}
	ctx := context.Background()
	p1 := SignInProposalWrite{ID: "p1", Content: []byte("file-p1"), Proposer: "console:alice"}
	a1 := SignInApproveWrite{ProposalID: "p1", Version: 1, ContentSHA256: sha([]byte("file-p1")), Approval: []byte("sig-1")}
	c, cleanup := newTestCluster(t, "signin-flat", true, nil)
	defer cleanup()
	waitForLeader(t, c, 10*time.Second)

	// A flat cluster: refused before anything is proposed, and the sweep
	// does nothing.
	if _, err := c.ProposeSignIn(ctx, p1); !errors.Is(err, ErrSignInOff) {
		t.Fatalf("a flat cluster's proposal = %v", err)
	}
	if _, err := c.ApproveSignIn(ctx, a1); !errors.Is(err, ErrSignInOff) {
		t.Fatalf("a flat cluster's approval = %v", err)
	}
	if wrote, err := c.sweepSignInProposals(ctx, time.Now()); wrote || err != nil {
		t.Fatalf("a flat cluster's sweep = %v %v", wrote, err)
	}
	if n := signInOpsInLog(t, c); n != 0 {
		t.Fatalf("a flat cluster proposed ops 60/61 %d times", n)
	}

	// A remote cell's server: New builds its link.
	c, cleanupRemote := newRemoteCellTestServer(t, "signin", nil, nil)
	defer cleanupRemote()
	waitForLeader(t, c, 10*time.Second)
	got, err := c.ProposeSignIn(ctx, p1)
	if err != nil || got.ID != "p1" || got.ExpiresUnixNano-got.CreatedUnixNano != int64(SignInProposalTTL) {
		t.Fatalf("a proposal = %+v %v", got, err)
	}
	if again, err := c.ProposeSignIn(ctx, p1); err != nil || !reflect.DeepEqual(again, got) {
		t.Fatalf("a retry = %+v %v, want %+v", again, err, got)
	}
	if _, err := c.ProposeSignIn(ctx, SignInProposalWrite{ID: "p1", Content: []byte("other"), Proposer: "console:alice"}); !errors.Is(err, ErrSignInProposalExists) {
		t.Fatalf("other content = %v", err)
	}
	if _, err := c.ProposeSignIn(ctx, SignInProposalWrite{ID: "bad id"}); !errors.Is(err, ErrSignInInvalid) {
		t.Fatalf("a bad id = %v", err)
	}
	// The proposer by both rules (P3-29): this build's tables before the
	// log, which refuse all the apply's fixed rule refuses, then the
	// apply's own check, here for its bound.
	if _, err := c.ProposeSignIn(ctx, SignInProposalWrite{ID: "p9", Content: []byte("f"), Proposer: "console:\u202eexe"}); !errors.Is(err, ErrSignInInvalid) || !strings.Contains(err.Error(), "Unicode tables") {
		t.Fatalf("a bidi override in the proposer = %v", err)
	}
	if _, err := c.ProposeSignIn(ctx, SignInProposalWrite{ID: "p9", Content: []byte("f"), Proposer: strings.Repeat("p", maxSignInProposerLen+1)}); !errors.Is(err, ErrSignInInvalid) || strings.Contains(err.Error(), "Unicode tables") {
		t.Fatalf("a proposer over the bound = %v", err)
	}
	if _, err := c.ProposeSignIn(ctx, SignInProposalWrite{ID: "gone", Withdraw: true}); err != nil {
		t.Fatalf("a withdraw of none = %v", err)
	}
	if _, err := c.ApproveSignIn(ctx, SignInApproveWrite{ProposalID: "p1"}); !errors.Is(err, ErrSignInInvalid) {
		t.Fatalf("a malformed approval = %v", err)
	}
	// The proposal, the refused "other content" and the withdraw of none
	// each took one entry; the retry and the malformed writes took none. A
	// withdraw always takes one (P3-21): a new leader's copy may lag, so
	// "already gone" is never said from it.
	if n := signInOpsInLog(t, c); n != 3 {
		t.Fatalf("ops 60/61 are in the log %d times, want 3", n)
	}
	cur, err := c.ApproveSignIn(ctx, a1)
	if err != nil || cur.Version != 1 || string(cur.Content) != "file-p1" {
		t.Fatalf("an approval = %+v %v", cur, err)
	}
	if again, err := c.ApproveSignIn(ctx, a1); err != nil || !reflect.DeepEqual(again, cur) {
		t.Fatalf("the same approval again = %+v %v", again, err)
	}
	// A proposal against version 0, now behind version 1, could never be
	// approved: refused before the log (P3-23).
	if _, err := c.ProposeSignIn(ctx, SignInProposalWrite{ID: "p0", Content: []byte("f"), Proposer: "console:alice"}); !errors.Is(err, ErrSignInStale) {
		t.Fatalf("a proposal behind the current version = %v", err)
	}
	if n := signInOpsInLog(t, c); n != 4 {
		t.Fatalf("ops 60/61 are in the log %d times, want 4", n)
	}
	if _, err := c.ApproveSignIn(ctx, SignInApproveWrite{Content: []byte("helm"), Version: 1, ContentSHA256: sha([]byte("helm")), Approval: []byte("sig-h")}); !errors.Is(err, ErrSignInStale) {
		t.Fatalf("a Helm file against version 0 = %v", err)
	}
	// A Helm approval carries the whole file, so a stale one is refused
	// before the log, as the apply would refuse it (P3-23).
	if n := signInOpsInLog(t, c); n != 4 {
		t.Fatalf("a stale Helm approval took an entry: %d, want 4", n)
	}
	if st := c.SignIn(); st.Current == nil || st.Current.Version != 1 || len(st.Proposals) != 0 {
		t.Fatalf("state = %+v", st)
	}

	// The sweep: nothing expired yet, then one entry for every expired
	// proposal, then nothing.
	for _, id := range []string{"p2", "p3"} {
		if _, err := c.ProposeSignIn(ctx, SignInProposalWrite{ID: id, BaseVersion: 1, Content: []byte(id), Proposer: "console:alice"}); err != nil {
			t.Fatal(err)
		}
	}
	before := signInOpsInLog(t, c)
	if wrote, err := c.sweepSignInProposals(ctx, time.Now()); wrote || err != nil {
		t.Fatalf("a sweep with none expired = %v %v", wrote, err)
	}
	// The withdraw's apply prunes by its own stamp, so the sweep's clock
	// must agree with it: move the proposals' expiry into the past.
	c.fsm.mu.Lock()
	for _, p := range c.fsm.signIn.proposals {
		p.ExpiresUnixNano = time.Now().Add(-time.Minute).UnixNano()
	}
	c.fsm.mu.Unlock()
	if wrote, err := c.sweepSignInProposals(ctx, time.Now()); !wrote || err != nil {
		t.Fatalf("a sweep with two expired = %v %v", wrote, err)
	}
	// It withdraws only what has expired (P3-22), so a new proposal that
	// took the id between its read and its entry is kept.
	if ops := signInOpsLogged(t, c); ops[len(ops)-1].SignInProposal == nil || !ops[len(ops)-1].SignInProposal.IfExpired {
		t.Fatalf("the sweep wrote %+v, want a withdraw with IfExpired", ops[len(ops)-1].SignInProposal)
	}
	if st := c.SignIn(); len(st.Proposals) != 0 {
		t.Fatalf("after the sweep: %+v", st.Proposals)
	}
	if wrote, err := c.sweepSignInProposals(ctx, time.Now()); wrote || err != nil {
		t.Fatalf("a second sweep = %v %v", wrote, err)
	}
	if n := signInOpsInLog(t, c); n != before+1 {
		t.Fatalf("the sweep took %d entries, want 1", n-before)
	}

	// An expired proposal put again is a new one: one entry, a new stamp
	// (P3-27). The copy's expired one is never the answer.
	first, err := c.ProposeSignIn(ctx, SignInProposalWrite{ID: "p6", BaseVersion: 1, Content: []byte("p6"), Proposer: "c"})
	if err != nil {
		t.Fatal(err)
	}
	c.fsm.mu.Lock()
	c.fsm.signIn.proposals["p6"].ExpiresUnixNano = time.Now().Add(-time.Minute).UnixNano()
	c.fsm.mu.Unlock()
	before = signInOpsInLog(t, c)
	renewed, err := c.ProposeSignIn(ctx, SignInProposalWrite{ID: "p6", BaseVersion: 1, Content: []byte("p6"), Proposer: "c"})
	if err != nil || renewed.CreatedUnixNano <= first.CreatedUnixNano || renewed.ExpiresUnixNano <= time.Now().UnixNano() {
		t.Fatalf("an expired proposal put again = %+v %v, first %+v", renewed, err, first)
	}
	if n := signInOpsInLog(t, c); n != before+1 {
		t.Fatalf("putting an expired proposal again took %d entries, want 1", n-before)
	}

	// No peer, not even a server, carries either op past the routes raw.
	for _, cmd := range []command{putProposal("raw", 1, "f", "c"), approveHelm(2, "f", "s")} {
		payload, _ := encodeCommand(cmd)
		if err := c.ApplyEncoded(ctx, payload); !errors.Is(err, errSignInNotForwardable) {
			t.Fatalf("a forwarded op %d = %v", cmd.Op, err)
		}
	}

	// A retry of a proposal stored before the cell moved past its base is
	// answered from the copy with no entry: the retry check comes before
	// the behind check.
	if _, err := c.ProposeSignIn(ctx, SignInProposalWrite{ID: "p5", BaseVersion: 1, Content: []byte("p5"), Proposer: "c"}); err != nil {
		t.Fatal(err)
	}
	h2 := SignInApproveWrite{Content: []byte("helm-2"), Version: 2, ContentSHA256: sha([]byte("helm-2")), BaseSHA256: sha([]byte("file-p1")), Approval: []byte("sig-h2")}
	if cur, err := c.ApproveSignIn(ctx, h2); err != nil || cur.Version != 2 {
		t.Fatalf("a Helm file as version 2 = %+v %v", cur, err)
	}
	before = signInOpsInLog(t, c)
	if again, err := c.ProposeSignIn(ctx, SignInProposalWrite{ID: "p5", BaseVersion: 1, Content: []byte("p5"), Proposer: "c"}); err != nil || again.ID != "p5" {
		t.Fatalf("a retry of a proposal now behind = %+v %v", again, err)
	}
	if n := signInOpsInLog(t, c); n != before {
		t.Fatalf("the retry took %d entries", n-before)
	}
	// Other content under p5's live id is refused as taken, as the apply
	// says, not as behind.
	if _, err := c.ProposeSignIn(ctx, SignInProposalWrite{ID: "p5", BaseVersion: 1, Content: []byte("other"), Proposer: "c"}); !errors.Is(err, ErrSignInProposalExists) {
		t.Fatalf("other content under a live id that is behind = %v, want ErrSignInProposalExists", err)
	}
	if _, err := c.ProposeSignIn(ctx, SignInProposalWrite{ID: "p8", BaseVersion: 2, Content: []byte("f"), Proposer: "c"}); err != nil {
		t.Fatal(err)
	}

	// A Raft server on an older build holds every new write back; a retry
	// of what stands needs no entry, so it still answers.
	if err := c.raft.raft.AddNonvoter("old-server", raft.ServerAddress("127.0.0.1:1"), 0, time.Second).Error(); err != nil {
		t.Fatalf("add old server: %v", err)
	}
	c.gossip.memberIndex.upsert(Member{NodeID: "old-server", Alive: false, Role: config.NodeRoleServer, FSMOpsVersion: signInFSMOpsVersion - 1})
	if _, err := c.ProposeSignIn(ctx, SignInProposalWrite{ID: "p7", BaseVersion: 2, Content: []byte("f"), Proposer: "c"}); !errors.Is(err, ErrClusterVersion) {
		t.Fatalf("a proposal with an old server = %v", err)
	}
	if again, err := c.ApproveSignIn(ctx, h2); err != nil || again.Version != 2 {
		t.Fatalf("a retry with an old server = %+v %v", again, err)
	}
	// The sweep is held back too, and says so: the rollout loop logs it
	// (P3-24). Nothing was written.
	c.fsm.mu.Lock()
	c.fsm.signIn.proposals["p8"].ExpiresUnixNano = time.Now().Add(-time.Minute).UnixNano()
	c.fsm.mu.Unlock()
	before = signInOpsInLog(t, c)
	if wrote, err := c.sweepSignInProposals(ctx, time.Now()); wrote || !errors.Is(err, ErrClusterVersion) {
		t.Fatalf("a sweep with an old server = %v %v, want ErrClusterVersion", wrote, err)
	}
	if n := signInOpsInLog(t, c); n != before {
		t.Fatalf("a held-back sweep took %d entries", n-before)
	}
}

// Only the leader writes; a node with no Raft state, or none at all,
// answers as one that is not, and its sweep does nothing.
func TestWriteSignInOffTheLeader(t *testing.T) {
	ctx := context.Background()
	p := SignInProposalWrite{ID: "p1", Content: []byte("f"), Proposer: "c"}
	var none *Cluster
	if _, err := none.ProposeSignIn(ctx, p); !errors.Is(err, ErrSignInOff) {
		t.Fatalf("no cluster = %v", err)
	}
	if st := none.SignIn(); st.Current != nil || st.Proposals == nil || len(st.Proposals) != 0 {
		t.Fatalf("no cluster's state = %+v", st)
	}
	noRaft := &Cluster{link: &orchestratorLink{}, fsm: newPlacementFSM()}
	if _, err := noRaft.ApproveSignIn(ctx, SignInApproveWrite{}); !errors.Is(err, ErrNotLeader) {
		t.Fatalf("no raft = %v", err)
	}
	if wrote, err := noRaft.sweepSignInProposals(ctx, time.Now()); wrote || err != nil {
		t.Fatalf("no raft's sweep = %v %v", wrote, err)
	}

	// A follower whose copy holds the proposal: even a retry of it is the
	// leader's to answer, and so is the sweep of an expired one.
	_, lone := raft.NewInmemTransport("signin-follower")
	follower := &Cluster{nodeID: "signin-follower", link: &orchestratorLink{}, fsm: newPlacementFSM(),
		raft: &raftNode{raft: newEgressInmemRaft(t, "signin-follower", lone, nil, 30*time.Second)}}
	applySignInAt(t, follower.fsm, 1, t0, command{Op: opSignInProposal, SignInProposal: &p})
	if _, err := follower.ProposeSignIn(ctx, p); !errors.Is(err, ErrNotLeader) {
		t.Fatalf("a follower's retry = %v, want ErrNotLeader", err)
	}
	if wrote, err := follower.sweepSignInProposals(ctx, time.Unix(0, t0).Add(100*time.Hour)); wrote || err != nil {
		t.Fatalf("a follower's sweep = %v %v", wrote, err)
	}
}
