package cluster

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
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
	"github.com/aerol-ai/microvm/pkg/signing"
)

// Regression tests for customer-signed API token records in the FSM
// (plans/managed-sandbox-plane.md Phase 4i; CLAUDE.md "Cluster mode is
// fragile"): the apply takes a record's signature only once the active
// cluster version does, every server checks the same before it proposes or
// forwards one, and the signature survives the snapshot, the mirror feed
// and a replay.

// signedRecord is a token record with a stand-in signature: the servers
// never check it, so any bytes do.
func signedRecord(t testing.TB, name string, sig string) identity.TokenRecord {
	rec := newTokenRecord(t, name, "payments", controlplane.RoleRunner)
	rec.Signed = []byte(sig)
	return rec
}

func (l *tokenLog) setActive(fv, expect int) any {
	return l.apply(command{Op: opSetActiveVersion, ActiveVersion: &ActiveVersionCommand{FV: fv, ExpectFV: expect}})
}

// The apply takes a signed record only at the active version that knows
// the field. An unsigned record is taken at every version, as before.
func TestFSMSignedTokenNeedsTheActiveVersion(t *testing.T) {
	for _, tc := range []struct {
		name   string
		active int // 0: never written
		signed bool
		takes  bool
	}{
		{"signed, active never written", 0, true, false},
		{"signed, active one below", signedTokensFSMOpsVersion - 1, true, false},
		{"signed, active at the version", signedTokensFSMOpsVersion, true, true},
		{"signed, active above", signedTokensFSMOpsVersion + 1, true, true},
		{"unsigned, active never written", 0, false, true},
		{"unsigned, active one below", signedTokensFSMOpsVersion - 1, false, true},
		{"unsigned, active at the version", signedTokensFSMOpsVersion, false, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			l := newTokenLog(t)
			if tc.active > 0 {
				l.setActive(tc.active, 0)
			}
			rec := newTokenRecord(t, "ci", "payments", controlplane.RoleRunner)
			if tc.signed {
				rec.Signed = []byte("customer signature")
			}
			err := asApplyErr(l.put(rec))
			got, found := l.fsm.apiTokens().lookup(rec.ID)
			if tc.takes {
				if err != nil || !found || !bytes.Equal(got.Signed, rec.Signed) {
					t.Fatalf("apply = %v, stored %+v %v; want the record with its signature", err, got, found)
				}
				return
			}
			if !errors.Is(err, ErrClusterVersion) || found {
				t.Fatalf("apply = %v, stored %v; want ErrClusterVersion and nothing stored", err, found)
			}
		})
	}
}

// A retry of the same signed create is answered with the stored row. The
// same id and secret with another signature is another write: refused,
// never stored over the first, never answered as the first.
func TestFSMSignedTokenRetry(t *testing.T) {
	l := newTokenLog(t)
	l.setActive(signedTokensFSMOpsVersion, 0)
	rec := signedRecord(t, "ci", "first")
	if err := asApplyErr(l.put(rec)); err != nil {
		t.Fatal(err)
	}
	res := l.put(rec)
	if got, ok := res.(apiTokenApplyResult); !ok || !bytes.Equal(got.Token.Signed, rec.Signed) || got.Token.Version != 2 { // index 1 is the active version
		t.Fatalf("retry = %+v", res)
	}
	for name, sig := range map[string][]byte{"another signature": []byte("second"), "no signature": nil} {
		other := rec.Clone()
		other.Signed = sig
		if err := asApplyErr(l.put(other)); !errors.Is(err, ErrAPITokenIDTaken) {
			t.Errorf("%s on the same id = %v, want ErrAPITokenIDTaken", name, err)
		}
	}
	if got, _ := l.fsm.apiTokens().lookup(rec.ID); string(got.Signed) != "first" {
		t.Fatalf("stored signature = %q", got.Signed)
	}
	// A record whose signature no signer makes is refused like any other
	// invalid record (identity.TokenRecord.Validate).
	big := signedRecord(t, "big", strings.Repeat("s", signing.MaxSignedSize+1))
	if err := asApplyErr(l.put(big)); !errors.Is(err, identity.ErrInvalidTokenRecord) {
		t.Fatalf("an oversized signature = %v", err)
	}
}

// The signature is the store's own copy, and travels with the record:
// through a snapshot, the mirror's change feed and its page walk.
func TestFSMSignedTokenTravels(t *testing.T) {
	l := newTokenLog(t)
	l.setActive(signedTokensFSMOpsVersion, 0)
	in := signedRecord(t, "ci", "sig-1")
	l.put(in)
	in.Signed[0] = 'X' // the caller's bytes are not the store's
	if got, _ := l.fsm.apiTokens().lookup(in.ID); string(got.Signed) != "sig-1" {
		t.Fatalf("the store shares the caller's signature bytes: %q", got.Signed)
	}
	snap, err := l.fsm.Snapshot()
	if err != nil {
		t.Fatal(err)
	}
	sink := &memSnapshotSink{}
	if err := snap.Persist(sink); err != nil {
		t.Fatal(err)
	}
	restored := newPlacementFSM()
	if err := restored.Restore(io.NopCloser(bytes.NewReader(sink.Bytes()))); err != nil {
		t.Fatal(err)
	}
	if got, ok := restored.apiTokens().lookup(in.ID); !ok || string(got.Signed) != "sig-1" {
		t.Fatalf("after restore = %+v %v", got, ok)
	}
	if ch, _ := restored.apiTokens().changesSince(0); len(ch.Changes) != 0 {
		t.Fatalf("restore keeps no ring: %+v", ch)
	}
	ch, changed := l.fsm.apiTokens().changesSince(1)
	if !changed || len(ch.Changes) != 1 || ch.Changes[0].Token == nil || string(ch.Changes[0].Token.Signed) != "sig-1" {
		t.Fatalf("change feed = %+v", ch)
	}
	page := l.fsm.apiTokens().page("", 10)
	if len(page.Tokens) != 1 || string(page.Tokens[0].Signed) != "sig-1" {
		t.Fatalf("page = %+v", page)
	}
	// The page budget counts the signature, so a page of signed records
	// stays under the mirror's cap.
	plain := in.Clone()
	plain.Signed = nil
	withSig := in.Clone()
	withSig.Signed = make([]byte, signing.MaxSignedSize)
	if grow := apiTokenEncodedSize(&withSig) - apiTokenEncodedSize(&plain); grow < signing.MaxSignedSize*4/3 {
		t.Fatalf("a %d-byte signature adds %d to the page budget, under its base64 size", signing.MaxSignedSize, grow)
	}
}

// Replay safety: the active version is in the log too, so a full replay,
// and a snapshot at any cut followed by the rest, refuse and take the
// same signed records at the same indexes.
func TestFSMSignedTokenReplay(t *testing.T) {
	early := signedRecord(t, "early", "sig-early") // before the version: refused
	late := signedRecord(t, "late", "sig-late")    // after: taken
	plain := newTokenRecord(t, "plain", "payments", controlplane.RoleRunner)
	log := []command{
		{Op: opSetActiveVersion, ActiveVersion: &ActiveVersionCommand{FV: signedTokensFSMOpsVersion - 1}},
		{Op: opPutAPIToken, APIToken: &early},
		{Op: opPutAPIToken, APIToken: &plain},
		{Op: opSetActiveVersion, ActiveVersion: &ActiveVersionCommand{FV: signedTokensFSMOpsVersion, ExpectFV: signedTokensFSMOpsVersion - 1}},
		{Op: opPutAPIToken, APIToken: &late},
		{Op: opPutAPIToken, APIToken: &late}, // a retry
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
	if len(want) != 2 {
		t.Fatalf("full replay holds %d tokens, want plain and late", len(want))
	}
	if _, ok := full.apiTokens().lookup(early.ID); ok {
		t.Fatal("a signed record before the version was stored")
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
			if got[i].ID != want[i].ID || !bytes.Equal(got[i].Signed, want[i].Signed) || got[i].Version != want[i].Version {
				t.Fatalf("cut at %d: %+v, want %+v", cut, got[i], want[i])
			}
		}
	}
}

// Why the gate is needed: a build before the field decodes the command
// and drops the signature without a word. This stands in for that build's
// decode: the record it would store has no signature.
func TestFSMSignedTokenOlderBuildDropsTheField(t *testing.T) {
	rec := signedRecord(t, "ci", "sig")
	data, err := encodeCommand(command{Op: opPutAPIToken, APIToken: &rec})
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Contains(data, []byte(`"signed":`)) {
		t.Fatalf("the command does not carry the signature: %s", data)
	}
	type olderRecord struct { // TokenRecord as builds before 33 know it
		ID         string `json:"id"`
		SecretHash []byte `json:"secret_hash"`
	}
	var older struct {
		APIToken *olderRecord `json:"api_token"`
	}
	if err := json.Unmarshal(data, &older); err != nil || older.APIToken == nil || older.APIToken.ID != rec.ID {
		t.Fatalf("an older decode = %+v, %v", older.APIToken, err)
	}
}

// Every server checks the active version before it proposes or forwards
// a signed create. A revoke, and an unsigned create, are not held back.
func TestSignedTokenWriteAllowed(t *testing.T) {
	signed := APITokenWriteRequest{Token: signedRecord(t, "ci", "sig")}
	unsigned := APITokenWriteRequest{Token: newTokenRecord(t, "ci", "payments", controlplane.RoleRunner)}
	revoke := APITokenWriteRequest{Delete: true, ID: "tok_0123456789ab"}
	for _, tc := range []struct {
		name   string
		active int64
		req    APITokenWriteRequest
		ok     bool
	}{
		{"signed, never written", 0, signed, false},
		{"signed, one below", signedTokensFSMOpsVersion - 1, signed, false},
		{"signed, at the version", signedTokensFSMOpsVersion, signed, true},
		{"unsigned, one below", signedTokensFSMOpsVersion - 1, unsigned, true},
		{"revoke, never written", 0, revoke, true},
	} {
		c := &Cluster{fsm: newPlacementFSM()}
		c.fsm.activeFV.Store(tc.active)
		err := c.signedTokenWriteAllowed(tc.req)
		if tc.ok != (err == nil) || (err != nil && (!errors.Is(err, ErrClusterVersion) || !strings.Contains(err.Error(), "signed API tokens need"))) {
			t.Errorf("%s: %v, want ok=%v", tc.name, err, tc.ok)
		}
	}
}

// The gate runs on a follower before it forwards: an older leader has no
// such check, and would propose a record its own build stores unsigned.
// The leader here is a stub that counts what reaches it.
func TestSignedTokenGateBeforeForward(t *testing.T) {
	follower, leaderID := newEgressInmemFollower(t)
	for _, tc := range []struct {
		name      string
		active    int64
		req       APITokenWriteRequest
		forwarded bool
	}{
		{"signed, active below", signedTokensFSMOpsVersion - 1, APITokenWriteRequest{Token: signedRecord(t, "ci", "sig")}, false},
		{"signed, active at the version", signedTokensFSMOpsVersion, APITokenWriteRequest{Token: signedRecord(t, "ci", "sig")}, true},
		{"unsigned, active below", signedTokensFSMOpsVersion - 1, APITokenWriteRequest{Token: newTokenRecord(t, "ci", "payments", controlplane.RoleRunner)}, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var forwards atomic.Int32
			leader := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if r.URL.Path != PublicInternalAPITokenWritePath {
					http.NotFound(w, r)
					return
				}
				forwards.Add(1)
				w.Header().Set("Content-Type", "application/json")
				_, _ = io.WriteString(w, `{}`)
			}))
			defer leader.Close()
			index := newGossipMemberIndex()
			index.upsert(Member{NodeID: leaderID, InternalURL: leader.URL, Alive: true, FSMOpsVersion: fsmOpsVersion})
			c := &Cluster{nodeID: "eg-raft-follower", raft: &raftNode{raft: follower}, internalClient: leader.Client(),
				patToken: "pat", gossip: &gossipNode{memberIndex: index}, fsm: newPlacementFSM()}
			c.fsm.activeFV.Store(tc.active)
			_, err := c.WriteAPIToken(context.Background(), tc.req)
			if got := forwards.Load() == 1; got != tc.forwarded {
				t.Fatalf("forwarded = %v (err %v), want %v", got, err, tc.forwarded)
			}
			if !tc.forwarded && !errors.Is(err, ErrClusterVersion) {
				t.Fatalf("held-back write: %v", err)
			}
		})
	}
}

// apiTokenPutsInLog counts opPutAPIToken in c's Raft log.
func apiTokenPutsInLog(t *testing.T, c *Cluster) int {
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
		if cmd, err := decodeCommand(entry.Data); err == nil && cmd.Op == opPutAPIToken {
			n++
		}
	}
	return n
}

// On a real leader: before the active version is written a signed create
// is refused and takes no log entry; once the leader writes it, the
// create lands with its signature, and an unsigned create was never held
// back.
func TestWriteSignedAPIToken(t *testing.T) {
	if testing.Short() {
		t.Skip("starts a raft node")
	}
	c, cleanup := newTestCluster(t, "signed-tok", true, nil)
	defer cleanup()
	waitForLeader(t, c, 10*time.Second)
	ctx := context.Background()
	rec := signedRecord(t, "ci", "sig")
	// The leader's first active-version write waits one 10 s period
	// (rollout_driver.go), so a test that got here fast sees none yet.
	if c.ActiveFSMOpsVersion() != 0 {
		t.Skip("the leader already wrote the active version; the held-back case needs it unwritten")
	}
	if _, err := c.WriteAPIToken(ctx, APITokenWriteRequest{Token: rec}); !errors.Is(err, ErrClusterVersion) {
		t.Fatalf("before the active version = %v", err)
	}
	if n := apiTokenPutsInLog(t, c); n != 0 {
		t.Fatalf("a held-back create took %d log entries", n)
	}
	plain := newTokenRecord(t, "plain", "payments", controlplane.RoleRunner)
	if _, err := c.WriteAPIToken(ctx, APITokenWriteRequest{Token: plain}); err != nil {
		t.Fatalf("an unsigned create = %v", err)
	}
	c.reconcileActiveVersion(ctx)
	if got := c.ActiveFSMOpsVersion(); got < signedTokensFSMOpsVersion {
		t.Fatalf("active version after the leader's write = %d", got)
	}
	resp, err := c.WriteAPIToken(ctx, APITokenWriteRequest{Token: rec})
	if err != nil || string(resp.Token.Signed) != "sig" {
		t.Fatalf("after the active version = %+v, %v", resp.Token, err)
	}
	if got, found, _ := c.LookupToken(rec.ID); !found || string(got.Signed) != "sig" {
		t.Fatalf("stored = %+v %v", got, found)
	}
	if n := apiTokenPutsInLog(t, c); n != 2 {
		t.Fatalf("op 31 is in the log %d times, want 2", n)
	}
}

// P2-3: a gateway's signed record carries its own created_by, which every
// server keeps in memory and snapshots and Aerol's audit record shows. The
// apply takes it only as 1 to MaxSignedCreatedByLen printable bytes. An
// unsigned record (a server's, from the caller's own principal id) is
// taken as before.
func TestFSMSignedTokenCreatedBy(t *testing.T) {
	for _, tc := range []struct {
		name      string
		createdBy string
		signed    bool
		takes     bool
	}{
		{"signed, a principal id", "oidc:corp:alice@example.com", true, true},
		{"signed, at the bound", strings.Repeat("a", MaxSignedCreatedByLen), true, true},
		{"signed, a name in another script", "oidc:corp:zoë", true, true},
		{"signed, one byte over", strings.Repeat("a", MaxSignedCreatedByLen+1), true, false},
		{"signed, 900 KiB with an escape and a bidi override", "\x1b[2J\u202e" + strings.Repeat("a", 900<<10), true, false},
		{"signed, empty", "", true, false},
		{"signed, an escape", "alice\x1b[2J", true, false},
		{"signed, a newline", "alice\nroot", true, false},
		{"signed, a bidi override", "alice\u202eexe", true, false},
		{"signed, a zero-width space", "ali\u200bce", true, false},
		{"signed, a line separator", "alice\u2028root", true, false},
		{"signed, outside the fixed text (an emoji)", "alice \U0001F600", true, false},
		{"unsigned, long", strings.Repeat("a", MaxSignedCreatedByLen+1), false, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			l := newTokenLog(t)
			l.setActive(signedTokensFSMOpsVersion, 0)
			rec := newTokenRecord(t, "ci", "payments", controlplane.RoleRunner)
			rec.CreatedBy = tc.createdBy
			if tc.signed {
				rec.Signed = []byte("customer signature")
			}
			err := asApplyErr(l.put(rec))
			_, found := l.fsm.apiTokens().lookup(rec.ID)
			if tc.takes != (err == nil && found) {
				t.Fatalf("apply = %v, stored %v; want taken %v", err, found, tc.takes)
			}
			if !tc.takes && !errors.Is(err, identity.ErrInvalidTokenRecord) {
				t.Fatalf("apply = %v; want ErrInvalidTokenRecord", err)
			}
		})
	}
}

// P3-29: the apply's text rule is a fixed list, pinned here code point
// by code point. A change to it is a change to the apply, which needs a
// new FSM gate; so is a Go bump that would change it, which this cannot
// be, since it reads no Unicode table.
func TestFixedPrintablePinned(t *testing.T) {
	for r, want := range map[rune]bool{
		0x0020: true, 0x007E: true, 0x00A0: true, 0x00AC: true, 0x00AE: true, 0x00E9: true, 0x024F: true,
		0x0370: true, 0x03B1: true, 0x03FF: true, 0x0400: true, 0x0436: true, 0x04FF: true,
		0x3040: true, 0x3042: true, 0x30FF: true, 0x4E00: true, 0x738B: true, 0x9FFF: true, 0xAC00: true, 0xD7A3: true,
		// Controls, format and bidi characters, separators.
		0x0000: false, 0x001B: false, 0x001F: false, 0x007F: false, 0x0080: false, 0x0085: false, 0x009B: false, 0x009F: false,
		0x00AD: false, 0x0600: false, 0x061C: false, 0x180E: false, 0x200B: false, 0x200D: false, 0x200E: false, 0x200F: false,
		0x2028: false, 0x2029: false, 0x202A: false, 0x202E: false, 0x2060: false, 0x2066: false, 0x2069: false,
		0xFEFF: false, 0xFFF9: false, 0xFFFD: false, 0xE0001: false, 0xE007F: false,
		// Just outside each range, and outside them all.
		0x0250: false, 0x036F: false, 0x0500: false, 0x303F: false, 0x3100: false, 0x4DFF: false, 0xA000: false,
		0xABFF: false, 0xD7A4: false, 0x1F600: false, 0x10FFFF: false,
	} {
		if got := fixedPrintable(string(r)); got != want {
			t.Errorf("fixedPrintable(U+%04X) = %v, want %v", r, got, want)
		}
	}
	if fixedPrintable("alice\xff") || fixedPrintable("\xc0\x80") || !fixedPrintable("") {
		t.Fatal("the UTF-8 check moved")
	}
}

// Today's tables find nothing in the fixed ranges that SafeToPrint would
// refuse. If a Go bump changes that, this fails, and the fixed list is
// changed behind a new FSM gate; replicas meanwhile still agree.
func TestFixedPrintableAgreesWithTodaysTables(t *testing.T) {
	for _, rg := range fixedPrintableRanges {
		for r := rg.lo; r <= rg.hi; r++ {
			if !SafeToPrint(string(r)) {
				t.Errorf("U+%04X is in the fixed ranges, but this build's tables refuse it", r)
			}
		}
	}
}

// The rule itself, for text that never reaches the apply: a command is
// JSON, which turns invalid UTF-8 into U+FFFD on the way.
func TestCheckSignedCreatedBy(t *testing.T) {
	for in, ok := range map[string]bool{
		"oidc:corp:alice@example.com": true,
		"alice\xff":                   false,
		"\xc0\x80":                    false,
		"alice\u0085":                 false,
		"alice \U0001F600":            false,
		"عربي":                        false,
		"\ufeffalice":                 false,
		"alice\u2029":                 false,
	} {
		if err := CheckSignedCreatedBy(in); (err == nil) != ok {
			t.Errorf("CheckSignedCreatedBy(%q) = %v, want ok %v", in, err, ok)
		}
	}
}

// SafeToPrint, the routes' rule by this build's tables: it takes any
// script, and refuses controls, format characters and separators.
func TestSafeToPrint(t *testing.T) {
	for in, ok := range map[string]bool{
		"oidc:corp:alice": true, "console:José 王": true, "alice \U0001F600": true, "عربي": true,
		"alice\xff": false, "alice\x1b[2J": false, "a\u0085b": false, "a\u200bb": false,
		"a\u202eb": false, "a\u2028b": false, "a\u00adb": false, "a\U000E0001b": false,
	} {
		if got := SafeToPrint(in); got != ok {
			t.Errorf("SafeToPrint(%q) = %v, want %v", in, got, ok)
		}
	}
}
