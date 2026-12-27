package cluster

import (
	"context"
	"errors"
	"reflect"
	"strings"
	"testing"
	"time"
)

// Regression tests for the console's proposal checks (signin_console.go,
// #2168 part 1, CLAUDE.md "Cluster mode is fragile"): a file no gateway
// would approve is refused before the log, the jwks_file rule reads the
// base only when the cell holds it, and a retry keeps its answer after the
// cell moved on.

// consoleDoc is an identity file whose display_name is on line 4, with
// extra lines added to its one issuer.
func consoleDoc(display, extra string) []byte {
	return []byte("version: 1\nissuers:\n  - name: corp\n    display_name: " + display +
		"\n    url: https://idp.example.com\n    audiences: [cli]\n" + extra)
}

const (
	consoleKeys      = "    jwks_file: /etc/aerolvm/identity/jwks.json\n"
	consoleOtherKeys = "    jwks_file: /etc/aerolvm/identity/other.json\n"
)

func TestCheckProposedFile(t *testing.T) {
	at := func(v uint64, content []byte) *SignInFile { return &SignInFile{Version: v, Content: content} }
	plain := consoleDoc("Corp", "")
	keys := consoleDoc("Corp", consoleKeys)
	otherURL := []byte(strings.Replace(string(keys), "https://idp.example.com", "https://idp.example.net", 1))
	for _, tc := range []struct {
		name    string
		base    uint64
		content []byte
		cur     *SignInFile
		want    string // "" when it passes
	}{
		{"a plain file at base 0", 0, plain, nil, ""},
		{"a plain file on the current version", 3, plain, at(3, consoleDoc("Old", "")), ""},
		// What no gateway approves (identity.HiddenRune), console proposals
		// strict: the joiners too.
		{"a bidi override", 3, consoleDoc("Co\u202erp", ""), at(3, plain), "line 4 of the file holds U+202E"},
		{"a zero-width non-joiner", 3, consoleDoc("Co\u200crp", ""), at(3, plain), "line 4 of the file holds U+200C"},
		{"a terminal escape", 3, consoleDoc("Co\x1b[31mrp", ""), at(3, plain), "line 4 of the file holds U+001B"},
		{"bytes that are not UTF-8", 3, consoleDoc("Co\xffrp", ""), at(3, plain), "line 4 of the file holds bytes that are not UTF-8"},
		{"a file that does not parse", 3, []byte("version: 1\nissuers: [\n"), at(3, plain), "the file does not parse"},
		{"a field no identity file has", 3, []byte("version: 1\nissuer: corp\n"), at(3, plain), "the file does not parse"},
		// jwks_file: kept as it is, or dropped; never added or changed.
		{"adds a jwks_file", 3, keys, at(3, plain), "adds or changes the jwks_file of issuer corp"},
		{"changes a jwks_file", 3, consoleDoc("Corp", consoleOtherKeys), at(3, keys), "issuer corp"},
		{"moves an issuer with a jwks_file to another url", 3, otherURL, at(3, keys), "issuer corp"},
		{"keeps a jwks_file as it is", 3, consoleDoc("New name", consoleKeys), at(3, keys), ""},
		{"drops a jwks_file", 3, plain, at(3, keys), ""},
		// The base is the install Helm file, which only the gateways and
		// the nodes read: they check it.
		{"a jwks_file at base 0", 0, keys, nil, ""},
		{"a jwks_file at base 0 with a version 0 file", 0, keys, at(0, plain), ""},
		// The apply answers another base: stale, past the current
		// version, or a retry of what it stored.
		{"a jwks_file against an older base", 2, keys, at(3, plain), ""},
		{"a jwks_file against a base past the current version", 4, keys, at(3, plain), ""},
		// A current file this build cannot read holds no jwks_file it can
		// keep.
		{"a current file this build cannot parse", 3, keys, at(3, []byte("issuers: [")), "issuer corp"},
	} {
		err := checkProposedFile(SignInProposalWrite{ID: "p1", BaseVersion: tc.base, Content: tc.content, Proposer: "c"}, tc.cur)
		if tc.want == "" {
			if err != nil {
				t.Errorf("%s: %v, want it to pass", tc.name, err)
			}
			continue
		}
		if !errors.Is(err, ErrSignInInvalid) || !strings.Contains(err.Error(), tc.want) {
			t.Errorf("%s: %v, want ErrSignInInvalid with %q", tc.name, err, tc.want)
		}
		if err != nil && strings.ContainsAny(err.Error(), "\u202e\u200c\x1b\xff") {
			t.Errorf("%s: the refusal holds the character itself: %q", tc.name, err)
		}
	}
}

// The console's path on the leader: no link, no change at all; a refused
// file takes no log entry; the jwks_file rule reads the leader's current
// file; and the rest is ProposeSignIn's, retries and withdraws included.
func TestProposeSignInFile(t *testing.T) {
	if testing.Short() {
		t.Skip("starts a raft node")
	}
	c, cleanup := newTestCluster(t, "signin-console", true, nil)
	defer cleanup()
	waitForLeader(t, c, 10*time.Second)
	ctx := context.Background()
	put := func(id string, base uint64, content []byte) SignInProposalWrite {
		return SignInProposalWrite{ID: id, BaseVersion: base, Content: content, Proposer: "alice@aerol.ai (fleet ticket)"}
	}

	// A flat cluster takes no change, whatever the file.
	for _, w := range []SignInProposalWrite{put("p1", 0, consoleDoc("Corp", "")), put("p1", 0, []byte("issuers: ["))} {
		if _, err := c.ProposeSignInFile(ctx, w); !errors.Is(err, ErrSignInOff) {
			t.Fatalf("a flat cluster's proposal = %v", err)
		}
	}
	var none *Cluster
	if _, err := none.ProposeSignInFile(ctx, put("p1", 0, consoleDoc("Corp", ""))); !errors.Is(err, ErrSignInOff) {
		t.Fatalf("no cluster = %v", err)
	}

	// A remote cell's server: New builds its link before its loops start.
	c, cleanupRemote := newRemoteCellTestServer(t, "signin-console-link", nil, nil)
	defer cleanupRemote()
	waitForLeader(t, c, 10*time.Second)

	// Refused before the log: the file, and first its shape.
	for _, tc := range []struct {
		w    SignInProposalWrite
		want string
	}{
		{put("p1", 0, consoleDoc("Co\u202erp", "")), "U+202E"},
		{put("p1", 0, []byte("issuers: [")), "does not parse"},
		{put("bad id", 0, []byte("issuers: [")), "proposal id"},
	} {
		if _, err := c.ProposeSignInFile(ctx, tc.w); !errors.Is(err, ErrSignInInvalid) || !strings.Contains(err.Error(), tc.want) {
			t.Fatalf("%q = %v, want %q", tc.w.Content, err, tc.want)
		}
	}
	if n := signInOpsInLog(t, c); n != 0 {
		t.Fatalf("refused files took %d entries", n)
	}

	// A good file: one entry; its retry none.
	p1, err := c.ProposeSignInFile(ctx, put("p1", 0, consoleDoc("Corp", "")))
	if err != nil || p1.ID != "p1" || p1.Proposer != "alice@aerol.ai (fleet ticket)" {
		t.Fatalf("a proposal = %+v %v", p1, err)
	}
	if again, err := c.ProposeSignInFile(ctx, put("p1", 0, consoleDoc("Corp", ""))); err != nil || !reflect.DeepEqual(again, p1) {
		t.Fatalf("a retry = %+v %v, want %+v", again, err, p1)
	}
	if n := signInOpsInLog(t, c); n != 1 {
		t.Fatalf("a proposal and its retry took %d entries, want 1", n)
	}
	// The same file under the id from another proposer is another
	// proposal: why a ticket's proposer is the person, never the ticket
	// (pkg/api/v1 signInProposer).
	other := put("p1", 0, consoleDoc("Corp", ""))
	other.Proposer = "alice@aerol.ai (fleet_ticket:t2)"
	if _, err := c.ProposeSignInFile(ctx, other); !errors.Is(err, ErrSignInProposalExists) {
		t.Fatalf("the same file from another proposer = %v", err)
	}

	// A gateway signs the Helm file with a jwks_file as version 1.
	helm := consoleDoc("Corp", consoleKeys)
	if cur, err := c.ApproveSignIn(ctx, SignInApproveWrite{Content: helm, Version: 1, ContentSHA256: sha(helm), Approval: []byte("sig-1")}); err != nil || cur.Version != 1 {
		t.Fatalf("the Helm file as version 1 = %+v %v", cur, err)
	}
	before := signInOpsInLog(t, c)
	if _, err := c.ProposeSignInFile(ctx, put("p2", 1, consoleDoc("Corp", consoleOtherKeys))); !errors.Is(err, ErrSignInInvalid) || !strings.Contains(err.Error(), "jwks_file of issuer corp") {
		t.Fatalf("a changed jwks_file = %v", err)
	}
	if n := signInOpsInLog(t, c); n != before {
		t.Fatalf("a changed jwks_file took %d entries", n-before)
	}
	kept, err := c.ProposeSignInFile(ctx, put("p3", 1, consoleDoc("New name", consoleKeys)))
	if err != nil || kept.BaseVersion != 1 {
		t.Fatalf("a kept jwks_file = %+v %v", kept, err)
	}

	// The Helm file drops its keys as version 2. p3 still waits; its retry
	// is answered as it stands, though its jwks_file is new to version 2.
	plain2 := consoleDoc("Corp", "")
	if cur, err := c.ApproveSignIn(ctx, SignInApproveWrite{Content: plain2, Version: 2, BaseSHA256: sha(helm), ContentSHA256: sha(plain2), Approval: []byte("sig-2")}); err != nil || cur.Version != 2 {
		t.Fatalf("the Helm file as version 2 = %+v %v", cur, err)
	}
	before = signInOpsInLog(t, c)
	if again, err := c.ProposeSignInFile(ctx, put("p3", 1, consoleDoc("New name", consoleKeys))); err != nil || !reflect.DeepEqual(again, kept) {
		t.Fatalf("a retry after the cell moved on = %+v %v, want %+v", again, err, kept)
	}
	if n := signInOpsInLog(t, c); n != before {
		t.Fatalf("the retry took %d entries", n-before)
	}
	// The same file proposed on version 2 adds the jwks_file.
	if _, err := c.ProposeSignInFile(ctx, put("p4", 2, consoleDoc("New name", consoleKeys))); !errors.Is(err, ErrSignInInvalid) {
		t.Fatalf("a jwks_file new to version 2 = %v", err)
	}

	// A withdraw has no file: one entry, and it is gone.
	if p, err := c.ProposeSignInFile(ctx, SignInProposalWrite{ID: "p3", Withdraw: true}); err != nil || p != nil {
		t.Fatalf("a withdraw = %+v %v", p, err)
	}
	if n := signInOpsInLog(t, c); n != before+1 {
		t.Fatalf("the withdraw took %d entries, want 1", n-before)
	}
	for _, p := range c.SignIn().Proposals {
		if p.ID == "p3" {
			t.Fatal("p3 is still there after its withdraw")
		}
	}
}
