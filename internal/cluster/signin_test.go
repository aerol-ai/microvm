package cluster

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"sync/atomic"
	"testing"
)

// signInCurrentReads counts the feed reads that asked for the current
// file alone (SignInCurrentParam), across every signInServer.
var signInCurrentReads atomic.Int32

// signInServer answers the sign-in routes as a server would: the feed
// with st, and an approval with refusal (nil takes it as version 1).
func signInServer(t *testing.T, ca *ClusterCA, nodeID, role string, st SignInState, refusal error, writes *atomic.Int32) string {
	t.Helper()
	h := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.Method == http.MethodGet && r.URL.Path == PublicInternalSignInPath:
			out := st
			if r.URL.Query().Get(SignInCurrentParam) == "1" {
				signInCurrentReads.Add(1)
				out.Proposals = []SignInProposal{}
			}
			_ = json.NewEncoder(w).Encode(out)
			return
		case r.Method != http.MethodPost || r.URL.Path != PublicInternalSignInApprovePath:
			w.WriteHeader(http.StatusNotFound)
			return
		}
		writes.Add(1)
		var in SignInApproveWrite
		if err := json.NewDecoder(r.Body).Decode(&in); err != nil {
			http.Error(w, err.Error(), http.StatusBadRequest)
			return
		}
		if refusal != nil {
			w.WriteHeader(SignInWriteStatus(refusal))
			_ = json.NewEncoder(w).Encode(map[string]string{"error": refusal.Error()})
			return
		}
		_ = json.NewEncoder(w).Encode(SignInFile{Version: in.Version, ContentSHA256: in.ContentSHA256, Approval: in.Approval})
	})
	return tokenForwardServer(t, ca, nodeID, role, h).URL
}

// A gateway sends approvals to, and reads the feed from, only servers that
// prove their role. Each refusal keeps its sentinel across the hop, so the
// gateway can tell "read the feed again" (stale) from "this approval is
// dead" (unknown, expired); a follower's 503 moves on to the next server.
func TestSignInAgentCalls(t *testing.T) {
	ca, base := tokenForwardCA(t)
	ctx := context.Background()
	st := SignInState{Current: &SignInFile{Version: 3}, Proposals: []SignInProposal{{ID: "p1"}}}
	w := SignInApproveWrite{ProposalID: "p1", Version: 4, ContentSHA256: make([]byte, 32), Approval: []byte("sig")}

	var workerWrites, leaderWrites atomic.Int32
	worker := signInServer(t, ca, "wkr-other", JoinRoleWorker, SignInState{Current: &SignInFile{Version: 99}}, nil, &workerWrites)
	follower := signInServer(t, ca, "srv-2", JoinRoleServer, st, ErrNotLeader, new(atomic.Int32))
	leader := signInServer(t, ca, "srv-1", JoinRoleServer, st, nil, &leaderWrites)
	a := signingAgent(base,
		Member{NodeID: "wkr-other", InternalURL: worker, Alive: true, Role: "server"},
		Member{NodeID: "srv-2", InternalURL: follower, Alive: true, Role: "server"},
		Member{NodeID: "srv-1", InternalURL: leader, Alive: true, Role: "server"},
	)
	got, err := a.PublishSignInApproval(ctx, w)
	if err != nil || got.Version != 4 || string(got.Approval) != "sig" || leaderWrites.Load() != 1 {
		t.Fatalf("publish = %+v %v (leader took %d)", got, err, leaderWrites.Load())
	}
	if workerWrites.Load() != 0 {
		t.Fatal("a worker's certificate took an approval")
	}
	feed, err := a.FetchSignIn(ctx)
	if err != nil || feed.Current == nil || feed.Current.Version != 3 || len(feed.Proposals) != 1 {
		t.Fatalf("feed = %+v %v, want a server's", feed, err)
	}
	before := signInCurrentReads.Load()
	if cur, err := a.FetchSignInCurrent(ctx); err != nil || cur == nil || cur.Version != 3 {
		t.Fatalf("current = %+v %v, want a server's", cur, err)
	}
	if n := signInCurrentReads.Load() - before; n != 1 {
		t.Fatalf("FetchSignInCurrent made %d reads that ask for the current file alone, want 1", n)
	}
	none := signInServer(t, ca, "srv-7", JoinRoleServer, SignInState{Proposals: []SignInProposal{{ID: "p1"}}}, nil, new(atomic.Int32))
	if cur, err := signingAgent(base, Member{NodeID: "srv-7", InternalURL: none, Alive: true, Role: "server"}).FetchSignInCurrent(ctx); err != nil || cur != nil {
		t.Fatalf("a cell with no approved file = %+v %v", cur, err)
	}

	for _, want := range []error{ErrSignInOff, ErrSignInInvalid, ErrSignInUnknown, ErrSignInExpired, ErrSignInStale, ErrSignInMismatch} {
		srv := signInServer(t, ca, "srv-9", JoinRoleServer, st, fmt.Errorf("%w: detail", want), new(atomic.Int32))
		one := signingAgent(base, Member{NodeID: "srv-9", InternalURL: srv, Alive: true, Role: "server"})
		_, err := one.PublishSignInApproval(ctx, w)
		if !errors.Is(err, want) {
			t.Errorf("%v: got %v", want, err)
		}
		// One status, one sentinel: a stale approval is not read as a
		// mismatch, nor an unknown one as a cell with no link.
		for _, other := range []error{ErrSignInOff, ErrSignInUnknown, ErrSignInStale, ErrSignInMismatch} {
			if other != want && errors.Is(err, other) {
				t.Errorf("%v: also reads as %v", want, other)
			}
		}
	}
	unavailable := signInServer(t, ca, "srv-8", JoinRoleServer, st, errors.New("raft: timed out"), new(atomic.Int32))
	one := signingAgent(base, Member{NodeID: "srv-8", InternalURL: unavailable, Alive: true, Role: "server"})
	if _, err := one.PublishSignInApproval(ctx, w); err == nil || errors.Is(err, ErrSignInStale) || errors.Is(err, ErrSignInOff) {
		t.Fatalf("every server 503 = %v, want a plain error", err)
	}
	onlyWorker := signingAgent(base, Member{NodeID: "wkr-other", InternalURL: worker, Alive: true, Role: "server"})
	if feed, err := onlyWorker.FetchSignIn(ctx); err == nil {
		t.Fatalf("a worker's certificate served the feed: %+v", feed)
	}
	if cur, err := onlyWorker.FetchSignInCurrent(ctx); err == nil {
		t.Fatalf("a worker's certificate served the current file: %+v", cur)
	}
}

// A reader asks the gateways' feed for what it lacks: the revoked list
// after the version it holds, and the approved identity file above the
// version it uses, 0 included; a reader of a build before #2168 names
// no version and gets no file.
func TestGatewayKeysAskQuery(t *testing.T) {
	for _, tc := range []struct {
		ask  GatewayKeysAsk
		want string
	}{
		{GatewayKeysAsk{}, ""},
		{GatewayKeysAsk{RevokedMark: "3.33"}, RevokedMarkParam + "=3.33"},
		{GatewayKeysAsk{SignIn: true}, SignInVersionParam + "=0"},
		{GatewayKeysAsk{SignInVersion: 4}, ""},
		{GatewayKeysAsk{RevokedMark: "1.11", SignIn: true, SignInVersion: 18446744073709551615}, RevokedMarkParam + "=1.11&" + SignInVersionParam + "=18446744073709551615"},
	} {
		if got := tc.ask.values().Encode(); got != tc.want {
			t.Errorf("%+v = %q, want %q", tc.ask, got, tc.want)
		}
	}
}

// Each refusal has one status; what a retry may fix is 503. A status
// error whose text names no sentinel, or another error, is kept as it is.
func TestSignInWriteStatus(t *testing.T) {
	for _, tc := range []struct {
		err  error
		want int
	}{
		{ErrSignInOff, http.StatusNotFound},
		{fmt.Errorf("%w: id", ErrSignInInvalid), http.StatusBadRequest},
		{ErrSignInUnknown, http.StatusNotFound},
		{ErrSignInExpired, http.StatusGone},
		{ErrSignInStale, http.StatusConflict},
		{ErrSignInMismatch, http.StatusConflict},
		{ErrSignInProposalExists, http.StatusConflict},
		{ErrSignInTooMany, http.StatusConflict},
		{ErrNotLeader, http.StatusServiceUnavailable},
		{ErrClusterVersion, http.StatusServiceUnavailable},
		{errors.New("raft: timed out"), http.StatusServiceUnavailable},
	} {
		if got := SignInWriteStatus(tc.err); got != tc.want {
			t.Errorf("%v = %d, want %d", tc.err, got, tc.want)
		}
	}
	plain := errors.New("dial failed")
	if got := signInRefusal(plain); got != plain {
		t.Fatalf("a plain error = %v", got)
	}
	// A 409 that is not a sign-in refusal (another route's) stays as is.
	other := statusError{status: http.StatusConflict, message: "conflict"}
	if got := signInRefusal(other); got != error(other) {
		t.Fatalf("an unnamed 409 = %v", got)
	}
	// A sentinel's text under the wrong status names nothing.
	wrong := statusError{status: http.StatusBadRequest, message: ErrSignInStale.Error()}
	if got := signInRefusal(wrong); errors.Is(got, ErrSignInStale) {
		t.Fatalf("stale text on a 400 = %v", got)
	}
}
