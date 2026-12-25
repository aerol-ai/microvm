package v1

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/aerol-ai/microvm/internal/cluster"
	"github.com/aerol-ai/microvm/internal/identity"
)

// signInStub is a server's cluster for the sign-in routes: it holds st,
// answers an approval with err (or takes it), and counts approvals. flat
// is a cell that serves no link.
type signInStub struct {
	*cluster.Noop
	st     cluster.SignInState
	err    error
	stale  bool
	flat   bool
	writes int
}

func newSignInStub() *signInStub {
	return &signInStub{Noop: cluster.NewNoop("srv-1", "http://srv-1", ""), st: cluster.SignInState{Proposals: []cluster.SignInProposal{}}}
}

func (s *signInStub) ServesLink() bool            { return !s.flat }
func (s *signInStub) PlacementViewStale() bool    { return s.stale }
func (s *signInStub) SignIn() cluster.SignInState { return s.st }

func (s *signInStub) ApproveSignIn(_ context.Context, w cluster.SignInApproveWrite) (*cluster.SignInFile, error) {
	s.writes++
	if s.err != nil {
		return nil, s.err
	}
	s.st.Current = &cluster.SignInFile{Version: w.Version, ContentSHA256: w.ContentSHA256, Approval: w.Approval, ProposalID: w.ProposalID}
	return s.st.Current, nil
}

// LookupMember makes every certificate's node a live member, so the
// internal routes' mTLS check passes on to the handler.
func (s *signInStub) LookupMember(id string) (cluster.Member, bool) {
	return cluster.Member{NodeID: id, Alive: true}, true
}

const signInApproveBody = `{"proposal_id":"p1","version":2,"content_sha256":"AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=","approval":"c2ln"}`

func postSignInApprove(h *handlers, id, role, body string) *httptest.ResponseRecorder {
	rr := httptest.NewRecorder()
	h.clusterInternalSignInApprove(rr, asRolePeer(httptest.NewRequest(http.MethodPost, cluster.PublicInternalSignInApprovePath, strings.NewReader(body)), id, role))
	return rr
}

func getSignIn(h *handlers, id, role string) *httptest.ResponseRecorder {
	rr := httptest.NewRecorder()
	h.clusterInternalSignIn(rr, asRolePeer(httptest.NewRequest(http.MethodGet, cluster.PublicInternalSignInPath, nil), id, role))
	return rr
}

// Who may call each route: only a gateway approves; a gateway reads the
// feed, and a server may too. A worker, and a certificate that names no
// role, get neither, and a refused approval never reaches the cluster.
func TestSignInRoutesByRole(t *testing.T) {
	stub := newSignInStub()
	stub.st.Current = &cluster.SignInFile{Version: 1}
	h := newOwnedRecoveryHandlers(t, stub)
	for _, tc := range []struct {
		id, role      string
		feed, approve int
	}{
		{"wkr-1", cluster.JoinRoleWorker, http.StatusForbidden, http.StatusForbidden},
		{"old-1", "", http.StatusForbidden, http.StatusForbidden},
		{"srv-2", cluster.JoinRoleServer, http.StatusOK, http.StatusForbidden},
		{"gw-1", cluster.JoinRoleIngress, http.StatusOK, http.StatusOK},
	} {
		if rr := getSignIn(h, tc.id, tc.role); rr.Code != tc.feed {
			t.Errorf("feed from %s (%q) = %d %s, want %d", tc.id, tc.role, rr.Code, rr.Body.String(), tc.feed)
		}
		before := stub.writes
		rr := postSignInApprove(h, tc.id, tc.role, signInApproveBody)
		if rr.Code != tc.approve {
			t.Errorf("approval from %s (%q) = %d %s, want %d", tc.id, tc.role, rr.Code, rr.Body.String(), tc.approve)
		}
		if tc.approve == http.StatusForbidden && stub.writes != before {
			t.Errorf("%s (%q): a refused caller reached the cluster", tc.id, tc.role)
		}
	}
	if stub.st.Current.Version != 2 || stub.st.Current.ProposalID != "p1" || string(stub.st.Current.Approval) != "sig" {
		t.Fatalf("the gateway's approval = %+v", stub.st.Current)
	}
}

// admittedSignInStub is a server whose admitted records give each node a
// role (cluster.PeerRoleReader), as a real server's FSM does.
type admittedSignInStub struct {
	*signInStub
	admitted map[string]string
}

func (s *admittedSignInStub) PeerRoleFor(nodeID, _ string) string { return s.admitted[nodeID] }

// P3-18: the role is the admitted record's, never the certificate's
// alone. A certificate that says gateway, for a node the cell admitted as
// a worker, gets neither route; one that says worker, for a node admitted
// as a gateway, gets both.
func TestSignInRoleFromTheAdmittedRecord(t *testing.T) {
	for _, tc := range []struct {
		name           string
		cert, admitted string
		want           int
	}{
		{"a gateway certificate, admitted as a worker", cluster.JoinRoleIngress, cluster.JoinRoleWorker, http.StatusForbidden},
		{"a worker certificate, admitted as a gateway", cluster.JoinRoleWorker, cluster.JoinRoleIngress, http.StatusOK},
	} {
		t.Run(tc.name, func(t *testing.T) {
			stub := &admittedSignInStub{signInStub: newSignInStub(), admitted: map[string]string{"node-1": tc.admitted}}
			stub.st.Current = &cluster.SignInFile{Version: 1}
			h := newOwnedRecoveryHandlers(t, stub)
			if rr := getSignIn(h, "node-1", tc.cert); rr.Code != tc.want {
				t.Fatalf("feed = %d %s, want %d", rr.Code, rr.Body.String(), tc.want)
			}
			rr := postSignInApprove(h, "node-1", tc.cert, signInApproveBody)
			if got := stub.writes == 1; rr.Code != tc.want || got != (tc.want == http.StatusOK) {
				t.Fatalf("approval = %d %s, %d writes; want %d", rr.Code, rr.Body.String(), stub.writes, tc.want)
			}
		})
	}
}

// Remote mode off changes nothing: in a flat cluster (no link) both routes
// answer 404 before anything reaches the cluster, and a node with no Raft
// state answers 503, so the caller tries a server.
func TestSignInRoutesOff(t *testing.T) {
	stub := newSignInStub()
	stub.flat = true
	h := newOwnedRecoveryHandlers(t, stub)
	if rr := getSignIn(h, "gw-1", cluster.JoinRoleIngress); rr.Code != http.StatusNotFound || !strings.Contains(rr.Body.String(), "serves no link") {
		t.Fatalf("a flat cluster's feed = %d %s", rr.Code, rr.Body.String())
	}
	if rr := postSignInApprove(h, "gw-1", cluster.JoinRoleIngress, signInApproveBody); rr.Code != http.StatusNotFound || stub.writes != 0 {
		t.Fatalf("a flat cluster's approval = %d, %d writes", rr.Code, stub.writes)
	}
	noRaft := newOwnedRecoveryHandlers(t, cluster.NewNoop("wkr-1", "http://wkr-1", ""))
	if rr := getSignIn(noRaft, "gw-1", cluster.JoinRoleIngress); rr.Code != http.StatusServiceUnavailable {
		t.Fatalf("a node with no Raft state, feed = %d", rr.Code)
	}
	if rr := postSignInApprove(noRaft, "gw-1", cluster.JoinRoleIngress, signInApproveBody); rr.Code != http.StatusServiceUnavailable {
		t.Fatalf("a node with no Raft state, approval = %d", rr.Code)
	}
}

// The feed answers from this server's FSM, and 503 from a server cut off
// from the leader, so the gateway reads the next.
func TestSignInFeed(t *testing.T) {
	stub := newSignInStub()
	h := newOwnedRecoveryHandlers(t, stub)
	var out cluster.SignInState
	if rr := getSignIn(h, "gw-1", cluster.JoinRoleIngress); rr.Code != http.StatusOK || json.Unmarshal(rr.Body.Bytes(), &out) != nil || out.Current != nil || out.Proposals == nil {
		t.Fatalf("nothing yet = %d %s", rr.Code, rr.Body.String())
	}
	stub.st = cluster.SignInState{Current: &cluster.SignInFile{Version: 3, Content: []byte("f")}, Proposals: []cluster.SignInProposal{{ID: "p4", BaseVersion: 3}}}
	if rr := getSignIn(h, "gw-1", cluster.JoinRoleIngress); rr.Code != http.StatusOK || json.Unmarshal(rr.Body.Bytes(), &out) != nil ||
		out.Current.Version != 3 || string(out.Current.Content) != "f" || len(out.Proposals) != 1 || out.Proposals[0].ID != "p4" {
		t.Fatalf("feed = %d %s", rr.Code, rr.Body.String())
	}
	// A gateway's signing pass asks for the current file alone.
	rr := httptest.NewRecorder()
	h.clusterInternalSignIn(rr, asRolePeer(httptest.NewRequest(http.MethodGet, cluster.PublicInternalSignInPath+"?"+cluster.SignInCurrentParam+"=1", nil), "gw-1", cluster.JoinRoleIngress))
	out = cluster.SignInState{}
	if rr.Code != http.StatusOK || json.Unmarshal(rr.Body.Bytes(), &out) != nil || out.Current == nil || out.Current.Version != 3 ||
		out.Proposals == nil || len(out.Proposals) != 0 {
		t.Fatalf("current alone = %d %s", rr.Code, rr.Body.String())
	}
	if len(stub.st.Proposals) != 1 {
		t.Fatal("the feed's answer changed the cell's proposals")
	}
	stub.stale = true
	if rr := getSignIn(h, "gw-1", cluster.JoinRoleIngress); rr.Code != http.StatusServiceUnavailable {
		t.Fatalf("a stale server = %d", rr.Code)
	}
}

// A refused approval keeps its meaning on the wire: its own status, and
// the sentinel's text in the message (PublishSignInApproval restores it).
// A malformed body, or one past the bound, never reaches the cluster.
func TestSignInApproveStatus(t *testing.T) {
	for _, tc := range []struct {
		err  error
		want int
	}{
		{fmt.Errorf("%w: made against version 1", cluster.ErrSignInStale), http.StatusConflict},
		{fmt.Errorf("%w: hash", cluster.ErrSignInMismatch), http.StatusConflict},
		{fmt.Errorf("%w: p1", cluster.ErrSignInUnknown), http.StatusNotFound},
		{fmt.Errorf("%w: p1", cluster.ErrSignInExpired), http.StatusGone},
		{fmt.Errorf("%w: version 0", cluster.ErrSignInInvalid), http.StatusBadRequest},
		{cluster.ErrNotLeader, http.StatusServiceUnavailable},
		{cluster.ErrClusterVersion, http.StatusServiceUnavailable},
		{errors.New("raft: timed out"), http.StatusServiceUnavailable},
	} {
		stub := newSignInStub()
		stub.err = tc.err
		rr := postSignInApprove(newOwnedRecoveryHandlers(t, stub), "gw-1", cluster.JoinRoleIngress, signInApproveBody)
		if rr.Code != tc.want || !strings.Contains(rr.Body.String(), tc.err.Error()) {
			t.Errorf("%v = %d %s, want %d", tc.err, rr.Code, rr.Body.String(), tc.want)
		}
	}
	for name, body := range map[string]string{
		"a malformed body": `{"version":`,
		// Valid base64 (a multiple of 4), so only the bound refuses it.
		"a body past the bound": `{"content":"` + strings.Repeat("A", (signInApproveMaxBody/4+1)*4) + `"}`,
	} {
		stub := newSignInStub()
		if rr := postSignInApprove(newOwnedRecoveryHandlers(t, stub), "gw-1", cluster.JoinRoleIngress, body); rr.Code != http.StatusBadRequest || stub.writes != 0 {
			t.Errorf("%s = %d, %d writes", name, rr.Code, stub.writes)
		}
	}
	// The bound fits a Helm file of the largest size the FSM takes.
	stub := newSignInStub()
	full, _ := json.Marshal(cluster.SignInApproveWrite{Content: make([]byte, identity.MaxFileBytes), Version: 1, ContentSHA256: make([]byte, 32), Approval: make([]byte, 4096)})
	if rr := postSignInApprove(newOwnedRecoveryHandlers(t, stub), "gw-1", cluster.JoinRoleIngress, string(full)); rr.Code != http.StatusOK || stub.writes != 1 {
		t.Fatalf("a Helm file at the bound = %d %s", rr.Code, rr.Body.String())
	}
}
