package v1

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"log/slog"
	"maps"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/aerol-ai/microvm/internal/cluster"
	"github.com/aerol-ai/microvm/internal/config"
	"github.com/aerol-ai/microvm/internal/identity"
	"github.com/aerol-ai/microvm/internal/service"
	"github.com/aerol-ai/microvm/pkg/controlplane"
	"github.com/aerol-ai/microvm/pkg/models"
)

// signInConsoleStub is a cell's server with the console's sign-in routes:
// the leader when leader is empty or its own id.
type signInConsoleStub struct {
	*staleReadStubCluster
	leader    string
	link      bool
	state     cluster.SignInState
	err       error
	puts      []cluster.SignInProposalWrite
	withdraws []string
}

func newSignInConsoleStub() *signInConsoleStub {
	return &signInConsoleStub{staleReadStubCluster: &staleReadStubCluster{Noop: cluster.NewNoop("srv", "", "")}, link: true}
}

func (c *signInConsoleStub) Leader() string {
	if c.leader == "" {
		return c.SelfNodeID()
	}
	return c.leader
}

func (c *signInConsoleStub) ServesLink() bool            { return c.link }
func (c *signInConsoleStub) SignIn() cluster.SignInState { return c.state }

func (c *signInConsoleStub) ProposeSignInFile(_ context.Context, w cluster.SignInProposalWrite) (*cluster.SignInProposal, error) {
	c.puts = append(c.puts, w)
	if c.err != nil {
		return nil, c.err
	}
	sum := sha256.Sum256(w.Content)
	now := time.Now()
	return &cluster.SignInProposal{ID: w.ID, BaseVersion: w.BaseVersion, Content: w.Content, ContentSHA256: sum[:], Proposer: w.Proposer,
		CreatedUnixNano: now.UnixNano(), ExpiresUnixNano: now.Add(cluster.SignInProposalTTL).UnixNano()}, nil
}

func (c *signInConsoleStub) ProposeSignIn(_ context.Context, w cluster.SignInProposalWrite) (*cluster.SignInProposal, error) {
	if !w.Withdraw {
		return nil, fmt.Errorf("the console route put %q without its file checks", w.ID)
	}
	c.withdraws = append(c.withdraws, w.ID)
	return nil, c.err
}

// signInConsoleHandlers is a cluster server's v1 handlers over c.
func signInConsoleHandlers(t *testing.T, c cluster.Client) *handlers {
	t.Helper()
	logger := slog.New(slog.NewTextHandler(io.Discard, nil))
	svc := service.New(config.Config{EnableCluster: true, NodeRole: config.NodeRoleServer}, logger, nil, nil, nil, nil, nil, nil, nil)
	svc.AttachCluster(c)
	return &handlers{deps: Deps{Service: svc, Logger: logger}}
}

func signInConsoleRequest(method, path, body string, p *controlplane.Principal) *http.Request {
	r := httptest.NewRequest(method, PathPrefix+path, strings.NewReader(body))
	if id, ok := strings.CutPrefix(path, "/cluster/signin/proposals/"); ok {
		r.SetPathValue("id", id)
	}
	if p == nil {
		return r
	}
	return r.WithContext(controlplane.ContextWithAccess(r.Context(), controlplane.Access{Principal: *p}))
}

func signInConsoleCall(h *handlers, r *http.Request) *httptest.ResponseRecorder {
	rr := httptest.NewRecorder()
	switch {
	case r.Method == http.MethodGet && strings.HasSuffix(r.URL.Path, "/file"):
		h.clusterSignInFile(rr, r)
	case r.Method == http.MethodGet:
		h.clusterSignInProposals(rr, r)
	case r.Method == http.MethodPost:
		h.clusterSignInPropose(rr, r)
	default:
		h.clusterSignInWithdraw(rr, r)
	}
	return rr
}

var signInConsoleTicket = controlplane.Principal{Kind: controlplane.PrincipalFleetTicket, ID: "fleet_ticket:0123456789abcdef", Name: "alice@aerol.ai"}

// The views: each proposal's status as the cell judges it, and the file
// with its source, never its content.
func TestClusterSignInConsoleViews(t *testing.T) {
	now := time.Now()
	sumOf := func(s string) []byte { b := sha256.Sum256([]byte(s)); return b[:] }
	proposal := func(id string, base uint64, expires time.Time) cluster.SignInProposal {
		return cluster.SignInProposal{ID: id, BaseVersion: base, Content: []byte("file " + id), ContentSHA256: sumOf("file " + id), Proposer: "alice@aerol.ai (fleet_ticket:1)",
			CreatedUnixNano: now.Add(-time.Hour).UnixNano(), ExpiresUnixNano: expires.UnixNano()}
	}
	stub := newSignInConsoleStub()
	stub.state = cluster.SignInState{
		Current: &cluster.SignInFile{Version: 3, Content: []byte("the current file"), ContentSHA256: sumOf("the current file"), ProposalID: "p-0", AppliedUnixNano: now.Add(-time.Minute).UnixNano()},
		Proposals: []cluster.SignInProposal{
			proposal("p-pending", 3, now.Add(time.Hour)),
			proposal("p-stale", 2, now.Add(time.Hour)),
			proposal("p-expired", 3, now.Add(-time.Second)),
			proposal("p-stale-and-expired", 1, now.Add(-time.Second)),
		},
	}
	h := signInConsoleHandlers(t, stub)

	rr := signInConsoleCall(h, signInConsoleRequest(http.MethodGet, "/cluster/signin/proposals", "", &signInConsoleTicket))
	var list models.SignInCellProposalList
	if rr.Code != http.StatusOK || json.Unmarshal(rr.Body.Bytes(), &list) != nil {
		t.Fatalf("list = %d %s", rr.Code, rr.Body.String())
	}
	want := map[string]string{"p-pending": "pending", "p-stale": "stale", "p-expired": "expired", "p-stale-and-expired": "expired"}
	for _, p := range list.Proposals {
		if p.Status != want[p.ID] || p.ContentSHA256 != hex.EncodeToString(sumOf("file "+p.ID)) || p.Proposer != "alice@aerol.ai (fleet_ticket:1)" || p.ExpiresAt.Sub(p.CreatedAt) <= 0 {
			t.Errorf("%s = %+v, want status %s", p.ID, p, want[p.ID])
		}
		delete(want, p.ID)
	}
	if len(want) != 0 || list.File.Version != 3 {
		t.Fatalf("missing %v; file %+v", want, list.File)
	}
	if strings.Contains(rr.Body.String(), "the current file") || strings.Contains(rr.Body.String(), "file p-") {
		t.Fatalf("a view holds a file's content: %s", rr.Body.String())
	}

	for _, tc := range []struct {
		name string
		cur  *cluster.SignInFile
		want models.SignInCellFileView
	}{
		{"an approved proposal", stub.state.Current, models.SignInCellFileView{Version: 3, ContentSHA256: hex.EncodeToString(sumOf("the current file")), Source: "console", ProposalID: "p-0"}},
		{"a file a gateway signed", &cluster.SignInFile{Version: 4, Content: []byte("helm"), ContentSHA256: sumOf("helm"), AppliedUnixNano: now.UnixNano()},
			models.SignInCellFileView{Version: 4, ContentSHA256: hex.EncodeToString(sumOf("helm")), Source: "gateway"}},
		{"none yet", nil, models.SignInCellFileView{Source: "install"}},
	} {
		stub.state.Current = tc.cur
		rr := signInConsoleCall(h, signInConsoleRequest(http.MethodGet, "/cluster/signin/file", "", &signInConsoleTicket))
		var got models.SignInCellFileView
		if rr.Code != http.StatusOK || json.Unmarshal(rr.Body.Bytes(), &got) != nil {
			t.Fatalf("%s: %d %s", tc.name, rr.Code, rr.Body.String())
		}
		if (got.TakenAt == nil) != (tc.cur == nil) || tc.cur != nil && !got.TakenAt.Equal(time.Unix(0, tc.cur.AppliedUnixNano)) {
			t.Errorf("%s: taken at %v", tc.name, got.TakenAt)
		}
		got.TakenAt = nil
		if got != tc.want {
			t.Errorf("%s: %+v, want %+v", tc.name, got, tc.want)
		}
		// The names are the console's contract, and no field holds the file.
		// Version 0 is sent: it is the base of a proposal on the install's
		// file.
		var wire map[string]any
		_ = json.Unmarshal(rr.Body.Bytes(), &wire)
		names := slices.Sorted(maps.Keys(wire))
		want := []string{"source", "version"}
		if tc.cur != nil {
			want = []string{"content_sha256", "source", "taken_at", "version"}
			if tc.cur.ProposalID != "" {
				want = []string{"content_sha256", "proposal_id", "source", "taken_at", "version"}
			}
		}
		if !slices.Equal(names, want) {
			t.Errorf("%s: fields %v, want %v", tc.name, names, want)
		}
	}
	// The list holds the proposals and the file, under those names.
	stub.state.Current = nil
	var wire map[string]json.RawMessage
	rr = signInConsoleCall(h, signInConsoleRequest(http.MethodGet, "/cluster/signin/proposals", "", &signInConsoleTicket))
	if json.Unmarshal(rr.Body.Bytes(), &wire) != nil || !slices.Equal(slices.Sorted(maps.Keys(wire)), []string{"file", "proposals"}) {
		t.Fatalf("list fields: %s", rr.Body.String())
	}
	// A cell with no proposal lists [], not null: the console reads an
	// empty list, not a missing one.
	stub.state.Proposals = nil
	rr = signInConsoleCall(h, signInConsoleRequest(http.MethodGet, "/cluster/signin/proposals", "", &signInConsoleTicket))
	if json.Unmarshal(rr.Body.Bytes(), &wire) != nil || string(wire["proposals"]) != "[]" {
		t.Fatalf("an empty cell's list: %s", rr.Body.String())
	}
}

// The writes: a proposal names its caller and carries the file as sent; a
// withdraw is 204 whether or not one was there; each refusal has its own
// status, and a lost lead 503 with Retry-After.
func TestClusterSignInConsoleWrites(t *testing.T) {
	content := "version: 1\nissuers:\n  - name: corp\n    display_name: \"Corp <SSO> & co\"\n"
	body := func(id string) string {
		b, _ := json.Marshal(models.SignInProposeRequest{ID: id, BaseVersion: 3, Content: content})
		return string(b)
	}
	stub := newSignInConsoleStub()
	h := signInConsoleHandlers(t, stub)
	for _, tc := range []struct {
		name     string
		p        controlplane.Principal
		proposer string
	}{
		// A retry comes with a new ticket: the proposer is the person, so
		// the cell answers the stored proposal and not 409.
		{"a fleet ticket", signInConsoleTicket, "alice@aerol.ai (fleet ticket)"},
		{"the same person's next ticket", controlplane.Principal{Kind: controlplane.PrincipalFleetTicket, ID: "fleet_ticket:fedcba9876543210", Name: "alice@aerol.ai"}, "alice@aerol.ai (fleet ticket)"},
		{"the cell's PAT", controlplane.Principal{Kind: controlplane.PrincipalOperator, ID: "operator", Name: "operator"}, "operator"},
		{"an API token", controlplane.Principal{Kind: controlplane.PrincipalToken, ID: "tok_1", Name: "aerolvm-operator\x1b[31m"}, "aerolvm-operator[31m (tok_1)"},
		{"a credential with no name", controlplane.Principal{Kind: controlplane.PrincipalControlPlane, ID: "control_plane:console"}, "control_plane:console"},
	} {
		rr := signInConsoleCall(h, signInConsoleRequest(http.MethodPost, "/cluster/signin/proposals", body("p-1"), &tc.p))
		var got models.SignInProposalView
		if rr.Code != http.StatusOK || json.Unmarshal(rr.Body.Bytes(), &got) != nil {
			t.Fatalf("%s: %d %s", tc.name, rr.Code, rr.Body.String())
		}
		w := stub.puts[len(stub.puts)-1]
		if w.Proposer != tc.proposer || got.Proposer != tc.proposer || w.ID != "p-1" || w.BaseVersion != 3 || string(w.Content) != content || w.Withdraw {
			t.Errorf("%s: put %+v, answered %+v; want proposer %q", tc.name, w, got, tc.proposer)
		}
		if got.Status != models.SignInProposalPending || got.ContentSHA256 != hex.EncodeToString(sha256Of(content)) {
			t.Errorf("%s: answered %+v", tc.name, got)
		}
	}

	// The answer judges the proposal against the cell's version now: a
	// retry of one the cell has since passed answers stale.
	stub.state.Current = &cluster.SignInFile{Version: 4}
	rr := signInConsoleCall(h, signInConsoleRequest(http.MethodPost, "/cluster/signin/proposals", body("p-1"), &signInConsoleTicket))
	var passed models.SignInProposalView
	if rr.Code != http.StatusOK || json.Unmarshal(rr.Body.Bytes(), &passed) != nil || passed.Status != models.SignInProposalStale {
		t.Fatalf("a proposal on version 3 with the cell at 4 = %d %s, want stale", rr.Code, rr.Body.String())
	}
	stub.state.Current = nil

	// A file of the largest size, every byte of it six in JSON (Go
	// escapes <), still fits the body bound: the cell, not the decoder,
	// judges its size.
	big, _ := json.Marshal(models.SignInProposeRequest{ID: "p-big", Content: strings.Repeat("<", identity.MaxFileBytes)})
	if rr := signInConsoleCall(h, signInConsoleRequest(http.MethodPost, "/cluster/signin/proposals", string(big), &signInConsoleTicket)); rr.Code != http.StatusOK ||
		len(stub.puts[len(stub.puts)-1].Content) != identity.MaxFileBytes {
		t.Fatalf("a %d-byte body = %d %.200s", len(big), rr.Code, rr.Body.String())
	}

	// Refused before the cell is asked: no caller, a bad body.
	before := len(stub.puts)
	for _, tc := range []struct {
		name string
		r    *http.Request
		want int
	}{
		{"no caller", signInConsoleRequest(http.MethodPost, "/cluster/signin/proposals", body("p-1"), nil), http.StatusForbidden},
		{"a blank caller", signInConsoleRequest(http.MethodPost, "/cluster/signin/proposals", body("p-1"), &controlplane.Principal{Kind: controlplane.PrincipalToken, ID: " "}), http.StatusForbidden},
		// The ticket check lets an actor of white space through; its id
		// is new on each ticket, so it must not stand in for the person.
		{"a ticket named only with a space", signInConsoleRequest(http.MethodPost, "/cluster/signin/proposals", body("p-1"),
			&controlplane.Principal{Kind: controlplane.PrincipalFleetTicket, ID: "fleet_ticket:fedcba9876543210", Name: " "}), http.StatusForbidden},
		{"a ticket named only with U+3000", signInConsoleRequest(http.MethodPost, "/cluster/signin/proposals", body("p-1"),
			&controlplane.Principal{Kind: controlplane.PrincipalFleetTicket, ID: "fleet_ticket:fedcba9876543210", Name: "\u3000"}), http.StatusForbidden},
		{"a ticket named only with a control character", signInConsoleRequest(http.MethodPost, "/cluster/signin/proposals", body("p-1"),
			&controlplane.Principal{Kind: controlplane.PrincipalFleetTicket, ID: "fleet_ticket:fedcba9876543210", Name: "\x1b"}), http.StatusForbidden},
		{"a bad body", signInConsoleRequest(http.MethodPost, "/cluster/signin/proposals", `{"id":`, &signInConsoleTicket), http.StatusBadRequest},
		{"content as bytes", signInConsoleRequest(http.MethodPost, "/cluster/signin/proposals", `{"id":"p-1","content":[1,2]}`, &signInConsoleTicket), http.StatusBadRequest},
		{"a body over the bound", signInConsoleRequest(http.MethodPost, "/cluster/signin/proposals",
			`{"id":"p-1","content":"`+strings.Repeat("a", signInProposeMaxBody)+`"}`, &signInConsoleTicket), http.StatusBadRequest},
		// In bytes, not from the bound: a full-size file escaped six to a
		// byte fits (above), and 7 MiB does not.
		{"a body of 7 MiB", signInConsoleRequest(http.MethodPost, "/cluster/signin/proposals",
			`{"id":"p-1","content":"`+strings.Repeat("a", 7<<20)+`"}`, &signInConsoleTicket), http.StatusBadRequest},
	} {
		if rr := signInConsoleCall(h, tc.r); rr.Code != tc.want {
			t.Errorf("%s: %d %s, want %d", tc.name, rr.Code, rr.Body.String(), tc.want)
		}
	}
	if len(stub.puts) != before {
		t.Fatalf("refused calls reached the cell: %+v", stub.puts[before:])
	}

	// The withdraw, by the id in the path.
	if rr := signInConsoleCall(h, signInConsoleRequest(http.MethodDelete, "/cluster/signin/proposals/p-1", "", &signInConsoleTicket)); rr.Code != http.StatusNoContent || rr.Body.Len() != 0 {
		t.Fatalf("a withdraw = %d %s", rr.Code, rr.Body.String())
	}
	if len(stub.withdraws) != 1 || stub.withdraws[0] != "p-1" {
		t.Fatalf("withdraws = %v", stub.withdraws)
	}

	for _, tc := range []struct {
		err   error
		want  int
		retry bool
	}{
		{fmt.Errorf("%w: the file does not parse", cluster.ErrSignInInvalid), http.StatusBadRequest, false},
		{fmt.Errorf("%w: p-1", cluster.ErrSignInProposalExists), http.StatusConflict, false},
		{fmt.Errorf("%w: 8 wait", cluster.ErrSignInTooMany), http.StatusConflict, false},
		{fmt.Errorf("%w: version 2", cluster.ErrSignInStale), http.StatusConflict, false},
		{cluster.ErrSignInOff, http.StatusNotFound, false},
		{cluster.ErrNotLeader, http.StatusServiceUnavailable, true},
		{fmt.Errorf("%w: sign-in changes", cluster.ErrClusterVersion), http.StatusServiceUnavailable, true},
	} {
		stub.err = tc.err
		for _, r := range []*http.Request{
			signInConsoleRequest(http.MethodPost, "/cluster/signin/proposals", body("p-1"), &signInConsoleTicket),
			signInConsoleRequest(http.MethodDelete, "/cluster/signin/proposals/p-1", "", &signInConsoleTicket),
		} {
			rr := signInConsoleCall(h, r)
			if rr.Code != tc.want || (rr.Header().Get("Retry-After") != "") != tc.retry || !strings.Contains(rr.Body.String(), tc.err.Error()) {
				t.Errorf("%s %v: %d %q (Retry-After %q), want %d", r.Method, tc.err, rr.Code, rr.Body.String(), rr.Header().Get("Retry-After"), tc.want)
			}
		}
	}
}

func sha256Of(s string) []byte { b := sha256.Sum256([]byte(s)); return b[:] }

// No change and no read where the node takes none: a flat cluster (no
// link), a single node, a node that is not a server; and a call already
// forwarded once to a server that lost the lead is not sent on again.
func TestClusterSignInConsoleNowhereElse(t *testing.T) {
	calls := func() []*http.Request {
		return []*http.Request{
			signInConsoleRequest(http.MethodGet, "/cluster/signin/proposals", "", &signInConsoleTicket),
			signInConsoleRequest(http.MethodGet, "/cluster/signin/file", "", &signInConsoleTicket),
			signInConsoleRequest(http.MethodPost, "/cluster/signin/proposals", `{"id":"p-1","content":"version: 1\n"}`, &signInConsoleTicket),
			signInConsoleRequest(http.MethodDelete, "/cluster/signin/proposals/p-1", "", &signInConsoleTicket),
		}
	}
	noLink := newSignInConsoleStub()
	noLink.link = false
	forwarded := newSignInConsoleStub()
	forwarded.leader = "srv-2"
	for _, tc := range []struct {
		name string
		h    *handlers
		hdr  bool
		want int
	}{
		{"a flat cluster", signInConsoleHandlers(t, noLink), false, http.StatusNotFound},
		{"a single node", placementChangesHandlers(t, nil), false, http.StatusNotFound},
		{"a single node's service with a cell attached", placementChangesHandlers(t, newSignInConsoleStub()), false, http.StatusNotFound},
		{"no service", &handlers{}, false, http.StatusNotFound},
		{"not a server", signInConsoleHandlers(t, cluster.NewNoop("wkr", "", "")), false, http.StatusServiceUnavailable},
		{"forwarded to a server that lost the lead", signInConsoleHandlers(t, forwarded), true, http.StatusServiceUnavailable},
	} {
		h := tc.h
		for _, r := range calls() {
			if tc.hdr {
				r.Header.Set(clusterSignInLeaderHeader, "1")
			}
			if rr := signInConsoleCall(h, r); rr.Code != tc.want {
				t.Errorf("%s: %s %s = %d %s, want %d", tc.name, r.Method, r.URL.Path, rr.Code, rr.Body.String(), tc.want)
			}
		}
	}
	if len(noLink.puts)+len(noLink.withdraws)+len(forwarded.puts)+len(forwarded.withdraws) != 0 {
		t.Fatal("a refused call reached the cell")
	}
}
