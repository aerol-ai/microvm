package api

import (
	"context"
	"encoding/json"
	"net/http"
	"path/filepath"
	"sync"
	"testing"

	"github.com/aerol-ai/microvm/internal/cluster"
	"github.com/aerol-ai/microvm/internal/identity"
	"github.com/aerol-ai/microvm/internal/routetable"
	"github.com/aerol-ai/microvm/internal/service"
	"github.com/aerol-ai/microvm/internal/store"
	"github.com/aerol-ai/microvm/pkg/controlplane"
	"github.com/aerol-ai/microvm/pkg/models"
)

// enrollTicketCell is a remote cell's server with token state: a token
// write lands here as this server's own Raft write, and the lookup answers
// from what landed. lagging holds records committed but not yet applied
// here, as on a leader just after an election: LookupToken misses them,
// and the barrier of LookupTokenAuthoritative applies them first.
type enrollTicketCell struct {
	*joinScopeCluster
	mu       sync.Mutex
	recs     map[string]identity.TokenRecord
	lagging  map[string]identity.TokenRecord
	barriers int
}

func (c *enrollTicketCell) LookupTokenAuthoritative(_ context.Context, id string) (identity.TokenRecord, bool, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.barriers++
	for k, r := range c.lagging {
		c.recs[k] = r
	}
	clear(c.lagging)
	r, ok := c.recs[id]
	return r, ok, nil
}

func (c *enrollTicketCell) WriteAPIToken(_ context.Context, req cluster.APITokenWriteRequest) (cluster.APITokenWriteResponse, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if req.Delete {
		delete(c.recs, req.ID)
		return cluster.APITokenWriteResponse{}, nil
	}
	c.recs[req.Token.ID] = req.Token
	return cluster.APITokenWriteResponse{Token: req.Token}, nil
}

func (c *enrollTicketCell) ListAPITokens(context.Context) ([]identity.TokenRecord, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	out := make([]identity.TokenRecord, 0, len(c.recs))
	for _, r := range c.recs {
		out = append(out, r)
	}
	return out, nil
}

func (c *enrollTicketCell) LookupToken(id string) (identity.TokenRecord, bool, bool) {
	c.mu.Lock()
	defer c.mu.Unlock()
	r, ok := c.recs[id]
	return r, ok, true
}

func (c *enrollTicketCell) count() int {
	c.mu.Lock()
	defer c.mu.Unlock()
	return len(c.recs)
}

func (c *enrollTicketCell) has(id string) bool {
	c.mu.Lock()
	defer c.mu.Unlock()
	_, ok := c.recs[id]
	return ok
}

// The enrollment credential on a remote cell's server, end to end through
// the merged code: the edge's ticket check, the route table, the
// permission check and the real token handlers. A ticket for
// cluster.enrollment-credential makes an enrollment token for exactly the
// request it names, and the token is the ticket's; a ticket for
// cluster.enrollment-credential-revoke revokes one. A ticket never makes or
// revokes a token of any other role, a ticket for another action gets
// neither route, and each served ticket call reaches Aerol's action log
// with its action and status. The customer's admin token still makes and
// revokes its own tokens at the gateways, as before.
func TestFleetTicketEnrollmentCredential(t *testing.T) {
	key := ticketKey(1)
	st, err := store.Open(filepath.Join(t.TempDir(), "state.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = st.Close() })
	cfg := remoteCellConfig(key)
	cfg.PATToken, cfg.IdentityEnabled = "pat-token", true
	svc := service.New(cfg, discardLogger(), st, nil, nil, nil, nil, nil, nil)
	cell := &enrollTicketCell{
		joinScopeCluster: &joinScopeCluster{enrollmentScopeCluster: &enrollmentScopeCluster{&nodeRoleCluster{Noop: cluster.NewNoop("srv-1", "http://srv-1", "")}}, links: true},
		recs:             map[string]identity.TokenRecord{},
		lagging:          map[string]identity.TokenRecord{},
	}
	svc.AttachCluster(cell)
	var mu sync.Mutex
	var logged []FleetTicketAction
	s := NewServer(discardLogger(), svc, nil, nil, cfg, "pat-token", nil, WithFleetTicketActionLog(func(_ context.Context, a FleetTicketAction) {
		mu.Lock()
		logged = append(logged, a)
		mu.Unlock()
	}))
	leaderSinceLongAgo(t, s)
	h := s.Handler()

	// call sends method target body with a ticket for action ("" sends the
	// PAT instead), and returns the answer and the ticket's caller id.
	call := func(t *testing.T, action, method, target, body string) (int, string, string) {
		t.Helper()
		req := newTicketRequest(method, target, body)
		by := ""
		if action == "" {
			req.Header.Set("Authorization", "Bearer pat-token")
		} else {
			tk := ticketFor(t, req, body, action)
			req.Header.Set("Authorization", "Bearer "+bearerOf(t, key, tk))
			by = "fleet_ticket:" + tk.IDString()
		}
		rec := serveReq(h, req)
		return rec.Code, rec.Body.String(), by
	}
	create := func(name, role, team string) string {
		b, _ := json.Marshal(models.CreateAPITokenRequest{Name: name, Role: role, Team: team, ExpiresIn: "720h"})
		return string(b)
	}

	// The cell's own admin token, made by its PAT: a ticket for the
	// credential's revoke may not remove it.
	code, body, _ := call(t, "", http.MethodPost, "/v1/tokens", create("aerolvm-operator-1", "admin", "*"))
	var opTok models.CreatedAPIToken
	if code != http.StatusCreated || json.Unmarshal([]byte(body), &opTok) != nil {
		t.Fatalf("the PAT's operator token: %d %s", code, body)
	}

	var enrolled models.CreatedAPIToken
	t.Run("make", func(t *testing.T) {
		for _, tc := range []struct {
			name, action, body string
			want               int
		}{
			{"an admin token", routetable.EnrollmentCredentialAction, create("t-admin", "admin", "*"), http.StatusForbidden},
			{"an auditor token", routetable.EnrollmentCredentialAction, create("t-auditor", "auditor", "*"), http.StatusForbidden},
			{"a runner token", routetable.EnrollmentCredentialAction, create("t-runner", "runner", "payments"), http.StatusForbidden},
			{"a viewer token", routetable.EnrollmentCredentialAction, create("t-viewer", "viewer", "payments"), http.StatusForbidden},
			{"an operator-named enrollment token", routetable.EnrollmentCredentialAction, create("aerolvm-operator-2", "enrollment", "*"), http.StatusForbidden},
			{"an enrollment token, the revoke action", routetable.EnrollmentCredentialRevokeAction, create("enroll-acme", "enrollment", "*"), http.StatusForbidden},
			{"an enrollment token, another action", "node.drain", create("enroll-acme", "enrollment", "*"), http.StatusForbidden},
			{"an enrollment token", routetable.EnrollmentCredentialAction, create("enroll-acme", "enrollment", "*"), http.StatusCreated},
		} {
			t.Run(tc.name, func(t *testing.T) {
				before := cell.count()
				code, body, by := call(t, tc.action, http.MethodPost, "/v1/tokens", tc.body)
				if code != tc.want {
					t.Fatalf("%d %s", code, body)
				}
				if tc.want != http.StatusCreated {
					if cell.count() != before {
						t.Fatal("a refused ticket made a token")
					}
					return
				}
				if err := json.Unmarshal([]byte(body), &enrolled); err != nil || enrolled.Role != "enrollment" || enrolled.CreatedBy != by || !cell.has(enrolled.ID) {
					t.Fatalf("made %+v (%v), want an enrollment token by %s", enrolled, err, by)
				}
			})
		}
	})

	// An admin token whose create is committed but not yet applied on the
	// leader: absent before a barrier, an admin token after it.
	lagging := identity.TokenRecord{ID: "tok_bbbbbbbbbbbb", Name: "late-admin", Role: controlplane.RoleAdmin}
	cell.mu.Lock()
	cell.lagging[lagging.ID] = lagging
	cell.mu.Unlock()
	t.Run("revoke", func(t *testing.T) {
		for _, tc := range []struct {
			name, action, id string
			want             int
		}{
			{"the operator's admin token", routetable.EnrollmentCredentialRevokeAction, opTok.ID, http.StatusForbidden},
			{"the enrollment token, the make action", routetable.EnrollmentCredentialAction, enrolled.ID, http.StatusForbidden},
			{"the enrollment token, another action", "node.drain", enrolled.ID, http.StatusForbidden},
			{"the enrollment token", routetable.EnrollmentCredentialRevokeAction, enrolled.ID, http.StatusNoContent},
			{"the enrollment token again, gone", routetable.EnrollmentCredentialRevokeAction, enrolled.ID, http.StatusNoContent},
			{"an admin token the leader has not applied yet", routetable.EnrollmentCredentialRevokeAction, lagging.ID, http.StatusForbidden},
		} {
			t.Run(tc.name, func(t *testing.T) {
				had := cell.has(tc.id) || tc.id == lagging.ID
				code, body, _ := call(t, tc.action, http.MethodDelete, "/v1/tokens/"+tc.id, "")
				if code != tc.want {
					t.Fatalf("%d %s", code, body)
				}
				if tc.want == http.StatusForbidden && cell.has(tc.id) != had {
					t.Fatal("a refused ticket removed a token")
				}
				if tc.want == http.StatusNoContent && cell.has(tc.id) {
					t.Fatal("the enrollment token is still there")
				}
			})
		}
	})

	// Aerol's action log: each ticket call the edge served, with its
	// action, route and status; none the edge refused (another action).
	mu.Lock()
	defer mu.Unlock()
	served := map[string]int{}
	for _, a := range logged {
		if a.Ticket.Action != routetable.EnrollmentCredentialAction && a.Ticket.Action != routetable.EnrollmentCredentialRevokeAction {
			t.Fatalf("the action log has %+v, a call the edge refused", a)
		}
		served[a.Ticket.Action+" "+a.Route+" "+http.StatusText(a.Status)]++
	}
	want := map[string]int{
		routetable.EnrollmentCredentialAction + " POST /v1/tokens Forbidden":               5,
		routetable.EnrollmentCredentialAction + " POST /v1/tokens Created":                 1,
		routetable.EnrollmentCredentialRevokeAction + " DELETE /v1/tokens/{id} Forbidden":  2,
		routetable.EnrollmentCredentialRevokeAction + " DELETE /v1/tokens/{id} No Content": 2,
	}
	for k, n := range want {
		if served[k] != n {
			t.Errorf("action log %q: %d calls, want %d (all: %v)", k, served[k], n, served)
		}
	}
	if len(served) != len(want) {
		t.Errorf("action log = %v, want %v", served, want)
	}
}
