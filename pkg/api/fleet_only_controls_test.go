package api

import (
	"context"
	"net/http"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/aerol-ai/microvm/internal/cluster"
	"github.com/aerol-ai/microvm/internal/config"
	"github.com/aerol-ai/microvm/internal/identity"
	"github.com/aerol-ai/microvm/internal/service"
	"github.com/aerol-ai/microvm/internal/store"
	"github.com/aerol-ai/microvm/pkg/controlplane"
	"github.com/aerol-ai/microvm/pkg/identitywire"
)

// The cell controls that take only Aerol's fleet manager on a remote cell
// (plans/managed-sandbox-plane.md Phase 5 item 5): the "creates paused"
// switch, the cut-off budget, cell limits and trial caps. Otherwise a
// customer could lift a non-payment pause, or give itself budget. The
// switch and the budget are one PUT, the create control (pkg/api/v1
// cluster_create_control.go); cell limits and trial caps add their rows
// to fleetOnlyControls when they land. The console's sign-in proposals
// are here too (#2168): a gateway shows its admin each one as Aerol's
// request, so no one else may make one.
//
// TestAerolOnlyOnARemoteCell checks the route rule with a probe and an
// empty body. This drives the real handler with each change, and adds the
// gateway and calls over the link: the link is how the customer's network
// reaches the cell, so it must not open what a direct call cannot.

// fleetOnlyControls is each change to a fleet-only control: its route,
// a body, the action a fleet ticket for it names, and what a flat
// cluster answers the customer's admin (who keeps the create control
// there; a flat cluster takes no sign-in proposals at all).
var fleetOnlyControls = []struct {
	name, method, path, body, action string
	flat                             int
}{
	{"pause", http.MethodPut, "/v1/cluster/create-control", `{"version":7,"paused":true,"pause_reason":"non-payment"}`, "cluster.create-control", http.StatusOK},
	{"resume", http.MethodPut, "/v1/cluster/create-control", `{"version":7,"paused":false}`, "cluster.create-control", http.StatusOK},
	{"cut-off grant", http.MethodPut, "/v1/cluster/create-control", `{"version":7,"grant":{"data_plane":"dp-eu-1","sandboxes":20,"vcpu":40,"memory_mb":81920,"life_seconds":86400}}`, "cluster.create-control", http.StatusOK},
	// The console's sign-in proposals (#2168 part 1): only Aerol proposes;
	// the customer approves at their gateways.
	{"sign-in proposal", http.MethodPost, "/v1/cluster/signin/proposals", `{"id":"p-1","base_version":0,"content":"version: 1\n"}`, "signin.propose", http.StatusNotFound},
	{"sign-in withdraw", http.MethodDelete, "/v1/cluster/signin/proposals/p-1", "", "signin.withdraw", http.StatusNotFound},
}

// fleetOnlyCell is the leader of a cell with the fleet-only controls. It
// keeps the credential kind of each change that reached it.
type fleetOnlyCell struct {
	cellCluster
	changes   []string
	proposers []string // each sign-in proposal's proposer
	link      bool     // a remote cell's leader serves the link
}

func (c *fleetOnlyCell) ServesLink() bool            { return c.link }
func (c *fleetOnlyCell) SignIn() cluster.SignInState { return cluster.SignInState{} }

func (c *fleetOnlyCell) ProposeSignInFile(ctx context.Context, w cluster.SignInProposalWrite) (*cluster.SignInProposal, error) {
	return c.signInChange(ctx, w)
}

func (c *fleetOnlyCell) ProposeSignIn(ctx context.Context, w cluster.SignInProposalWrite) (*cluster.SignInProposal, error) {
	return c.signInChange(ctx, w)
}

func (c *fleetOnlyCell) signInChange(ctx context.Context, w cluster.SignInProposalWrite) (*cluster.SignInProposal, error) {
	access, _ := controlplane.AccessFromContext(ctx)
	c.changes = append(c.changes, string(access.Principal.Kind))
	if w.Withdraw {
		return nil, nil
	}
	c.proposers = append(c.proposers, w.Proposer)
	return &cluster.SignInProposal{ID: w.ID, Content: w.Content, Proposer: w.Proposer}, nil
}

// TestSignInProposalRetryWithANewTicket: a ticket serves one call, so the
// console retries a proposal with a new one. The retry must name the same
// proposer, or the cell refuses it as another proposal under the id
// (cluster sameSignInProposal): the proposer is the person at Aerol the
// tickets name, never a ticket.
func TestSignInProposalRetryWithANewTicket(t *testing.T) {
	key := ticketKey(1)
	h, cell := fleetOnlyServer(t, remoteCellConfig(key))
	body := `{"id":"p-1","base_version":0,"content":"version: 1\n"}`
	var ids []string
	for range 2 {
		req := newTicketRequest(http.MethodPost, "/v1/cluster/signin/proposals", body)
		tk := ticketFor(t, req, body, "signin.propose")
		ids = append(ids, tk.IDString())
		req.Header.Set("Authorization", "Bearer "+bearerOf(t, key, tk))
		if rec := serveReq(h, req); rec.Code != http.StatusOK {
			t.Fatalf("a proposal by a ticket: %d %s", rec.Code, rec.Body.String())
		}
	}
	if ids[0] == ids[1] || len(cell.proposers) != 2 || cell.proposers[0] != cell.proposers[1] ||
		cell.proposers[0] != "Ana Lima <ana@aerol.ai> (fleet ticket)" {
		t.Fatalf("two tickets %v proposed as %q", ids, cell.proposers)
	}
}

func (c *fleetOnlyCell) CreateControlStatus() cluster.CreateControlStatus {
	return cluster.CreateControlStatus{CreateControl: cluster.CreateControl{Version: 7}, Link: true}
}

func (c *fleetOnlyCell) SetCreateControl(_ context.Context, by cluster.BrakeActor, ch cluster.CreateControlChange) (cluster.CreateControlStatus, error) {
	c.changes = append(c.changes, by.Kind)
	return cluster.CreateControlStatus{CreateControl: cluster.CreateControl{Version: ch.Version + 1, Paused: ch.Paused, PauseReason: ch.PauseReason, Grant: ch.Grant}, Link: true}, nil
}

// fleetOnlyServer is the API of s-1, the cell's leader, over the server's
// whole stack.
func fleetOnlyServer(t *testing.T, cfg config.Config, opts ...ServerOption) (http.Handler, *fleetOnlyCell) {
	t.Helper()
	st, err := store.Open(filepath.Join(t.TempDir(), "state.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = st.Close() })
	cfg.IdentityEnabled = true
	leader := "s-1"
	cell := &fleetOnlyCell{cellCluster: cellCluster{
		Noop:   cluster.NewNoop(leader, "", ""),
		leader: &leader,
		members: map[string]cluster.Member{
			"gw-1":  {NodeID: "gw-1", Alive: true},
			"wkr-1": {NodeID: "wkr-1", Alive: true},
		},
		servers: map[string]bool{leader: true},
		since:   map[string]time.Time{leader: time.Now().Add(-time.Hour)},
	}, link: cfg.RemoteCell()}
	svc := service.New(cfg, discardLogger(), st, nil, nil, nil, nil, nil, nil)
	svc.AttachCluster(cell)
	return NewServer(discardLogger(), svc, nil, nil, cfg, "pat-token", nil, opts...).Handler(), cell
}

// TestFleetOnlyControlsRefuseNodesAndCustomers: on a remote cell, a
// gateway, a worker and a customer admin are each refused every change to
// every fleet-only control, sent to the server or over the link, and
// nothing reaches the leader; a fleet ticket for the change is taken. On a
// flat cluster the customer's admin keeps them (a self-hoster's
// maintenance freeze), and a node is still refused.
func TestFleetOnlyControlsRefuseNodesAndCustomers(t *testing.T) {
	key := ticketKey(1)
	set, _, admin := opTokens(t)
	opNamed := oidcAccess(controlplane.FleetTeam, controlplane.RoleAdmin)
	opNamed.Principal.Name = identitywire.OperatorTokenPrefix + "1766534400000000000"
	oidc := stubCredential{prefix: "eyJ", kind: controlplane.PrincipalOIDC, accept: map[string]controlplane.Access{
		"eyJadmin":   oidcAccess(controlplane.FleetTeam, controlplane.RoleAdmin),
		"eyJopnamed": opNamed,
	}}
	opts := []ServerOption{
		WithCredentialAuthenticator(controlplane.PrincipalToken, identity.NewTokenAuthenticator(set, discardLogger())),
		WithCredentialAuthenticator(controlplane.PrincipalOIDC, oidc),
	}
	type as func(*http.Request) *http.Request
	bearer := func(token string) as {
		return func(r *http.Request) *http.Request {
			r.Header.Set("Authorization", "Bearer "+token)
			return r
		}
	}
	node := func(id, role, token string) as {
		return func(r *http.Request) *http.Request {
			r = asNode(r, id, role)
			r.RemoteAddr = "10.0.0.9:7002"
			if token != "" {
				r.Header.Set("Authorization", "Bearer "+token)
			}
			return r
		}
	}
	overLink := func(a as) as {
		return func(r *http.Request) *http.Request {
			r = a(r)
			return r.WithContext(cluster.ContextArrivedOverLink(r.Context()))
		}
	}
	gateway := node("gw-1", controlplane.NodeRoleIngress, "")
	worker := node("wkr-1", controlplane.NodeRoleWorker, "")
	callers := []struct {
		name string
		as   as
		// customer: a customer's principal, the fleet admin anywhere but a
		// remote cell.
		customer bool
	}{
		{"gateway's certificate", gateway, false},
		{"gateway's certificate over the link", overLink(gateway), false},
		{"gateway's certificate with the PAT", node("gw-1", controlplane.NodeRoleIngress, "pat-token"), false},
		{"worker's certificate", worker, false},
		{"worker's certificate over the link", overLink(worker), false},
		{"worker's certificate with the PAT", node("wkr-1", controlplane.NodeRoleWorker, "pat-token"), false},
		{"customer admin token", bearer(admin), true},
		{"customer admin token over the link", overLink(bearer(admin)), true},
		{"customer admin signed in", bearer("eyJadmin"), true},
		{"customer admin signed in, over the link", overLink(bearer("eyJadmin")), true},
		{"customer admin signed in with the operator's name", bearer("eyJopnamed"), true},
	}
	for _, mode := range []struct {
		name   string
		cfg    config.Config
		remote bool
	}{
		{"remote cell", remoteCellConfig(key), true},
		{"flat cluster", config.Config{EnableCluster: true, NodeRole: config.NodeRoleServer}, false},
	} {
		h, cell := fleetOnlyServer(t, mode.cfg, opts...)
		for _, ctl := range fleetOnlyControls {
			for _, c := range callers {
				before := len(cell.changes)
				rec := serveReq(h, c.as(newTicketRequest(ctl.method, ctl.path, ctl.body)))
				reached := len(cell.changes) != before
				what := mode.name + ": a " + ctl.name + " by the " + c.name
				if !mode.remote && c.customer {
					if rec.Code != ctl.flat || reached != (ctl.flat == http.StatusOK) {
						t.Errorf("%s: %d %s, reached the leader %t; want %d", what, rec.Code, rec.Body.String(), reached, ctl.flat)
					}
					continue
				}
				if reached || rec.Code != http.StatusForbidden && rec.Code != http.StatusUnauthorized {
					t.Errorf("%s: %d %s, reached the leader %t; want it refused", what, rec.Code, rec.Body.String(), reached)
					continue
				}
				if mode.remote && (rec.Code != http.StatusForbidden || !strings.Contains(rec.Body.String(), "Aerol")) {
					t.Errorf("%s: %d %s; want the Aerol-only 403", what, rec.Code, rec.Body.String())
				}
			}
			if !mode.remote {
				continue
			}
			// Aerol's fleet manager, with a ticket for this exact change.
			req := newTicketRequest(ctl.method, ctl.path, ctl.body)
			req.Header.Set("Authorization", "Bearer "+bearerOf(t, key, ticketFor(t, req, ctl.body, ctl.action)))
			before := len(cell.changes)
			if rec := serveReq(h, req); rec.Code/100 != 2 || len(cell.changes) != before+1 || cell.changes[before] != string(controlplane.PrincipalFleetTicket) {
				t.Fatalf("%s: a %s by a fleet ticket: %d %s, changes %v", mode.name, ctl.name, rec.Code, rec.Body.String(), cell.changes[before:])
			}
		}
	}
}
