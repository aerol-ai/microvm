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
// to fleetOnlyControls when they land.
//
// TestAerolOnlyOnARemoteCell checks the route rule with a probe and an
// empty body. This drives the real handler with each change, and adds the
// gateway and calls over the link: the link is how the customer's network
// reaches the cell, so it must not open what a direct call cannot.

// fleetOnlyControls is each change to a fleet-only control: its route,
// a body, and the action a fleet ticket for it names.
var fleetOnlyControls = []struct{ name, method, path, body, action string }{
	{"pause", http.MethodPut, "/v1/cluster/create-control", `{"version":7,"paused":true,"pause_reason":"non-payment"}`, "cluster.create-control"},
	{"resume", http.MethodPut, "/v1/cluster/create-control", `{"version":7,"paused":false}`, "cluster.create-control"},
	{"cut-off grant", http.MethodPut, "/v1/cluster/create-control", `{"version":7,"grant":{"data_plane":"dp-eu-1","sandboxes":20,"vcpu":40,"memory_mb":81920,"life_seconds":86400}}`, "cluster.create-control"},
}

// fleetOnlyCell is the leader of a cell with the fleet-only controls. It
// keeps the credential kind of each change that reached it.
type fleetOnlyCell struct {
	cellCluster
	changes []string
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
	}}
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
					if rec.Code != http.StatusOK || !reached {
						t.Errorf("%s: %d %s, reached the leader %t; want it taken", what, rec.Code, rec.Body.String(), reached)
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
			if rec := serveReq(h, req); rec.Code != http.StatusOK || len(cell.changes) != before+1 || cell.changes[before] != string(controlplane.PrincipalFleetTicket) {
				t.Fatalf("%s: a %s by a fleet ticket: %d %s, changes %v", mode.name, ctl.name, rec.Code, rec.Body.String(), cell.changes[before:])
			}
		}
	}
}
