package api

import (
	"encoding/json"
	"net/http"
	"testing"

	"github.com/aerol-ai/microvm/internal/cluster"
	"github.com/aerol-ai/microvm/internal/identity"
	"github.com/aerol-ai/microvm/pkg/controlplane"
	"github.com/aerol-ai/microvm/pkg/fleetticket"
	"github.com/aerol-ai/microvm/pkg/linkwire"
)

// The link status's readers (pkg/linkwire; Phase 5 design Q7): the cell's
// admins, the PAT, and Aerol's enrollment service with a fleet ticket for
// cluster.link-status. A ticket for another read, the operator's
// enrollment credential and the cell's nodes are refused. A follower
// forwards to the leader.
func TestLinkStatusReadByAdminsAndTickets(t *testing.T) {
	key := ticketKey(1)
	set, enrollment, admin, otherCells := edgeTokens(t)
	h, _ := edgeStateServer(t, remoteCellConfig(key), "s-1", edgeTestDomain,
		WithCredentialAuthenticator(controlplane.PrincipalToken, identity.NewTokenAuthenticator(set, discardLogger())))
	ticket := func(action string) edgeAs {
		return func(r *http.Request) *http.Request {
			r.Header.Set("Authorization", "Bearer "+bearerOf(t, key, ticketFor(t, r, "", action)))
			return r
		}
	}
	for _, tc := range []struct {
		name   string
		as     edgeAs
		status int
	}{
		{"the customer's admin", edgeBearer(admin), http.StatusOK},
		{"the cell's PAT", edgeBearer("pat-token"), http.StatusOK},
		{"a fleet ticket for cluster.link-status", ticket(fleetticket.ActionLinkStatus), http.StatusOK},
		{"a fleet ticket for the edge state", ticket(fleetticket.ActionEdgeState), http.StatusForbidden},
		{"the operator's enrollment credential", edgeBearer(enrollment), http.StatusForbidden},
		{"another cell's enrollment credential", edgeBearer(otherCells), http.StatusUnauthorized},
		{"a gateway's certificate", edgeNode("gw-1", controlplane.NodeRoleIngress), http.StatusForbidden},
		{"a worker's certificate over the link", edgeOverLink(edgeNode("wkr-1", controlplane.NodeRoleWorker)), http.StatusUnauthorized},
	} {
		t.Run(tc.name, func(t *testing.T) {
			rec := serveReq(h, tc.as(newTicketRequest(http.MethodGet, linkwire.StatusPath, "")))
			if rec.Code != tc.status {
				t.Fatalf("= %d %s, want %d", rec.Code, rec.Body.String(), tc.status)
			}
			if rec.Code != http.StatusOK {
				return
			}
			var st linkwire.Status
			if err := json.Unmarshal(rec.Body.Bytes(), &st); err != nil || st.LinkedGateways != 1 || st.LinkedSince == nil || !st.LinkedSince.Equal(edgeLinkedSince) {
				t.Fatalf("answer %s (%v), want the leader's count", rec.Body.String(), err)
			}
		})
	}

	// A follower sends the read to the leader, once: a ticket is sent
	// there by the ticket layer before any handler runs (tickets are
	// served on the leader), and the admin's read by the handler, which
	// marks it.
	h, cell := edgeStateServer(t, remoteCellConfig(key), "s-2", edgeTestDomain,
		WithCredentialAuthenticator(controlplane.PrincipalToken, identity.NewTokenAuthenticator(set, discardLogger())))
	var forwarded []string
	cell.st.forward = func(self string, target cluster.Endpoint, w http.ResponseWriter, r *http.Request) {
		forwarded = append(forwarded, self+">"+target.NodeID+" mark="+r.Header.Get("X-Link-Status-Leader"))
		w.WriteHeader(http.StatusOK)
	}
	for _, as := range []edgeAs{ticket(fleetticket.ActionLinkStatus), edgeBearer(admin)} {
		if rec := serveReq(h, as(newTicketRequest(http.MethodGet, linkwire.StatusPath, ""))); rec.Code != http.StatusOK {
			t.Fatalf("a follower = %d %s", rec.Code, rec.Body.String())
		}
	}
	if want := []string{"s-2>s-1 mark=", "s-2>s-1 mark=1"}; len(forwarded) != 2 || forwarded[0] != want[0] || forwarded[1] != want[1] {
		t.Fatalf("forwards %q, want %q", forwarded, want)
	}
}
