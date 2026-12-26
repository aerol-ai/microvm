package api

import (
	"encoding/json"
	"errors"
	"net/http"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/aerol-ai/microvm/internal/cluster"
	"github.com/aerol-ai/microvm/internal/config"
	"github.com/aerol-ai/microvm/internal/identity"
	"github.com/aerol-ai/microvm/internal/service"
	"github.com/aerol-ai/microvm/internal/store"
	"github.com/aerol-ai/microvm/pkg/controlplane"
	"github.com/aerol-ai/microvm/pkg/edgedns"
	"github.com/aerol-ai/microvm/pkg/fleetticket"
	"github.com/aerol-ai/microvm/pkg/linkwire"
)

// The edge state report's callers (plans/managed-sandbox-plane.md Phase 6
// item 2, errata E-3; pkg/api/v1 edge_state.go). Aerol writes public DNS
// records from a report, so the cell takes it only from the data plane's
// gateways over the link (internal/cluster edge_state_link.go, #2268):
// the POST here takes none from anyone. The cell's admins and a fleet
// ticket for cluster.edge-state read it.

const edgeTestDomain = "acme.aerol.cloud"

const edgeTestBody = `{"domain":"acme.aerol.cloud","addresses":["34.120.7.10","lb.example.net"],"dns":{"status":"True","reason":"Pointed"},"cert_not_after_unix":1798761600}`

// edgeCell is a cell server that keeps an edge state report as a leader
// would.
type edgeCell struct {
	cellCluster
	st *edgeCellState
}

type edgeCellState struct {
	kept   *edgedns.Report
	getErr error
	at     time.Time
	// forward serves a call this server forwards to the leader.
	forward func(self string, target cluster.Endpoint, w http.ResponseWriter, r *http.Request)
}

// keep is a gateway's report taken over the link.
func (c edgeCell) keep(r edgedns.Report) {
	c.st.kept, c.st.at = &r, time.Unix(1_800_000_000, 0).UTC()
}

func (c edgeCell) EdgeState() (edgedns.ReportState, error) {
	if c.st.getErr != nil {
		return edgedns.ReportState{}, c.st.getErr
	}
	if c.st.kept == nil {
		return edgedns.ReportState{}, nil
	}
	r, at := *c.st.kept, c.st.at
	return edgedns.ReportState{Report: &r, ReceivedAt: &at}, nil
}

// LinkStatus is one gateway linked since edgeLinkedSince.
func (c edgeCell) LinkStatus() (linkwire.Status, error) {
	if c.Leader() != c.SelfNodeID() {
		return linkwire.Status{}, cluster.ErrNotLeader
	}
	since := edgeLinkedSince
	return linkwire.Status{LinkedGateways: 1, LinkedSince: &since}, nil
}

var edgeLinkedSince = time.Unix(1_800_000_000, 0).UTC()

// edgeStateServer is the API of self, one server of a cell that s-1
// leads, over the server's whole stack, with domain recorded.
func edgeStateServer(t *testing.T, cfg config.Config, self, domain string, opts ...ServerOption) (http.Handler, edgeCell) {
	t.Helper()
	st, err := store.Open(filepath.Join(t.TempDir(), "state.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = st.Close() })
	cfg.IdentityEnabled = true
	cfg.ClusterEdgeDomain, cfg.ClusterEdgeHostZones = domain, []string{"example.net"}
	cfg.ClusterEdgeDenied, err = edgedns.ParseDenied("SB_CLUSTER_EDGE_DENY", "44.200.0.0/16, aerol.cloud")
	if err != nil {
		t.Fatal(err)
	}
	leader := "s-1"
	cell := edgeCell{
		cellCluster: cellCluster{
			Noop:   cluster.NewNoop(self, "", ""),
			leader: &leader,
			members: map[string]cluster.Member{
				"s-1":   {NodeID: "s-1", Alive: true, InternalURL: "https://s-1:7001"},
				"gw-1":  {NodeID: "gw-1", Alive: true},
				"wkr-1": {NodeID: "wkr-1", Alive: true},
			},
			servers: map[string]bool{"s-1": true, "s-2": true},
			since:   map[string]time.Time{leader: time.Now().Add(-time.Hour)},
		},
		st: &edgeCellState{},
	}
	cell.forward = func(self string, target cluster.Endpoint, w http.ResponseWriter, r *http.Request) {
		if cell.st.forward == nil {
			t.Fatalf("%s forwarded %s %s to %s", self, r.Method, r.URL, target.NodeID)
		}
		cell.st.forward(self, target, w, r)
	}
	svc := service.New(cfg, discardLogger(), st, nil, nil, nil, nil, nil, nil)
	svc.AttachCluster(cell)
	return NewServer(discardLogger(), svc, nil, nil, cfg, "pat-token", nil, opts...).Handler(), cell
}

// edgeTokens is this cell's token index with its operator's enrollment
// credential and a customer admin's token, and another cell's index with
// that cell's enrollment credential.
func edgeTokens(t *testing.T) (own *switchableTokens, enrollment, admin, otherCells string) {
	t.Helper()
	own = &switchableTokens{}
	exp := time.Now().Add(time.Hour)
	enrollment = mintToken(t, own, "cell-1-enrollment", controlplane.FleetTeam, controlplane.RoleEnrollment, exp)
	admin = mintToken(t, own, "ci-admin", controlplane.FleetTeam, controlplane.RoleAdmin, exp)
	other := &switchableTokens{}
	otherCells = mintToken(t, other, "cell-2-enrollment", controlplane.FleetTeam, controlplane.RoleEnrollment, exp)
	return own, enrollment, admin, otherCells
}

type edgeAs func(*http.Request) *http.Request

func edgeBearer(token string) edgeAs {
	return func(r *http.Request) *http.Request {
		r.Header.Set("Authorization", "Bearer "+token)
		return r
	}
}

func edgeNode(id, role string) edgeAs {
	return func(r *http.Request) *http.Request {
		r = asNode(r, id, role)
		r.RemoteAddr = "10.0.0.9:7002"
		return r
	}
}

func edgeOverLink(a edgeAs) edgeAs {
	return func(r *http.Request) *http.Request {
		return a(r).WithContext(cluster.ContextArrivedOverLink(r.Context()))
	}
}

// The post takes no report from anyone (#2268). The callers the route
// lets in (the cell's operator, its admins, the PAT) hear 403
// not_operator, so an operator from before hears why. The rest are
// refused by the route as before. Nothing reaches the leader, and a
// follower forwards nothing.
func TestEdgeStatePostTakesNoReport(t *testing.T) {
	key := ticketKey(1)
	set, enrollment, admin, otherCells := edgeTokens(t)
	for _, self := range []string{"s-1", "s-2"} {
		h, cell := edgeStateServer(t, remoteCellConfig(key), self, edgeTestDomain,
			WithCredentialAuthenticator(controlplane.PrincipalToken, identity.NewTokenAuthenticator(set, discardLogger())))
		ticket := func(action string) edgeAs {
			return func(r *http.Request) *http.Request {
				r.Header.Set("Authorization", "Bearer "+bearerOf(t, key, ticketFor(t, r, edgeTestBody, action)))
				return r
			}
		}
		for _, tc := range []struct {
			name   string
			as     edgeAs
			status int
			code   string
		}{
			{"the cell's operator", edgeBearer(enrollment), http.StatusForbidden, edgedns.ErrCodeNotOperator},
			{"the customer's admin", edgeBearer(admin), http.StatusForbidden, edgedns.ErrCodeNotOperator},
			{"the customer's admin over the link", edgeOverLink(edgeBearer(admin)), http.StatusForbidden, edgedns.ErrCodeNotOperator},
			{"the cell's PAT", edgeBearer("pat-token"), http.StatusForbidden, edgedns.ErrCodeNotOperator},
			// A gateway sends the report on the link's own route
			// (/internal/edge-state), never here.
			{"a gateway's certificate", edgeNode("gw-1", controlplane.NodeRoleIngress), http.StatusForbidden, ""},
			{"a gateway's certificate over the link", edgeOverLink(edgeNode("gw-1", controlplane.NodeRoleIngress)), http.StatusUnauthorized, ""},
			{"a worker's certificate", edgeNode("wkr-1", controlplane.NodeRoleWorker), http.StatusForbidden, ""},
			{"a worker's certificate over the link", edgeOverLink(edgeNode("wkr-1", controlplane.NodeRoleWorker)), http.StatusUnauthorized, ""},
			{"a fleet ticket for the read", ticket(fleetticket.ActionEdgeState), http.StatusForbidden, ""},
			{"a fleet ticket for another route", ticket("cluster.create-control"), http.StatusForbidden, ""},
			{"another cell's enrollment credential", edgeBearer(otherCells), http.StatusUnauthorized, ""},
		} {
			t.Run(self+" "+tc.name, func(t *testing.T) {
				rec := serveReq(h, tc.as(newTicketRequest(http.MethodPost, edgedns.ReportPath, edgeTestBody)))
				if rec.Code != tc.status || cell.st.kept != nil {
					t.Fatalf("= %d %s, kept %v; want %d and nothing kept", rec.Code, rec.Body.String(), cell.st.kept, tc.status)
				}
				if tc.code != "" && !strings.Contains(rec.Body.String(), `"error":"`+tc.code+`"`) {
					t.Fatalf("body %s, want code %q", rec.Body.String(), tc.code)
				}
			})
		}
	}
}

// The cell's admins, the PAT and a fleet ticket for cluster.edge-state
// read the report; nodes, the operator and a ticket for another action
// do not.
func TestEdgeStateReadByAdminsAndTickets(t *testing.T) {
	key := ticketKey(1)
	set, enrollment, admin, _ := edgeTokens(t)
	h, cell := edgeStateServer(t, remoteCellConfig(key), "s-1", edgeTestDomain,
		WithCredentialAuthenticator(controlplane.PrincipalToken, identity.NewTokenAuthenticator(set, discardLogger())))
	ticket := func(action string) edgeAs {
		return func(r *http.Request) *http.Request {
			r.Header.Set("Authorization", "Bearer "+bearerOf(t, key, ticketFor(t, r, "", action)))
			return r
		}
	}
	read := func(as edgeAs) (int, edgedns.ReportState, string) {
		rec := serveReq(h, as(newTicketRequest(http.MethodGet, edgedns.ReportPath, "")))
		var st edgedns.ReportState
		_ = json.Unmarshal(rec.Body.Bytes(), &st)
		return rec.Code, st, rec.Body.String()
	}

	// None yet: an empty answer, never a 404.
	if code, st, body := read(edgeBearer(admin)); code != http.StatusOK || st.Report != nil {
		t.Fatalf("read before any report = %d %s, want 200 and no report", code, body)
	}
	// A gateway's report, as the leader keeps it.
	cell.keep(edgedns.Report{Domain: edgeTestDomain, Addresses: []string{"34.120.7.10", "lb.example.net"}, DNS: edgedns.DNSState{Status: edgedns.DNSStatusTrue}})
	for _, tc := range []struct {
		name   string
		as     edgeAs
		status int
	}{
		{"the customer's admin", edgeBearer(admin), http.StatusOK},
		{"the cell's PAT", edgeBearer("pat-token"), http.StatusOK},
		{"a fleet ticket for cluster.edge-state", ticket(fleetticket.ActionEdgeState), http.StatusOK},
		{"a fleet ticket for another action", ticket("cluster.create-control"), http.StatusForbidden},
		{"the operator's enrollment credential", edgeBearer(enrollment), http.StatusForbidden},
		{"a gateway's certificate", edgeNode("gw-1", controlplane.NodeRoleIngress), http.StatusForbidden},
		{"a worker's certificate over the link", edgeOverLink(edgeNode("wkr-1", controlplane.NodeRoleWorker)), http.StatusUnauthorized},
	} {
		t.Run(tc.name, func(t *testing.T) {
			code, st, body := read(tc.as)
			if code != tc.status {
				t.Fatalf("= %d %s, want %d", code, body, tc.status)
			}
			if code == http.StatusOK && (st.Report == nil || st.Report.Domain != edgeTestDomain || st.ReceivedAt == nil ||
				!reflect.DeepEqual(st.Report.Addresses, []string{"34.120.7.10", "lb.example.net"})) {
				t.Fatalf("read %s, want the kept report", body)
			}
		})
	}
}

// What the handler answers besides the callers: a cell with no recorded
// domain refuses both calls with 409, and the read maps the leader's
// refusals.
func TestEdgeStateAnswers(t *testing.T) {
	set, enrollment, admin, _ := edgeTokens(t)
	tokens := WithCredentialAuthenticator(controlplane.PrincipalToken, identity.NewTokenAuthenticator(set, discardLogger()))

	t.Run("no recorded domain", func(t *testing.T) {
		h, cell := edgeStateServer(t, remoteCellConfig(), "s-1", "", tokens)
		rec := serveReq(h, edgeBearer(enrollment)(newTicketRequest(http.MethodPost, edgedns.ReportPath, edgeTestBody)))
		if rec.Code != http.StatusConflict || !strings.Contains(rec.Body.String(), edgedns.ErrCodeNoRecordedDomain) || cell.st.kept != nil {
			t.Fatalf("post = %d %s, want 409 %s", rec.Code, rec.Body.String(), edgedns.ErrCodeNoRecordedDomain)
		}
		rec = serveReq(h, edgeBearer(admin)(newTicketRequest(http.MethodGet, edgedns.ReportPath, "")))
		if rec.Code != http.StatusConflict || !strings.Contains(rec.Body.String(), edgedns.ErrCodeNoRecordedDomain) {
			t.Fatalf("read = %d %s, want 409", rec.Code, rec.Body.String())
		}
	})

	h, cell := edgeStateServer(t, remoteCellConfig(), "s-1", edgeTestDomain, tokens)
	for _, tc := range []struct {
		name       string
		err        error
		status     int
		code       string
		retryAfter string
	}{
		{"the leader changed", cluster.ErrNotLeader, http.StatusServiceUnavailable, edgedns.ErrCodeNotLeader, "1"},
		{"anything else", errors.New("disk on fire"), http.StatusInternalServerError, "internal", ""},
	} {
		t.Run("read: "+tc.name, func(t *testing.T) {
			cell.st.getErr = tc.err
			defer func() { cell.st.getErr = nil }()
			rec := serveReq(h, edgeBearer(admin)(newTicketRequest(http.MethodGet, edgedns.ReportPath, "")))
			if rec.Code != tc.status || !strings.Contains(rec.Body.String(), `"error":"`+tc.code+`"`) || rec.Header().Get("Retry-After") != tc.retryAfter {
				t.Fatalf("= %d %s Retry-After %q, want %d %s %q", rec.Code, rec.Body.String(), rec.Header().Get("Retry-After"), tc.status, tc.code, tc.retryAfter)
			}
		})
	}
}

// A server that does not lead forwards a read to the leader, once: a
// read already forwarded that reaches a server no longer leading is a
// 503. A refused caller is refused before any hop, and a post is never
// forwarded.
func TestEdgeStateForwardsToTheLeader(t *testing.T) {
	set, enrollment, admin, _ := edgeTokens(t)
	h, cell := edgeStateServer(t, remoteCellConfig(), "s-2", edgeTestDomain,
		WithCredentialAuthenticator(controlplane.PrincipalToken, identity.NewTokenAuthenticator(set, discardLogger())))
	var forwarded []string
	cell.st.forward = func(self string, target cluster.Endpoint, w http.ResponseWriter, r *http.Request) {
		forwarded = append(forwarded, self+">"+target.NodeID+" "+r.Method+" "+r.Header.Get("X-Edge-State-Leader"))
		w.WriteHeader(http.StatusOK)
	}
	if rec := serveReq(h, edgeBearer(admin)(newTicketRequest(http.MethodGet, edgedns.ReportPath, ""))); rec.Code != http.StatusOK {
		t.Fatalf("a read on a follower = %d %s, want the leader's answer", rec.Code, rec.Body.String())
	}
	if want := []string{"s-2>s-1 GET 1"}; !reflect.DeepEqual(forwarded, want) {
		t.Fatalf("forwards %q, want %q", forwarded, want)
	}

	forwarded = nil
	for _, req := range []*http.Request{
		edgeBearer(enrollment)(newTicketRequest(http.MethodGet, edgedns.ReportPath, "")),
		edgeBearer(enrollment)(newTicketRequest(http.MethodPost, edgedns.ReportPath, edgeTestBody)),
	} {
		if rec := serveReq(h, req); rec.Code != http.StatusForbidden || len(forwarded) != 0 {
			t.Fatalf("the operator's %s on a follower = %d %s, %d forwards; want 403 and none", req.Method, rec.Code, rec.Body.String(), len(forwarded))
		}
	}
	req := edgeBearer(admin)(newTicketRequest(http.MethodGet, edgedns.ReportPath, ""))
	req.Header.Set("X-Edge-State-Leader", "1")
	if rec := serveReq(h, req); rec.Code != http.StatusServiceUnavailable || rec.Header().Get("Retry-After") != "1" || len(forwarded) != 0 {
		t.Fatalf("a forwarded read on a follower = %d %s, %d forwards; want 503 and none", rec.Code, rec.Body.String(), len(forwarded))
	}
}
