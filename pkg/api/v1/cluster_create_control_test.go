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
	"github.com/aerol-ai/microvm/pkg/controlplane"
)

// createControlStubCluster is a server with a create control: the leader
// when leader is empty or its own id.
type createControlStubCluster struct {
	*staleReadStubCluster
	leader  string
	err     error
	changes []string // "kind|id|name: version paused reason grant"
}

func (c *createControlStubCluster) Leader() string {
	if c.leader == "" {
		return c.SelfNodeID()
	}
	return c.leader
}

func (c *createControlStubCluster) CreateControlStatus() cluster.CreateControlStatus {
	return cluster.CreateControlStatus{CreateControl: cluster.CreateControl{Version: 7, Paused: true, PauseReason: "db migration"}, Link: true,
		CutoffSharesStatus: cluster.CutoffSharesStatus{
			Shares:      []cluster.CutoffShareView{{State: "issued", HolderID: "0123456789abcdef0123456789abcdef", GatewayID: "gw-1", GrantID: 5, ShareSeq: 6}},
			Outstanding: &cluster.CutoffOutstanding{CutoffAmountView: cluster.CutoffAmountView{Sandboxes: 4, VCPU: 2.5, MemoryMB: 4096}},
		},
		CutoffWindow: &cluster.CutoffWindowStatus{Open: true, SawCut: true, OpenedIndex: 6, Tombstones: 3}}
}

func (c *createControlStubCluster) SetCreateControl(_ context.Context, by cluster.BrakeActor, ch cluster.CreateControlChange) (cluster.CreateControlStatus, error) {
	c.changes = append(c.changes, fmt.Sprintf("%s|%s|%s: %d %t %q %t", by.Kind, by.ID, by.Name, ch.Version, ch.Paused, ch.PauseReason, ch.Grant != nil))
	if errors.Is(c.err, cluster.ErrCreateControlVersion) {
		return c.CreateControlStatus(), c.err
	}
	if c.err != nil {
		return cluster.CreateControlStatus{}, c.err
	}
	return cluster.CreateControlStatus{CreateControl: cluster.CreateControl{Version: 9, Paused: ch.Paused, PauseReason: ch.PauseReason, By: "Ana Admin (tok_1)"}}, nil
}

func createControlRequest(method, body string, forwarded bool, p *controlplane.Principal) *http.Request {
	r := httptest.NewRequest(method, PathPrefix+"/cluster/create-control", strings.NewReader(body))
	if forwarded {
		r.Header.Set(clusterCreateControlLeaderHeader, "1")
	}
	if p == nil {
		p = &controlplane.Principal{Kind: controlplane.PrincipalToken, ID: "tok_1", Name: "Ana Admin"}
	}
	return r.WithContext(controlplane.ContextWithAccess(r.Context(), controlplane.Access{Principal: *p}))
}

// TestClusterCreateControlRoutes: the leader answers the record and takes
// a change as the caller; a bad change is 400, a stale version 409 with
// the record and its code, a grant with no link or an older cluster 409, a
// lost lead 503 with Retry-After; a server that is not the leader forwards
// once; outside cluster mode there is no create control.
func TestClusterCreateControlRoutes(t *testing.T) {
	stub := func(err error, leader string) *createControlStubCluster {
		return &createControlStubCluster{staleReadStubCluster: &staleReadStubCluster{Noop: cluster.NewNoop("srv", "", "")}, err: err, leader: leader}
	}
	pause := `{"version":7,"paused":true,"pause_reason":"db migration"}`
	cases := []struct {
		name      string
		c         cluster.Client
		method    string
		body      string
		forwarded bool
		want      int
	}{
		{name: "status", c: stub(nil, ""), method: http.MethodGet, want: http.StatusOK},
		{name: "pause", c: stub(nil, ""), method: http.MethodPut, body: pause, want: http.StatusOK},
		{name: "bad body", c: stub(nil, ""), method: http.MethodPut, body: `{"paused":`, want: http.StatusBadRequest},
		{name: "invalid change", c: stub(fmt.Errorf("%w: a pause needs a reason", cluster.ErrCreateControlInvalid), ""), method: http.MethodPut, body: `{"paused":true}`, want: http.StatusBadRequest},
		{name: "no person", c: stub(cluster.ErrCreateControlActorRequired, ""), method: http.MethodPut, body: pause, want: http.StatusBadRequest},
		{name: "stale version", c: stub(cluster.ErrCreateControlVersion, ""), method: http.MethodPut, body: pause, want: http.StatusConflict},
		{name: "grant with no link", c: stub(cluster.ErrCreateControlNoLink, ""), method: http.MethodPut, body: pause, want: http.StatusConflict},
		{name: "older cluster", c: stub(fmt.Errorf("%w: the create control", cluster.ErrClusterVersion), ""), method: http.MethodPut, body: pause, want: http.StatusConflict},
		{name: "lost the lead", c: stub(cluster.ErrNotLeader, ""), method: http.MethodPut, body: pause, want: http.StatusServiceUnavailable},
		{name: "forwarded to a server that is no longer leader", c: stub(nil, "srv-2"), method: http.MethodGet, forwarded: true, want: http.StatusServiceUnavailable},
		{name: "no leader to forward to", c: stub(nil, " "), method: http.MethodPut, body: pause, want: http.StatusServiceUnavailable},
		{name: "not a server (worker agent)", c: cluster.NewNoop("wkr", "", ""), method: http.MethodPut, body: pause, want: http.StatusServiceUnavailable},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			h := placementChangesHandlers(t, tc.c)
			rr := httptest.NewRecorder()
			r := createControlRequest(tc.method, tc.body, tc.forwarded, nil)
			if tc.method == http.MethodGet {
				h.clusterCreateControl(rr, r)
			} else {
				h.clusterPutCreateControl(rr, r)
			}
			if rr.Code != tc.want {
				t.Fatalf("status = %d, want %d; body=%s", rr.Code, tc.want, rr.Body.String())
			}
			switch tc.name {
			case "lost the lead":
				if rr.Header().Get("Retry-After") == "" {
					t.Fatal("a lost lead answers 503 with no Retry-After")
				}
			case "stale version":
				var body createControlConflict
				if err := json.Unmarshal(rr.Body.Bytes(), &body); err != nil || body.Code != createControlVersionConflictCode ||
					body.Current.Version != 7 || body.Current.PauseReason != "db migration" {
					t.Fatalf("conflict body = %s %v", rr.Body.String(), err)
				}
			case "status":
				var st cluster.CreateControlStatus
				if err := json.Unmarshal(rr.Body.Bytes(), &st); err != nil || st.Version != 7 || !st.Paused || !st.Link {
					t.Fatalf("status body = %s %v", rr.Body.String(), err)
				}
				// The cut-off shares sit next to the record, as the
				// design note's GET shape has them.
				var top map[string]json.RawMessage
				if err := json.Unmarshal(rr.Body.Bytes(), &top); err != nil {
					t.Fatal(err)
				}
				for _, key := range []string{"shares", "outstanding", "cutoff_window"} {
					if _, ok := top[key]; !ok {
						t.Fatalf("no %q in the status body %s", key, rr.Body.String())
					}
				}
				if len(st.Shares) != 1 || st.Outstanding == nil || st.Outstanding.VCPU != 2.5 || st.CutoffWindow == nil || st.CutoffWindow.Tombstones != 3 {
					t.Fatalf("status ledger = %+v %+v %+v", st.Shares, st.Outstanding, st.CutoffWindow)
				}
			case "pause":
				s := tc.c.(*createControlStubCluster)
				if len(s.changes) != 1 || s.changes[0] != `token|tok_1|Ana Admin: 7 true "db migration" false` {
					t.Fatalf("changes = %v", s.changes)
				}
			}
		})
	}

	// Outside cluster mode there is no create control.
	noCluster := placementChangesHandlers(t, nil)
	noCluster.deps.Service.ClearClusterForTest()
	for _, h := range []*handlers{placementChangesHandlers(t, nil), noCluster, {}} {
		rr := httptest.NewRecorder()
		h.clusterCreateControl(rr, createControlRequest(http.MethodGet, "", false, nil))
		if rr.Code != http.StatusServiceUnavailable {
			t.Fatalf("no cluster: %d", rr.Code)
		}
	}
}

// TestClusterCreateControlNeedsAPerson: a change takes a credential that
// names one person, as a brake release does; the operator token, a node's
// certificate and a background loop are refused (403) before the cluster
// is asked. A person named in the body changes nothing: the cluster
// stamps the caller (TestSetCreateControlOnALeader).
func TestClusterCreateControlNeedsAPerson(t *testing.T) {
	for _, tc := range []struct {
		name string
		p    *controlplane.Principal
		want string // "" = refused
	}{
		{"operator token", &controlplane.Principal{Kind: controlplane.PrincipalOperator, ID: "operator", Name: "operator"}, ""},
		{"server certificate", &controlplane.Principal{Kind: controlplane.PrincipalNode, ID: "node:srv-2", Name: "srv-2"}, ""},
		{"background loop", &controlplane.Principal{Kind: controlplane.PrincipalSystem, ID: "system:x"}, ""},
		{"fleet ticket", &controlplane.Principal{Kind: controlplane.PrincipalFleetTicket, ID: "fleet_ticket:0a1b", Name: "Ravi at Aerol"}, "fleet_ticket|fleet_ticket:0a1b|Ravi at Aerol"},
		{"sso", &controlplane.Principal{Kind: controlplane.PrincipalOIDC, ID: "oidc:idp:42", Name: "oidc:idp:42"}, "oidc|oidc:idp:42|oidc:idp:42"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			s := &createControlStubCluster{staleReadStubCluster: &staleReadStubCluster{Noop: cluster.NewNoop("srv", "", "")}}
			h := placementChangesHandlers(t, s)
			rr := httptest.NewRecorder()
			body := `{"version":0,"paused":true,"pause_reason":"x","by":"Mallory","by_kind":"token","by_id":"tok_m"}`
			h.clusterPutCreateControl(rr, createControlRequest(http.MethodPut, body, false, tc.p))
			if tc.want == "" {
				if rr.Code != http.StatusForbidden || len(s.changes) != 0 {
					t.Fatalf("status %d, changes %v; want 403 and nothing asked", rr.Code, s.changes)
				}
				return
			}
			if rr.Code != http.StatusOK || len(s.changes) != 1 || !strings.HasPrefix(s.changes[0], tc.want+": ") {
				t.Fatalf("status %d, changes %v, want %q", rr.Code, s.changes, tc.want)
			}
		})
	}
}
