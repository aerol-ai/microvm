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

// brakeStubCluster is a server with a brake: the leader when leader is
// empty or its own id.
type brakeStubCluster struct {
	*staleReadStubCluster
	leader   string
	err      error
	released []string // "kind|id|name: reason"
	actors   []cluster.BrakeActor
	expects  [][]string
}

func (c *brakeStubCluster) Leader() string {
	if c.leader == "" {
		return c.SelfNodeID()
	}
	return c.leader
}

func (c *brakeStubCluster) BrakeStatus() cluster.BrakeStatus {
	return cluster.BrakeStatus{Held: true, Reason: cluster.BrakeReasonUnheard, Link: true, Unheard: 2}
}

func (c *brakeStubCluster) ReleaseBrake(_ context.Context, by cluster.BrakeActor, reason string, expect []string) (cluster.BrakeStatus, error) {
	c.released = append(c.released, by.Kind+"|"+by.ID+"|"+by.Name+": "+reason)
	c.actors, c.expects = append(c.actors, by), append(c.expects, expect)
	if c.err != nil {
		return cluster.BrakeStatus{}, c.err
	}
	return cluster.BrakeStatus{Held: true, LastRelease: &cluster.BrakeRelease{By: by.ID, ByKind: by.Kind, ByID: by.ID, Reason: reason}}, nil
}

func brakeRequest(method, body string, forwarded bool) *http.Request {
	path := PathPrefix + "/cluster/brake"
	if method == http.MethodPost {
		path += "/release"
	}
	r := httptest.NewRequest(method, path, strings.NewReader(body))
	if forwarded {
		r.Header.Set(clusterBrakeLeaderHeader, "1")
	}
	return r.WithContext(controlplane.ContextWithAccess(r.Context(), controlplane.Access{Identity: controlplane.Identity{ExternalID: "admin@bank"},
		Principal: controlplane.Principal{Kind: controlplane.PrincipalToken, ID: "tok_1", Name: "Ana Admin"}}))
}

// TestClusterBrakeRoutes: the leader answers the status and takes a
// release with a reason as the caller; a release with no reason is 400, of
// a free brake or on an older cluster 409; a server that is not the leader
// forwards once; outside cluster mode there is no brake.
func TestClusterBrakeRoutes(t *testing.T) {
	stub := func(err error, leader string) *brakeStubCluster {
		return &brakeStubCluster{staleReadStubCluster: &staleReadStubCluster{Noop: cluster.NewNoop("srv", "", "")}, err: err, leader: leader}
	}
	cases := []struct {
		name      string
		c         cluster.Client
		method    string
		body      string
		forwarded bool
		want      int
	}{
		{name: "status", c: stub(nil, ""), method: http.MethodGet, want: http.StatusOK},
		{name: "release", c: stub(nil, ""), method: http.MethodPost, body: `{"reason":"AZ lost"}`, want: http.StatusOK},
		{name: "release, no reason", c: stub(cluster.ErrBrakeReasonRequired, ""), method: http.MethodPost, body: `{}`, want: http.StatusBadRequest},
		{name: "release, no name", c: stub(cluster.ErrBrakeActorRequired, ""), method: http.MethodPost, body: `{"reason":"x"}`, want: http.StatusBadRequest},
		{name: "release, bad body", c: stub(nil, ""), method: http.MethodPost, body: `{"reason":`, want: http.StatusBadRequest},
		{name: "release, not held", c: stub(cluster.ErrBrakeNotHeld, ""), method: http.MethodPost, body: `{"reason":"x"}`, want: http.StatusConflict},
		{name: "release, the hold changed", c: stub(fmt.Errorf("%w: held now: w-1, w-2", cluster.ErrBrakeHoldChanged), ""), method: http.MethodPost, body: `{"reason":"x","expect":["w-1"]}`, want: http.StatusConflict},
		{name: "release, older cluster", c: stub(fmt.Errorf("%w: the mass-death brake", cluster.ErrClusterVersion), ""), method: http.MethodPost, body: `{"reason":"x"}`, want: http.StatusConflict},
		{name: "release, lost the lead", c: stub(cluster.ErrNotLeader, ""), method: http.MethodPost, body: `{"reason":"x"}`, want: http.StatusServiceUnavailable},
		{name: "release, other error: the shared mapping", c: stub(errors.New("boom"), ""), method: http.MethodPost, body: `{"reason":"x"}`, want: http.StatusBadRequest},
		{name: "forwarded to a server that is no longer leader", c: stub(nil, "srv-2"), method: http.MethodGet, forwarded: true, want: http.StatusServiceUnavailable},
		{name: "no leader to forward to", c: stub(nil, " "), method: http.MethodGet, want: http.StatusServiceUnavailable},
		{name: "not a server (worker agent)", c: cluster.NewNoop("wkr", "", ""), method: http.MethodPost, body: `{"reason":"x"}`, want: http.StatusServiceUnavailable},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			h := placementChangesHandlers(t, tc.c)
			rr := httptest.NewRecorder()
			r := brakeRequest(tc.method, tc.body, tc.forwarded)
			if tc.method == http.MethodGet {
				h.clusterBrake(rr, r)
			} else {
				h.clusterBrakeRelease(rr, r)
			}
			if rr.Code != tc.want {
				t.Fatalf("status = %d, want %d; body=%s", rr.Code, tc.want, rr.Body.String())
			}
			if tc.name == "release, lost the lead" && rr.Header().Get("Retry-After") == "" {
				t.Fatal("a lost lead answers 503 with no Retry-After")
			}
			if tc.want != http.StatusOK {
				return
			}
			var st cluster.BrakeStatus
			if err := json.Unmarshal(rr.Body.Bytes(), &st); err != nil || !st.Held {
				t.Fatalf("body = %s %v", rr.Body.String(), err)
			}
			if tc.method == http.MethodPost {
				s := tc.c.(*brakeStubCluster)
				if len(s.released) != 1 || s.released[0] != "token|tok_1|Ana Admin: AZ lost" || st.LastRelease == nil {
					t.Fatalf("released %v, status %+v", s.released, st)
				}
			}
		})
	}

	// Outside cluster mode there is no brake.
	noCluster := placementChangesHandlers(t, nil)
	noCluster.deps.Service.ClearClusterForTest()
	for _, h := range []*handlers{placementChangesHandlers(t, nil), noCluster, {}} {
		rr := httptest.NewRecorder()
		h.clusterBrake(rr, brakeRequest(http.MethodGet, "", false))
		if rr.Code != http.StatusServiceUnavailable {
			t.Fatalf("no cluster: %d", rr.Code)
		}
	}
}

// TestClusterBrakeReleaseNeedsAPerson (review P3-2): a release takes a
// credential that names one person. The shared operator token, a node or
// server certificate, a background loop and a sandbox credential are
// refused (403) before the cluster is asked; a token, single sign-on,
// Kubernetes, the managed control plane or a fleet ticket (D23) is named as "name (id)", or by
// its id alone when it has no other name.
func TestClusterBrakeReleaseNeedsAPerson(t *testing.T) {
	for _, tc := range []struct {
		name string
		p    *controlplane.Principal
		want string // "" = refused
	}{
		{"no access", nil, ""},
		{"operator token", &controlplane.Principal{Kind: controlplane.PrincipalOperator, ID: "operator", Name: "operator"}, ""},
		{"server certificate", &controlplane.Principal{Kind: controlplane.PrincipalNode, ID: "node:srv-2", Name: "srv-2"}, ""},
		{"background loop", &controlplane.Principal{Kind: controlplane.PrincipalSystem, ID: "system:brake"}, ""},
		{"sandbox key", &controlplane.Principal{Kind: controlplane.PrincipalSandboxKey, ID: "sb-1"}, ""},
		{"sandbox token", &controlplane.Principal{Kind: controlplane.PrincipalSandboxToken, ID: "stk_1"}, ""},
		{"token with no id", &controlplane.Principal{Kind: controlplane.PrincipalToken, Name: "Ana"}, ""},
		{"token", &controlplane.Principal{Kind: controlplane.PrincipalToken, ID: "tok_1", Name: "Ana Admin"}, "token|tok_1|Ana Admin"},
		{"a name with a control character", &controlplane.Principal{Kind: controlplane.PrincipalToken, ID: "tok_2", Name: "Bo\x1b[31mb"}, "token|tok_2|Bo[31mb"},
		{"sso", &controlplane.Principal{Kind: controlplane.PrincipalOIDC, ID: "oidc:idp:42", Name: "oidc:idp:42"}, "oidc|oidc:idp:42|oidc:idp:42"},
		{"kubernetes", &controlplane.Principal{Kind: controlplane.PrincipalKubernetes, ID: "kubernetes:ana"}, "kubernetes|kubernetes:ana|"},
		{"control plane (a customer's user)", &controlplane.Principal{Kind: controlplane.PrincipalControlPlane, ID: "controlplane:ana", Name: "Ana Admin"}, "controlplane|controlplane:ana|Ana Admin"},
		{"fleet ticket", &controlplane.Principal{Kind: controlplane.PrincipalFleetTicket, ID: "fleet_ticket:0a1b", Name: "Ravi at Aerol"}, "fleet_ticket|fleet_ticket:0a1b|Ravi at Aerol"},
		{"fleet ticket with no id", &controlplane.Principal{Kind: controlplane.PrincipalFleetTicket, Name: "Ravi at Aerol"}, ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			s := &brakeStubCluster{staleReadStubCluster: &staleReadStubCluster{Noop: cluster.NewNoop("srv", "", "")}}
			h := placementChangesHandlers(t, s)
			r := httptest.NewRequest(http.MethodPost, PathPrefix+"/cluster/brake/release", strings.NewReader(`{"reason":"AZ lost"}`))
			if tc.p != nil {
				r = r.WithContext(controlplane.ContextWithAccess(r.Context(), controlplane.Access{Principal: *tc.p}))
			}
			rr := httptest.NewRecorder()
			h.clusterBrakeRelease(rr, r)
			if tc.want == "" {
				if rr.Code != http.StatusForbidden || len(s.released) != 0 {
					t.Fatalf("status %d, released %v; want 403 and nothing asked", rr.Code, s.released)
				}
				return
			}
			if rr.Code != http.StatusOK || len(s.released) != 1 || s.released[0] != tc.want+": AZ lost" {
				t.Fatalf("status %d, released %v, want %q", rr.Code, s.released, tc.want)
			}
		})
	}
}

// TestClusterBrakeReleaseExpectAndCaller (#2012 items 1 and 4): the body's
// expect reaches the leader as sent (nil when left out, so an older
// caller's release is as before), and the caller keeps the node the call
// came through and, for a team-bound credential, its team.
func TestClusterBrakeReleaseExpectAndCaller(t *testing.T) {
	for _, tc := range []struct {
		name   string
		body   string
		access controlplane.Access
		expect []string
		via    string
		team   string
	}{
		{name: "no expect", body: `{"reason":"AZ lost"}`,
			access: controlplane.Access{Principal: controlplane.Principal{Kind: controlplane.PrincipalToken, ID: "tok_1"}}},
		{name: "expect, over the link, team token", body: `{"reason":"AZ lost","expect":["w-2","w-1"]}`, expect: []string{"w-2", "w-1"}, via: "gw-1", team: "payments",
			access: controlplane.Access{Via: "gw-1", Identity: controlplane.Identity{OwnerRef: controlplane.TeamOwnerPrefix + "payments"},
				Principal: controlplane.Principal{Kind: controlplane.PrincipalToken, ID: "tok_1"}}},
		{name: "empty expect", body: `{"reason":"AZ lost","expect":[]}`, expect: []string{},
			access: controlplane.Access{Principal: controlplane.Principal{Kind: controlplane.PrincipalOIDC, ID: "oidc:idp:42"}}},
		{name: "a fleet ticket names no team", body: `{"reason":"AZ lost"}`, via: "gw-2",
			access: controlplane.Access{Via: "gw-2", Fleet: true, Principal: controlplane.Principal{Kind: controlplane.PrincipalFleetTicket, ID: "fleet_ticket:0a1b"}}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			s := &brakeStubCluster{staleReadStubCluster: &staleReadStubCluster{Noop: cluster.NewNoop("srv", "", "")}}
			h := placementChangesHandlers(t, s)
			r := httptest.NewRequest(http.MethodPost, PathPrefix+"/cluster/brake/release", strings.NewReader(tc.body))
			r = r.WithContext(controlplane.ContextWithAccess(r.Context(), tc.access))
			rr := httptest.NewRecorder()
			h.clusterBrakeRelease(rr, r)
			if rr.Code != http.StatusOK || len(s.expects) != 1 {
				t.Fatalf("status %d, body %s", rr.Code, rr.Body.String())
			}
			if got := s.expects[0]; (got == nil) != (tc.expect == nil) || strings.Join(got, ",") != strings.Join(tc.expect, ",") {
				t.Fatalf("expect = %#v, want %#v", got, tc.expect)
			}
			if a := s.actors[0]; a.Via != tc.via || a.Team != tc.team {
				t.Fatalf("caller = %+v, want via %q team %q", a, tc.via, tc.team)
			}
		})
	}
}
