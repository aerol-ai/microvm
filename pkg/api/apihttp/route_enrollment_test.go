package apihttp

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/aerol-ai/microvm/pkg/controlplane"
	"github.com/aerol-ai/microvm/pkg/models"
)

// The enrollment credential reaches a route only through the route's
// Enrollment grant, and that grant decides for nobody else: a route with
// none refuses it, whatever permission it needs (authenticated included),
// and a grant never opens a route to another caller.
func TestRouterEnrollmentGrant(t *testing.T) {
	enroll := tokenOn(controlplane.FleetTeam, controlplane.RoleEnrollment)
	onlyWorkers := func(r *http.Request, a controlplane.Access) bool {
		return a.Enrollment() && r.URL.Query().Get("role") == "worker"
	}
	grantAll := func(*http.Request, controlplane.Access) bool { return true }
	for _, tc := range []struct {
		name   string
		access controlplane.Access
		perm   controlplane.Permission
		grant  EnrollmentGrant
		path   string
		want   int
	}{
		{"enrollment, granted", enroll, controlplane.PermFleetAdmin, onlyWorkers, "/x?role=worker", http.StatusNoContent},
		{"enrollment, grant says no", enroll, controlplane.PermFleetAdmin, onlyWorkers, "/x?role=server", http.StatusForbidden},
		{"enrollment, no grant", enroll, controlplane.PermFleetAdmin, nil, "/x?role=worker", http.StatusForbidden},
		{"enrollment, no grant, authenticated only", enroll, controlplane.PermAuthenticated, nil, "/x", http.StatusForbidden},
		{"enrollment, granted, authenticated only", enroll, controlplane.PermAuthenticated, grantAll, "/x", http.StatusNoContent},
		// The grant is asked only for the enrollment credential.
		{"viewer, open grant", tokenOn(controlplane.FleetTeam, controlplane.RoleViewer), controlplane.PermFleetAdmin, grantAll, "/x", http.StatusForbidden},
		{"worker node, open grant", controlplane.NodeAccess("w1", controlplane.NodeRoleWorker), controlplane.PermFleetAdmin, grantAll, "/x", http.StatusForbidden},
		{"admin, grant says no", tokenOn(controlplane.FleetTeam, controlplane.RoleAdmin), controlplane.PermFleetAdmin, onlyWorkers, "/x?role=server", http.StatusNoContent},
		{"operator, no grant", controlplane.OperatorAccess(), controlplane.PermFleetAdmin, nil, "/x", http.StatusNoContent},
	} {
		var c reached
		h := Router{Authenticate: as(tc.access), Enrollment: tc.grant}.Route(tc.perm, c.handler())
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, httptest.NewRequest(http.MethodPost, tc.path, nil))
		if rec.Code != tc.want || (c.n == 1) != (tc.want == http.StatusNoContent) {
			t.Fatalf("%s: %d (reached %d) %s", tc.name, rec.Code, c.n, rec.Body.String())
		}
		if tc.want == http.StatusForbidden && tc.access.Enrollment() {
			var body models.ErrorResponse
			_ = json.Unmarshal(rec.Body.Bytes(), &body)
			if !strings.HasPrefix(body.Error, "role enrollment cannot "+string(tc.perm)) {
				t.Fatalf("%s: refusal %q", tc.name, body.Error)
			}
		}
		rh, ok := RouteOf(h)
		if !ok || (rh.EnrollmentGrant() == nil) != (tc.grant == nil) {
			t.Fatalf("%s: route handler grant = %v", tc.name, rh.EnrollmentGrant() != nil)
		}
	}
	// Every builder keeps the Router's grant: RouteBy, RouteForNodes and
	// RouteByForNodes too.
	rt := Router{Authenticate: as(enroll), Enrollment: grantAll}
	nodes := func(*http.Request, controlplane.Access) bool { return false }
	for name, h := range map[string]http.Handler{
		"RouteBy":         rt.RouteBy(ReadOrSecretsTag, ReadOrSecrets, http.NotFoundHandler()),
		"RouteForNodes":   rt.RouteForNodes(controlplane.PermFleetAdmin, nodes, http.NotFoundHandler()),
		"RouteByForNodes": rt.RouteByForNodes(ReadOrSecretsTag, ReadOrSecrets, nodes, http.NotFoundHandler()),
	} {
		rh, _ := RouteOf(h)
		if rh.EnrollmentGrant() == nil {
			t.Errorf("%s dropped the enrollment grant", name)
		}
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/x", nil))
		if rec.Code != http.StatusNotFound {
			t.Errorf("%s: enrollment with an open grant = %d", name, rec.Code)
		}
	}
	if rh, _ := RouteOf(Router{}.Route(controlplane.PermFleetAdmin, http.NotFoundHandler())); rh.EnrollmentGrant() != nil {
		t.Fatal("a plain route grants the enrollment credential")
	}
}
