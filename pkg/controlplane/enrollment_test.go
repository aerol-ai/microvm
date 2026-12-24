package controlplane

import (
	"strings"
	"testing"
	"time"
)

// enrollment is a token only: an identity file, an OIDC binding or a
// managed provider can never name it (Valid), while a token can
// (ValidTokenRole).
func TestEnrollmentRoleIsATokenRoleOnly(t *testing.T) {
	for _, tc := range []struct {
		role         Role
		valid, token bool
	}{
		{RoleViewer, true, true},
		{RoleRunner, true, true},
		{RoleAuditor, true, true},
		{RoleAdmin, true, true},
		{RoleEnrollment, false, true},
		{"Enrollment", false, false},
		{" enrollment", false, false},
		{"", false, false},
		{"root", false, false},
	} {
		if got := tc.role.Valid(); got != tc.valid {
			t.Errorf("%q.Valid() = %v, want %v", tc.role, got, tc.valid)
		}
		if got := tc.role.ValidTokenRole(); got != tc.token {
			t.Errorf("%q.ValidTokenRole() = %v, want %v", tc.role, got, tc.token)
		}
	}
	if _, err := ControlPlaneAccess(Identity{OwnerRef: "acct", Role: RoleEnrollment}); err == nil {
		t.Fatal("a managed provider granted the enrollment role")
	}
	if RoleEnrollment.Grants(PermAuthenticated) || RoleEnrollment.Grants(PermFleetAdmin) {
		t.Fatal("the role table grants the enrollment role something")
	}
	if _, _, ok := LeastRoleFor(PermFleetAdmin); !ok {
		t.Fatal("LeastRoleFor changed")
	}
}

// The enrollment credential is a token on every team with role enrollment.
// It is that and nothing else: not host-capable, no team, no verb, and its
// 403 says what it is for.
func TestEnrollmentAccess(t *testing.T) {
	a := TokenAccess("tok_enr", "cell-1-enrollment", RoleEnrollment, FleetTeam, time.Unix(1_900_000_000, 0))
	if !a.Enrollment() || !a.Fleet || a.EffectiveRole() != RoleEnrollment || a.Team() != FleetTeam {
		t.Fatalf("enrollment access = %+v", a)
	}
	if a.HostCapable() || a.NodeLimited() {
		t.Fatal("the enrollment credential is not host-capable and not a node")
	}
	for _, p := range allPermissions {
		if a.Can(p) {
			t.Errorf("enrollment Can(%s)", p)
		}
		hint := DenyHint(a, p)
		if !strings.HasPrefix(hint, "role enrollment cannot "+string(p)+":") || !strings.Contains(hint, "ask an admin") {
			t.Errorf("DenyHint(enrollment, %s) = %q", p, hint)
		}
	}
	for _, other := range []Access{
		OperatorAccess(),
		NodeAccess("w1", NodeRoleWorker),
		boundAccess(PrincipalToken, RoleAdmin, FleetTeam),
		boundAccess(PrincipalOIDC, RoleAdmin, FleetTeam),
		{Fleet: true},
	} {
		if other.Enrollment() {
			t.Errorf("%+v reads as the enrollment credential", other.Principal)
		}
	}
}
