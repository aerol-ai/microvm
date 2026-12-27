package identity

import (
	"errors"
	"testing"

	"github.com/aerol-ai/microvm/pkg/controlplane"
	"github.com/aerol-ai/microvm/pkg/identitywire"
)

// TestCheckRenewal: a successor keeps the old token's role and team, has
// the derived id, names the old token, and carries no signature or first
// use; only the enrollment credential renews.
func TestCheckRenewal(t *testing.T) {
	_, old := mint(t, "cell-a-enrollment", controlplane.FleetTeam, controlplane.RoleEnrollment)
	id, _ := identitywire.RenewalTokenID(old.ID)
	good := old.Clone()
	good.ID, good.Name, good.RenewedFrom = id, identitywire.RenewalTokenName(old.Name, id), old.ID
	if err := CheckRenewal(old, good); err != nil {
		t.Fatalf("a good successor: %v", err)
	}
	_, runner := mint(t, "ci", "payments", controlplane.RoleRunner)
	cases := map[string]struct {
		old    TokenRecord
		mutate func(*TokenRecord)
	}{
		"not the enrollment credential": {runner, func(*TokenRecord) {}},
		"another id":                    {old, func(r *TokenRecord) { r.ID = "tok_abcdefghijkl" }},
		"names another token":           {old, func(r *TokenRecord) { r.RenewedFrom = "tok_abcdefghijkl" }},
		"another role":                  {old, func(r *TokenRecord) { r.Role = controlplane.RoleAdmin }},
		"another team":                  {old, func(r *TokenRecord) { r.OwnerRef = "team:payments" }},
		"signed":                        {old, func(r *TokenRecord) { r.Signed = []byte("sig") }},
		"already used":                  {old, func(r *TokenRecord) { r.FirstUsedAt = testNow }},
	}
	for name, tc := range cases {
		next := good.Clone()
		tc.mutate(&next)
		if err := CheckRenewal(tc.old, next); !errors.Is(err, ErrTokenRenewal) {
			t.Errorf("%s: CheckRenewal = %v, want ErrTokenRenewal", name, err)
		}
	}
}
