package identity

import (
	"errors"
	"fmt"

	"github.com/aerol-ai/microvm/pkg/controlplane"
	"github.com/aerol-ai/microvm/pkg/identitywire"
)

// A credential renewal (#2300): the enrollment credential's successor. The
// service builds it (internal/service RenewAPIToken), and each store checks
// it again before it keeps it, a single node's SQLite and the Raft FSM
// alike, so a successor never has more reach than the token it renews.

var (
	// ErrTokenRenewal is a successor that is not one for the token it
	// names: another id, role or team, a signature, a first use, or a
	// token that is not the enrollment credential.
	ErrTokenRenewal = errors.New("identity: not a renewal of that token")
	// ErrRenewedTokenGone is a successor whose token is gone: revoked,
	// swept, or already renewed and its successor used.
	ErrRenewedTokenGone = errors.New("identity: the token being renewed is gone")
)

// CheckRenewal checks that next is a successor of old: it names old, has
// the id derived from old's (identitywire.RenewalTokenID), the same role
// and team, no signature and no first use yet, and old is the enrollment
// credential. The life is the caller's to check: a store cannot tell the
// time a replay applies at from the time it was proposed.
func CheckRenewal(old, next TokenRecord) error {
	want, _ := identitywire.RenewalTokenID(old.ID)
	switch {
	case old.Role != controlplane.RoleEnrollment:
		return fmt.Errorf("%w: only the enrollment credential renews itself, %s is %s", ErrTokenRenewal, old.ID, old.Role)
	case next.RenewedFrom != old.ID || next.ID != want:
		return fmt.Errorf("%w: %s is not the successor of %s", ErrTokenRenewal, next.ID, old.ID)
	case next.Role != old.Role || next.OwnerRef != old.OwnerRef:
		return fmt.Errorf("%w: a successor keeps the role and team of %s", ErrTokenRenewal, old.ID)
	case len(next.Signed) > 0 || !next.FirstUsedAt.IsZero():
		return fmt.Errorf("%w: a new successor has no signature and no first use", ErrTokenRenewal)
	}
	return nil
}
