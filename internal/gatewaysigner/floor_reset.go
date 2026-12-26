package gatewaysigner

import (
	"bytes"
	"context"
	"crypto/sha256"
	"errors"
	"fmt"
	"time"
)

// An operator's break-glass reset of the identity floor (#2228).
//
// A signer Secret put back from a backup taken before the last rotation of
// the approval key holds the old key and an older floor M, which that key
// signed. The cell serves version N, which the key the restore lost
// signed. Once every gateway has restarted, none checked N: the rotation
// the runbook asks for is refused (ErrIdentityUnchecked), and so is the
// admin's recovery, which needs a Secret with no floor. So the old key,
// which may have leaked, cannot be rotated out.
//
// The reset is the one way out. In one write it rotates the approval key
// and moves the floor to N, with the cell's own approval of N, which no
// key the Secret holds checks. Nothing is signed. The floor is moved, never
// dropped: it stays above 0, so a cell that answers "no approved file"
// (which is not signed) is still refused. The customer's admin then
// approves N+1 over it under the new key (IdentityApproval.FloorIs).

var (
	// ErrFloorResetMoved: the Secret's floor is not the one the reset
	// names. Nothing was written; the operator reads it again.
	ErrFloorResetMoved = errors.New("gateway signer: the signer Secret's identity floor is not the one the reset names")
	// ErrFloorResetRefused: the Secret is not in the state the reset is
	// for. Nothing was written.
	ErrFloorResetRefused = errors.New("gateway signer: the identity floor reset is refused")
)

// FloorReset names a reset of the identity floor, both ends exactly.
type FloorReset struct {
	// Cell is the cell the approvals are for.
	Cell string
	// From is the Secret's floor the reset moves from, which a key the
	// Secret holds approved.
	From CheckedIdentity
	// To is the cell's version the floor moves to, with the cell's
	// approval of it, which no key the Secret holds checks.
	To IdentityFloor
}

// FloorResetDone is ResetIdentityFloor's answer.
type FloorResetDone struct {
	// Rotation is the approval key's rotation the reset made. Rotated is
	// false when ifCurrent was not the current key, or when Again.
	Rotation ApprovalRotation
	// Again: the Secret's floor already is To (a retry, or another gateway
	// made the same reset). Nothing was written.
	Again bool
}

// ResetIdentityFloor rotates the approval key ifCurrent and moves the
// identity floor from r.From to r.To, in one write, the Secret first
// (change). It writes only while the floor is r.From exactly and a key
// the Secret holds approved it, and no key the Secret holds approved
// r.To: then the gateways cannot check the cell's version, and a plain
// rotation is refused. A floor that does not check is not stuck: a plain
// rotation drops it. As for a rotation, a call that finds another key
// current writes nothing and answers with that key.
//
// r.To's floor takes HelmUnread: the Helm file of now counts as signed
// once a gateway reads it, and is not signed over a version the gateways
// cannot read.
func (g *Signer) ResetIdentityFloor(ctx context.Context, ifCurrent uint32, r FloorReset) (FloorResetDone, error) {
	switch {
	case ifCurrent == 0:
		return FloorResetDone{}, fmt.Errorf("%w: name the approval key to replace", ErrInvalid)
	case r.Cell == "":
		return FloorResetDone{}, fmt.Errorf("%w: no cell to reset the identity floor for", ErrInvalid)
	case r.From.Version == 0 || len(r.From.ContentSHA256) != sha256.Size:
		return FloorResetDone{}, fmt.Errorf("%w: the floor to reset from names no version and SHA-256", ErrInvalid)
	case r.To.Version <= r.From.Version || len(r.To.ContentSHA256) != sha256.Size || len(r.To.Approval) == 0:
		return FloorResetDone{}, fmt.Errorf("%w: the floor to reset to must be a version above %d, with its SHA-256 and approval", ErrInvalid, r.From.Version)
	}
	var out FloorResetDone
	_, err := g.change(ctx, func(st State, now time.Time) (State, bool, error) {
		// change holds g.mu. As for a rotation, only a gateway that is
		// working takes an operator's step.
		if !g.signingLocked() {
			return st, false, fmt.Errorf("%w: no read of the signer Secret within %s; try again after the next pass", ErrNotSigning, FreshFor)
		}
		cur, ok := st.CurrentApproval()
		if !ok {
			return st, false, fmt.Errorf("%w: the signer Secret holds no approval key until the next pass", ErrNotSigning)
		}
		out = FloorResetDone{Rotation: ApprovalRotation{KeyID: cur.ID, Generation: st.Generation}}
		fl := st.Identity
		if fl != nil && fl.Version == r.To.Version && bytes.Equal(fl.ContentSHA256, r.To.ContentSHA256) && bytes.Equal(fl.Approval, r.To.Approval) {
			f := cloneFloor(*fl)
			out.Again, out.Rotation.Identity = true, &f
			return st, false, nil
		}
		if fl == nil || fl.Version != r.From.Version || !bytes.Equal(fl.ContentSHA256, r.From.ContentSHA256) {
			return st, false, fmt.Errorf("%w: it holds %s, the reset names version %d", ErrFloorResetMoved, floorText(fl), r.From.Version)
		}
		if a, ok := floorApproval(st, *fl, r.Cell); !ok || a.Version != fl.Version || !bytes.Equal(a.ContentSHA256[:], fl.ContentSHA256) {
			return st, false, fmt.Errorf("%w: no key the Secret holds approved its floor, version %d, so a plain rotation drops it", ErrFloorResetRefused, fl.Version)
		}
		if _, ok := floorApproval(st, r.To, r.Cell); ok {
			return st, false, fmt.Errorf("%w: a key the Secret holds approved version %d, so the gateways can check it", ErrFloorResetRefused, r.To.Version)
		}
		if cur.ID != ifCurrent {
			return st, false, nil
		}
		base := st.clone()
		base.Identity = nil
		next, err := base.withNewApproval(st.Generation+1, now, g.random(), IdentityRekey{})
		if err != nil {
			return st, false, err
		}
		to := cloneFloor(r.To)
		to.HelmSHA256 = HelmUnread()
		next.Identity = &to
		a, _ := next.CurrentApproval()
		f := cloneFloor(to)
		out.Rotation = ApprovalRotation{KeyID: a.ID, Previous: cur.ID, Rotated: true, Generation: st.Generation + 1,
			Identity: &f, IdentityWas: fl.Version, FloorWas: fl.Version}
		return next, true, nil
	})
	if err != nil {
		return FloorResetDone{}, err
	}
	return out, nil
}

// isResetFloor reports whether cur is the floor want names, which no key
// st holds approved: the floor a reset moved to the cell's version.
func isResetFloor(st State, cur *IdentityFloor, want CheckedIdentity, cell string) bool {
	if cur == nil || cur.Version != want.Version || !bytes.Equal(cur.ContentSHA256, want.ContentSHA256) {
		return false
	}
	_, checks := floorApproval(st, *cur, cell)
	return !checks
}

// floorText names a floor for an error.
func floorText(fl *IdentityFloor) string {
	if fl == nil {
		return "no floor"
	}
	return fmt.Sprintf("version %d", fl.Version)
}
