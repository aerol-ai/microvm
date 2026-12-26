package gatewaysigner

import (
	"bytes"
	"context"
	"crypto"
	"crypto/ed25519"
	"crypto/sha256"
	"errors"
	"fmt"
	"time"

	"github.com/aerol-ai/microvm/internal/identity"
	"github.com/aerol-ai/microvm/pkg/signing"
)

// The identity-file approvals a gateway signs (plans/managed-sandbox-plane.md
// Phase 4i part 2, #2168). Each one is written here, as the Secret's floor
// (State.Identity), before the gateway sends it to the cell: so the floor
// is where two approvals race. The Secret's resourceVersion lets one win;
// the other reads the winner's floor and is stale, or, when it is the same
// approval (a retry, or two gateways signing the same Helm change), is
// answered as done with nothing written.
//
// An approval names the version it was made against (its base). The
// service sets the base to the version this gateway checked and uses
// (identity.ApprovedFiles), never to the floor: a Secret restored from a
// backup can hold an older floor, and an approval on that older floor
// would be one the cell refuses for good. So the floor here may be below
// the base, never above it: a floor above means another gateway approved a
// newer version first.

var (
	// ErrIdentityStale: the floor has moved past the base the approval was
	// made against, or names another file at that version. Nothing was
	// written; the caller reads the cell again.
	ErrIdentityStale = errors.New("gateway signer: another identity-file version was approved since this one was made")
	// ErrIdentityFloorHeld: an approval allowed only over a Secret whose
	// floor is below a version (FloorBelow) found one at or above it.
	// Nothing was written.
	ErrIdentityFloorHeld = errors.New("gateway signer: the signer Secret already holds this or a later approved identity file")
	// ErrIdentityKeyHeld: a rekey after a wiped Secret of a version a key
	// the Secret still holds signed: that version needs no new approval.
	ErrIdentityKeyHeld = errors.New("gateway signer: the signer Secret still holds the approval key that signed this identity-file version")
)

// IdentityApproval is one identity-file approval to sign and keep as the
// floor.
type IdentityApproval struct {
	// Approval is the approval, all but ApprovedAt, which the write sets
	// from the signer's clock.
	Approval identity.SignInApproval
	// HelmSHA256, when set, is the floor's HelmSHA256 after the write: the
	// Helm file the gateways count as signed. nil keeps the floor's.
	HelmSHA256 []byte
	// FloorBelow, when not 0, allows the write only while the Secret's
	// floor is below that version (no floor counts as 0). The rekey of a
	// version N this gateway checked sets N: a Secret that lost N's key
	// (wiped, or put back from a backup) holds no floor or an older one.
	// The admin's approval after a wipe no gateway could rekey sets 1: no
	// floor at all.
	FloorBelow uint64
	// NotSignedBy is the key (pkg/signing KeyID) that signed the version a
	// rekey approves again. The write is refused while the Secret holds
	// that key: then the key was not lost.
	NotSignedBy string
	// FloorIs, when set, allows the write only while the Secret's floor
	// is exactly that version and file, and no key the Secret holds
	// approved it: the floor an operator's reset moved to the cell's
	// version (ResetIdentityFloor). The admin's recovery over it sets it.
	FloorIs *CheckedIdentity
}

// IdentityApproved is ApproveIdentity's answer.
type IdentityApproved struct {
	// Floor is the Secret's floor after the call.
	Floor IdentityFloor
	// Again: the Secret held this approval already (a retry, or another
	// gateway signed the same change); nothing was written.
	Again bool
	// KeyID is the approval key that signed it, 0 when Again.
	KeyID uint32
	// ApprovedAt is the approval's time, as signed; zero when Again.
	ApprovedAt time.Time
	// Was is the floor this write replaced, nil for none or when Again.
	Was *IdentityFloor
}

// ApproveIdentity signs req's approval with the current approval key and
// writes it as the Secret's floor, the Secret first (change). It refuses
// with ErrIdentityStale when the floor is past req's base, and answers
// Again when the floor already is this approval. A gateway that is not
// signing writes nothing (ErrNotSigning).
func (g *Signer) ApproveIdentity(ctx context.Context, req IdentityApproval) (IdentityApproved, error) {
	var out IdentityApproved
	_, err := g.change(ctx, func(st State, now time.Time) (State, bool, error) {
		// change holds g.mu. As for a rotation, an approval is made only
		// on a gateway that is working.
		if !g.signingLocked() {
			return st, false, fmt.Errorf("%w: no read of the signer Secret within %s; try again after the next pass", ErrNotSigning, FreshFor)
		}
		a := req.Approval
		cur := st.Identity
		switch {
		case req.FloorBelow != 0 && cur != nil && cur.Version >= req.FloorBelow:
			return st, false, ErrIdentityFloorHeld
		case cur != nil && cur.Version >= a.Version:
			if sameIdentityApproval(st, *cur, a) {
				out = IdentityApproved{Floor: cloneFloor(*cur), Again: true}
				return st, false, nil
			}
			return st, false, fmt.Errorf("%w: the Secret holds version %d, this approval makes version %d", ErrIdentityStale, cur.Version, a.Version)
		case req.FloorIs != nil && !isResetFloor(st, cur, *req.FloorIs, a.Cell):
			return st, false, fmt.Errorf("%w: the Secret no longer holds the reset floor, version %d, that this recovery was made over", ErrIdentityStale, req.FloorIs.Version)
		case cur != nil && cur.Version == a.BaseVersion && !bytes.Equal(cur.ContentSHA256, a.BaseSHA256[:]):
			// The same number, another file: this gateway checked another
			// line of versions than the gateways approved.
			return st, false, fmt.Errorf("%w: the Secret holds another file at version %d", ErrIdentityStale, cur.Version)
		}
		if req.NotSignedBy != "" && holdsApprovalKey(st, req.NotSignedBy) {
			return st, false, ErrIdentityKeyHeld
		}
		k, ok := signingKeyOf(st.ApprovalKeys, now)
		if !ok {
			return st, false, fmt.Errorf("%w: the signer Secret holds no approval key until the next pass", ErrNotSigning)
		}
		a.ApprovedAt = now
		signed, err := identity.SignSignInApproval(ed25519.NewKeyFromSeed(k.Seed), a)
		if err != nil {
			return st, false, fmt.Errorf("%w: %v", ErrInvalid, err)
		}
		next := st.clone()
		helm := req.HelmSHA256
		if helm == nil && cur != nil {
			helm = cur.HelmSHA256
		}
		next.Identity = &IdentityFloor{
			Version: a.Version, ContentSHA256: bytes.Clone(a.ContentSHA256[:]),
			Approval: signed, HelmSHA256: bytes.Clone(helm),
		}
		out = IdentityApproved{Floor: cloneFloor(*next.Identity), KeyID: k.ID, ApprovedAt: now}
		if cur != nil {
			was := cloneFloor(*cur)
			out.Was = &was
		}
		return next, true, nil
	})
	if err != nil {
		return IdentityApproved{}, err
	}
	return out, nil
}

// sameIdentityApproval reports whether the floor cur is the approval a
// would make: the same version, bytes, source and proposal. Its time and
// approver may differ, so a retry, or a second admin approving the same
// proposal, is not refused as stale.
func sameIdentityApproval(st State, cur IdentityFloor, a identity.SignInApproval) bool {
	if cur.Version != a.Version || !bytes.Equal(cur.ContentSHA256, a.ContentSHA256[:]) {
		return false
	}
	held, ok := floorApproval(st, cur, a.Cell)
	return ok && held.Source == a.Source && held.ProposalID == a.ProposalID &&
		held.BaseVersion == a.BaseVersion && held.BaseSHA256 == a.BaseSHA256
}

// RaiseIdentityFloor writes f as the floor when the Secret's floor is
// below it: a Secret restored from a backup, whose floor is older than the
// version this gateway checked and uses. f's approval must check under a
// key the Secret holds, for cell, and name f's version and bytes: nothing
// new is signed. helm becomes the floor's HelmSHA256, so the Helm file of
// now is not signed over the version the restore lost track of. raised
// reports a write.
func (g *Signer) RaiseIdentityFloor(ctx context.Context, f IdentityFloor, cell string, helm []byte) (raised bool, err error) {
	return g.change(ctx, func(st State, _ time.Time) (State, bool, error) {
		if !g.signingLocked() {
			return st, false, fmt.Errorf("%w: no read of the signer Secret within %s; try again after the next pass", ErrNotSigning, FreshFor)
		}
		if cur := st.Identity; cur != nil && cur.Version >= f.Version {
			return st, false, nil
		}
		a, ok := floorApproval(st, f, cell)
		if !ok || a.Version != f.Version || !bytes.Equal(a.ContentSHA256[:], f.ContentSHA256) {
			return st, false, fmt.Errorf("%w: identity-file version %d's approval does not check under the Secret's approval keys", ErrInvalid, f.Version)
		}
		next := st.clone()
		next.Identity = &IdentityFloor{Version: f.Version, ContentSHA256: bytes.Clone(f.ContentSHA256),
			Approval: bytes.Clone(f.Approval), HelmSHA256: bytes.Clone(helm)}
		return next, true, nil
	})
}

// RevertIdentity puts the floor back to was (nil: none) while the Secret's
// floor is still made, the floor an approval wrote: the cell refused that
// approval for good while it still served the approval's base (the
// proposal expired or was withdrawn), so no node can ever take it, and a
// floor above every version the cell serves would leave every restarted
// gateway waiting. Any other floor (a newer approval since) is kept. was,
// when not nil, must be the version below made, approved under a key the
// Secret holds, for cell, or the reset floor that made was approved over
// (madeOver). The caller passes nil only for a made version
// that had no floor below it: one made against version 0, or the admin's
// approval after a wipe (FloorBelow 1). reverted reports a write.
func (g *Signer) RevertIdentity(ctx context.Context, made IdentityFloor, was *IdentityFloor, cell string) (reverted bool, err error) {
	return g.change(ctx, func(st State, _ time.Time) (State, bool, error) {
		cur := st.Identity
		if cur == nil || cur.Version != made.Version || !bytes.Equal(cur.Approval, made.Approval) {
			return st, false, nil
		}
		if was != nil {
			a, ok := floorApproval(st, *was, cell)
			if (!ok || was.Version+1 != made.Version || a.Version != was.Version || !bytes.Equal(a.ContentSHA256[:], was.ContentSHA256)) && !madeOver(st, made, *was, cell) {
				return st, false, fmt.Errorf("%w: identity-file version %d's approval does not check under the Secret's approval keys", ErrInvalid, was.Version)
			}
		}
		next := st.clone()
		next.Identity = nil
		if was != nil {
			f := cloneFloor(*was)
			next.Identity = &f
		}
		return next, true, nil
	})
}

// madeOver reports whether was is the reset floor (ResetIdentityFloor)
// that made, the admin's recovery, was approved over: made checks under
// the state's keys and names was's version and file as its base, the
// version just below. No key approved was, so this is how its approval
// is known: the recovery's own approval names it.
func madeOver(st State, made, was IdentityFloor, cell string) bool {
	a, ok := floorApproval(st, made, cell)
	return ok && was.Version > 0 && was.Version+1 == made.Version && len(was.Approval) > 0 &&
		a.BaseVersion == was.Version && bytes.Equal(a.BaseSHA256[:], was.ContentSHA256)
}

// floorApproval is the floor's approval, checked under the state's own
// approval keys for cell.
func floorApproval(st State, f IdentityFloor, cell string) (identity.SignInApproval, bool) {
	set, ok := approvalKeySet(st)
	if !ok {
		return identity.SignInApproval{}, false
	}
	a, _, err := identity.VerifySignInApproval(set, cell, f.Approval)
	return a, err == nil
}

// approvalKeySet is the state's approval keys as a pkg/signing key set.
func approvalKeySet(st State) (signing.KeySet, bool) {
	pubs := make([]crypto.PublicKey, 0, len(st.ApprovalKeys))
	for _, k := range st.ApprovalKeys {
		pubs = append(pubs, ed25519.NewKeyFromSeed(k.Seed).Public())
	}
	if len(pubs) == 0 {
		return signing.KeySet{}, false
	}
	set, err := signing.NewKeySet(pubs...)
	return set, err == nil
}

// holdsApprovalKey reports whether st holds the approval key keyID names
// (pkg/signing KeyID).
func holdsApprovalKey(st State, keyID string) bool {
	for _, k := range st.ApprovalKeys {
		if id, err := signing.KeyID(ed25519.NewKeyFromSeed(k.Seed).Public()); err == nil && id == keyID {
			return true
		}
	}
	return false
}

// ApprovalKeyIDs are the pkg/signing key ids of the approval keys of the
// state this gateway read last; nil before any.
func (g *Signer) ApprovalKeyIDs() []string {
	g.mu.Lock()
	defer g.mu.Unlock()
	if !g.have {
		return nil
	}
	var out []string
	for _, k := range g.loaded.State.ApprovalKeys {
		if id, err := signing.KeyID(ed25519.NewKeyFromSeed(k.Seed).Public()); err == nil {
			out = append(out, id)
		}
	}
	return out
}

// FloorApproval is the approval of the floor of the state this gateway read
// last, checked under that state's approval keys for cell; ok is false
// when it holds no floor or the approval does not check.
func (g *Signer) FloorApproval(cell string) (identity.SignInApproval, bool) {
	g.mu.Lock()
	defer g.mu.Unlock()
	if !g.have || g.loaded.State.Identity == nil {
		return identity.SignInApproval{}, false
	}
	return floorApproval(g.loaded.State, *g.loaded.State.Identity, cell)
}

func cloneFloor(f IdentityFloor) IdentityFloor {
	f.ContentSHA256 = bytes.Clone(f.ContentSHA256)
	f.Approval = bytes.Clone(f.Approval)
	f.HelmSHA256 = bytes.Clone(f.HelmSHA256)
	return f
}

// IdentityRekey names who rekeys the approved identity file when the
// approval key rotates: the cell it is approved for, the approver the
// rekey names (the gateway that rotated), and the version it approves
// again. A zero value rekeys nothing, so a rotation over an approved file
// is refused (ErrIdentityApproved).
type IdentityRekey struct {
	Cell     string
	Approver string
	// Checked is the approved identity-file version this gateway checked
	// and uses (identity.ApprovedFiles); nil while it uses none: it
	// waits, or uses the installed file because the cell holds none.
	Checked *CheckedIdentity
	// Helm is the floor's HelmSHA256 after a rekey whose base is not the
	// Secret's floor (a Secret put back from a backup, or wiped): the
	// Helm file read now, or HelmUnread when it could not be read. nil
	// keeps the floor's: this gateway reads no Helm file.
	Helm []byte
}

// CheckedIdentity is an identity-file version a gateway checked: its
// number and the SHA-256 of its file.
type CheckedIdentity struct {
	Version       uint64
	ContentSHA256 []byte
}

// rekeyBase is the floor a rotation approves again under the new key: the
// version this gateway checked and uses (r.Checked), never a floor below
// it (#2168 decision 1). A Secret put back from a backup holds an older
// floor M while the gateways use N; approving M's file again as M+1 would
// give M+1 two files, the cell's and this one, and leave every restarted
// node waiting. The checked version is lifted to and approved again as
// N+1, so the content is always the checked file. The Secret's floor
// gives only its HelmSHA256, when it is that same file.
//
// nil approves nothing again: no version checked and no floor, or a floor
// whose approval does not check under the key going out. That one is
// dropped (the new key never signs what no key approved, and a junk floor
// never blocks a rotation). ErrIdentityUnchecked: the Secret's floor
// checks and this gateway has not checked it, because it checked nothing
// or an older version.
func rekeyBase(s State, r IdentityRekey) (*IdentityFloor, error) {
	if r.Cell == "" {
		return nil, nil
	}
	cur := s.Identity
	var checked *CheckedIdentity
	if c := r.Checked; c != nil && c.Version > 0 && len(c.ContentSHA256) == sha256.Size {
		checked = c
	}
	curChecks := false
	if cur != nil {
		a, ok := floorApproval(s, *cur, r.Cell)
		curChecks = ok && a.Version == cur.Version && bytes.Equal(a.ContentSHA256[:], cur.ContentSHA256)
	}
	switch {
	case checked == nil && !curChecks:
		return nil, nil
	case checked == nil:
		return nil, fmt.Errorf("%w: it uses no approved version yet, and the Secret holds version %d", ErrIdentityUnchecked, cur.Version)
	case curChecks && cur.Version > checked.Version:
		return nil, fmt.Errorf("%w: it uses version %d, and the Secret holds version %d", ErrIdentityUnchecked, checked.Version, cur.Version)
	}
	f := &IdentityFloor{Version: checked.Version, ContentSHA256: bytes.Clone(checked.ContentSHA256)}
	switch {
	case cur != nil && cur.Version == f.Version && bytes.Equal(cur.ContentSHA256, f.ContentSHA256):
		f.HelmSHA256 = bytes.Clone(cur.HelmSHA256)
	case r.Helm != nil:
		f.HelmSHA256 = bytes.Clone(r.Helm)
	case cur != nil:
		f.HelmSHA256 = bytes.Clone(cur.HelmSHA256)
	}
	return f, nil
}

// rekeyed is base approved again under key, as the version after it
// (identity.SignInFromRekey), at now.
func rekeyed(base IdentityFloor, key ApprovalKey, now time.Time, r IdentityRekey) (*IdentityFloor, error) {
	var sum [32]byte
	copy(sum[:], base.ContentSHA256)
	a := identity.SignInApproval{
		Source: identity.SignInFromRekey, Cell: r.Cell,
		BaseVersion: base.Version, BaseSHA256: sum,
		Version: base.Version + 1, ContentSHA256: sum,
		Approver: r.Approver, ApprovedAt: now,
	}
	signed, err := identity.SignSignInApproval(ed25519.NewKeyFromSeed(key.Seed), a)
	if err != nil {
		return nil, fmt.Errorf("%w: rekey of identity file version %d: %v", ErrInvalid, base.Version, err)
	}
	return &IdentityFloor{
		Version: a.Version, ContentSHA256: bytes.Clone(base.ContentSHA256),
		Approval: signed, HelmSHA256: bytes.Clone(base.HelmSHA256),
	}, nil
}

// HelmUnread is the HelmSHA256 of a floor written while this gateway could
// not read the Helm file: a floor caught up, or rekeyed by a rotation,
// over a Secret put back from a backup or wiped. The next pass that reads
// the Helm file counts that file as signed without signing it
// (AdoptHelmFile), as a catch-up that reads it does: the lost floor's
// Helm hash is unknown, and signing the Helm file over the version in
// force could undo a console change. It is 32 zero bytes, which no file
// hashes to, so the stored state keeps its shape and version: Open
// refuses a field it does not know, so a new field would stop an older
// gateway reading the Secret during an upgrade.
func HelmUnread() []byte { return make([]byte, sha256.Size) }

// IsHelmUnread reports whether helm is HelmUnread.
func IsHelmUnread(helm []byte) bool {
	return len(helm) == sha256.Size && bytes.Equal(helm, HelmUnread())
}

// AdoptHelmFile writes helm as the floor's HelmSHA256 while the Secret's
// floor is still f and still HelmUnread: the Helm file read now counts as
// signed, and nothing new is signed. adopted reports a write.
func (g *Signer) AdoptHelmFile(ctx context.Context, f IdentityFloor, helm []byte) (adopted bool, err error) {
	if len(helm) != sha256.Size || IsHelmUnread(helm) {
		return false, fmt.Errorf("%w: a Helm file hash of %d bytes", ErrInvalid, len(helm))
	}
	return g.change(ctx, func(st State, _ time.Time) (State, bool, error) {
		if !g.signingLocked() {
			return st, false, fmt.Errorf("%w: no read of the signer Secret within %s; try again after the next pass", ErrNotSigning, FreshFor)
		}
		cur := st.Identity
		if cur == nil || cur.Version != f.Version || !bytes.Equal(cur.Approval, f.Approval) || !IsHelmUnread(cur.HelmSHA256) {
			return st, false, nil
		}
		next := st.clone()
		next.Identity.HelmSHA256 = bytes.Clone(helm)
		return next, true, nil
	})
}
