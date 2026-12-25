package gatewaysigner

import (
	"context"
	"errors"
	"fmt"
	"io"
	"time"
)

// The approval key's rotation (Phase 4i part 3b, review P3-13 and P3-42).
// A pass never rotates the approval key: the records it signed must keep
// checking, so a ring promote and a rolled-back Secret carry it forward
// (rotate). The operator rotates it, through one gateway
// (RotateApprovalKey), for two cases:
//
//   - A Secret restored from a backup. The restored made list misses the
//     tokens made after the backup, but the restored key still signs
//     them, so they work and nothing counts them.
//   - An approval key that may have leaked.
//
// The old key goes at once, with no time on its way out: every API token
// record it signed stops checking on every node (unknown_key), as after a
// wiped Secret. That is the point: the lost tokens, and any record a
// leaked key signed, stop with it. So the made list goes too, since every
// token in it is dead. The revoked list stays: a node that holds the old
// key a little longer still refuses a revoked token. It drains as its
// tokens expire, and until then it still counts against creates
// (RevokedCreateLimit).

// ErrIdentityApproved: an approval-key rotation while the state holds an
// approved identity file. The old key signed that approval, and this build
// cannot sign it again, so a rotation would stop every node taking the
// file.
var ErrIdentityApproved = errors.New("gateway signer: the state holds an approved identity file the approval key signed; this build cannot sign it again, so it does not rotate the approval key")

// ApprovalRotation is a rotation's answer.
type ApprovalRotation struct {
	// KeyID is the current approval key after the call.
	KeyID uint32
	// Previous is the key it replaced; 0 when nothing rotated.
	Previous uint32
	// Rotated: this call wrote a new approval key.
	Rotated bool
	// Generation is the state's generation after the call.
	Generation uint64
}

// ApprovalKey is the current approval key's id and the generation of the
// state this gateway signs with. ErrNotSigning while it signs with none.
func (g *Signer) ApprovalKey() (id uint32, generation uint64, err error) {
	g.mu.Lock()
	defer g.mu.Unlock()
	k, ok := g.loaded.State.CurrentApproval()
	if !ok || !g.signingLocked() {
		return 0, 0, ErrNotSigning
	}
	return k.ID, g.loaded.State.Generation, nil
}

// RotateApprovalKey replaces the approval key ifCurrent with a new one,
// as the next generation, the Secret first (see the top of this file). It
// rotates only while ifCurrent is the current key, so a retry, or a
// second gateway asked the same, rotates once: the call that finds
// another key current writes nothing and answers with that key. A Secret
// the next pass must change first is refused as for a revoke (change).
func (g *Signer) RotateApprovalKey(ctx context.Context, ifCurrent uint32) (ApprovalRotation, error) {
	if ifCurrent == 0 {
		return ApprovalRotation{}, fmt.Errorf("%w: name the approval key to replace", ErrInvalid)
	}
	var out ApprovalRotation
	_, err := g.change(ctx, func(st State, now time.Time) (State, bool, error) {
		// change holds g.mu. A gateway not signing (no read within
		// FreshFor) waits for its next pass, as its creates do: an
		// operator step runs only on a gateway that is working.
		if !g.signingLocked() {
			return st, false, fmt.Errorf("%w: no read of the signer Secret within %s; try again after the next pass", ErrNotSigning, FreshFor)
		}
		cur, ok := st.CurrentApproval()
		if !ok {
			return st, false, fmt.Errorf("%w: the signer Secret holds no approval key until the next pass", ErrNotSigning)
		}
		out = ApprovalRotation{KeyID: cur.ID, Generation: st.Generation}
		if cur.ID != ifCurrent {
			return st, false, nil
		}
		next, err := st.withNewApproval(st.Generation+1, now, g.random())
		if err != nil {
			return st, false, err
		}
		a, _ := next.CurrentApproval()
		out = ApprovalRotation{KeyID: a.ID, Previous: cur.ID, Rotated: true, Generation: st.Generation + 1}
		return next, true, nil
	})
	if err != nil {
		return ApprovalRotation{}, err
	}
	return out, nil
}

// withNewApproval is s with one new approval key, made by the write of
// gen, in place of every approval key it held, and no made tokens.
func (s State) withNewApproval(gen uint64, now time.Time, r io.Reader) (State, error) {
	if s.Identity != nil {
		return State{}, ErrIdentityApproved
	}
	a, err := newKey(gen, now, r)
	if err != nil {
		return State{}, err
	}
	for _, old := range s.ApprovalKeys {
		if old.ID == a.ID {
			return State{}, fmt.Errorf("%w: approval key id %d is already in the state", ErrInvalid, a.ID)
		}
	}
	next := s.clone()
	next.ApprovalKeys = []ApprovalKey{a}
	next.Made = nil
	return next, nil
}
