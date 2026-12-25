package gatewaysigner

import (
	"context"
	"fmt"
	"time"
)

// A rolled-back Secret's reset (plans/managed-sandbox-plane.md Phase 4i
// part 3b, design 21c, and #2099 review P3-42). A pass that finds the
// Secret below the generation the cell published writes a rotation above
// it (signer.go), and the approval key goes forward: the records it signed
// must keep checking. So the API tokens made after the backup still work,
// yet neither the made nor the revoked list holds them, and the count that
// keeps "revoke all" inside the list's bound is short. The pass marks the
// state (State.ResetPending), and creates stop until the operator picks
// one of two steps:
//
//   - rotate the approval key (RotateApprovalKey): every token the
//     gateways made ends, the lost ones too, and the count starts again
//     right. The runbook's step after any Secret restore.
//   - acknowledge the reset (AckReset): the operator knows which tokens
//     were made since the backup, or that none were, and takes the short
//     count. A revoke of a lost token still fits (MaxListed).
//
// Revokes never wait for either.

// ResetAck is an acknowledgement's answer.
type ResetAck struct {
	// Pending is State.ResetPending after the call: 0 when no reset waits.
	Pending uint64
	// Acked: this call cleared the reset it named.
	Acked bool
	// Generation is the state's generation after the call.
	Generation uint64
}

// ResetPending is the generation of the rolled-back Secret's reset the
// state this gateway signs with waits on, 0 for none. ErrNotSigning while
// it signs with no state.
func (g *Signer) ResetPending() (uint64, error) {
	g.mu.Lock()
	defer g.mu.Unlock()
	if !g.signingLocked() {
		return 0, ErrNotSigning
	}
	return g.loaded.State.ResetPending, nil
}

// AckReset clears the reset of generation gen, as the next generation, the
// Secret first. It clears only that reset, so an acknowledgement sent
// again, or one a later rollback overtook, never clears a reset the
// operator did not see: a call that finds no reset, or another one,
// writes nothing and answers what is pending. A Secret the next pass must
// change first is refused as for a revoke (change).
func (g *Signer) AckReset(ctx context.Context, gen uint64) (ResetAck, error) {
	if gen == 0 {
		return ResetAck{}, fmt.Errorf("%w: name the reset to acknowledge by its generation", ErrInvalid)
	}
	var out ResetAck
	_, err := g.change(ctx, func(st State, _ time.Time) (State, bool, error) {
		// change holds g.mu. As for a rotation, an operator step runs only
		// on a gateway that is working.
		if !g.signingLocked() {
			return st, false, fmt.Errorf("%w: no read of the signer Secret within %s; try again after the next pass", ErrNotSigning, FreshFor)
		}
		out = ResetAck{Pending: st.ResetPending, Generation: st.Generation}
		if st.ResetPending != gen {
			return st, false, nil
		}
		next := st.clone()
		next.ResetPending = 0
		out = ResetAck{Acked: true, Generation: st.Generation + 1}
		return next, true, nil
	})
	if err != nil {
		return ResetAck{}, err
	}
	return out, nil
}
