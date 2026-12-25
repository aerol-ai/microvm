package gatewaysigner

import (
	"bytes"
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
// key a little longer still refuses a revoked token. PruneGrace after
// the rotation, the tokens listed before it leave the list
// (droppedRetired), so creates the list held back start again. A
// rotation also ends a rolled-back Secret's reset (State.ResetPending):
// the tokens that reset left uncounted end with the old key.

// ErrIdentityApproved: an approval-key rotation, while the state holds an
// approved identity file, that names no cell to rekey it for
// (IdentityRekey). The old key signed that approval, so a rotation that
// did not approve it again would stop every node taking the file.
var ErrIdentityApproved = errors.New("gateway signer: the state holds an approved identity file the approval key signed, and the rotation names no cell to approve it again for, so it does not rotate the approval key")

// ErrIdentityUnchecked: an approval-key rotation while the Secret holds an
// approved identity file this gateway has not checked: it uses no approved
// version yet (it waits), or an older one than the Secret's. A rotation
// approves again only the version this gateway checked (#2168 decision 1),
// so it does not rotate. The operator retries after the gateway's next
// pass, or on a gateway that uses the Secret's version.
var ErrIdentityUnchecked = errors.New("gateway signer: the signer Secret holds an approved identity file this gateway has not checked, so the rotation does not approve it again under the new key")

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
	// Identity is the identity-file floor the rotation approved again
	// under the new key (identity.SignInFromRekey), in the same write;
	// nil when the state held none or nothing rotated.
	Identity *IdentityFloor
	// IdentityWas is the version Identity approves again (the version
	// this gateway checked), or the version of the floor the rotation
	// dropped.
	IdentityWas uint64
	// FloorWas is the Secret's floor before the rotation, 0 for none. It
	// is below IdentityWas when the Secret was put back from a backup or
	// wiped: the rotation lifted it to the checked version.
	FloorWas uint64
	// IdentityDropped: the floor's approval did not check under the key
	// going out, so the rotation dropped it rather than sign it.
	IdentityDropped bool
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

// IdentityFloor is the identity-file floor of the state this gateway read
// last, and whether it has read one: a zero floor with ok true is a state
// that holds no approval yet. A state read a while ago still bounds from
// below, since the floor only goes up; one never read bounds nothing.
func (g *Signer) IdentityFloor() (f IdentityFloor, ok bool) {
	g.mu.Lock()
	defer g.mu.Unlock()
	if !g.have {
		return IdentityFloor{}, false
	}
	if cur := g.loaded.State.Identity; cur != nil {
		f = *cur
		f.ContentSHA256 = bytes.Clone(cur.ContentSHA256)
		f.Approval = bytes.Clone(cur.Approval)
		f.HelmSHA256 = bytes.Clone(cur.HelmSHA256)
	}
	return f, true
}

// RotateApprovalKey replaces the approval key ifCurrent with a new one,
// as the next generation, the Secret first (see the top of this file). It
// rotates only while ifCurrent is the current key, so a retry, or a
// second gateway asked the same, rotates once: the call that finds
// another key current writes nothing and answers with that key. A Secret
// the next pass must change first is refused as for a revoke (change).
//
// The identity-file version this gateway checked and uses gets approved
// again under the new key, as the version after it, in the same write
// (rekey names the cell and that version; #2168): the old key goes at
// once, and the rotation does not wait on the file. Its base is the
// checked version, never the Secret's floor: a floor put back from a
// backup can be older, and approving its file again as the next version
// would give one version number two files. The gateway then sends the new
// version to the cell. Nodes keep the version they use until they take
// it, so sign-in does not stop; a node that restarts in between waits for
// it. A gateway that has not checked the Secret's version does not rotate
// (ErrIdentityUnchecked).
func (g *Signer) RotateApprovalKey(ctx context.Context, ifCurrent uint32, rekey IdentityRekey) (ApprovalRotation, error) {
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
		next, err := st.withNewApproval(st.Generation+1, now, g.random(), rekey)
		if err != nil {
			return st, false, err
		}
		a, _ := next.CurrentApproval()
		out = ApprovalRotation{KeyID: a.ID, Previous: cur.ID, Rotated: true, Generation: st.Generation + 1}
		if st.Identity != nil {
			out.FloorWas = st.Identity.Version
		}
		switch {
		case next.Identity != nil:
			f := cloneFloor(*next.Identity)
			out.Identity, out.IdentityWas = &f, f.Version-1
		case st.Identity != nil:
			out.IdentityDropped, out.IdentityWas = true, st.Identity.Version
		}
		return next, true, nil
	})
	if err != nil {
		return ApprovalRotation{}, err
	}
	return out, nil
}

// withNewApproval is s with one new approval key, made by the write of
// gen, in place of every approval key it held, and no made tokens. The
// identity-file version the gateway checked, if any, is approved again
// under the new key for rekey's cell (rekeyBase, rekeyed).
func (s State) withNewApproval(gen uint64, now time.Time, r io.Reader, rekey IdentityRekey) (State, error) {
	if s.Identity != nil && rekey.Cell == "" {
		return State{}, ErrIdentityApproved
	}
	base, err := rekeyBase(s, rekey)
	if err != nil {
		return State{}, err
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
	next.Identity = nil
	if base != nil {
		if next.Identity, err = rekeyed(*base, a, now, rekey); err != nil {
			return State{}, err
		}
	}
	next.Made = nil
	// The tokens a rolled-back Secret left uncounted end with the old key,
	// so the count is right again.
	next.ResetPending = 0
	next.ApprovalRotated = &ApprovalRotated{Generation: gen, At: now.Unix(), Revoked: s.RevokedHead()}
	return next, nil
}

// droppedRetired is s without the revoked tokens listed before the last
// approval-key rotation, once it is PruneGrace old; changed says whether
// it dropped them. Those tokens were made under a key the rotation ended,
// so a node takes none of their records once it holds the new key, and a
// node checks a record only with the keys of the one answer that also
// brought its list (Signer.Feed). So an answer never pairs the old key
// with the shorter list: a state that still holds an approval key made
// before the rotation drops nothing. PruneGrace is time for every node to
// read the new key (each reads once a minute); a node cut off from the
// gateways longer keeps the tokens it read in its own union, which no
// later list shrinks.
//
// The tokens that stay are the ones the changes after the rotation added.
// A log that no longer reaches back to it cannot tell them apart, so then
// nothing is dropped and the list drains as its tokens expire.
func (s State) droppedRetired(now time.Time) (State, bool) {
	r := s.ApprovalRotated
	if r == nil || now.Before(time.Unix(r.At, 0).Add(PruneGrace)) {
		return s, false
	}
	for _, a := range s.ApprovalKeys {
		// A key's id carries the generation that made it (keyIDFor).
		if uint64(a.ID&^TokenKeyIDBit) < r.Generation {
			return s, false
		}
	}
	keep, ok := s.revokedAfter(r.Revoked)
	if !ok {
		return s, false
	}
	next := s.clone()
	next.Revoked, next.ApprovalRotated = keep, nil
	return next, true
}

// revokedAfter is the listed tokens the changes after mark added, and
// whether the log reaches back to mark. A zero mark is a list with no
// change logged yet: only a log still empty says nothing was added since,
// because the first change a log keeps holds no ids.
func (s State) revokedAfter(mark RevokedMark) (map[string]int64, bool) {
	if mark == (RevokedMark{}) {
		return nil, len(s.RevokedLog) == 0
	}
	for i, c := range s.RevokedLog {
		if c.RevokedMark != mark {
			continue
		}
		var keep map[string]int64
		for _, later := range s.RevokedLog[i+1:] {
			for _, id := range later.IDs {
				if exp, ok := s.Revoked[id]; ok {
					if keep == nil {
						keep = map[string]int64{}
					}
					keep[id] = exp
				}
			}
		}
		return keep, true
	}
	return nil, false
}
