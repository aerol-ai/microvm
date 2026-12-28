package cluster

import (
	"bytes"
	"context"
	"crypto/sha256"
	"errors"
	"fmt"
	"time"

	"github.com/aerol-ai/microvm/internal/identity"
	"github.com/aerol-ai/microvm/pkg/identitywire"
)

// A token's first use (#2309) and the enrollment credential's renewal
// (#2300) in the token FSM.
//
//	call a server takes ─► service: no first use yet ─► WriteAPIToken{FirstUse} ─► leader: gate ─► opMarkAPITokenFirstUse
//	                                                     apply: set FirstUsedAt once; a successor also deletes its old token
//	POST /v1/tokens/renew ─► service: derived id, MAC secret ─► WriteAPIToken{Token.RenewedFrom} ─► leader: gate ─► opPutAPIToken
//	                                                     apply: the one successor, stored or answered; a replace only while unused
//
// Both write only what the entry carries and the state at its index, so
// every server and every replay decides the same:
//   - the mark carries its time. A replay, or two servers that mark the
//     same token at once, leave the first time and change nothing after.
//   - a successor's first use deletes its old token in the same apply.
//     The old credential stops working exactly when the new one has
//     worked, never before, and no second write can be lost between them.
//   - a successor is stored only while its old token is, and is the one
//     identity.CheckRenewal allows: the derived id, the same role and
//     team. So while the old token lives its successor is unused, and
//     once it is used the old token is gone and renews nothing.
const (
	// opMarkAPITokenFirstUse writes a token's first use. 77 is a
	// placeholder, the next free opcode after 76; it moves to the next
	// free one at this PR's merge turn.
	opMarkAPITokenFirstUse opCode = 77

	// apiTokenFirstUseFSMOpsVersion is the build that applies
	// opMarkAPITokenFirstUse and an opPutAPIToken of a renewal's
	// successor (RenewedFrom, APITokenReplaceHash). An older build drops
	// both fields without a word: it would store the successor as an
	// ordinary token, so its first use would leave the old one working on
	// that server, and it would apply a mark as nothing. So, as for signed
	// tokens (signedTokensFSMOpsVersion), the apply refuses both while
	// the active version is below this, and every server checks the same
	// before it proposes or forwards one (apiTokenFirstUseWriteAllowed).
	apiTokenFirstUseFSMOpsVersion = 51
)

// APITokenFirstUse is opMarkAPITokenFirstUse's payload: the token, the
// hash of the secret the call presented, and the time the server that took
// the call saw it first, in Unix nanoseconds. The mark takes only a record
// that still holds that hash: a key-ring-gap replace keeps the id and
// changes the secret, so a call made with the replaced secret must not
// count as the new secret's first use, which would revoke the old token
// for a credential nobody has used.
type APITokenFirstUse struct {
	ID         string `json:"id"`
	SecretHash []byte `json:"secret_hash"`
	AtUnixNano int64  `json:"at_unix_nano"`
}

// validFirstUse is the payload's shape: a token id, a SHA-256 and a time.
func validFirstUse(m *APITokenFirstUse) bool {
	return m != nil && identitywire.ValidAPITokenID(m.ID) && len(m.SecretHash) == sha256.Size && m.AtUnixNano > 0
}

var (
	// errAPITokenFirstUseNotForwardable refuses the mark on the raw
	// forward route: only the token write path proposes it, after its gate.
	errAPITokenFirstUseNotForwardable = errors.New("cluster: a token's first use is written only through the token write path")
	// errAPITokenExpiredNotForwardable refuses the sweep's delete on the
	// raw forward: only the leader's own sweep proposes it.
	errAPITokenExpiredNotForwardable = errors.New("cluster: only the leader's expiry sweep deletes a token as expired")
	// ErrAPITokenFirstUseShape is a token write that names a first use and
	// also something else, or a first use with no token or time.
	ErrAPITokenFirstUseShape = errors.New("cluster: a token's first use names one token, its secret hash and a time, and nothing else")
)

// ActionLogTokenFirstUse is the action of a mark, a server's own change no
// admin call made (systemActionLogCall).
const ActionLogTokenFirstUse = "token.first-use"

// applyMarkAPITokenFirstUseLocked writes the first use of the token the
// entry names, once, and answers the record it wrote. A token gone, already
// used, or holding another secret now (a replace since the call) is no
// change: nil, and the action log writes no event. So
// exactly one mark in the cluster gets the record back, the one that
// changed it. A renewal's successor deletes its old token in the same
// apply; the change ring keeps both, at this index.
func (f *placementFSM) applyMarkAPITokenFirstUseLocked(cmd command) (any, error) {
	if active := f.activeFVValue(); active < apiTokenFirstUseFSMOpsVersion {
		return nil, fmt.Errorf("%w: a token's first use needs active cluster version %d, it is %d",
			ErrClusterVersion, apiTokenFirstUseFSMOpsVersion, active)
	}
	mark := cmd.APITokenFirstUse
	if !validFirstUse(mark) {
		return nil, fmt.Errorf("placementFSM: opMarkAPITokenFirstUse: %w", ErrAPITokenFirstUseShape)
	}
	s := f.apiTokens()
	s.mu.Lock()
	defer s.mu.Unlock()
	cur, ok := s.byID[mark.ID]
	if !ok || !cur.FirstUsedAt.IsZero() || !bytes.Equal(cur.SecretHash, mark.SecretHash) {
		f.applyUnchanged = true
		return nil, nil
	}
	next := cur.Clone()
	next.FirstUsedAt = time.Unix(0, mark.AtUnixNano).UTC()
	next.Version = f.version
	s.bytes += int64(apiTokenEncodedSize(&next) - apiTokenEncodedSize(cur))
	s.signed += signedCount(&next) - signedCount(cur)
	s.byID[next.ID] = &next
	s.ring.record(f.version, next.ID, false, cmd.StampUnixNano, nil)
	if old, ok := s.byID[next.RenewedFrom]; ok && next.RenewedFrom != "" {
		s.removeLocked(old)
		s.ring.record(f.version, old.ID, true, cmd.StampUnixNano, f.applyOrigin)
		s.sorted.Store(nil)
	}
	s.last = f.version
	return apiTokenApplyResult{Token: next.Clone()}, nil
}

// removeLocked drops rec from the table and its name index; the caller
// records the change and drops the sorted ids.
func (s *apiTokenState) removeLocked(rec *identity.TokenRecord) {
	delete(s.byID, rec.ID)
	if s.byName[rec.NameKey()] == rec.ID {
		delete(s.byName, rec.NameKey())
	}
	s.bytes -= int64(apiTokenEncodedSize(rec))
	s.signed -= signedCount(rec)
}

// applyPutRenewedAPITokenLocked is opPutAPIToken for a renewal's successor
// (in.RenewedFrom set), the gate already checked:
//   - the token it renews must be stored, else identity.ErrRenewedTokenGone,
//     and in must be its successor (identity.CheckRenewal);
//   - with no successor stored, in is stored;
//   - with one stored, it is the answer, a Retry: a retried or concurrent
//     renewal gets the one successor, and works its secret out again from
//     the stored time;
//   - unless the entry names the stored one's secret hash
//     (APITokenReplaceHash) and it is unused: the renewal could not work
//     its secret out (the key that made it left the ring), nobody holds a
//     working copy, and in replaces it under the same id. A used one is
//     never replaced: its old token is gone, so the renewal is refused
//     above.
func (f *placementFSM) applyPutRenewedAPITokenLocked(cmd command, in *identity.TokenRecord) (any, error) {
	s := f.apiTokens()
	s.mu.Lock()
	defer s.mu.Unlock()
	old, ok := s.byID[in.RenewedFrom]
	if !ok {
		return nil, fmt.Errorf("placementFSM: opPutAPIToken: %w: %s", identity.ErrRenewedTokenGone, in.RenewedFrom)
	}
	if err := identity.CheckRenewal(*old, *in); err != nil {
		return nil, fmt.Errorf("placementFSM: opPutAPIToken: %w", err)
	}
	cur, ok := s.byID[in.ID]
	if !ok {
		return s.insertLocked(f.version, cmd.StampUnixNano, in)
	}
	if cur.RenewedFrom != in.RenewedFrom {
		return nil, fmt.Errorf("%w: %s", ErrAPITokenIDTaken, in.ID)
	}
	if len(cmd.APITokenReplaceHash) == 0 || !cur.FirstUsedAt.IsZero() || !bytes.Equal(cur.SecretHash, cmd.APITokenReplaceHash) {
		return apiTokenApplyResult{Token: cur.Clone(), Retry: true}, nil
	}
	if holder, taken := s.byName[in.NameKey()]; taken && holder != in.ID {
		return nil, fmt.Errorf("%w: %q (held by %s)", ErrAPITokenNameTaken, in.Name, holder)
	}
	// The same id stays: the sorted ids hold, and the ring sends the new
	// record under it.
	s.removeLocked(cur)
	rec := in.Clone()
	rec.Version = f.version
	s.byID[rec.ID] = &rec
	s.byName[rec.NameKey()] = rec.ID
	s.bytes += int64(apiTokenEncodedSize(&rec))
	s.signed += signedCount(&rec)
	s.ring.record(f.version, rec.ID, false, cmd.StampUnixNano, nil)
	s.last = f.version
	return apiTokenApplyResult{Token: rec.Clone()}, nil
}

// insertLocked stores a new record the caller checked, after the name
// check every create passes.
func (s *apiTokenState) insertLocked(version uint64, stamp int64, in *identity.TokenRecord) (any, error) {
	if holder, ok := s.byName[in.NameKey()]; ok {
		return nil, fmt.Errorf("%w: %q (held by %s)", ErrAPITokenNameTaken, in.Name, holder)
	}
	rec := in.Clone()
	rec.Version = version
	s.byID[rec.ID] = &rec
	s.byName[rec.NameKey()] = rec.ID
	s.bytes += int64(apiTokenEncodedSize(&rec))
	s.signed += signedCount(&rec)
	s.ring.record(version, rec.ID, false, stamp, nil)
	s.last = version
	s.sorted.Store(nil)
	return apiTokenApplyResult{Token: rec.Clone()}, nil
}

// apiTokenFirstUseWriteAllowed holds back a mark and a successor's create
// until the active cluster version takes them
// (apiTokenFirstUseFSMOpsVersion). Every server runs it, a follower before
// it forwards, for the reason signedTokenWriteAllowed gives.
func (c *Cluster) apiTokenFirstUseWriteAllowed(req APITokenWriteRequest) error {
	if req.FirstUse == nil && req.Token.RenewedFrom == "" && len(req.ReplaceHash) == 0 {
		return nil
	}
	if active := c.fsm.activeFVValue(); active < apiTokenFirstUseFSMOpsVersion {
		return fmt.Errorf("%w: the active cluster version is %d and a token's first use and renewal need %d; finish the upgrade of every server first",
			ErrClusterVersion, active, apiTokenFirstUseFSMOpsVersion)
	}
	return nil
}

// firstUseShape refuses a write that names a first use and anything else,
// and a create that arrives used or with a replace but no successor: the
// apply would read it as one write whatever else it says.
func firstUseShape(req APITokenWriteRequest) error {
	if req.FirstUse != nil {
		if req.Delete || req.SignedOnly || req.ID != "" || req.Uncarry != nil || len(req.ReplaceHash) > 0 || req.Token.ID != "" ||
			!validFirstUse(req.FirstUse) {
			return ErrAPITokenFirstUseShape
		}
		return nil
	}
	if !req.Delete && req.Uncarry == nil && (!req.Token.FirstUsedAt.IsZero() || (len(req.ReplaceHash) > 0 && req.Token.RenewedFrom == "")) {
		return fmt.Errorf("%w: a new token has no first use, and only a renewal's successor replaces one", identity.ErrInvalidTokenRecord)
	}
	return nil
}

// MarkAPITokenFirstUse writes the first use of token id at at, through the
// leader, if the record still holds secretHash, the hash of the secret the
// call presented. A token gone, already used or replaced is no error: the
// apply changes nothing, and marked is false. marked is true for the one mark that wrote
// it, with the record it wrote. It is a server's own change, so on a
// remote cell it writes an action-log event under a call of its own.
func (c *Cluster) MarkAPITokenFirstUse(ctx context.Context, id string, secretHash []byte, at time.Time) (rec identity.TokenRecord, marked bool, err error) {
	ctx = c.systemActionLogCall(ctx, ActionLogTokenFirstUse, id, "a call the token authenticated was taken for the first time; a renewal's successor revokes the token it renews")
	resp, err := c.WriteAPIToken(ctx, APITokenWriteRequest{FirstUse: &APITokenFirstUse{ID: id, SecretHash: secretHash, AtUnixNano: at.UnixNano()}})
	if err != nil {
		return identity.TokenRecord{}, false, err
	}
	return resp.Token, resp.Token.ID == id, nil
}

// markAPITokenFirstUse is the leader's proposal of a mark.
func (c *Cluster) markAPITokenFirstUse(ctx context.Context, req APITokenWriteRequest, now time.Time) (APITokenWriteResponse, error) {
	cmd := command{Op: opMarkAPITokenFirstUse, StampUnixNano: now.UnixNano(), APITokenFirstUse: req.FirstUse}
	// The old token a successor's mark deletes is the cell's change: the
	// feed names this leader, or the server the call came through.
	cmd.Proposer = c.tokenDeleteProposer(cmd, req.ProposedBy)
	payload, err := encodeCommand(cmd)
	if err != nil {
		return APITokenWriteResponse{}, fmt.Errorf("cluster: encode command: %w", err)
	}
	result, err := c.applyEncodedLocalResult(ctx, payload)
	if err != nil {
		return APITokenWriteResponse{}, err
	}
	if applied, ok := result.(apiTokenApplyResult); ok {
		return APITokenWriteResponse{Token: applied.Token}, nil
	}
	return APITokenWriteResponse{}, nil
}
