package service

import (
	"bytes"
	"context"
	"crypto/subtle"
	"errors"
	"expvar"
	"fmt"
	"net/http"
	"strings"
	"sync"
	"time"

	"github.com/aerol-ai/microvm/internal/cluster"
	"github.com/aerol-ai/microvm/internal/identity"
	"github.com/aerol-ai/microvm/internal/store"
	"github.com/aerol-ai/microvm/pkg/auditlog"
	"github.com/aerol-ai/microvm/pkg/controlplane"
	"github.com/aerol-ai/microvm/pkg/identitywire"
	"github.com/aerol-ai/microvm/pkg/models"
	"github.com/aerol-ai/microvm/pkg/secrets"
)

// A token's first use (#2309) and the enrollment credential's renewal
// (#2300).
//
// First use: the first call a token authenticates on a node that holds the
// token store (a single node, or a Raft server) writes the token's
// first_used_at, once, in the background: the call never waits for it and
// never fails for it. A mark that fails is tried again by a later call. A
// worker or a gateway writes no token (only servers do), so a call one of
// them serves alone is not counted; every call the enrollment credential
// makes reaches the servers.
//
// Renewal: a remote cell's operator calls POST /v1/tokens/renew with its
// enrollment credential and gets that credential's successor:
//
//	the caller ─► an enrollment token? ─► the seam allows it? ─► the successor:
//	    id      derived from the old id (identitywire.RenewalTokenID)
//	    scope   the old token's role and team, a life no longer than the old one's or SB_TOKEN_MAX_TTL
//	    secret  a MAC of the presented old secret under the servers' renewal key
//	─► stored, or the one already stored is answered (its secret made again)
//	─► audited (old id, new id, cell), refusals too
//
// The old credential keeps working until the successor's first use, which
// revokes it in the same write (cluster fsm_token_first_use.go, store
// MarkAPITokenFirstUse). If the successor is never used, the old one ends
// at its own expiry.
//
// The trust step: anyone who holds the old credential's plaintext can renew
// it and get the successor, and the successor's first use then revokes the
// old one. That is the reach a leaked enrollment credential already has: a
// leaked one acts as the operator until it ends or an admin revokes it.

var (
	// ErrAPITokenRenewEnrollmentOnly is a renewal by any caller but an
	// enrollment credential presenting itself (403).
	ErrAPITokenRenewEnrollmentOnly = errors.New("only an enrollment credential renews, and only itself: call this with the enrollment token; to make another token use POST /v1/tokens")
	// ErrAPITokenRenewalUnavailable is a renewal on a node that holds no
	// server key ring (503): a data node of a split cell, or a server
	// with no SB_SECRETS_KEY.
	ErrAPITokenRenewalUnavailable = errors.New("this node holds no server key ring to renew credentials with: renew on a server of the control cell")
	// ErrAPITokenRenewalRefused is a renewal the control plane refused
	// (403, credential_renewal_refused), for example for a closed or
	// suspended account.
	ErrAPITokenRenewalRefused = errors.New("the control plane refused this credential's renewal")
	// ErrAPITokenRenewedGone is a renewal whose credential was revoked, or
	// replaced by its successor's first use, while the call ran (409).
	ErrAPITokenRenewedGone = errors.New("this credential was revoked or replaced by its renewal while the call ran: use the renewed credential")
	// ErrAPITokenRenewalConflict is a renewal whose successor's id or name
	// another token holds (409).
	ErrAPITokenRenewalConflict = errors.New("another token holds the renewed credential's id or name: revoke that token, then renew again")
	// ErrAPITokenNotFound is a token read of a token that is gone or
	// expired (404). A revoke deletes the record, so a revoked token and
	// one that never was read the same.
	ErrAPITokenNotFound = errors.New("token not found: it was never made, was revoked, or has expired")
)

// KindAPITokenRenew is the record of one credential renewal, or one the
// control plane refused: the caller is the old credential, Request names
// the route and the successor (Target) with its role and team (Grant), and
// Reason names the old id, the new id and the cell. KindAPITokenRenewProven
// is the record of a successor's first use, which revoked the token it
// renews (Target). KindAPITokenRenewEnded is the record of an unused
// successor (Target) a revoke ended with the token it renews, one record
// per link of the chain. New
// Kinds and no new field, as KindAPITokenPeerWrite, so every build
// re-marshals them byte for byte.
const (
	KindAPITokenRenew       = "api_token.renew"
	KindAPITokenRenewProven = "api_token.renew_proven"
	KindAPITokenRenewEnded  = "api_token.renew_ended"
)

// apiTokenRenewAttempts bounds a renewal that keeps meeting another one: a
// replace can find the successor replaced again, or used.
const apiTokenRenewAttempts = 3

// SetCredentialRenewal installs the control plane's say on a renewal. The
// daemon calls it once at boot; nil, the open-source build's no-op, allows
// every renewal.
func (s *Service) SetCredentialRenewal(c controlplane.CredentialRenewal) {
	s.credentialRenewal = c
}

// RenewAPIToken makes, or answers again, the successor of the enrollment
// credential in ctx. presented is the bearer the call authenticated with:
// the successor's secret is made from it, so the cell stores none. A retry
// with the same credential gets the same successor while it is unused.
func (s *Service) RenewAPIToken(ctx context.Context, presented string) (models.CreatedAPIToken, error) {
	access, ok := controlplane.AccessFromContext(ctx)
	if !ok || access.Principal.Kind != controlplane.PrincipalToken || !access.Enrollment() {
		return models.CreatedAPIToken{}, ErrAPITokenRenewEnrollmentOnly
	}
	tok, err := identitywire.ParseAPIToken(strings.TrimSpace(presented))
	if err != nil || tok.ID != access.Principal.ID {
		return models.CreatedAPIToken{}, ErrAPITokenRenewEnrollmentOnly
	}
	if err := s.takesAPITokenWrites(); err != nil {
		return models.CreatedAPIToken{}, err
	}
	ring := s.controlRing()
	if ring == nil || s.remoteDataNode() {
		return models.CreatedAPIToken{}, ErrAPITokenRenewalUnavailable
	}
	// The record that authenticated the call. The write checks it again
	// where it is applied (identity.CheckRenewal): there the old token
	// must still be stored, with the role and team the successor copies.
	old, found, fresh := s.APITokenLookup().LookupToken(tok.ID)
	if !fresh {
		return models.CreatedAPIToken{}, fmt.Errorf("%w: this node cannot read the token list yet", ErrAPITokensUnavailable)
	}
	hash := tok.SecretHash()
	if !found || subtle.ConstantTimeCompare(hash[:], old.SecretHash) != 1 {
		return models.CreatedAPIToken{}, ErrAPITokenRenewedGone
	}
	if old.Role != controlplane.RoleEnrollment {
		return models.CreatedAPIToken{}, ErrAPITokenRenewEnrollmentOnly
	}
	newID, _ := identitywire.RenewalTokenID(old.ID) // old.ID is the parsed token's, so valid
	if s.credentialRenewal != nil {
		if err := s.credentialRenewal.AllowCredentialRenewal(ctx, controlplane.CredentialRenewalRequest{
			TokenID: old.ID, SuccessorID: newID, OwnerRef: old.OwnerRef, CellID: strings.TrimSpace(s.cfg.FleetCellID),
		}); err != nil {
			s.recordAPITokenRenewal(ctx, old, newID, http.StatusForbidden, err.Error())
			return models.CreatedAPIToken{}, fmt.Errorf("%w: %v", ErrAPITokenRenewalRefused, err)
		}
	}
	next, stored, err := s.renewAPIToken(ctx, ring, old, tok.Secret, newID)
	if err != nil {
		return models.CreatedAPIToken{}, err
	}
	s.recordAPITokenRenewal(ctx, old, newID, http.StatusOK, "")
	if s.logger != nil {
		s.logger.Info("API token renewed", "token_id", old.ID, "successor_id", stored.ID, "expires_at", stored.ExpiresAt)
	}
	return models.CreatedAPIToken{APIToken: apiTokenView(stored, s.apiTokenNow()), Token: next.Plaintext()}, nil
}

// renewAPIToken stores old's successor, or finds the one stored, and
// returns it with its plaintext.
func (s *Service) renewAPIToken(ctx context.Context, ring *secrets.Cipher, old identity.TokenRecord, secret, newID string) (identitywire.APIToken, identity.TokenRecord, error) {
	life := old.ExpiresAt.Sub(old.CreatedAt)
	if max := s.tokenMaxTTL(); life <= 0 || life > max {
		life = max
	}
	var replace []byte
	for attempt := 0; attempt < apiTokenRenewAttempts; attempt++ {
		// Nanoseconds: the time is in the secret's message, so a successor
		// revoked unused and made again gets a new secret
		// (identitywire.RenewalMessage).
		now := s.apiTokenNow().UTC()
		rec := identity.TokenRecord{
			ID:          newID,
			Name:        identitywire.RenewalTokenName(old.Name, newID),
			Role:        old.Role,
			OwnerRef:    old.OwnerRef,
			CreatedBy:   old.ID,
			CreatedAt:   now,
			ExpiresAt:   now.Add(life),
			RenewedFrom: old.ID,
		}
		macs, err := ring.CredentialRenewalMACs(identitywire.RenewalMessage(secret, newID, now))
		if err != nil || len(macs) == 0 {
			return identitywire.APIToken{}, identity.TokenRecord{}, fmt.Errorf("%w: %v", ErrAPITokenRenewalUnavailable, err)
		}
		next, err := identitywire.RenewedAPIToken(newID, macs[0].Sum) // the current key
		if err != nil {
			return identitywire.APIToken{}, identity.TokenRecord{}, err
		}
		hash := next.SecretHash()
		rec.SecretHash = hash[:]
		stored, err := s.putRenewedAPIToken(ctx, rec, replace)
		if err != nil {
			return identitywire.APIToken{}, identity.TokenRecord{}, err
		}
		if bytes.Equal(stored.SecretHash, rec.SecretHash) {
			return next, stored, nil
		}
		// A successor was stored before: a retry's, or a renewal's that
		// ran at the same time. Its secret is made again from its time,
		// under each key this server holds.
		if again, ok := renewedSecretFor(ring, secret, stored); ok && !stored.Expired(now) {
			return again, stored, nil
		}
		if !stored.FirstUsedAt.IsZero() {
			// Used: the write that used it revoked old, so the store has
			// refused this renewal or soon will.
			return identitywire.APIToken{}, identity.TokenRecord{}, ErrAPITokenRenewedGone
		}
		// Unused, and no key this server holds makes its secret (the key
		// that made it was rotated out of the ring), or it expired unused.
		// Nobody holds a working copy, so it is replaced, under its id, by
		// a successor made now with the current key; only while it is
		// still unused and still that one (its hash).
		replace = stored.SecretHash
	}
	return identitywire.APIToken{}, identity.TokenRecord{}, fmt.Errorf("%w: the renewal kept meeting another renewal of the same credential; retry", ErrAPITokensUnavailable)
}

// renewedSecretFor makes stored's secret again from secret under each key
// ring holds, and reports whether one of them made it.
func renewedSecretFor(ring *secrets.Cipher, secret string, stored identity.TokenRecord) (identitywire.APIToken, bool) {
	macs, err := ring.CredentialRenewalMACs(identitywire.RenewalMessage(secret, stored.ID, stored.CreatedAt))
	if err != nil {
		return identitywire.APIToken{}, false
	}
	for _, mac := range macs {
		tok, err := identitywire.RenewedAPIToken(stored.ID, mac.Sum)
		if err != nil {
			continue
		}
		hash := tok.SecretHash()
		if subtle.ConstantTimeCompare(hash[:], stored.SecretHash) == 1 {
			return tok, true
		}
	}
	return identitywire.APIToken{}, false
}

// putRenewedAPIToken writes a successor through the token store: SQLite on
// a single node, the Raft FSM in a cluster. Both apply the same rules
// (store PutRenewedAPIToken, cluster applyPutRenewedAPITokenLocked).
func (s *Service) putRenewedAPIToken(ctx context.Context, rec identity.TokenRecord, replaceHash []byte) (identity.TokenRecord, error) {
	if s.ClusterEnabled() {
		c, ok := s.Cluster().(apiTokenCluster)
		if !ok {
			return identity.TokenRecord{}, errNoClusterAPITokens
		}
		resp, err := c.WriteAPIToken(ctx, cluster.APITokenWriteRequest{Token: rec, ReplaceHash: replaceHash})
		if err != nil {
			return identity.TokenRecord{}, renewalError(err, clusterAPITokenError)
		}
		return resp.Token, nil
	}
	s.apiTokenLocalWrites.Lock()
	defer s.apiTokenLocalWrites.Unlock()
	stored, err := s.store.PutRenewedAPIToken(ctx, rec, replaceHash)
	if err != nil {
		return identity.TokenRecord{}, renewalError(err, func(err error) error {
			return fmt.Errorf("%w: %v", ErrAPITokensUnavailable, err)
		})
	}
	s.apiTokenSet.Put(stored)
	return stored, nil
}

// renewalError maps a successor write's refusal; anything else goes to
// other.
func renewalError(err error, other func(error) error) error {
	switch {
	case errors.Is(err, identity.ErrRenewedTokenGone):
		return fmt.Errorf("%w: %v", ErrAPITokenRenewedGone, err)
	case errors.Is(err, cluster.ErrAPITokenIDTaken), errors.Is(err, store.ErrAPITokenIDTaken),
		errors.Is(err, cluster.ErrAPITokenNameTaken), errors.Is(err, store.ErrAPITokenNameTaken):
		return fmt.Errorf("%w: %v", ErrAPITokenRenewalConflict, err)
	case errors.Is(err, identity.ErrTokenRenewal), errors.Is(err, identity.ErrInvalidTokenRecord):
		return fmt.Errorf("%w: %v", ErrAPITokenInvalid, err)
	}
	return other(err)
}

// recordAPITokenRenewal writes a renewal's record, or a refusal's (refused
// is the control plane's reason). It is written whatever
// SB_AUDIT_API_RECORDS says, as a fleet ticket's call is: a credential the
// cell made for itself is evidence for both sides. The cluster audit gate
// still holds.
func (s *Service) recordAPITokenRenewal(ctx context.Context, old identity.TokenRecord, newID string, status int, refused string) {
	if s == nil || !s.auditCallerWritesAllowed() {
		return
	}
	call := APICall{Method: http.MethodPost, Route: identitywire.RenewPath, Status: status, Target: newID,
		Grant: &auditlog.Grant{Role: string(old.Role), Team: old.Team()}, Denied: refused != ""}
	ev := s.apiEvent(ctx, call)
	ev.Kind = KindAPITokenRenew
	ev.Caller = AuditCallerFromContext(ctx)
	ev.Reason = "renewed_from=" + old.ID + " successor=" + newID + " cell=" + strings.TrimSpace(s.cfg.FleetCellID)
	if refused != "" {
		ev.Reason += " refused: " + noControlText(refused)
	}
	s.emitAPIEvent(ev, refused == "" && s.cfg.AuditAPIDurable)
}

// noControlText drops control characters and caps the length: the seam's
// reason is outside text in a record that is evidence.
func noControlText(s string) string {
	s = strings.Map(func(r rune) rune {
		if r < 0x20 || r == 0x7f {
			return -1
		}
		return r
	}, s)
	if len(s) > 512 {
		s = s[:512]
	}
	return s
}

// GetAPIToken returns one token as the list shows it: never its secret or
// hash. A token gone or expired is ErrAPITokenNotFound: a revoke deletes
// the record, so a revoked token answers as one never made.
func (s *Service) GetAPIToken(_ context.Context, id string) (models.APIToken, error) {
	id = strings.TrimSpace(id)
	if !identitywire.ValidAPITokenID(id) {
		return models.APIToken{}, fmt.Errorf("%w: a token id looks like tok_ followed by 12 letters or digits", ErrAPITokenInvalid)
	}
	rec, found, fresh := s.APITokenLookup().LookupToken(id)
	if !fresh {
		return models.APIToken{}, fmt.Errorf("%w: this node cannot read the token list yet", ErrAPITokensUnavailable)
	}
	now := s.apiTokenNow()
	if !found || rec.Expired(now) {
		return models.APIToken{}, ErrAPITokenNotFound
	}
	return apiTokenView(rec, now), nil
}

// apiTokenFirstUses is the single flight of first-use marks on this node:
// at most one mark per token at a time, and after one ends none for that
// token until its pause is over. A follower's copy lags the leader's, so a
// mark that worked holds the token back a minute, not just until it ends.
type apiTokenFirstUses struct {
	mu    sync.Mutex
	until map[string]time.Time // the zero time while a mark runs
	wg    sync.WaitGroup       // tests wait for the marks they started
}

const (
	// apiTokenFirstUseHold is the pause after a mark that worked, or found
	// the token used.
	apiTokenFirstUseHold = time.Minute
	// apiTokenFirstUseRetry is the pause after a mark that failed: the
	// token's next call after it tries again.
	apiTokenFirstUseRetry = 30 * time.Second
	// apiTokenFirstUseHeldBack is the pause while the servers finish an
	// upgrade to a build that writes first uses.
	apiTokenFirstUseHeldBack = 5 * time.Minute
	// apiTokenFirstUseMaxHeld bounds the tokens held at once, and so the
	// marks running at once. Past it a token's call marks nothing; a
	// later call does once room is free.
	apiTokenFirstUseMaxHeld = 4096
	// apiTokenFirstUseTimeout bounds one mark: one Raft apply, or one
	// SQLite transaction.
	apiTokenFirstUseTimeout = 10 * time.Second
)

// apiTokenFirstUseResults is aerolvm_api_token_first_use{key=<result>}:
// marked (this node's mark wrote it), unchanged (already written), failed,
// held_back (an upgrade not finished), and skipped (apiTokenFirstUseMaxHeld
// reached).
var apiTokenFirstUseResults = expvar.NewMap("aerolvm_api_token_first_use")

// claim takes id for one mark, or reports false when one runs or its pause
// is not over.
func (m *apiTokenFirstUses) claim(id string, now time.Time) bool {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.until == nil {
		m.until = make(map[string]time.Time)
	}
	if t, held := m.until[id]; held && (t.IsZero() || now.Before(t)) {
		return false
	}
	if len(m.until) >= apiTokenFirstUseMaxHeld {
		for k, t := range m.until {
			if !t.IsZero() && !now.Before(t) {
				delete(m.until, k)
			}
		}
		if len(m.until) >= apiTokenFirstUseMaxHeld {
			apiTokenFirstUseResults.Add("skipped", 1)
			return false
		}
	}
	m.until[id] = time.Time{}
	return true
}

func (m *apiTokenFirstUses) release(id string, until time.Time) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.until[id] = until
}

// apiTokenFirstUseMarker writes a token's first use at at, if the record
// still holds secretHash; marked reports whether this call wrote it, with
// the record it wrote.
type apiTokenFirstUseMarker func(ctx context.Context, id string, secretHash []byte, at time.Time) (rec identity.TokenRecord, marked bool, err error)

// apiTokenFirstUseMarker is this node's marker, or nil on a node that
// writes no token: a worker or a gateway, or a cluster node with no token
// store wired.
func (s *Service) apiTokenFirstUseMarker() apiTokenFirstUseMarker {
	if !s.ClusterEnabled() {
		return s.markAPITokenFirstUseLocal
	}
	if s.apiTokenMirror != nil {
		return nil
	}
	if m, ok := s.Cluster().(interface {
		MarkAPITokenFirstUse(ctx context.Context, id string, secretHash []byte, at time.Time) (identity.TokenRecord, bool, error)
	}); ok {
		return m.MarkAPITokenFirstUse
	}
	return nil
}

// NoteAPITokenUse is called by the API edge after a token authenticated a
// call, with the bearer it presented. A token with no first use yet gets
// one written in the background; for every other token it is one map
// read. The call never waits. The mark names the hash of the secret the
// call presented, and takes only a record that still holds it: a
// key-ring-gap replace keeps the id and changes the secret, and a call
// made with the replaced secret is not the new one's first use.
func (s *Service) NoteAPITokenUse(ctx context.Context, id, bearer string) {
	if s == nil || !s.cfg.IdentityEnabled {
		return
	}
	mark := s.apiTokenFirstUseMarker()
	if mark == nil {
		return
	}
	rec, found, fresh := s.APITokenLookup().LookupToken(id)
	if !found || !fresh || !rec.FirstUsedAt.IsZero() {
		return
	}
	tok, err := identitywire.ParseAPIToken(bearer)
	if err != nil || tok.ID != id {
		return
	}
	hash := tok.SecretHash()
	if subtle.ConstantTimeCompare(hash[:], rec.SecretHash) != 1 {
		// Replaced since the call was authenticated.
		return
	}
	now := s.apiTokenNow()
	if !s.apiTokenFirstUses.claim(id, now) {
		return
	}
	// The record of a renewal's proof names the call that proved it; ctx
	// itself is not kept past the call.
	caller := AuditCallerFromContext(ctx)
	s.apiTokenFirstUses.wg.Add(1)
	go func() {
		defer s.apiTokenFirstUses.wg.Done()
		s.markAPITokenFirstUse(mark, id, hash[:], now, caller)
	}()
}

func (s *Service) markAPITokenFirstUse(mark apiTokenFirstUseMarker, id string, secretHash []byte, at time.Time, caller *auditlog.Caller) {
	ctx, cancel := context.WithTimeout(context.Background(), apiTokenFirstUseTimeout)
	defer cancel()
	rec, marked, err := mark(ctx, id, secretHash, at)
	switch {
	case errors.Is(err, cluster.ErrClusterVersion):
		apiTokenFirstUseResults.Add("held_back", 1)
		s.apiTokenFirstUses.release(id, at.Add(apiTokenFirstUseHeldBack))
		return
	case err != nil:
		apiTokenFirstUseResults.Add("failed", 1)
		s.apiTokenFirstUses.release(id, at.Add(apiTokenFirstUseRetry))
		if s.logger != nil {
			s.logger.Warn("API token first use not recorded; the token's next call tries again", "token_id", id, "err", err)
		}
		return
	}
	s.apiTokenFirstUses.release(id, at.Add(apiTokenFirstUseHold))
	if !marked {
		apiTokenFirstUseResults.Add("unchanged", 1)
		return
	}
	apiTokenFirstUseResults.Add("marked", 1)
	if rec.RenewedFrom == "" {
		return
	}
	s.recordAPITokenRenewProven(rec, caller)
	if s.logger != nil {
		s.logger.Info("renewed API token used; the token it renews is revoked", "token_id", rec.ID, "revoked_id", rec.RenewedFrom)
	}
}

// markAPITokenFirstUseLocal is a single node's marker: SQLite, then the
// in-memory set, under the lock every local token write takes so a revoke
// racing the mark is never undone in memory.
func (s *Service) markAPITokenFirstUseLocal(ctx context.Context, id string, secretHash []byte, at time.Time) (identity.TokenRecord, bool, error) {
	s.apiTokenLocalWrites.Lock()
	defer s.apiTokenLocalWrites.Unlock()
	rec, revoked, changed, err := s.store.MarkAPITokenFirstUse(ctx, id, secretHash, at)
	if err != nil || !changed {
		return identity.TokenRecord{}, false, err
	}
	s.apiTokenSet.Put(rec)
	if revoked != "" {
		s.apiTokenSet.Delete(revoked)
	}
	return rec, true, nil
}

// recordAPITokenRenewEnded writes one record per unused successor a
// revoke of old ended with it (ended, in chain order: the first renews
// old, each other one the link before it).
func (s *Service) recordAPITokenRenewEnded(ctx context.Context, old string, ended []string) {
	if s == nil || len(ended) == 0 {
		return
	}
	if len(ended) >= identitywire.RenewalChainMax && s.logger != nil {
		// The revoke stopped at the bound, so links after the last may
		// still work. A revoke of the last one, gone already, ends the
		// chain it left.
		s.logger.Warn("API token revoke ended the most unused renewals one revoke ends; revoke the last one to end any after it",
			"token_id", old, "ended", len(ended), "last", ended[len(ended)-1])
	}
	if !s.auditCallerWritesAllowed() {
		return
	}
	cell := strings.TrimSpace(s.cfg.FleetCellID)
	from := old
	for _, next := range ended {
		ev := s.apiEvent(ctx, APICall{Method: http.MethodDelete, Route: "/v1/tokens/{id}", Status: http.StatusNoContent, Target: next})
		ev.Kind = KindAPITokenRenewEnded
		ev.Caller = AuditCallerFromContext(ctx)
		ev.Reason = "renewed_from=" + from + " successor=" + next + " ended: the revoke of " + old + " ends its unused renewal chain cell=" + cell
		s.emitAPIEvent(ev, s.cfg.AuditAPIDurable)
		from = next
	}
}

// recordAPITokenRenewProven writes the record of a successor's first use,
// which revoked the token it renews.
func (s *Service) recordAPITokenRenewProven(rec identity.TokenRecord, caller *auditlog.Caller) {
	if s == nil || !s.auditCallerWritesAllowed() {
		return
	}
	ev := s.apiEvent(context.Background(), APICall{Method: http.MethodPost, Route: identitywire.RenewPath, Status: http.StatusOK, Target: rec.RenewedFrom})
	ev.Kind = KindAPITokenRenewProven
	ev.Caller = caller
	ev.Reason = "successor=" + rec.ID + " first used; revoked " + rec.RenewedFrom + " cell=" + strings.TrimSpace(s.cfg.FleetCellID)
	s.emitAPIEvent(ev, s.cfg.AuditAPIDurable)
}
