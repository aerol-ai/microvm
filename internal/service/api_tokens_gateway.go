package service

import (
	"context"
	"errors"
	"expvar"
	"fmt"
	"strings"

	"github.com/aerol-ai/microvm/internal/cluster"
	"github.com/aerol-ai/microvm/internal/gatewaysigner"
	"github.com/aerol-ai/microvm/internal/identity"
	"github.com/aerol-ai/microvm/pkg/controlplane"
	"github.com/aerol-ai/microvm/pkg/identitywire"
	"github.com/aerol-ai/microvm/pkg/models"
)

// API tokens on a remote cell (plans/managed-sandbox-plane.md Phase 4i
// part 3b). The token list lives in the cell's Raft FSM, which Aerol runs,
// and a data node takes a record only with the customer's signature
// (internal/identity record_gate.go). So a gateway makes each token: it
// mints the secret here, counts the token in the gateways' Secret
// (gatewaysigner AddMade), signs the record with the approval key for this
// node's cell, and writes it to the cell as itself (pkg/api/v1
// tokenWriteRefusal). The secret never leaves this node. The cell's
// servers make only the cell's own tokens (madeOnTheCell): any other
// token they made would have no signature, and every data node would
// refuse it.
//
// The Secret comes first, so every token the cell may hold is counted:
//
//	the count fails              nothing written
//	the signature fails          nothing sent: taken off the count
//	the cell refuses for certain taken off the count (a name taken, a bad
//	                             record, an id that collides)
//	the write's outcome unknown  stays counted: the token may exist
//
// Taking a token off is best effort: one that stays frees its place when
// it expires.
//
// A revoke at a gateway also goes to the Secret first (gatewaysigner
// RevokeToken): every data node refuses a listed token before the cell
// removes its record, so a cell that keeps or serves the record again
// gains nothing. Then the gateway sends the delete to the cell as itself,
// and the cell takes it only for a record with the customer's signature
// (internal/cluster signedOnlyDelete): the cell's own tokens are not the
// customer's to remove.
//
//	the list write fails          nothing revoked (503)
//	the list is full              the record is still removed, and the
//	                              caller and the operator are told (503
//	                              revoked_list_full, alert)
//	the cell refuses, or is down  the token stays listed, so every data
//	                              node refuses it; a retry sends the delete
//	                              again and writes nothing to the Secret
//
// The made list holds every token the gateways made, except after a
// Secret restore from a backup: tokens made after the backup still work
// (the approval key is kept), but neither list holds them. A revoke lists
// such a token at its record's expiry, read through this gateway's
// record gate (liveSignedTokenExpiry), past MaxRevoked if it must.

var (
	// ErrAPITokenCreateAtGateway is a token create on a remote cell's
	// server or worker (409 create_at_gateway).
	ErrAPITokenCreateAtGateway = errors.New("on this cell, API tokens are made at its gateways, which sign each one: send the create to a gateway")
	// ErrAPITokenGatewayCaller is a token create at a gateway by anyone
	// but the customer's own callers (403).
	ErrAPITokenGatewayCaller = errors.New("a gateway makes and revokes API tokens only for your own callers: an API token or a sign-in")
	// ErrAPITokenCellOnly is a create at a gateway of one of the cell's
	// own tokens (403).
	ErrAPITokenCellOnly = errors.New("enrollment tokens and the Kubernetes operator's tokens (" + identitywire.OperatorTokenPrefix +
		"...) are the cell's own: a gateway does not make them")
	// ErrAPITokenCreateLimit is a create at a gateway while the gateways'
	// lists could not take a revoke of every live token they made (503
	// token_create_limit). Creates start again as listed tokens expire.
	ErrAPITokenCreateLimit = errors.New("too many revoked and live API tokens on this cell: token creates stop until some expire")
	// ErrAPITokenResetPending is a create at a gateway after its signer
	// Secret was put back from an older backup (503 reset_pending): the
	// tokens made since still work and no list counts them. Creates start
	// again once the operator rotates the approval key or acknowledges the
	// reset.
	ErrAPITokenResetPending = errors.New("API token creates are stopped on this cell: the gateways' signer Secret was put back from an older backup, so the gateways cannot count the tokens made since. Revokes still work. The operator starts creates again (sandboxd gateway-signer)")
	// ErrAPITokenSigningUnavailable is a create at a gateway that cannot
	// count or sign a token now (503): nothing was made.
	ErrAPITokenSigningUnavailable = errors.New("this gateway cannot make API tokens now: it cannot use its signer Secret; nothing was made: retry, or use another gateway")
	// ErrAPITokenRevokeAtGateway is a token revoke on a remote cell's
	// worker (409 revoke_at_gateway).
	ErrAPITokenRevokeAtGateway = errors.New("on this cell, API tokens are revoked at its gateways, which list each revoked token: send the revoke to a gateway")
	// ErrAPITokenRevokeCellOnly is a revoke at a gateway of a token the
	// cell holds with no signature of yours: one of the cell's own (403).
	ErrAPITokenRevokeCellOnly = errors.New("this token is one of the cell's own, not signed by your gateways: a gateway does not revoke it")
	// ErrAPITokenRevokedListFull is a revoke at a gateway whose revoked
	// list is full (503 revoked_list_full): the record was removed, but
	// not listed. Only tokens a Secret restore left out of the made list
	// fill it.
	ErrAPITokenRevokedListFull = errors.New("the token's record was removed from the cell, but the gateways' revoked list is full, so it is not listed: tell the operator, who finds why the gateways' signer Secret was restored")
	// ErrAPITokenRevokeUnavailable is a revoke at a gateway that cannot
	// write its signer Secret now (503): nothing was revoked.
	ErrAPITokenRevokeUnavailable = errors.New("this gateway cannot revoke API tokens now: it cannot use its signer Secret; nothing was revoked: retry, or use another gateway")
	// ErrAPITokenRevokeUnchecked is a revoke at a gateway of a token the
	// gateways never listed, before the gateway could read the cell's
	// record of it (503): nothing was revoked.
	ErrAPITokenRevokeUnchecked = errors.New("this gateway has not read the cell's token list yet, so it cannot check this token; nothing was revoked: retry in a few seconds, or use another gateway")
)

// gatewayTokenCreatesRefused is
// aerolvm_gateway_token_creates_refused_total{key=reason}: token creates a
// gateway refused. caller: not the customer's own caller; cell_only: an
// enrollment or operator token; create_limit: the lists are full (alert:
// SandboxdGatewayTokenCreateLimit); cell_limit: the cell holds
// cluster.MaxLiveSignedTokens live signed records (same alert); reset_pending: a rolled-back Secret's
// reset waits for the operator (alert: SandboxdGatewaySignerResetPending);
// signer: the Secret could not be used.
var gatewayTokenCreatesRefused = expvar.NewMap("aerolvm_gateway_token_creates_refused_total")

// gatewayTokenRevokesRefused is
// aerolvm_gateway_token_revokes_refused_total{key=reason}: token revokes a
// gateway refused. caller: not the customer's own caller; cell_only: the
// cell holds the token unsigned; signer: the Secret could not be written
// (SandboxdGatewaySignerNotReady pages for a Secret that stays so);
// list_full: the record was removed but not listed (alert:
// SandboxdGatewayRevokedListFull); unchecked: a token the gateways never
// listed, before this gateway could read the cell's record of it (just
// started, or its token list stale).
var gatewayTokenRevokesRefused = expvar.NewMap("aerolvm_gateway_token_revokes_refused_total")

// madeOnTheCell reports whether a token is one of the cell's own, which a
// remote cell's servers still make and a gateway never does: an enrollment
// token, or one named as the Kubernetes operator's. Both are used only on
// the servers, which read the FSM with no signature check, so they work
// unsigned; a gateway must not mint credentials for Aerol's routes.
func madeOnTheCell(name string, role controlplane.Role) bool {
	return role == controlplane.RoleEnrollment || identitywire.IsOperatorTokenName(name)
}

// gatewayTokenCaller reports whether the caller is one a gateway makes
// tokens for: the customer's own API token or sign-in. Every other caller
// is the cell's or Aerol's: the admin token (PAT), a fleet ticket, a node,
// the Kubernetes operator's own token, the managed provider's caller, a
// background loop. A Kubernetes user is not taken either: no flow needs it.
func gatewayTokenCaller(ctx context.Context) bool {
	access, ok := controlplane.AccessFromContext(ctx)
	if !ok {
		return false
	}
	switch access.Principal.Kind {
	case controlplane.PrincipalOIDC:
		return true
	case controlplane.PrincipalToken:
		return !identitywire.IsOperatorTokenName(access.Principal.Name)
	}
	return false
}

// SendsAPITokenWritesToServers reports whether a token create or revoke
// goes on to a server with the caller's own credential: a worker or
// gateway of a cluster whose servers are its own. On a remote cell it runs
// on the node that took it (CreateAPIToken, RevokeAPIToken): a gateway
// makes or revokes the token, a worker refuses it.
func (s *Service) SendsAPITokenWritesToServers() bool {
	return s.SendsOperatorCallsToServers() && !s.remoteDataNode()
}

// createAPITokenAtGateway is CreateAPIToken on a remote cell's gateway or
// worker. Only a signer gateway makes tokens.
func (s *Service) createAPITokenAtGateway(ctx context.Context, req models.CreateAPITokenRequest) (models.CreatedAPIToken, error) {
	g := s.gatewaySigner()
	if g == nil {
		// A worker holds no approval key.
		return models.CreatedAPIToken{}, ErrAPITokenCreateAtGateway
	}
	if !gatewayTokenCaller(ctx) {
		gatewayTokenCreatesRefused.Add("caller", 1)
		return models.CreatedAPIToken{}, ErrAPITokenGatewayCaller
	}
	if madeOnTheCell(strings.TrimSpace(req.Name), controlplane.Role(strings.TrimSpace(req.Role))) {
		gatewayTokenCreatesRefused.Add("cell_only", 1)
		return models.CreatedAPIToken{}, ErrAPITokenCellOnly
	}
	rec, err := s.apiTokenRecordFor(ctx, req)
	if err != nil {
		return models.CreatedAPIToken{}, err
	}
	if life := rec.ExpiresAt.Sub(rec.CreatedAt); life > identity.MaxSignedTokenLifetime {
		return models.CreatedAPIToken{}, fmt.Errorf("%w: expires_in is longer than %s, the most a token made at a gateway lives", ErrAPITokenInvalid, identity.MaxSignedTokenLifetime)
	}
	// The servers refuse a created_by that is not plain text
	// (tokenWriteRefusal). Refuse it here, before the Secret is written.
	if !cluster.SafeToPrint(rec.CreatedBy) || cluster.CheckSignedCreatedBy(rec.CreatedBy) != nil {
		return models.CreatedAPIToken{}, fmt.Errorf("%w: your principal id is too long or not plain text, so it cannot go in a signed token record", ErrAPITokenInvalid)
	}
	cells := s.ownCellIDs()
	if len(cells) == 0 {
		gatewayTokenCreatesRefused.Add("signer", 1)
		return models.CreatedAPIToken{}, fmt.Errorf("%w: this node has no cell id yet", ErrAPITokenSigningUnavailable)
	}
	backend := s.apiTokenBackend()
	for attempt := 0; ; attempt++ {
		tok, err := identitywire.NewAPIToken(s.apiTokenEntropy)
		if err != nil {
			return models.CreatedAPIToken{}, fmt.Errorf("mint API token: %w", err)
		}
		hash := tok.SecretHash()
		rec.ID, rec.SecretHash = tok.ID, hash[:]
		stored, err := s.makeGatewayToken(ctx, g, backend, cells[0], rec)
		if errors.Is(err, errAPITokenIDCollision) {
			if attempt+1 < apiTokenIDAttempts {
				continue
			}
			return models.CreatedAPIToken{}, fmt.Errorf("%w: token ids keep colliding", ErrAPITokenSigningUnavailable)
		}
		if err != nil {
			return models.CreatedAPIToken{}, err
		}
		if s.logger != nil {
			s.logger.Info("API token made at this gateway", "token_id", stored.ID, "role", stored.Role, "team", stored.Team(),
				"expires_at", stored.ExpiresAt, "actor", stored.CreatedBy)
		}
		return models.CreatedAPIToken{APIToken: apiTokenView(stored, s.apiTokenNow()), Token: tok.Plaintext()}, nil
	}
}

// makeGatewayToken counts, signs and writes one record, by the failure
// rule at the top of this file.
func (s *Service) makeGatewayToken(ctx context.Context, g *gatewaysigner.Signer, backend apiTokenBackend, cell string, rec identity.TokenRecord) (identity.TokenRecord, error) {
	if err := g.AddMade(ctx, rec.ID, rec.ExpiresAt.Unix()); err != nil {
		return identity.TokenRecord{}, madeError(err)
	}
	stored, err := signAndPutGatewayToken(ctx, g, backend, cell, rec)
	if err != nil && notWritten(err) {
		if ferr := g.ForgetMade(ctx, rec.ID); ferr != nil && s.logger != nil {
			s.logger.Warn("gateway API token: a create that made nothing stays counted until the token's expiry",
				"token_id", rec.ID, "err", ferr)
		}
	}
	return stored, err
}

// signAndPutGatewayToken signs rec for cell with the approval key and
// writes it to the cell.
func signAndPutGatewayToken(ctx context.Context, g *gatewaysigner.Signer, backend apiTokenBackend, cell string, rec identity.TokenRecord) (identity.TokenRecord, error) {
	_, key, err := g.ApprovalSigner()
	if err != nil {
		gatewayTokenCreatesRefused.Add("signer", 1)
		return identity.TokenRecord{}, fmt.Errorf("%w: %v", ErrAPITokenSigningUnavailable, err)
	}
	if rec.Signed, err = identity.SignTokenRecord(key, cell, rec); err != nil {
		return identity.TokenRecord{}, fmt.Errorf("%w: %v", ErrAPITokenInvalid, err)
	}
	return backend.put(ctx, rec)
}

// revokeAPITokenAtGateway is RevokeAPIToken on a remote cell's gateway or
// worker, by the revoke rule at the top of this file. Only a signer
// gateway revokes. Idempotent: a second revoke finds the token listed,
// writes nothing to the Secret, and sends the delete again, which the
// cell answers OK for an absent record.
func (s *Service) revokeAPITokenAtGateway(ctx context.Context, id string) error {
	g := s.gatewaySigner()
	if g == nil {
		return ErrAPITokenRevokeAtGateway
	}
	if !gatewayTokenCaller(ctx) {
		gatewayTokenRevokesRefused.Add("caller", 1)
		return ErrAPITokenGatewayCaller
	}
	known, checked := s.liveSignedTokenExpiry(g, id)
	listed, err := g.RevokeToken(ctx, id, known, checked)
	full := errors.Is(err, gatewaysigner.ErrListFull)
	switch {
	case errors.Is(err, gatewaysigner.ErrTokenUnchecked):
		// Sending the delete now could remove a lost token's record without
		// listing it, and answer that it is gone. Wait for the read.
		gatewayTokenRevokesRefused.Add("unchecked", 1)
		return ErrAPITokenRevokeUnchecked
	case full:
		// Removing the record still stops the token on a cell that keeps
		// its word, so send the delete, and say the list is full.
		gatewayTokenRevokesRefused.Add("list_full", 1)
		if s.logger != nil {
			s.logger.Error("gateway API token revoke: the revoked list is full; the token is removed from the cell but not listed: find why the signer Secret was restored", "token_id", id, "err", err)
		}
	case err != nil:
		gatewayTokenRevokesRefused.Add("signer", 1)
		return fmt.Errorf("%w: %v", ErrAPITokenRevokeUnavailable, err)
	}
	ended, err := s.apiTokenBackend().remove(ctx, id)
	if err != nil {
		switch {
		case errors.Is(err, ErrAPITokenRevokeCellOnly):
			gatewayTokenRevokesRefused.Add("cell_only", 1)
			if listed && s.logger != nil {
				// The gateways made this id, so the cell's unsigned
				// record under it is not one they wrote.
				s.logger.Warn("gateway API token revoke: the cell holds a token the gateways made without its signature", "token_id", id)
			}
			return err
		case errors.Is(err, ErrAPITokenInvalid), errors.Is(err, ErrAPITokenClusterVersion):
			// On a delete, only mid-upgrade: a server that refuses a
			// gateway's revoke as the writer (a build before this one), or
			// one that will not send it to a leader on such a build. A
			// retry works once every server is upgraded.
			err = fmt.Errorf("%w: a server refused this gateway's revoke (are all servers upgraded?): %v", ErrAPITokensUnavailable, err)
		}
		if listed {
			err = fmt.Errorf("%w; the token is listed as revoked, so every data node refuses it: retry to remove its record", err)
		}
		return err
	}
	s.recordAPITokenRenewEnded(ctx, id, ended)
	if full {
		return ErrAPITokenRevokedListFull
	}
	if s.logger != nil {
		s.logger.Info("API token revoked at this gateway", "token_id", id, "listed", listed, "actor", apiTokenCreator(ctx))
	}
	return nil
}

// liveSignedTokenExpiry is the expiry, Unix seconds, of the live record
// this gateway's token mirror holds for id, read through the record gate:
// signed for this cell under an approval key the gateways published, and
// not revoked. 0 when there is none. A revoke lists a token the made list
// lost at this expiry (gatewaysigner RevokeToken), so only real tokens of
// this cell are listed, never an id a caller made up.
//
// checked says a 0 means "no such record": the mirror's copy is current,
// and the gate could check a record, which it does with the keys and the
// revoked list of g's own state. A gateway that just started has neither
// yet; the gate then refuses every record as one it could not check, which
// the mirror answers not fresh, so checked is false.
func (s *Service) liveSignedTokenExpiry(g *gatewaysigner.Signer, id string) (expiry int64, checked bool) {
	rec, found, fresh := s.APITokenLookup().LookupToken(id)
	checked = fresh && g.Status().Signing
	if !found || len(rec.Signed) == 0 || !rec.ExpiresAt.After(s.apiTokenNow()) {
		return 0, checked
	}
	return rec.ExpiresAt.Unix(), checked
}

// notWritten reports whether a create's error says for certain the cell
// holds no record of it: it was never sent, or the cell refused it.
// ErrAPITokensUnavailable is the one it may hold.
func notWritten(err error) bool {
	for _, known := range []error{errAPITokenIDCollision, ErrAPITokenSigningUnavailable, ErrAPITokenInvalid,
		ErrAPITokenNameTaken, ErrAPITokenClusterVersion, ErrAPITokenCreateLimit} {
		if errors.Is(err, known) {
			return true
		}
	}
	return false
}

// madeError maps AddMade's refusals onto the create's.
func madeError(err error) error {
	switch {
	case errors.Is(err, gatewaysigner.ErrTokenIDTaken):
		return errAPITokenIDCollision
	case errors.Is(err, gatewaysigner.ErrCreateLimit):
		gatewayTokenCreatesRefused.Add("create_limit", 1)
		return fmt.Errorf("%w: %v", ErrAPITokenCreateLimit, err)
	case errors.Is(err, gatewaysigner.ErrResetPending):
		gatewayTokenCreatesRefused.Add("reset_pending", 1)
		return fmt.Errorf("%w: %v", ErrAPITokenResetPending, err)
	}
	gatewayTokenCreatesRefused.Add("signer", 1)
	return fmt.Errorf("%w: %v", ErrAPITokenSigningUnavailable, err)
}

// ownCellIDs is this node's cell ids, from its own CA pin
// (cluster.ClusterTLS.CellIDs): the first is the one it signs for.
func (s *Service) ownCellIDs() []string {
	if c, ok := s.Cluster().(cellIDsCluster); ok {
		return c.CellIDs()
	}
	return nil
}
