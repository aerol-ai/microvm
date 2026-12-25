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

var (
	// ErrAPITokenCreateAtGateway is a token create on a remote cell's
	// server or worker (409 create_at_gateway).
	ErrAPITokenCreateAtGateway = errors.New("on this cell, API tokens are made at its gateways, which sign each one: send the create to a gateway")
	// ErrAPITokenGatewayCaller is a token create at a gateway by anyone
	// but the customer's own callers (403).
	ErrAPITokenGatewayCaller = errors.New("a gateway makes API tokens only for your own callers: an API token or a sign-in")
	// ErrAPITokenCellOnly is a create at a gateway of one of the cell's
	// own tokens (403).
	ErrAPITokenCellOnly = errors.New("enrollment tokens and the Kubernetes operator's tokens (" + identitywire.OperatorTokenPrefix +
		"...) are the cell's own: a gateway does not make them")
	// ErrAPITokenCreateLimit is a create at a gateway while the gateways'
	// lists could not take a revoke of every live token they made (503
	// token_create_limit). Creates start again as listed tokens expire.
	ErrAPITokenCreateLimit = errors.New("too many revoked and live API tokens on this cell: token creates stop until some expire")
	// ErrAPITokenSigningUnavailable is a create at a gateway that cannot
	// count or sign a token now (503): nothing was made.
	ErrAPITokenSigningUnavailable = errors.New("this gateway cannot make API tokens now: it cannot use its signer Secret; nothing was made: retry, or use another gateway")
)

// gatewayTokenCreatesRefused is
// aerolvm_gateway_token_creates_refused_total{key=reason}: token creates a
// gateway refused. caller: not the customer's own caller; cell_only: an
// enrollment or operator token; create_limit: the lists are full (alert:
// SandboxdGatewayTokenCreateLimit); signer: the Secret could not be used.
var gatewayTokenCreatesRefused = expvar.NewMap("aerolvm_gateway_token_creates_refused_total")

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

// SendsAPITokenCreatesToServers reports whether a token create goes on to
// a server with the caller's own credential: a worker or gateway of a
// cluster whose servers are its own. On a remote cell the create runs on
// the node that took it (CreateAPIToken): a gateway makes the token, a
// worker refuses it.
func (s *Service) SendsAPITokenCreatesToServers() bool {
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

// notWritten reports whether a create's error says for certain the cell
// holds no record of it: it was never sent, or the cell refused it.
// ErrAPITokensUnavailable is the one it may hold.
func notWritten(err error) bool {
	for _, known := range []error{errAPITokenIDCollision, ErrAPITokenSigningUnavailable, ErrAPITokenInvalid,
		ErrAPITokenNameTaken, ErrAPITokenClusterVersion} {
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
