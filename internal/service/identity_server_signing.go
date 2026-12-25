package service

import (
	"context"
	"errors"
	"fmt"
	"strings"

	"github.com/aerol-ai/microvm/internal/cloudidentity"
	"github.com/aerol-ai/microvm/internal/cluster"
	"github.com/aerol-ai/microvm/internal/store"
	"github.com/aerol-ai/microvm/pkg/secrets"
)

// Cloud identity once servers sign (server_signing.go). The signing keys are
// sealed with the servers' own key (secrets.ServerSealer), so only a server
// opens one, and a sandbox's owner has a server sign its tokens:
//
//	leader upkeep    makes the first key, sealed for servers; rotates a key
//	                 sealed with the ring out (it stays in the JWKS for its
//	                 two hours, then is gone), through a next key that only
//	                 servers hold once every member knows next keys
//	worker push      POST /v1/cluster/internal/identity/sign {sandbox}
//	server           checks the sender owns the sandbox; builds every claim
//	                 from the sandbox's placement (its owner and its
//	                 spec's identity), the role allow list and its issuer;
//	                 signs
//	identity read    a worker or gateway gets the public keys only
//
// A placement's spec carries an identity only when a server put it there
// (peer_proposals.go): a create with an identity goes to a server.
//
// None of this runs in a remote cell: there the customer's gateways keep
// the keys and sign (identity_gateways.go).

// identityServerSealer is the sealer for identity keys on a server that
// holds the signing record, and nil anywhere else.
func (s *Service) identityServerSealer() (*secrets.ServerSealer, error) {
	k, err := s.openServerKeys()
	if err != nil || k == nil {
		return nil, err
	}
	st := &s.serverSigning
	st.mu.Lock()
	defer st.mu.Unlock()
	if k.identity == nil {
		sealer, err := secrets.NewServerIdentitySealer(k.seed)
		if err != nil {
			return nil, err
		}
		k.identity = sealer
	}
	return k.identity, nil
}

// mayMakeIdentityKeys reports whether this node makes and keeps the
// signing keys: any node until servers sign, then servers only.
func (s *Service) mayMakeIdentityKeys() bool {
	if _, isServer := s.Cluster().(serverSigningCluster); isServer {
		return true
	}
	return !s.currentSigningMode().on
}

// ServerSigningOn reports whether this cluster's servers sign.
func (s *Service) ServerSigningOn() bool {
	return s != nil && s.currentSigningMode().on
}

// UpkeepServerIdentityKeys is the leader's identity key upkeep, and nothing
// else does it in a cluster. Once servers sign: the first key, sealed for
// servers; the move of a key sealed with the ring out of the active slot;
// and a new key in place of one no server can open. Once every member knows
// the next key (identity.go): the next key, kept in the JWKS ahead of the
// rotation that makes it sign.
func (s *Service) UpkeepServerIdentityKeys(ctx context.Context) error {
	c, ok := s.Cluster().(serverSigningCluster)
	if !ok || !c.IsLeader() || !s.IdentityEnabled() || s.identityKeysAtGateways() {
		// A remote cell's leader is Aerol's: there the gateways keep
		// the keys (identity_gateways.go).
		return nil
	}
	if _, on := c.ServerSigningRecord(); on {
		if err := s.upkeepServerSignedKeys(ctx); err != nil {
			return err
		}
	}
	_, err := s.ensureIdentityNextKey(ctx)
	return err
}

// upkeepServerSignedKeys is the upkeep's part once servers sign.
func (s *Service) upkeepServerSignedKeys(ctx context.Context) error {
	set, err := s.identityBackend().ReadIdentityKeys(ctx)
	if err != nil {
		return err
	}
	active, ok := set.Active()
	switch {
	case !ok:
		_, err = s.loadIdentitySigner(ctx, true)
		return err
	case active.Seal != cloudidentity.SealServer:
		// The switch to server signing. With next keys, a key only servers
		// hold is published first (a next key sealed with the ring is
		// replaced: workers hold the ring) and signs once it has been in
		// the JWKS for the lead time; until then the ring-sealed key signs,
		// on servers only. Without them it signs at once, as before.
		_, rotated, published, err := s.rotateIdentityKey(ctx, active.ID, false)
		switch {
		case errors.Is(err, cloudidentity.ErrNextKeyNotReady):
			if published && s.logger != nil {
				s.logger.Info("identity: the next signing key, one only servers hold, is in the JWKS; it replaces the current key once it has been there for the lead time", "current_key_id", active.ID)
			}
			return nil
		case err == nil && rotated && s.logger != nil:
			s.logger.Info("identity: the signing key is now one only servers hold; the previous key stays in the JWKS for its two hours", "previous_key_id", active.ID)
		}
		return err
	}
	// A key sealed for servers that no server opens: the seed it was
	// sealed with is gone (the cluster went back to a build from before
	// this record and dropped it, then came forward again with a new one).
	// It can sign nothing, so a new key takes its place at once: waiting
	// out a lead would only stop every token for longer. A next key sealed
	// with the same seed is replaced too (rotateIdentityKeyNow).
	sealer, err := s.identityServerSealer()
	if err != nil || sealer == nil {
		return err
	}
	if _, openErr := s.openIdentityKey(active); openErr == nil {
		return nil
	}
	_, _, _, err = s.rotateIdentityKey(ctx, active.ID, true)
	if err == nil && s.logger != nil {
		s.logger.Warn("identity: no server can open the signing key; a new one replaces it at once", "previous_key_id", active.ID)
	}
	return err
}

// ErrIdentityNotOnSandbox is a sign request for a sandbox with no identity.
var ErrIdentityNotOnSandbox = errors.New("the sandbox has no cloud identity")

// ErrSignConfidential is a plain sign request for a confidential sandbox:
// its token goes only sealed to its attested guest (ReleaseGuestTokenFor),
// never to its node in the clear, where the node's root could read it.
var ErrSignConfidential = errors.New("a confidential sandbox's token is released only to its attested guest")

// SignIdentityTokenFor signs a cloud-identity token for a sandbox, on a
// server (POST /v1/cluster/internal/identity/sign), for the node that owns
// it (a server may ask for any). Every claim comes from this server: the
// sandbox's owner and the identity in its placement's spec, which only a
// server can put there, checked against the owner's role allow list.
func (s *Service) SignIdentityTokenFor(ctx context.Context, peerID string, peerIsServer bool, req cluster.IdentityTokenSignRequest) (cluster.IdentityTokenSignResponse, error) {
	if !s.IdentityEnabled() {
		return cluster.IdentityTokenSignResponse{}, ErrIdentityDisabled
	}
	if s.identityKeysAtGateways() {
		// A remote cell's server keeps no identity key: there a gateway
		// signs (identity_gateways.go).
		return cluster.IdentityTokenSignResponse{}, ErrIdentityAtGateways
	}
	c := s.Cluster()
	if c == nil {
		return cluster.IdentityTokenSignResponse{}, ErrServerSigningOff
	}
	if err := s.signingViewFresh(); err != nil {
		return cluster.IdentityTokenSignResponse{}, err
	}
	p, ok := c.PlacementOf(strings.TrimSpace(req.SandboxID))
	idn, err := s.identityToSign(ctx, p, ok, peerID, peerIsServer, req)
	if err != nil {
		return cluster.IdentityTokenSignResponse{}, err
	}
	signer, err := s.currentIdentitySigner(ctx)
	if err != nil {
		return cluster.IdentityTokenSignResponse{}, fmt.Errorf("%w: %v", errIdentitySign, err)
	}
	return s.issueIdentityTokenFor(signer.signer, p, idn)
}

// identityToSign checks a sign request against the sandbox's placement p
// (found says there is one) and returns the identity its token carries:
// the sender owns the sandbox (anyOwner: a server may ask for any), it is
// the same lifetime, it has an identity, it is not confidential, and the
// role is still on the owner's allow list.
func (s *Service) identityToSign(ctx context.Context, p cluster.Placement, found bool, peerID string, anyOwner bool, req cluster.IdentityTokenSignRequest) (cloudidentity.Request, error) {
	if !found || p.IsDeleting() {
		return cloudidentity.Request{}, fmt.Errorf("%w: sandbox %s", store.ErrNotFound, req.SandboxID)
	}
	if !anyOwner && (strings.TrimSpace(peerID) == "" || strings.TrimSpace(p.OwnerNodeID) != strings.TrimSpace(peerID)) {
		return cloudidentity.Request{}, ErrSignNotOwner
	}
	if inc := strings.TrimSpace(req.IncarnationID); inc != "" && inc != strings.TrimSpace(p.IncarnationID) {
		return cloudidentity.Request{}, fmt.Errorf("%w: sandbox %s is another lifetime now", store.ErrNotFound, req.SandboxID)
	}
	if p.Spec == nil || p.Spec.Identity == nil {
		return cloudidentity.Request{}, fmt.Errorf("%w: %s", ErrIdentityNotOnSandbox, req.SandboxID)
	}
	// The server's record, not the spec, says the sandbox is confidential:
	// its owner node cannot clear it (cluster fsm_confidential.go).
	if p.Confidential {
		return cloudidentity.Request{}, fmt.Errorf("%w: %s", ErrSignConfidential, req.SandboxID)
	}
	idn := cloudidentity.Request(*p.Spec.Identity).Normalize()
	if err := s.identityRoleStillAllowed(ctx, p.OwnerRef, idn.RoleTag); err != nil {
		return cloudidentity.Request{}, err
	}
	return idn, nil
}

// issueIdentityTokenFor signs p's token for identity idn with signer.
func (s *Service) issueIdentityTokenFor(signer cloudidentity.Signer, p cluster.Placement, idn cloudidentity.Request) (cluster.IdentityTokenSignResponse, error) {
	tok, err := signer.Issue(cloudidentity.IssueRequest{
		Issuer: s.cfg.IdentityIssuerURL, OwnerRef: p.OwnerRef, SandboxID: p.SandboxID,
		RoleTag: idn.RoleTag, Audience: idn.Audience, Now: s.identityNow(), Rand: s.identity.rand,
	})
	if err != nil {
		return cluster.IdentityTokenSignResponse{}, fmt.Errorf("%w: %v", errIdentitySign, err)
	}
	return cluster.IdentityTokenSignResponse{Token: tok.Raw, KeyID: tok.KeyID, Claims: tok.Claims}, nil
}
