package service

import (
	"context"
	"crypto/rsa"
	"errors"
	"fmt"
	"strings"

	"github.com/aerol-ai/microvm/internal/cloudidentity"
	"github.com/aerol-ai/microvm/internal/cluster"
	"github.com/aerol-ai/microvm/internal/gatewaysigner"
	"github.com/aerol-ai/microvm/internal/store"
	"github.com/aerol-ai/microvm/pkg/models"
	"github.com/aerol-ai/microvm/pkg/signedkey"
	"github.com/aerol-ai/microvm/pkg/signing"
)

// Cloud identity in a remote cell (plans/managed-sandbox-plane.md Phase 4b
// part 5, D7, O1). The customer's gateways keep the keys, in the signer
// Secret next to the sandbox-token keys (internal/gatewaysigner
// identity.go), and the cell's servers, which Aerol runs, keep none:
//
//	signer gateway   keeps the keys on each pass; serves the JWKS from its
//	                 last read of the Secret; signs a sandbox's token for
//	                 the worker that owns it (the owner read from the
//	                 leader), with the key's ring-signed entry; serves the
//	                 customer's rotate route
//	worker           has a gateway sign its sandboxes' tokens, and pushes
//	                 one only once it checks with a key the data ring
//	                 signed and is this sandbox's
//	remote server    keeps no key, signs nothing, rotates nothing (403),
//	                 and serves no JWKS
//
// The issuer URL is the gateways' (the operator's edge load balancer sends
// only to gateways), so the JWKS a cloud reads is a gateway's. A key the
// cell adds to its own key set (opPutIdentityKeys) is in no Secret, so no
// gateway's JWKS shows it, and a token it signs fails at the cloud.
//
// There is no move of keys a server made: a remote cell made before this
// version kept its keys on the servers and must be made again.
//
// What stays on the server signing record in a remote cell (the SSH bridge
// key check, confidential release, platform volumes) is issue #2046; until
// then a confidential sandbox in a remote cell gets no token, as nothing
// there may sign one.

// ErrIdentityAtGateways is an identity key call to a remote cell's node
// that keeps no keys: a server (Aerol's), or a worker. The sign and rotate
// routes answer 403, the issuer documents 404.
var ErrIdentityAtGateways = errors.New("in a remote cell the customer's gateways keep the cloud-identity keys, not this node")

// errGatewayIdentityOff is an identity sign call to a remote cell's node
// that cannot sign one now: not a signer gateway, cloud identity off on
// this gateway (a cell part-way through turning it on), no key it may
// use, or the sandbox's owner out of reach. The route answers 503, and
// the worker tries the next gateway.
var errGatewayIdentityOff = errors.New("this gateway does not sign cloud-identity tokens now")

// identityKeysAtGateways reports whether this node is in a remote cell,
// where only the gateways keep identity keys. An identity push asks it in
// the background, so it reads the remote-cell flag New took, not a copy
// of the whole Config (remoteCell).
func (s *Service) identityKeysAtGateways() bool {
	return s.remoteCell || s.remoteDataNode()
}

// IdentityKeysAtGateways is identityKeysAtGateways for pkg/api and
// pkg/daemon: the rotate route is served where it lands, and no node makes
// keys at boot.
func (s *Service) IdentityKeysAtGateways() bool {
	return s != nil && s.identityKeysAtGateways()
}

// identitySignerGateway is this node's signer when it is a remote cell's
// signer gateway, and nil anywhere else.
func (s *Service) identitySignerGateway() *gatewaysigner.Signer {
	if !s.remoteDataNode() {
		return nil
	}
	return s.gatewaySigner()
}

// gatewayIdentityJWKS is a signer gateway's JWKS: the published keys of
// the state it last read. A gateway that has not read the Secret within
// gatewaysigner.FreshFor serves none (503), so a cloud tries another.
func (s *Service) gatewayIdentityJWKS() ([]byte, error) {
	g := s.identitySignerGateway()
	if g == nil {
		return nil, ErrIdentityAtGateways
	}
	set, err := g.IdentityKeys()
	if err != nil {
		return nil, fmt.Errorf("%w: %v", ErrIdentityUnavailable, err)
	}
	return cloudidentity.JWKS(set.Published(s.identityNow()))
}

// rotateIdentityKeyAtGateway is the rotate route on a remote cell's node.
func (s *Service) rotateIdentityKeyAtGateway(ctx context.Context, ifActive string) (*models.IdentityKeyRotation, error) {
	g := s.identitySignerGateway()
	if g == nil {
		return nil, ErrIdentityAtGateways
	}
	set, rotated, err := g.RotateIdentity(ctx, ifActive)
	switch {
	case errors.Is(err, cloudidentity.ErrNextKeyNotReady):
		return nil, err
	case err != nil:
		// The Secret could not be read or written, or it waits for this
		// gateway's next pass: another gateway, or a retry, can do it.
		return nil, fmt.Errorf("%w: %v", ErrIdentityUnavailable, err)
	}
	out := s.identityKeyRotationView(set)
	if rotated && s.logger != nil {
		s.logger.Info("identity: signing key rotated at the gateway", "active_key_id", out.ActiveKeyID, "published_key_ids", out.PublishedKeyID, "next_key_id", out.NextKeyID)
	}
	return out, nil
}

// SignIdentityTokenAtGatewayFor signs a cloud-identity token for a sandbox
// a worker owns, on a signer gateway (POST
// /v1/cluster/internal/identity/sign in a remote cell). As for sandbox
// tokens (SignSandboxTokenAtGatewayFor), only a worker asks, and the owner
// is read from the leader. The answer carries the signing key's entry the
// data ring signed, which the worker checks the token with.
func (s *Service) SignIdentityTokenAtGatewayFor(ctx context.Context, peerID, peerRole string, req cluster.IdentityTokenSignRequest) (cluster.IdentityTokenSignResponse, error) {
	if !s.IdentityEnabled() {
		// Not ErrIdentityDisabled (404): the worker would stop at this
		// gateway, though another one may sign.
		return cluster.IdentityTokenSignResponse{}, fmt.Errorf("%w: cloud identity is off on this gateway", errGatewayIdentityOff)
	}
	g := s.identitySignerGateway()
	if g == nil {
		return cluster.IdentityTokenSignResponse{}, errGatewayIdentityOff
	}
	if peerRole != cluster.JoinRoleWorker {
		return cluster.IdentityTokenSignResponse{}, fmt.Errorf("%w: a gateway signs only for a worker, not a %q certificate", ErrSignNotOwner, peerRole)
	}
	cl := s.Cluster()
	if cl == nil {
		return cluster.IdentityTokenSignResponse{}, errGatewayIdentityOff
	}
	id := strings.TrimSpace(req.SandboxID)
	got, err := cl.AuthoritativePlacementsByIDs(ctx, []string{id})
	if err != nil {
		return cluster.IdentityTokenSignResponse{}, fmt.Errorf("%w: the sandbox's owner could not be read: %v", errGatewayIdentityOff, err)
	}
	p, ok := got[id]
	idn, err := s.identityToSign(ctx, p, ok, peerID, false, req)
	if err != nil {
		return cluster.IdentityTokenSignResponse{}, err
	}
	kid, key, err := g.IdentitySigner()
	if err != nil {
		return cluster.IdentityTokenSignResponse{}, fmt.Errorf("%w: %v", errGatewayIdentityOff, err)
	}
	entry, err := s.identityKeyEntry(g, kid)
	if err != nil {
		return cluster.IdentityTokenSignResponse{}, fmt.Errorf("%w: %v", errGatewayIdentityOff, err)
	}
	resp, err := s.issueIdentityTokenFor(cloudidentity.Signer{KeyID: kid, Key: key}, p, idn)
	if err != nil {
		return cluster.IdentityTokenSignResponse{}, err
	}
	resp.KeyEntry = entry
	if s.logger != nil {
		s.logger.Info("cloud-identity token signed at the gateway for its owner", "sandbox_id", p.SandboxID, "key_id", kid,
			"owner_node", p.OwnerNodeID, "role_tag", idn.RoleTag, "expires_at", resp.Claims.Expiry)
	}
	return resp, nil
}

// identityKeyEntry is kid's entry among the signer's own, as the data ring
// signed it.
func (s *Service) identityKeyEntry(g *gatewaysigner.Signer, kid string) ([]byte, error) {
	_, entries, err := g.Entries()
	if err != nil {
		return nil, err
	}
	ks, err := s.dataRingKeySet()
	if err != nil {
		return nil, err
	}
	for _, raw := range entries {
		if e, _, err := signedkey.Verify(ks, signedkey.UseCloudIdentity, raw); err == nil && e.KeyID == kid {
			return raw, nil
		}
	}
	return nil, fmt.Errorf("no signed entry for identity key %s", kid)
}

// dataRingKeySet is the data ring's verify keys. A node with no data ring
// has none, and signing.NewKeySet refuses an empty set.
func (s *Service) dataRingKeySet() (signing.KeySet, error) {
	ks, err := signing.NewKeySet(s.dataRing().RingVerifyKeys()...)
	if err != nil {
		return ks, fmt.Errorf("the data ring's keys: %w", err)
	}
	return ks, nil
}

// gatewayIdentityCluster is a remote worker's way to the gateways.
type gatewayIdentityCluster interface {
	SignIdentityTokenAtGateway(context.Context, cluster.IdentityTokenSignRequest) (cluster.IdentityTokenSignResponse, error)
}

// signIdentityTokenAtGateway has a gateway sign sb's token, on a remote
// worker, and checks what comes back before it is pushed: signed with a
// key whose entry the data ring signed, live now, and a token for this
// sandbox, its owner and its identity, from this issuer. The cloud checks
// the signature again against the gateways' JWKS; this check is what keeps
// a token signed with another key, or for another sandbox or role, out of
// this sandbox.
func (s *Service) signIdentityTokenAtGateway(ctx context.Context, sb *models.Sandbox, row store.SandboxIdentity) (cloudidentity.Token, error) {
	c, ok := s.Cluster().(gatewayIdentityCluster)
	if !ok {
		return cloudidentity.Token{}, fmt.Errorf("%w: %w", errIdentitySign, errGatewayIdentityOff)
	}
	resp, err := c.SignIdentityTokenAtGateway(ctx, cluster.IdentityTokenSignRequest{SandboxID: sb.ID, IncarnationID: sb.AuditIncarnationID})
	switch {
	case errors.Is(err, cluster.ErrIdentityRoleGone):
		return cloudidentity.Token{}, errIdentityRoleRemoved
	case err != nil:
		return cloudidentity.Token{}, fmt.Errorf("%w: a gateway did not sign: %v", errIdentitySign, err)
	}
	claims, err := s.checkGatewayIdentityToken(resp, sb, row)
	if err != nil {
		return cloudidentity.Token{}, fmt.Errorf("%w: a gateway signed a token this node does not push: %v", errIdentitySign, err)
	}
	return cloudidentity.Token{Raw: resp.Token, KeyID: resp.KeyID, Claims: claims}, nil
}

// checkGatewayIdentityToken checks a gateway's answer (see
// signIdentityTokenAtGateway) and returns the token's own claims.
func (s *Service) checkGatewayIdentityToken(resp cluster.IdentityTokenSignResponse, sb *models.Sandbox, row store.SandboxIdentity) (cloudidentity.Claims, error) {
	ks, err := s.dataRingKeySet()
	if err != nil {
		return cloudidentity.Claims{}, err
	}
	e, _, err := signedkey.Verify(ks, signedkey.UseCloudIdentity, resp.KeyEntry)
	if err != nil {
		return cloudidentity.Claims{}, fmt.Errorf("the key entry: %v", err)
	}
	now := s.identityNow()
	if e.KeyID != resp.KeyID || !e.Live(now) {
		return cloudidentity.Claims{}, fmt.Errorf("the key entry names key %s, live %t", e.KeyID, e.Live(now))
	}
	// Verify took only an RSA key for this use.
	jwk, err := cloudidentity.PublicJWK(e.Public.(*rsa.PublicKey), e.KeyID)
	var doc []byte
	if err == nil {
		doc, err = cloudidentity.JWKS([]cloudidentity.KeyRecord{{ID: e.KeyID, PublicJWK: jwk}})
	}
	var claims cloudidentity.Claims
	if err == nil {
		claims, err = cloudidentity.Verify(resp.Token, doc, now)
	}
	if err != nil {
		return cloudidentity.Claims{}, err
	}
	want := cloudidentity.Request{RoleTag: row.RoleTag, Audience: row.Audience}.Normalize()
	// The subject names the owner and the role (cloudidentity.Subject).
	if claims.Sandbox != sb.ID || claims.Issuer != s.cfg.IdentityIssuerURL || claims.Subject != cloudidentity.Subject(sb.OwnerRef, want.RoleTag) ||
		claims.Audience != want.Audience {
		return cloudidentity.Claims{}, fmt.Errorf("the token is for sandbox %q, role %q, audience %q from %q", claims.Sandbox, claims.Role, claims.Audience, claims.Issuer)
	}
	return claims, nil
}
