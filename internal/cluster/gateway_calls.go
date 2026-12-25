package cluster

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"math/rand/v2"
	"net/http"
	"strings"
)

// Calls a remote cell's nodes make to its gateways (plans/managed-sandbox-plane.md
// Phase 4b). There the gateways, not the servers, hold the keys that sign
// sandbox tokens and cloud-identity tokens (internal/gatewaysigner), so a
// worker asks a gateway to sign for a sandbox it owns, and reads the
// gateways' signed key entries from them as well as from the cell: during
// a link cut the gateways are the only source (condition 5).
//
// The calls go only to a peer whose certificate names the ingress role
// (IngressClientForPeer), never to one that only says so in gossip, as the
// server-only calls do (ServerClientForPeer). The routes are the servers'
// own paths; a gateway answers them from its signer.

// ErrPeerCertNotGateway is a peer whose certificate does not name the
// ingress role: the handshake fails before anything is sent.
var ErrPeerCertNotGateway = errors.New("cluster tls: the peer's certificate is not a gateway's")

// ErrNoGateway is a gateway call with no gateway to send it to.
var ErrNoGateway = errors.New("cluster agent: no live gateway to send the call to")

// IngressClientForPeer is ClientForPeer that also requires the peer's
// certificate to name the ingress role.
func IngressClientForPeer(base *http.Client, nodeID string) *http.Client {
	return roleClientForPeer(base, nodeID, ErrPeerCertNotGateway, JoinRoleIngress)
}

// gatewayMembers are the live members that gossip the ingress role, this
// node aside, in random order. A member with no role in gossip is left
// out: every build that signs at a gateway gossips its role.
func (a *Agent) gatewayMembers() []Member {
	if a == nil || a.gossip == nil {
		return nil
	}
	var out []Member
	for _, m := range a.gossip.members() {
		if m.NodeID == "" || m.NodeID == a.nodeID || !m.Alive || strings.TrimSpace(m.InternalURL) == "" || !gossipsIngress(m.Role) {
			continue
		}
		out = append(out, m)
	}
	rand.Shuffle(len(out), func(i, j int) { out[i], out[j] = out[j], out[i] })
	return out
}

// gossipsIngress reports whether a gossiped role list names ingress.
func gossipsIngress(role string) bool {
	return strings.TrimSpace(role) != "" && CanServeIngressRole(role)
}

// doGatewayJSON sends one call to the gateways, one at a time, until one
// answers. A gateway that does not prove its role, cannot be reached, or
// answers 503 (it holds no signing state now) is skipped for the next; any
// other answer is the call's.
func (a *Agent) doGatewayJSON(ctx context.Context, method, path string, in, out any) error {
	var body []byte
	if in != nil {
		var err error
		if body, err = json.Marshal(in); err != nil {
			return err
		}
	}
	members := a.gatewayMembers()
	if len(members) == 0 {
		return ErrNoGateway
	}
	var firstErr error
	for _, m := range members {
		client := a.gatewayClients.getWith(a.internalClient, m.NodeID, IngressClientForPeer)
		var err error
		if a.internalClient == nil || client == nil || client == a.internalClient {
			err = fmt.Errorf("%w: no pinned client for node:%s", ErrPeerCertNotGateway, m.NodeID)
		} else {
			// Only here does a peer call skip the cell generation rule
			// (gatewayAnswers): the pinned client took only a certificate
			// that names this gateway and the ingress role, so no server or
			// worker answers on this path.
			err = a.doPeerHTTP(ctx, client, strings.TrimRight(m.InternalURL, "/")+path, method, body, out, gatewayAnswers)
		}
		if err == nil {
			return nil
		}
		if firstErr == nil || errors.Is(firstErr, ErrPeerCertNotGateway) {
			firstErr = err
		}
		if errors.Is(err, ErrPeerCertNotGateway) || isStatus(err, http.StatusServiceUnavailable) || neverReachedPeer(err) {
			continue
		}
		return err
	}
	return firstErr
}

// FetchGatewayKeysFromGateways reads the signed key entries from the
// first gateway that holds some, with what the reader lacks after ask:
// the revoked tokens after the list's version it holds, and the approved
// identity file above the version it uses. A node keeps the highest
// generation (and version) it has verified from any source, so one
// gateway's answer is enough; a gateway a pass behind the Secret is
// caught up on the next read.
func (a *Agent) FetchGatewayKeysFromGateways(ctx context.Context, ask GatewayKeysAsk) (GatewayKeysAnswer, error) {
	var out GatewayKeysAnswer
	path := PublicInternalGatewayKeysPath
	if q := ask.query(); q != "" {
		path += "?" + q
	}
	if err := a.doGatewayJSON(ctx, http.MethodGet, path, nil, &out); err != nil {
		return GatewayKeysAnswer{}, err
	}
	return out, nil
}

// SignSandboxTokenAtGateway has a gateway sign claims for a sandbox this
// node owns.
func (a *Agent) SignSandboxTokenAtGateway(ctx context.Context, req SandboxTokenSignRequest) (SandboxTokenSignResponse, error) {
	var out SandboxTokenSignResponse
	err := a.doGatewayJSON(ctx, http.MethodPost, PublicInternalSandboxTokenSignPath, req, &out)
	return out, err
}

// SignIdentityTokenAtGateway has a gateway sign a cloud-identity token for
// a sandbox this node owns (Phase 4b part 5: in a remote cell the gateways
// keep the identity keys). A 410 is a role taken off the allow list, as
// from a server (SignIdentityToken).
func (a *Agent) SignIdentityTokenAtGateway(ctx context.Context, req IdentityTokenSignRequest) (IdentityTokenSignResponse, error) {
	var out IdentityTokenSignResponse
	req.SandboxID = strings.TrimSpace(req.SandboxID)
	err := a.doGatewayJSON(ctx, http.MethodPost, PublicInternalIdentityTokenSignPath, req, &out)
	if isStatus(err, http.StatusGone) {
		return out, fmt.Errorf("%w: %v", ErrIdentityRoleGone, err)
	}
	return out, err
}
