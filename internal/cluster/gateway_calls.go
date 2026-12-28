package cluster

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"math/rand/v2"
	"net/http"
	"sort"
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
// ingress role: the handshake fails before anything is sent. It is also
// ErrPeerCertNotGossipedRole (errors.Is holds for both): a node dials a
// gateway only because its gossip names the ingress role, for the gateway
// calls and, with role pins, for the data plane, and both dials use one
// client per gateway (#2102).
var ErrPeerCertNotGateway error = errPeerCertNotGateway{}

type errPeerCertNotGateway struct{}

func (errPeerCertNotGateway) Error() string {
	return "cluster tls: the peer's certificate is not a gateway's"
}

// Is reports the other meaning of the refusal: ErrPeerCertNotGossipedRole.
func (errPeerCertNotGateway) Is(target error) bool { return target == ErrPeerCertNotGossipedRole }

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
		err := a.doGatewayMemberJSON(ctx, m, method, path, body, out)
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
// caught up on the next read. The entries are a conditional read
// (gatewayKeyReads): on EntriesUnchanged the answer carries the last full
// answer's entries again.
func (a *Agent) FetchGatewayKeysFromGateways(ctx context.Context, ask GatewayKeysAsk) (GatewayKeysAnswer, error) {
	held := a.gatewayKeyReads.held(&a.gatewayKeyReads.gateway)
	v := ask.values()
	if held.tag != "" {
		v.Set(GatewayKeysTagParam, held.tag)
	}
	var out GatewayKeysAnswer
	if err := a.doGatewayJSON(ctx, http.MethodGet, gatewayKeysPath(v), nil, &out); err != nil {
		return GatewayKeysAnswer{}, err
	}
	if out.EntriesUnchanged {
		if held.tag == "" {
			return GatewayKeysAnswer{}, errGatewayKeysUnasked
		}
		out.GatewayKeys, out.EntriesUnchanged = held.keys.clone(), false
		return out, nil
	}
	a.gatewayKeyReads.keep(&a.gatewayKeyReads.gateway, out.GatewayKeys)
	return out, nil
}

// doGatewayMemberJSON sends one call to the gateway m, over the client
// pinned to its certificate.
func (a *Agent) doGatewayMemberJSON(ctx context.Context, m Member, method, path string, body []byte, out any) error {
	client := a.ingressClients.getWith(a.internalClient, m.NodeID, IngressClientForPeer)
	if a.internalClient == nil || client == nil || client == a.internalClient {
		return fmt.Errorf("%w: no pinned client for node:%s", ErrPeerCertNotGateway, m.NodeID)
	}
	// Only here does a peer call skip the cell generation rule
	// (gatewayAnswers): the pinned client took only a certificate that
	// names this gateway and the ingress role, so no server or worker
	// answers on this path.
	return a.doPeerHTTP(ctx, client, strings.TrimRight(m.InternalURL, "/")+path, method, body, out, gatewayAnswers)
}

// GatewayKeysFrom is one gateway's answer to
// FetchGatewayKeysFromEveryGateway: the gateway, and its answer or why it
// gave none.
type GatewayKeysFrom struct {
	NodeID string
	Answer GatewayKeysAnswer
	Err    error
}

// FetchGatewayKeysFromEveryGateway reads the feed from every live gateway,
// not only the first that answers. Only an operator's reset of a worker's
// identity floor uses it (#2228): a worker moves its floor to the version
// the gateways serve, or to "no approved file", only when every gateway
// that answers says the same. It reads, and writes nothing. A gateway that
// does not prove its role or does not answer is in the list with its
// error, so the reset can name it. The list is in node id order.
func (a *Agent) FetchGatewayKeysFromEveryGateway(ctx context.Context, ask GatewayKeysAsk) ([]GatewayKeysFrom, error) {
	members := a.gatewayMembers()
	if len(members) == 0 {
		return nil, ErrNoGateway
	}
	sort.Slice(members, func(i, j int) bool { return members[i].NodeID < members[j].NodeID })
	// No tag: the reset compares every gateway's full answer.
	path := gatewayKeysPath(ask.values())
	out := make([]GatewayKeysFrom, 0, len(members))
	for _, m := range members {
		var ans GatewayKeysAnswer
		if err := a.doGatewayMemberJSON(ctx, m, http.MethodGet, path, nil, &ans); err != nil {
			out = append(out, GatewayKeysFrom{NodeID: m.NodeID, Err: err})
			continue
		}
		out = append(out, GatewayKeysFrom{NodeID: m.NodeID, Answer: ans})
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
