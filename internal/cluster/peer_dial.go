package cluster

import (
	"errors"
	"log/slog"
	"net/http"
	"net/url"
	"strings"
)

// ErrPeerInternalURLRequired is returned when local TLS is configured but the
// peer has no InternalURL. Callers must not fall back to public APIURL+PAT.
var ErrPeerInternalURLRequired = errors.New("cluster: peer InternalURL required (mTLS fail-closed)")

// ErrPeerInternalURLInvalid is returned before any credentials are attached
// when gossip advertises a non-HTTPS or malformed internal endpoint.
var ErrPeerInternalURLInvalid = errors.New("cluster: peer InternalURL must be an absolute https URL")

// PeerDial selects the peer HTTP client and internal URL. Cluster peer RPCs
// are always mTLS and fail closed when either side is missing.
//
// Prefer PeerDialCached (or Cluster/Agent.PeerDialMember) so mTLS VerifyPeer
// transport clones are reused per node.
func PeerDial(m Member, internalClient *http.Client) (client *http.Client, base string, err error) {
	return PeerDialCached(m, internalClient, nil)
}

// PeerDialCached is PeerDial with an optional prebuilt per-peer mTLS client.
// When cached is non-nil it is returned as-is (no transport clone). Otherwise
// a VerifyPeerCertificate client is built via ClientForPeer.
func PeerDialCached(m Member, internalClient, cached *http.Client) (client *http.Client, base string, err error) {
	internalURL := strings.TrimSpace(m.InternalURL)
	if internalClient == nil || internalURL == "" {
		return nil, "", ErrPeerInternalURLRequired
	}
	if err := validatePeerInternalURL(internalURL); err != nil {
		return nil, "", ErrPeerInternalURLInvalid
	}
	if cached != nil {
		return cached, internalURL, nil
	}
	// Bind dial verification to the expected gossip node id when the peer cert
	// carries DNS:node:<id>.
	return ClientForPeer(internalClient, m.NodeID), internalURL, nil
}

func validatePeerInternalURL(raw string) error {
	u, err := url.Parse(strings.TrimSpace(raw))
	if err != nil || !u.IsAbs() || !strings.EqualFold(u.Scheme, "https") || strings.TrimSpace(u.Host) == "" || u.User != nil || (u.Path != "" && u.Path != "/") || u.RawQuery != "" || u.Fragment != "" {
		return ErrPeerInternalURLInvalid
	}
	return nil
}

// PeerDialPath is PeerDial plus a path suffix (e.g. /v1/cluster/internal/secrets).
func PeerDialPath(m Member, internalClient *http.Client, path string) (*http.Client, string, error) {
	client, base, err := PeerDial(m, internalClient)
	if err != nil {
		return nil, "", err
	}
	return client, strings.TrimRight(base, "/") + path, nil
}

// dataPlanePeers are a pinned gateway's or worker's role-bound peer
// clients and forward proxies (4h review F2), one set per data-plane role.
// With role pins, a member this node's own gossip names a worker or a
// gateway is dialed only with a client that requires that role in its
// certificate: the pins pass a server certificate from the orchestrator's
// CA, and ClientForPeer checks only the node ID, so without this a
// certificate that CA signed naming a worker would be taken for it. nil on
// a node without pins, which dials as before 4h.
type dataPlanePeers struct {
	worker, ingress roleBoundPeers
}

// roleBoundPeers are the peer clients for one role (make builds them) and
// the forward proxies on their transports. Proxies are cached by node and
// URL, so each binding keeps its own: a proxy built on another binding's
// transport is never reused.
type roleBoundPeers struct {
	make    func(*http.Client, string) *http.Client
	clients *peerClientCache
	proxies *proxyCache
}

// newDataPlanePeers builds the sets. ingress is the cache the agent's
// gateway calls use (Agent.ingressClients), so a gateway has one client on
// this node, not one per caller (#2102); nil gives the set its own.
func newDataPlanePeers(logger *slog.Logger, ingress *peerClientCache) *dataPlanePeers {
	if ingress == nil {
		ingress = &peerClientCache{}
	}
	return &dataPlanePeers{
		worker:  roleBoundPeers{make: workerClientForPeer, clients: &peerClientCache{}, proxies: newProxyCache(logger)},
		ingress: roleBoundPeers{make: IngressClientForPeer, clients: ingress, proxies: newProxyCache(logger)},
	}
}

// forRole is the set for a member whose gossip names role; nil for any
// other role, and on a node without pins (nil d).
func (d *dataPlanePeers) forRole(role string) *roleBoundPeers {
	if d == nil {
		return nil
	}
	switch strings.TrimSpace(role) {
	case JoinRoleWorker:
		return &d.worker
	case JoinRoleIngress:
		return &d.ingress
	}
	return nil
}

// client is the role-bound client for nodeID; nil when base is not a TLS
// client, so the caller fails closed.
func (p *roleBoundPeers) client(base *http.Client, nodeID string) *http.Client {
	return p.clients.getWith(base, nodeID, p.make)
}

func (d *dataPlanePeers) invalidate(nodeID string) {
	if d == nil {
		return
	}
	for _, p := range []*roleBoundPeers{&d.worker, &d.ingress} {
		p.clients.invalidate(nodeID)
		p.proxies.invalidate(nodeID)
	}
}
