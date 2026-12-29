package cluster

import (
	"context"
	"net/http"
	"net/url"
	"strings"

	"github.com/aerol-ai/microvm/internal/toolboxwire"
	"github.com/aerol-ai/microvm/pkg/controlplane"
)

// Peer calls by node cert alone (plans/kubectl-style-cluster-ops.md §8).
//
// Every node used to hold the operator PAT and send it on each call to a
// peer, and the PAT plus a node cert made the caller "node:<id>". A worker
// or ingress node does not need an admin credential that also works from
// anywhere, so the join service now joins them without it (join.go), and
// such a node calls its peers with its cert alone:
//
//	caller                   bearer   internal listener says   API edge decides
//	node with the PAT        PAT      live peer <id>           node:<id> (as before)
//	node without the PAT     none     live peer <id>           node:<id>
//	anyone else              none     (TLS refused)            -
//
// The internal listener already refuses a connection without a cluster
// cert, then a deleted, re-keyed or unknown node (authorizePeerRequest).
// Only after those checks does it mark the request with the peer's ID
// (ContextWithInternalPeer), and pkg/api accepts a request with no bearer
// only when that mark is there. A context value cannot be sent over the
// network, so nothing on the public listener can claim it.
//
// A node that holds the PAT keeps sending it, so a cluster in the middle
// of a rolling upgrade works as it always did; the join service leaves the
// PAT out only once every member accepts a cert-only call (PATFreeJoin).

// peerCertAuthFSMOpsVersion: a build at this version accepts a peer's call
// that carries its node cert and no bearer. No FSM op: the version gates
// the join answer that leaves the PAT out, because an older peer would
// refuse every call such a node makes.
const peerCertAuthFSMOpsVersion = 15

// setPeerPAT puts the operator PAT on a peer call as its bearer, unless
// the call goes to a link address: a node behind the link runs in the
// customer's network, and the PAT is this cell's fleet admin credential.
// Such a node runs a build with the link, so it takes a cert-only call as
// node:<id>, the same caller the PAT made. Every peer call that sends the
// PAT goes through here (TestPeerPATOnlyThroughOneHelper); the rollout
// steps, decommission moves and upgrade pre-steps sent it to remote
// workers before (BYOC M1 review N2).
func setPeerPAT(req *http.Request, pat string) {
	if pat == "" || req == nil || isLinkURL(req.URL) {
		return
	}
	req.Header.Set("Authorization", "Bearer "+pat)
}

// isLinkURL reports whether u names a node at a link address. The host
// matches in any case: the link's dial hook lower-cases it
// (linkNodeFromAddr), so a host in upper case is dialed over the link too
// and must not get the PAT (#1946 item 2). It matches every host the hook
// routes, and also a link name the hook would not route (a label that is
// not hex); such a name never resolves (.invalid), so leaving the PAT off
// it costs nothing.
func isLinkURL(u *url.URL) bool {
	return u != nil && strings.HasSuffix(strings.ToLower(u.Hostname()), linkHostSuffix)
}

// Headers for a forward of a request this node accepted from a local tool
// with its node-local token (pkg/api): that token means nothing on the
// peer, so StampForward drops the request's credential and the edge vouches
// for the call as itself.
const (
	// HeaderCaller says who a forward speaks for when it carries no user
	// credential. Its one value is CallerNode: the edge node itself. Like
	// every X-Cluster-* header it is honoured only from a live mTLS peer.
	HeaderCaller = "X-Cluster-Caller"
	CallerNode   = "node"
	// HeaderOnBehalfOf and HeaderOnBehalfOwner ride a forward the edge node
	// speaks for on behalf of a caller it authenticated itself, with no
	// AerolVM credential to pass on: the agent-sandbox API's Kubernetes user
	// (C17), whom the edge checked through the Kubernetes API's RBAC. The
	// peer grants such a call exactly that caller's access, one owner with
	// the runner role, never the node's own fleet-wide access: a node that
	// may already speak for itself gains nothing by naming someone narrower.
	HeaderOnBehalfOf    = "X-Cluster-On-Behalf-Of"
	HeaderOnBehalfOwner = "X-Cluster-On-Behalf-Owner"
)

type internalPeerCtxKey struct{}

// ContextWithInternalPeer marks ctx as a request the internal listener
// took from the live, admitted peer nodeID. Only the internal listener
// calls it, after authorizePeerRequest.
func ContextWithInternalPeer(ctx context.Context, nodeID string) context.Context {
	return context.WithValue(ctx, internalPeerCtxKey{}, nodeID)
}

// InternalPeerFromContext is the peer ContextWithInternalPeer recorded.
func InternalPeerFromContext(ctx context.Context) (string, bool) {
	id, ok := ctx.Value(internalPeerCtxKey{}).(string)
	return id, ok && id != ""
}

type localCallerCtxKey struct{}

// ContextWithLocalCaller marks a request this node accepted with its
// node-local token, so a forward of it carries no credential (StampForward).
func ContextWithLocalCaller(ctx context.Context) context.Context {
	return context.WithValue(ctx, localCallerCtxKey{}, true)
}

// LocalCallerFromContext reports whether ContextWithLocalCaller marked ctx.
func LocalCallerFromContext(ctx context.Context) bool {
	local, _ := ctx.Value(localCallerCtxKey{}).(bool)
	return local
}

// forwardsPATToLink reports a forward of an operator or node caller, whose
// credential is the PAT, to a node at a link address.
func forwardsPATToLink(out *http.Request, access controlplane.Access) bool {
	switch access.Principal.Kind {
	case controlplane.PrincipalOperator, controlplane.PrincipalNode:
		return isLinkURL(out.URL)
	}
	return false
}

// dropCredentials removes every place a caller's credential rides in a
// forward: Authorization, X-API-KEY, and the token a WebSocket handshake
// carries after the sandbox.bearer subprotocol (pkg/api/apihttp
// BearerToken reads all three). The subprotocol marker stays, so the
// upgrade still negotiates. Before #1946 item 1, a browser's bearer in the
// subprotocol rode a forward that had dropped the other two: to a link
// node, the operator PAT reached the customer's network; to a peer, a
// local tool's node-local token rode along, and the peer, which reads a
// bearer before the node marker, refused the call.
func dropCredentials(h http.Header) {
	h.Del("Authorization")
	h.Del("X-API-KEY")
	toolboxwire.StripBearerSubprotocol(h)
}

// stampCaller is StampForward's credential step. A request a local tool
// made with this node's own token loses its credential, which no peer would
// accept, and says the edge node speaks for it. Such a request reaches here
// only on a route the node-forward list takes: every forward path refused
// the rest before it stamped (local_tool_forwards.go, #2406). Any other
// forward keeps the user's credential and never carries the marker, so an
// edge that dropped a credential by mistake gets a 401 from the peer, not
// node powers.
func stampCaller(out *http.Request, access controlplane.Access) {
	out.Header.Del(HeaderOnBehalfOf)
	out.Header.Del(HeaderOnBehalfOwner)
	if access.Principal.Kind == controlplane.PrincipalKubernetes {
		// The caller has no credential a peer could check; the edge speaks
		// for the call and names whom for (HeaderOnBehalfOf).
		dropCredentials(out.Header)
		out.Header.Set(HeaderCaller, CallerNode)
		out.Header.Set(HeaderOnBehalfOf, access.Principal.ID)
		out.Header.Set(HeaderOnBehalfOwner, access.Identity.OwnerRef)
		return
	}
	if forwardsPATToLink(out, access) {
		// The operator PAT (or a peer's) never goes into the customer's
		// network: a node behind the link takes this node's certificate
		// as the caller instead, the same way setPeerPAT's calls reach it.
		// A customer's own token still follows (BYOC M1 review r3, N2).
		//
		// A design point (#1946 item 5): the link node takes such a call as
		// node:<this node>, so a worker's or gateway's call forwarded this
		// way runs there with this server's access, which is wider than the
		// worker's own. That is sound because this edge has already
		// authorized the exact request for its real caller, and the link
		// node only carries out that request. It is why the routes a worker
		// or gateway may call through an orchestrator must stay few: each
		// one is a request a narrower caller can have run with a server's
		// access behind the link.
		dropCredentials(out.Header)
		out.Header.Set(HeaderCaller, CallerNode)
		return
	}
	if !LocalCallerFromContext(out.Context()) {
		out.Header.Del(HeaderCaller)
		return
	}
	dropCredentials(out.Header)
	out.Header.Set(HeaderCaller, CallerNode)
}
