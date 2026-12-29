package cluster

import (
	"errors"
	"log/slog"
	"net"
	"net/http"
	"net/http/httputil"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"

	"github.com/aerol-ai/microvm/pkg/auditlog"
)

// proxyCache caches one ReverseProxy per peer identity and URL. The transport
// is supplied by the node-pinned HTTP client cache so connection reuse never
// crosses peer identities.
type proxyCache struct {
	mu      sync.RWMutex
	proxies map[string]*httputil.ReverseProxy
	// logger gets the forwards that failed, with the peer's URL and the
	// error, which the caller's answer leaves out; lastFailLogUnix spaces
	// those lines out (logPeerFailure), so a peer that is down while
	// clients keep calling leaves one line per gap, not one per request.
	logger          *slog.Logger
	lastFailLogUnix atomic.Int64
}

func newProxyCache(logger *slog.Logger) *proxyCache {
	return &proxyCache{proxies: make(map[string]*httputil.ReverseProxy), logger: logger}
}

// logForwardFailure logs a forward to peerURL that failed in transport.
func (pc *proxyCache) logForwardFailure(peerURL string, err error) {
	if pc == nil {
		return
	}
	logPeerFailure(pc.logger, &pc.lastFailLogUnix, "cluster: a forward to another node failed", peerURL, err)
}

// writeForwardFailure answers a forward to another node that failed in
// transport, in fixed words: the error and the peer's URL name internal
// addresses, so they go to this node's log, not to the caller. A forward
// that never left this node (the dial failed) is a 503 with Retry-After:
// no peer ran the call, so the caller may retry any call, even one that
// must not run twice (the SDKs retry an exec, a move or a copy only on a
// 429 or a 503). Any other failure is a 502, as before: the peer may have
// run the call, and the SDKs retry a 502 only for calls safe to repeat.
func writeForwardFailure(w http.ResponseWriter, err error) {
	if neverReachedPeer(err) {
		w.Header().Set("Retry-After", strconv.Itoa(LeaderChangeRetryAfterSeconds))
		http.Error(w, "cluster: the forward to another cluster node did not reach it; retry shortly", http.StatusServiceUnavailable)
		return
	}
	http.Error(w, "cluster: the forward to another cluster node failed; the call may have run", http.StatusBadGateway)
}

// invalidate drops every proxy pinned to nodeID. Called when gossip reports a
// peer gone, alongside the per-node HTTP client eviction: without it the map
// kept one ReverseProxy per (node, URL) pair for every peer the process had
// ever forwarded to, retired nodes and superseded URLs included.
func (pc *proxyCache) invalidate(nodeID string) {
	if pc == nil {
		return
	}
	nodeID = strings.TrimSpace(nodeID)
	if nodeID == "" {
		return
	}
	prefix := nodeID + "\x00"
	pc.mu.Lock()
	defer pc.mu.Unlock()
	for key := range pc.proxies {
		if strings.HasPrefix(key, prefix) {
			delete(pc.proxies, key)
		}
	}
}

// getForPeer keeps the cache identity-bound: the same URL reached for a
// different expected node must not reuse a transport pinned to another leaf.
func (pc *proxyCache) getForPeer(nodeID, baseURL string, rt http.RoundTripper) (*httputil.ReverseProxy, error) {
	if strings.TrimSpace(nodeID) == "" {
		return nil, errors.New("cluster: peer node id required")
	}
	if err := validatePeerInternalURL(baseURL); err != nil {
		return nil, err
	}
	if rt == nil {
		return nil, errors.New("cluster: peer mTLS transport unavailable")
	}
	cacheKey := strings.TrimSpace(nodeID) + "\x00" + baseURL
	pc.mu.RLock()
	if p, ok := pc.proxies[cacheKey]; ok {
		pc.mu.RUnlock()
		return p, nil
	}
	pc.mu.RUnlock()

	pc.mu.Lock()
	defer pc.mu.Unlock()
	if p, ok := pc.proxies[cacheKey]; ok {
		return p, nil
	}
	rp, err := newPeerReverseProxy(baseURL, rt, pc)
	if err != nil {
		return nil, err
	}
	pc.proxies[cacheKey] = rp
	return rp, nil
}

// newPeerReverseProxy is the reverse proxy every forward to a peer uses:
// it stamps the forward markers and records a failed forward at the edge.
// pc, when set, logs a failed forward (its own may be nil: a caller that
// sets its own ErrorHandler logs for itself).
//
// It uses Rewrite, never a Director. The proxy removes every header the
// client's Connection header names, and it does that after a Director but
// before Rewrite. So with a Director a client could remove what the
// Director had just set, such as the forward marker. Here the markers are
// set after that step, and a client can remove only its own headers.
func newPeerReverseProxy(baseURL string, rt http.RoundTripper, pc *proxyCache) (*httputil.ReverseProxy, error) {
	target, err := url.Parse(baseURL)
	if err != nil {
		return nil, err
	}
	return &httputil.ReverseProxy{
		Rewrite: func(pr *httputil.ProxyRequest) {
			pr.Out.URL.Scheme = target.Scheme
			pr.Out.URL.Host = target.Host
			pr.Out.Host = target.Host
			// The query goes on as the client sent it, as it did with a
			// Director: Rewrite would drop the parameters Go cannot parse.
			pr.Out.URL.RawQuery = pr.In.URL.RawQuery
			keepClusterHeaders(pr)
			keepForwardedHeaders(pr)
			// Mark forwarded so the receiving node can detect a forwarding
			// loop (would happen if its placement view is stale and it
			// thinks the request belongs back at us). Receiver returns 421
			// if it sees the header AND would forward again. StampForward
			// also carries the selected team and the correlation id, the
			// same markers every other forward path sets.
			stampForwardFromContext(pr.Out)
		},
		Transport: rt,
		ErrorHandler: func(w http.ResponseWriter, r *http.Request, err error) {
			// The peer never ran the call, so it wrote no record: the edge
			// records the failed forward instead (§5.9).
			auditlog.MarkForwardFailed(r.Context())
			// A client that went away is not a peer failure.
			if r.Context().Err() == nil {
				pc.logForwardFailure(baseURL, err)
			}
			writeForwardFailure(w, err)
		},
	}, nil
}

// keepClusterHeaders puts back the X-Cluster-* headers the edge set on the
// inbound request before it forwarded it (the create target pair, the
// template and list markers, this node's id) when the client named them in
// Connection. The edge set them, or a live peer did: pkg/api refuses an
// X-Cluster-* header from anyone else before any handler runs.
func keepClusterHeaders(pr *httputil.ProxyRequest) {
	for name, values := range pr.In.Header {
		if strings.HasPrefix(name, clusterHeaderPrefix) {
			pr.Out.Header[name] = slices.Clone(values)
		}
	}
}

// clusterHeaderPrefix starts every cluster control header, in Go's
// canonical form (the form http.Header keys take).
const clusterHeaderPrefix = "X-Cluster-"

// keepForwardedHeaders sends X-Forwarded-For, X-Forwarded-Host,
// X-Forwarded-Proto and Forwarded as a Director-mode proxy did: Rewrite
// removes them all, and the peer reads them (Daytona's base URL takes
// X-Forwarded-Host and X-Forwarded-Proto). A header the client named in
// Connection stays removed, as before; X-Forwarded-For gains this hop's
// client address.
func keepForwardedHeaders(pr *httputil.ProxyRequest) {
	for _, name := range []string{"Forwarded", "X-Forwarded-Host", "X-Forwarded-Proto"} {
		if v, ok := pr.In.Header[name]; ok && !namedInConnection(pr.In.Header, name) {
			pr.Out.Header[name] = slices.Clone(v)
		}
	}
	var prior []string
	if !namedInConnection(pr.In.Header, "X-Forwarded-For") {
		prior = pr.In.Header["X-Forwarded-For"]
	}
	clientIP, _, err := net.SplitHostPort(pr.In.RemoteAddr)
	switch {
	case err == nil && len(prior) > 0:
		pr.Out.Header.Set("X-Forwarded-For", strings.Join(prior, ", ")+", "+clientIP)
	case err == nil:
		pr.Out.Header.Set("X-Forwarded-For", clientIP)
	case len(prior) > 0:
		pr.Out.Header["X-Forwarded-For"] = slices.Clone(prior)
	}
}

// namedInConnection reports whether h's Connection header names the header
// name: a comma-separated token list, compared without case.
func namedInConnection(h http.Header, name string) bool {
	for _, v := range h["Connection"] {
		for _, token := range strings.Split(v, ",") {
			if strings.EqualFold(strings.TrimSpace(token), name) {
				return true
			}
		}
	}
	return false
}

// ForwardHTTP reverse-proxies r to target and writes the response into w. The
// caller's credential goes on as it came (httputil.ReverseProxy passes
// headers through; it removes only hop-by-hop ones, and those the client
// named in Connection, which pkg/api refuses for a credential).
//
// NodeID and InternalURL are required. The proxy transport is taken from the
// per-peer client cache, which pins the TLS leaf to node:<NodeID>.
//
// Forwarding loops are detected by the X-Cluster-Forwarded header and returned
// as 421 Misdirected Request so clients retry against a refreshed placement.
//
// IMPORTANT: a hard network/TLS failure on the internal channel must NOT
// silently fall back to the public path — that would defeat the cert-pinned
// security promise B3 is meant to enforce. The reverse proxy's ErrorHandler
// answers such failures in fixed words (writeForwardFailure): a 503 with
// Retry-After when the dial failed, so the call never left this node, and
// a 502 otherwise, as the peer may have run it.
func (c *Cluster) ForwardHTTP(target Endpoint, w http.ResponseWriter, r *http.Request) {
	SetPeerNodeIDHeader(r, c.nodeID)
	forwardHTTPWithMetrics(c.mtlsProxies, c.ClientForPeer, target, w, r)
}

// NewPeerForwarder returns the forward ForwardHTTP runs, for node selfNodeID
// over peerClient's node-pinned clients, with a proxy cache of its own. It
// is for code that holds peer clients but no Cluster: pkg/api's tests send
// a request through the real peer proxy with it.
func NewPeerForwarder(selfNodeID string, peerClient func(nodeID string) *http.Client) func(Endpoint, http.ResponseWriter, *http.Request) {
	proxies := newProxyCache(nil)
	return func(target Endpoint, w http.ResponseWriter, r *http.Request) {
		SetPeerNodeIDHeader(r, selfNodeID)
		forwardHTTPWithMetrics(proxies, peerClient, target, w, r)
	}
}

func forwardHTTPWithMetrics(mtlsProxies *proxyCache, peerClient func(string) *http.Client, target Endpoint, w http.ResponseWriter, r *http.Request) {
	// A local tool's call this node's own token cannot carry there stays
	// here, before it counts as a forward (local_tool_forwards.go).
	if refuseLocalToolForwardTo(w, r, target) {
		return
	}
	var err error
	done := beginOwnerForward()
	defer func() { done(err) }()
	if r.Header.Get(HeaderForwarded) == "1" {
		// Loop detection: someone forwarded to us, and we're about to forward
		// onward. Return 421 so the original client retries with fresh
		// placement info instead of bouncing forever.
		err = errors.New("cluster: forwarding loop detected")
		RecordOwnerForwardStale()
		http.Error(w, "cluster: forwarding loop detected", http.StatusMisdirectedRequest)
		return
	}
	if mtlsProxies == nil || peerClient == nil || strings.TrimSpace(target.NodeID) == "" || strings.TrimSpace(target.InternalURL) == "" {
		err = ErrPeerInternalURLRequired
		recordOwnerForwardTargetMiss("node_bound_internal_url_required")
		http.Error(w, ErrPeerInternalURLRequired.Error(), http.StatusServiceUnavailable)
		return
	}
	client := peerClient(target.NodeID)
	if client == nil || client.Transport == nil {
		err = errors.New("cluster: node-pinned mTLS client unavailable")
		recordOwnerForwardTargetMiss("peer_client_unavailable")
		http.Error(w, err.Error(), http.StatusServiceUnavailable)
		return
	}
	err = servePeerProxy(mtlsProxies, target.NodeID, target.InternalURL, client.Transport, w, r)
}

func servePeerProxy(cache *proxyCache, nodeID, baseURL string, transport http.RoundTripper, w http.ResponseWriter, r *http.Request) error {
	if err := validatePeerInternalURL(baseURL); err != nil {
		http.Error(w, ErrPeerInternalURLInvalid.Error(), http.StatusBadGateway)
		return err
	}
	proxy, err := cache.getForPeer(nodeID, baseURL, transport)
	if err != nil {
		// The parse error quotes the URL, an internal address: the caller
		// (forwardHTTPWithMetrics) records err; the answer stays fixed.
		http.Error(w, "cluster: another cluster node's internal address is invalid", http.StatusBadGateway)
		return err
	}
	proxy.ServeHTTP(w, r)
	return nil
}
