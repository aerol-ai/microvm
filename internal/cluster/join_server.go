package cluster

import (
	"container/list"
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"net/http"
	"net/netip"
	"strings"
	"sync"
	"time"

	"github.com/pires/go-proxyproto"
	"golang.org/x/time/rate"
)

// The join listener (plans/kubectl-style-cluster-ops.md eng D3): its own
// port, 7003, on server nodes only. It presents this server's node cert
// (signed by the cluster CA, which is what --ca-cert-hash pins), asks for no
// client cert, and serves exactly three paths. 7002 is untouched and keeps
// demanding a client cert on every connection, so nothing there can be
// reached without one.
//
// Every call is rate-limited per source address, and every call that passes
// the limiter is audited, success or failure. A refused-by-limit call is
// counted (aerolvm_join_attempts_total{reason="rate_limited"}) but not
// audited, so a spray cannot fill the audit log.
//
// The source is the TCP peer, unless the peer is one of the trusted proxies
// (SB_CLUSTER_JOIN_TRUSTED_PROXIES, #2785): a TLS-passthrough proxy, such as
// a managed cell's link routers, whose every connection must start with a
// PROXY protocol v2 header. The source is then the header's, and the audit
// names the proxy beside it. With no trusted proxy, no header is read at
// all: the listener is the same as before.

// joinService is what the listener calls; *Cluster implements it.
type joinService interface {
	ClusterInfo(tokenID string) (ClusterInfo, error)
	Join(ctx context.Context, req JoinRequest, source netip.Addr) (JoinResponse, error)
	JoinPreflight(ctx context.Context, req PreflightRequest, source netip.Addr) (PreflightResponse, error)
	JoinByCert(ctx context.Context, leaf *x509.Certificate, req JoinByCertRequest, source netip.Addr) (JoinResponse, error)
}

// Limits on the join listener.
const (
	// joinRatePerSecond / joinRateBurst: per source address. A NAT gateway
	// in front of an autoscaling group shares one address, so the burst
	// fits a scale-out step; a token sprayer still gets ~1 guess a second.
	joinRatePerSecond = 1
	joinRateBurst     = 20
	// joinRateMaxSources bounds the limiter's memory. Past it the source
	// seen longest ago is forgotten (it gets a fresh bucket if it comes
	// back) instead of refusing the new one: refusing let anyone holding
	// many addresses lock every real joiner out (J13).
	joinRateMaxSources = 10_000
	joinRateIdle       = 10 * time.Minute
	// joinRateIPv6Prefix groups IPv6 sources: one host or site is handed
	// at least a /64, so a bucket per address would give it 2^64 buckets.
	joinRateIPv6Prefix = 64
	// joinMaxBody caps a join body: a CSR and a token are a few KiB.
	joinMaxBody = 64 << 10
	// joinRequestTimeout bounds one join, dial-back and Raft write included.
	joinRequestTimeout = 30 * time.Second
)

// joinProxyHeaderTimeout bounds the read of a trusted proxy's PROXY
// header. The routers send it first and at once; a header that comes
// slowly holds only its own connection, for this long, and never the
// accept loop (the header is read on the connection's own goroutine). A
// variable for the test that shows it.
var joinProxyHeaderTimeout = 5 * time.Second

// JoinAuditEvent is one join call for the audit log. It never carries the
// token's secret: only its public id.
type JoinAuditEvent struct {
	Route  string
	Result string // "success" or "failure"
	Reason string
	Source string
	// Proxy is the trusted proxy the call came through (its own address),
	// or empty for a call straight to the listener (#2785).
	Proxy   string
	TokenID string
	NodeID  string
	Role    string
}

// JoinAuditRecorder is the optional half of SandboxRecreator that writes
// join records (internal/service). Like FailoverRefusalRecorder, the
// cluster package only calls it.
type JoinAuditRecorder interface {
	RecordClusterJoin(JoinAuditEvent)
}

type joinServer struct {
	srv      *http.Server
	listener net.Listener
	svc      joinService
	limiter  *joinRateLimiter
	audit    func(JoinAuditEvent)
	logger   *slog.Logger
	// pins is the role-pins check on a by-certificate caller's chains
	// (ca_pins.go). The join port asks for no client certificate, so its
	// TLS config cannot refuse one; the handler does, before admitting.
	pins func([][]*x509.Certificate) error
}

// joinTLSConfig serves this node's cert and asks for no client cert. In
// external-CA mode it verifies one when given, against the bank's CA: a
// join by certificate is that certificate (JoinByCertPath), and a caller
// with none still reaches the token paths, which refuse in that mode.
func joinTLSConfig(ct *ClusterTLS, externalCA bool) *tls.Config {
	cfg := &tls.Config{
		GetCertificate: func(*tls.ClientHelloInfo) (*tls.Certificate, error) {
			return ct.certificateForHandshake()
		},
		ClientAuth: tls.NoClientCert,
		MinVersion: tls.VersionTLS12,
	}
	if externalCA {
		cfg.ClientAuth, cfg.ClientCAs = tls.VerifyClientCertIfGiven, ct.roots()
	}
	return cfg
}

// startJoinServer binds addr and serves the join paths.
func startJoinServer(addr string, ct *ClusterTLS, svc joinService, audit func(JoinAuditEvent), logger *slog.Logger) (*joinServer, error) {
	return startJoinServerMode(addr, ct, svc, audit, logger, false)
}

// startJoinServerMode is startJoinServer, in external-CA mode or not.
func startJoinServerMode(addr string, ct *ClusterTLS, svc joinService, audit func(JoinAuditEvent), logger *slog.Logger, externalCA bool) (*joinServer, error) {
	return startJoinServerWith(addr, ct, svc, audit, logger, joinServerOptions{externalCA: externalCA})
}

// joinServerOptions are the join listener's settings.
type joinServerOptions struct {
	externalCA bool
	// trustedProxies are the peers whose connections must start with a
	// PROXY protocol v2 header (config ClusterJoinTrustedProxies). Empty:
	// no header is read.
	trustedProxies []netip.Prefix
	// proxyHeaderOptional lets a trusted peer connect without the header,
	// as its own address (config ClusterJoinProxyHeader optional): for the
	// rollout, before the proxies send it.
	proxyHeaderOptional bool
}

// startJoinServerWith binds addr and serves the join paths with opts.
func startJoinServerWith(addr string, ct *ClusterTLS, svc joinService, audit func(JoinAuditEvent), logger *slog.Logger, opts joinServerOptions) (*joinServer, error) {
	if ct == nil {
		return nil, errors.New("cluster join server: TLS material required")
	}
	s := &joinServer{svc: svc, limiter: newJoinRateLimiter(), audit: audit, logger: logger, pins: ct.checkPeerChains}
	tcp, err := net.Listen("tcp", addr)
	if err != nil {
		return nil, fmt.Errorf("cluster join server: listen on %q: %w", addr, err)
	}
	inner := tcp
	if len(opts.trustedProxies) > 0 {
		inner = joinProxyListener(tcp, opts.trustedProxies, opts.proxyHeaderOptional)
	}
	ln := ct.tlsListener(inner, joinTLSConfig(ct, opts.externalCA))
	s.listener = ln
	s.srv = &http.Server{
		Handler:           s.handler(),
		ReadHeaderTimeout: 10 * time.Second,
		ReadTimeout:       30 * time.Second,
		WriteTimeout:      joinRequestTimeout + 10*time.Second,
		IdleTimeout:       30 * time.Second,
		MaxHeaderBytes:    16 << 10,
		ConnContext:       joinConnContext,
	}
	go func() {
		if err := s.srv.Serve(ln); err != nil && !errors.Is(err, http.ErrServerClosed) && logger != nil {
			logger.Warn("cluster join server stopped", "error", err)
		}
	}()
	if logger != nil {
		logger.Info("cluster join listener up (TLS, no client cert, join paths only)", "addr", ln.Addr().String(),
			"trusted_proxies", len(opts.trustedProxies), "proxy_header_optional", opts.proxyHeaderOptional)
	}
	return s, nil
}

// joinProxyListener reads a PROXY protocol v2 header on every connection
// from a trusted proxy, and refuses a connection that comes without one:
// the routers always send it, so a trusted peer without it is a path
// around them, whose calls would all share the router's bucket. With
// optional, a trusted peer may leave it out, and is then its own address,
// as before: the rollout sets the ranges first, then turns the proxies'
// header on, then makes it required, and no join is refused on the way.
// Any other peer connects as before, and is refused if it sends a header,
// in both modes: only a trusted proxy may say whose call it carries.
func joinProxyListener(ln net.Listener, trusted []netip.Prefix, optional bool) net.Listener {
	trustedPolicy := proxyproto.REQUIRE
	if optional {
		trustedPolicy = proxyproto.USE
	}
	return &proxyproto.Listener{
		Listener: ln,
		ConnPolicy: func(o proxyproto.ConnPolicyOptions) (proxyproto.Policy, error) {
			if joinPeerTrusted(o.Upstream, trusted) {
				return trustedPolicy, nil
			}
			return proxyproto.REJECT, nil
		},
		ValidateHeader:    validJoinProxyHeader,
		ReadHeaderTimeout: joinProxyHeaderTimeout,
	}
}

// joinPeerTrusted is whether a connection's TCP peer is a trusted proxy.
func joinPeerTrusted(peer net.Addr, trusted []netip.Prefix) bool {
	if peer == nil {
		return false
	}
	ap, err := netip.ParseAddrPort(peer.String())
	if err != nil {
		return false
	}
	ip := ap.Addr().Unmap()
	for _, p := range trusted {
		if p.Contains(ip) {
			return true
		}
	}
	return false
}

// validJoinProxyHeader takes a version 2 PROXY header for a TCP
// connection only. A v1 header is refused (the routers send v2), and so is
// LOCAL, which names no caller: every call would be the proxy's own. TLVs
// are ignored: only the addresses are read (Caddy-l4's v2 sends none).
func validJoinProxyHeader(h *proxyproto.Header) error {
	switch {
	case h == nil:
		return errors.New("join listener: no PROXY header")
	case h.Version != 2:
		return fmt.Errorf("join listener: a PROXY protocol v%d header; only v2 is taken", h.Version)
	case !h.Command.IsProxy():
		return errors.New("join listener: a PROXY header with no caller (LOCAL)")
	case !h.TransportProtocol.IsStream():
		return errors.New("join listener: a PROXY header for a connection that is not TCP")
	}
	return nil
}

// joinConnKey keys a connection's PROXY-aware layer in its context.
type joinConnKey struct{}

// joinConnContext keeps the connection under TLS in the request context,
// so a handler can name the proxy (joinProxyAddr). It reads nothing:
// http.Server calls it on its accept loop, and a header read there would
// let one slow sender hold every other connection.
func joinConnContext(ctx context.Context, c net.Conn) context.Context {
	if tc, ok := c.(*tls.Conn); ok {
		if pc, ok := tc.NetConn().(*proxyproto.Conn); ok {
			return context.WithValue(ctx, joinConnKey{}, pc)
		}
	}
	return ctx
}

// joinProxyAddr is the address of the trusted proxy r came through, or the
// zero Addr for a call straight to the listener. By the time a handler
// runs, the header has been read (the TLS handshake came after it).
func joinProxyAddr(r *http.Request) netip.Addr {
	pc, ok := r.Context().Value(joinConnKey{}).(*proxyproto.Conn)
	if !ok || pc.ProxyHeader() == nil {
		return netip.Addr{}
	}
	ap, err := netip.ParseAddrPort(pc.Raw().RemoteAddr().String())
	if err != nil {
		return netip.Addr{}
	}
	return ap.Addr().Unmap()
}

// handler is the whole surface: four paths, everything else 404.
func (s *joinServer) handler() http.Handler {
	mux := http.NewServeMux()
	s.registerRoutes(mux)
	return mux
}

// registerRoutes mounts the join paths on mux; the route-table test lists
// them through here (route_wall.go).
func (s *joinServer) registerRoutes(mux routeMux) {
	mux.Handle("GET "+JoinClusterInfoPath, s.limited(s.clusterInfo))
	mux.Handle("POST "+JoinPath, s.limited(s.join))
	mux.Handle("POST "+JoinPreflightPath, s.limited(s.preflight))
	mux.Handle("POST "+JoinByCertPath, s.limited(s.joinByCert))
	mux.Handle("/", http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		writeJoinJSON(w, http.StatusNotFound, joinErrorBody{Reason: "not_found", Error: "not found: the join port serves only " + JoinClusterInfoPath + ", " + JoinPath + ", " + JoinPreflightPath + " and " + JoinByCertPath})
	}))
}

func (s *joinServer) Addr() string { return s.listener.Addr().String() }

// Close stops the listener, letting in-flight joins finish for up to 5 s.
func (s *joinServer) Close() error {
	if s == nil || s.srv == nil {
		return nil
	}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	return s.srv.Shutdown(ctx)
}

// sourceAddr is the caller's address: the TCP peer, or, through a trusted
// proxy, the PROXY header's source (the connection's RemoteAddr is that
// already). No HTTP forwarded header is ever read.
func sourceAddr(r *http.Request) netip.Addr {
	ap, err := netip.ParseAddrPort(r.RemoteAddr)
	if err != nil {
		return netip.Addr{}
	}
	return ap.Addr().Unmap()
}

func (s *joinServer) limited(next func(http.ResponseWriter, *http.Request, netip.Addr)) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		src := sourceAddr(r)
		if !src.IsValid() || !s.limiter.allow(src) {
			if r.URL.Path == JoinPath {
				recordJoinAttempt("failure", "rate_limited")
			}
			w.Header().Set("Retry-After", "1")
			writeJoinJSON(w, http.StatusTooManyRequests, joinErrorBody{Reason: "rate_limited", Error: "too many join calls from this address"})
			return
		}
		r.Body = http.MaxBytesReader(w, r.Body, joinMaxBody)
		next(w, r, src)
	}
}

func (s *joinServer) clusterInfo(w http.ResponseWriter, r *http.Request, src netip.Addr) {
	tokenID := strings.TrimSpace(r.URL.Query().Get("token_id"))
	ev := joinEvent(JoinClusterInfoPath, r, src)
	ev.TokenID = tokenID
	if !ValidJoinTokenID(tokenID) {
		s.fail(w, ev, fmt.Errorf("%w: token_id must be the 6-character id before the dot", ErrJoinBadRequest), nil)
		return
	}
	info, err := s.svc.ClusterInfo(tokenID)
	if err != nil {
		s.fail(w, ev, err, nil)
		return
	}
	s.succeed(w, ev, info)
}

func (s *joinServer) join(w http.ResponseWriter, r *http.Request, src netip.Addr) {
	ev := joinEvent(JoinPath, r, src)
	var req JoinRequest
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		s.fail(w, ev, fmt.Errorf("%w: invalid JSON body", ErrJoinBadRequest), nil)
		return
	}
	ev.TokenID, ev.NodeID, ev.Role = publicTokenID(req.Token), strings.TrimSpace(req.NodeID), strings.TrimSpace(req.Role)
	ctx, cancel := context.WithTimeout(r.Context(), joinRequestTimeout)
	defer cancel()
	resp, err := s.svc.Join(ctx, req, src)
	if err != nil {
		var dbe *JoinDialBackError
		var results []DialBackResult
		if errors.As(err, &dbe) {
			results = dbe.Results
		}
		s.fail(w, ev, err, results)
		return
	}
	ev.Role = resp.Role
	if resp.Replay {
		ev.Reason = "replay"
	}
	s.succeed(w, ev, resp)
}

// joinByCert is a join by certificate: the client certificate, verified by
// the handshake against the bank's CA, is the credential.
func (s *joinServer) joinByCert(w http.ResponseWriter, r *http.Request, src netip.Addr) {
	ev := joinEvent(JoinByCertPath, r, src)
	if r.TLS == nil || len(r.TLS.VerifiedChains) == 0 || len(r.TLS.PeerCertificates) == 0 {
		s.fail(w, ev, ErrJoinCertRequired, nil)
		return
	}
	leaf := r.TLS.PeerCertificates[0]
	ev.NodeID = ExtractPeerNodeID(leaf)
	if s.pins != nil {
		if err := s.pins(r.TLS.VerifiedChains); err != nil {
			s.fail(w, ev, err, nil)
			return
		}
	}
	var req JoinByCertRequest
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		s.fail(w, ev, fmt.Errorf("%w: invalid JSON body", ErrJoinBadRequest), nil)
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), joinRequestTimeout)
	defer cancel()
	resp, err := s.svc.JoinByCert(ctx, leaf, req, src)
	if err != nil {
		var dbe *JoinDialBackError
		var results []DialBackResult
		if errors.As(err, &dbe) {
			results = dbe.Results
		}
		s.fail(w, ev, err, results)
		return
	}
	ev.Role = resp.Role
	if resp.Replay {
		ev.Reason = "replay"
	}
	s.succeed(w, ev, resp)
}

func (s *joinServer) preflight(w http.ResponseWriter, r *http.Request, src netip.Addr) {
	ev := joinEvent(JoinPreflightPath, r, src)
	var req PreflightRequest
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		s.fail(w, ev, fmt.Errorf("%w: invalid JSON body", ErrJoinBadRequest), nil)
		return
	}
	ev.TokenID, ev.Role, ev.NodeID = publicTokenID(req.Token), strings.TrimSpace(req.Role), strings.TrimSpace(req.NodeID)
	ctx, cancel := context.WithTimeout(r.Context(), joinRequestTimeout)
	defer cancel()
	resp, err := s.svc.JoinPreflight(ctx, req, src)
	if err != nil {
		s.fail(w, ev, err, nil)
		return
	}
	ev.Role = resp.Role
	if !resp.OK {
		ev.Reason = "dial_back"
		if resp.NodeIDInUse {
			ev.Reason = "node_id_in_use"
		}
		s.record(ev, "failure")
	} else {
		s.record(ev, "success")
	}
	writeJoinJSON(w, http.StatusOK, resp)
}

// publicTokenID is the id half of a token, for audit; never the secret.
func publicTokenID(token string) string {
	id, _, _ := strings.Cut(strings.TrimSpace(token), ".")
	if ValidJoinTokenID(id) {
		return id
	}
	return ""
}

// joinEvent starts the audit event of a call on route: its source, and
// the trusted proxy it came through, if any.
func joinEvent(route string, r *http.Request, src netip.Addr) JoinAuditEvent {
	ev := JoinAuditEvent{Route: route, Source: src.String()}
	if p := joinProxyAddr(r); p.IsValid() {
		ev.Proxy = p.String()
	}
	return ev
}

func (s *joinServer) succeed(w http.ResponseWriter, ev JoinAuditEvent, body any) {
	if ev.Reason == "" {
		ev.Reason = "ok"
	}
	s.record(ev, "success")
	writeJoinJSON(w, http.StatusOK, body)
}

// joinErrorBody is a refusal on the join port.
type joinErrorBody struct {
	Error    string           `json:"error"`
	Reason   string           `json:"reason"`
	DialBack []DialBackResult `json:"dial_back,omitempty"`
}

func (s *joinServer) fail(w http.ResponseWriter, ev JoinAuditEvent, err error, results []DialBackResult) {
	ev.Reason = JoinReason(err)
	s.record(ev, "failure")
	writeJoinJSON(w, JoinErrorStatus(err), joinErrorBody{Error: err.Error(), Reason: ev.Reason, DialBack: results})
}

// record counts, logs and audits one call.
func (s *joinServer) record(ev JoinAuditEvent, result string) {
	ev.Result = result
	if ev.Route == JoinPath || ev.Route == JoinByCertPath {
		recordJoinAttempt(result, ev.Reason)
	}
	if s.logger != nil {
		s.logger.Info("cluster: join call", "route", ev.Route, "result", result, "reason", ev.Reason,
			"source", ev.Source, "proxy", ev.Proxy, "token_id", ev.TokenID, "node_id", ev.NodeID, "role", ev.Role)
	}
	if s.audit != nil {
		s.audit(ev)
	}
}

// JoinErrorStatus maps a join refusal to its HTTP status.
func JoinErrorStatus(err error) int {
	switch {
	case errors.Is(err, ErrJoinBadRequest), errors.Is(err, ErrJoinNodeIDInvalid), errors.Is(err, ErrJoinTokenFormat),
		errors.Is(err, ErrJoinTTLInvalid):
		return http.StatusBadRequest
	case errors.Is(err, ErrJoinTokenInvalid), errors.Is(err, ErrJoinTokenExpired), errors.Is(err, ErrJoinTokenUsed),
		errors.Is(err, ErrJoinRoleMismatch), errors.Is(err, ErrJoinKeyRevoked), errors.Is(err, ErrJoinTTLNeedsWrappedCustody),
		errors.Is(err, ErrPeerNotServer), errors.Is(err, ErrJoinRemoteRole), errors.Is(err, ErrJoinFlatOnControlOnly),
		errors.Is(err, ErrCAPinRefused), errors.Is(err, ErrCellWorkerLimit):
		return http.StatusForbidden
	case errors.Is(err, ErrNodeIDInUse), errors.Is(err, ErrJoinKeyInUse), errors.Is(err, ErrClusterVersion),
		errors.Is(err, ErrRekeyConflict), errors.Is(err, ErrJoinTokenIDTaken):
		return http.StatusConflict
	case errors.Is(err, ErrJoinVersion), errors.Is(err, ErrJoinDialBack), errors.Is(err, ErrNotAdmitted),
		errors.Is(err, ErrExternalCAMode), errors.Is(err, ErrJoinByCertOff), errors.Is(err, ErrJoinNoLink):
		return http.StatusPreconditionFailed
	case errors.Is(err, ErrJoinCertRequired):
		return http.StatusUnauthorized
	case errors.Is(err, ErrNoCASigner), errors.Is(err, ErrNotLeader):
		return http.StatusServiceUnavailable
	}
	// A worker or gateway relays join calls to a server: the server's own
	// refusal keeps its status (an external-CA cluster's 412 on a token).
	if s := ForwardedStatus(err); s != 0 {
		return s
	}
	return http.StatusInternalServerError
}

// writeJoinJSON writes one JSON answer. The cluster package can't import
// pkg/api/apihttp (it imports this package), so the join port has its own.
func writeJoinJSON(w http.ResponseWriter, status int, body any) {
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(body)
}

// joinRateLimiter is a token bucket per source: an IPv4 address, or an
// IPv6 /64. Sources sit in a list from most to least recently seen, so
// both forgetting the oldest at the cap and dropping idle ones cost no
// scan of the whole map.
type joinRateLimiter struct {
	mu      sync.Mutex
	sources map[netip.Addr]*list.Element // of *joinRateEntry
	byAge   *list.List                   // front: seen most recently
	now     func() time.Time
	limit   rate.Limit
	burst   int
	max     int
}

type joinRateEntry struct {
	key  netip.Addr
	lim  *rate.Limiter
	seen time.Time
}

func newJoinRateLimiter() *joinRateLimiter {
	return &joinRateLimiter{
		sources: map[netip.Addr]*list.Element{}, byAge: list.New(), now: time.Now,
		limit: rate.Limit(joinRatePerSecond), burst: joinRateBurst, max: joinRateMaxSources,
	}
}

// joinRateKey is the bucket a source address shares.
func joinRateKey(src netip.Addr) netip.Addr {
	src = src.Unmap()
	if src.Is4() {
		return src
	}
	return netip.PrefixFrom(src, joinRateIPv6Prefix).Masked().Addr()
}

func (l *joinRateLimiter) allow(src netip.Addr) bool {
	l.mu.Lock()
	defer l.mu.Unlock()
	now := l.now()
	key := joinRateKey(src)
	l.dropIdle(now)
	var e *joinRateEntry
	if el, ok := l.sources[key]; ok {
		e = el.Value.(*joinRateEntry)
		l.byAge.MoveToFront(el)
	} else {
		for l.byAge.Len() >= max(l.max, 1) {
			l.forget(l.byAge.Back())
		}
		e = &joinRateEntry{key: key, lim: rate.NewLimiter(l.limit, l.burst)}
		l.sources[key] = l.byAge.PushFront(e)
	}
	e.seen = now
	return e.lim.AllowN(now, 1)
}

// dropIdle forgets sources not seen for joinRateIdle: by then their
// bucket has refilled anyway.
func (l *joinRateLimiter) dropIdle(now time.Time) {
	for el := l.byAge.Back(); el != nil && now.Sub(el.Value.(*joinRateEntry).seen) >= joinRateIdle; el = l.byAge.Back() {
		l.forget(el)
	}
}

func (l *joinRateLimiter) forget(el *list.Element) {
	delete(l.sources, el.Value.(*joinRateEntry).key)
	l.byAge.Remove(el)
}
