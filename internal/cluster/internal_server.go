package cluster

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"sync"
	"sync/atomic"
	"time"

	"github.com/aerol-ai/microvm/pkg/edgedns"
)

// InternalAPIPath is the URL path served by the cluster-internal mTLS
// listener. Distinct from the public /v1/cluster/internal/apply route so a
// misconfigured load balancer can't accidentally tunnel public traffic into
// the cluster-internal channel.
const InternalAPIPath = "/internal/apply"

// internalServer is the mTLS HTTPS server that accepts leader-forwarded raft
// applies AND owner-API forwards from peer nodes. The server cert + the
// required client cert are both verified against the cluster CA — possession
// of the PAT alone is no longer enough to forge an internal call, since the
// TLS handshake fails before the request body is read.
//
// Two surfaces share this listener:
//
//   - POST /internal/apply: leader-forwarded raft applies (the apply handler).
//   - everything else: delegated to the extra http.Handler installed via
//     SetExtraHandler. cmd/sandboxd wires the public v1 mux there so peers can
//     reverse-proxy owner API calls over the cert-pinned channel. Until the
//     handler is attached the listener returns 503 so peers can retry after
//     boot completes.
type internalServer struct {
	srv      *http.Server
	listener net.Listener
	logger   *slog.Logger
	// peerAuth is the live-membership revocation boundary for every HTTP
	// control-plane RPC, in every cluster mode. A cluster-CA leaf stays valid
	// until it expires, so certificate possession alone cannot decide whether
	// a node is still part of the cluster: without this check a decommissioned
	// node keeps raft-apply and delegated-owner-API authority for the whole
	// remaining lifetime of its certificate. Enterprise mode used to be the
	// only mode that enforced it; revocation is not an enterprise feature.
	//
	// The authorizer is installed once gossip exists. Requests that arrive in
	// that boot window are refused as *not ready* (503), not as revoked (403),
	// so a forwarding peer retries instead of surfacing a permanent failure —
	// that is the boot-safe half of the revocation path.
	peerAuth atomic.Pointer[internalPeerAuthorizer]
	// peerDenied refuses deleted nodes (gossip_deny.go) before the
	// membership check, with their own 403 wording. Kept apart from
	// peerAuth so a deleted node is told it was deleted rather than "not
	// in membership", which a restarting node reads as "retry".
	peerDenied atomic.Pointer[internalPeerAuthorizer]
	// peerDeleteMark says whether that refusal, or a peerKey refusal for a
	// revoked key, gets HeaderPeerDeletedCert: a delete of the node covers
	// the cert the call presented (self_deleted.go). A server sets it; nil
	// marks nothing.
	peerDeleteMark atomic.Pointer[peerDeleteCovers]
	// peerKey refuses a cert key that is tombstoned, or that is not the one
	// admitted for its node ID (join_peer.go), after the deny check.
	peerKey atomic.Pointer[peerKeyCheck]
	// extra is loaded atomically so AttachInternalHandler is lock-free for
	// the hot path (every incoming forward reads it once per request).
	extra atomic.Pointer[http.Handler]
	// readIndex answers InternalReadIndexPath (catch_up.go): the leader half
	// of a restarted follower's read index. Installed by New.
	readIndex atomic.Pointer[readIndexFunc]
	// capacityPush answers InternalCapacityPushPath (capacity_push.go).
	// Installed by New on an orchestrator node with the link; nil
	// elsewhere, which answers 404.
	capacityPush atomic.Pointer[capacityPushFunc]
	// edgeReport answers InternalEdgeStatePath (edge_state_link.go).
	// Installed by New on an orchestrator node with the link; nil
	// elsewhere, which answers 404.
	edgeReport atomic.Pointer[edgeReportFunc]
	// cellGen is the cell generation rules (cell_generation_wire.go),
	// installed by New; nil answers every route as before.
	cellGen atomic.Pointer[cellGenerationGate]
	// orchestratorWall is the data-route wall on this listener's own
	// routes (route_wall.go): set on a remote-mode agent only.
	orchestratorWall atomic.Bool
	// tlsCfg is the listener's mTLS config, reused for calls that arrive
	// over the link (link_entry.go): the same checks on the same server.
	tlsCfg   *tls.Config
	linkOnce sync.Once
	linkLn   *linkListener
	// ct makes this listener's connections, and the link's call streams,
	// trackable by the role pins (ca_pins.go). nil in tests that build the
	// server by hand: plain crypto/tls.
	ct *ClusterTLS
}

type readIndexFunc func(context.Context) (uint64, error)

type capacityPushFunc func(peerID string, leaf *x509.Certificate, p CapacityPush) (CapacityPushMark, error)

type internalPeerAuthorizer func(nodeID string) bool

// startInternalServer binds bindAddr with the cluster mTLS config and spawns
// the serve goroutine. Returns the constructed server (caller owns Close) and
// the actual bound address (useful when bindAddr used :0).
func startInternalServer(bindAddr string, ct *ClusterTLS, applyHandler func(context.Context, []byte) error, logger *slog.Logger) (*internalServer, error) {
	if ct == nil {
		return nil, errors.New("cluster internal server: TLS material required")
	}
	is := &internalServer{logger: logger, ct: ct}
	mux := http.NewServeMux()
	is.registerRoutes(mux, applyHandler)

	is.tlsCfg = ct.serverConfig()
	tlsListener, err := ct.listen("tcp", bindAddr, is.tlsCfg)
	if err != nil {
		return nil, fmt.Errorf("cluster internal server: listen on %q: %w", bindAddr, err)
	}

	srv := &http.Server{
		Handler: is.withCellGeneration(mux),
		// Match the public API listener (pkg/daemon/daemon.go): ReadHeaderTimeout
		// bounds slowloris, IdleTimeout reaps keep-alives between requests.
		// Do not set ReadTimeout/WriteTimeout — every forwarded exec, log
		// stream, upload, and websocket attach shares this listener, and those
		// run longer than 15s/30s by design.
		ReadHeaderTimeout: 10 * time.Second,
		IdleTimeout:       90 * time.Second,
		MaxHeaderBytes:    32 << 10,
	}
	is.srv = srv
	is.listener = tlsListener
	go func() {
		if err := srv.Serve(tlsListener); err != nil && !errors.Is(err, http.ErrServerClosed) {
			if logger != nil {
				logger.Warn("cluster internal server stopped", "error", err)
			}
		}
	}()
	if logger != nil {
		logger.Info("cluster internal mTLS server listening", "addr", tlsListener.Addr().String())
	}
	return is, nil
}

// withCellGeneration stamps the cell generation id (cell_generation_wire.go)
// on every answer of the listener, outside the mux: a route's answer, a
// refusal, and what the mux answers itself, such as the redirect for a
// path it cleans (#2223). So a node that holds the id takes no answer of a
// server in its cell for one from a server outside it (no_header). Not
// from a server that is not ready (rule 0): its id may be the history
// being put back, or behind, and a node that read it on a peer-check
// refusal would arm its hold and probe for nothing (review P3-6 on #2079).
// Only http.Server's own refusals (a malformed request, headers over
// MaxHeaderBytes) go out before it, with no id.
func (s *internalServer) withCellGeneration(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if gate := s.cellGenerationGate(); gate != nil {
			if cur, _, ready := gate.CellGenerationServing(); ready {
				stampCellGeneration(w, cur.ID)
			}
		}
		next.ServeHTTP(w, r)
	})
}

// registerRoutes mounts the listener's routes on mux. Every route runs the
// peer checks first, then the data-route wall (route_wall.go) when it is on.
// The cell generation stamp is outside the mux (withCellGeneration). The
// route-table test lists the patterns through here, with a nil
// applyHandler that it never calls.
func (s *internalServer) registerRoutes(mux routeMux, applyHandler func(context.Context, []byte) error) {
	route := func(pattern string, serve func(w http.ResponseWriter, r *http.Request, peerID string)) {
		mux.Handle(pattern, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			gate := s.cellGenerationGate()
			peerID, ok := s.authorizePeerRequest(w, r)
			if !ok || s.walls(w, r, pattern) {
				return
			}
			if gate == nil {
				if pattern == cellGenerationProbePattern {
					http.Error(w, "cluster: no cell generation here", http.StatusServiceUnavailable)
					return
				}
				serve(w, r, peerID)
				return
			}
			startID, ok := admitCellGeneration(gate, w, r, pattern == cellGenerationProbePattern)
			if !ok {
				return
			}
			if r.Header.Get(HeaderCellGenerationSeen) == "" {
				serve(w, r, peerID)
				return
			}
			serve(w, r.WithContext(ContextWithCellGenerationStart(r.Context(), startID)), peerID)
			checkCellGenerationStraddle(gate, startID, s.logError)
		}))
	}
	// The probe has no handler of its own: admitCellGeneration answers it.
	route(cellGenerationProbePattern, func(http.ResponseWriter, *http.Request, string) {})
	route("POST "+InternalAPIPath, func(w http.ResponseWriter, r *http.Request, peerID string) {
		// The TLS handshake verifies the chain and authorizePeerRequest binds
		// the leaf to a node identity/membership entry. Cap the body as well.
		r.Body = http.MaxBytesReader(w, r.Body, 1<<20)
		body, err := io.ReadAll(r.Body)
		if err != nil {
			http.Error(w, "read body: "+err.Error(), http.StatusBadRequest)
			return
		}
		// The apply side checks what this peer's role may propose
		// (peer_proposals.go), so it needs the peer and its certificate.
		ctx := ContextWithApplyPeer(r.Context(), peerID, r.TLS.PeerCertificates[0])
		if applyErr := applyHandler(ctx, body); applyErr != nil {
			// 503 on ErrNotLeader mirrors the public-API leader-forward
			// semantics: the forwarder retries against a refreshed leader
			// URL. The rest of the mapping is shared with the v1 apply
			// handler so a verdict means the same thing on both listeners.
			if retryAfter := ApplyErrorRetryAfterSeconds(applyErr); retryAfter > 0 {
				w.Header().Set("Retry-After", fmt.Sprint(retryAfter))
			}
			http.Error(w, applyErr.Error(), ApplyErrorStatus(applyErr))
			return
		}
		w.WriteHeader(http.StatusNoContent)
	})
	route("GET "+InternalReadIndexPath, func(w http.ResponseWriter, r *http.Request, _ string) {
		var fn readIndexFunc
		if p := s.readIndex.Load(); p != nil {
			fn = *p
		}
		// A marker rides as a flag in the 200, never a 503: fences read
		// this index too (see serveReadIndex).
		serveReadIndex(w, r, fn, s.cellGenerationMarkerPending)
	})
	route("POST "+InternalCapacityPushPath, s.serveCapacityPush)
	route("POST "+InternalEdgeStatePath, s.serveEdgeReport)
	// Catch-all delegate: anything that isn't one of the routes above runs
	// through the registered extra handler. We register on "/" so the
	// ServeMux "longest prefix wins" rule still routes them to their own
	// handlers.
	//
	// The internal listener is a node-to-node trust boundary, regardless of
	// which public-API-shaped route is delegated below. The peer is
	// authorized before any header is read; otherwise a removed node can
	// omit X-Cluster-* markers and exercise operator routes with the shared
	// PAT. Its routetable row lets an orchestrator node through: the API
	// handler walls each delegated route on its own row.
	route("/", func(w http.ResponseWriter, r *http.Request, peerID string) {
		hp := s.extra.Load()
		if hp == nil || *hp == nil {
			// Boot-window: peer forwarded to us before AttachInternalHandler
			// fired. Same 503 semantics the public path uses for "not ready".
			http.Error(w, "cluster: internal API not yet attached", http.StatusServiceUnavailable)
			return
		}
		// The mark lets a peer with no PAT call as itself (peer_cert_auth.go):
		// it is set only here, after every peer check passed.
		(*hp).ServeHTTP(w, r.WithContext(ContextWithInternalPeer(r.Context(), peerID)))
	})
}

// authorizePeerRequest answers a refusal and reports false unless the
// request comes from a live, admitted, undeleted peer; it returns that
// peer's ID.
func (s *internalServer) authorizePeerRequest(w http.ResponseWriter, r *http.Request) (string, bool) {
	peerID, err := AuthenticatedPeerNodeID(r)
	if err != nil {
		http.Error(w, err.Error(), http.StatusForbidden)
		return "", false
	}
	if denied := s.peerDenied.Load(); denied != nil && (*denied)(peerID) {
		mark := s.peerDeleteMark.Load()
		WritePeerDeleted(w, mark != nil && (*mark)(peerID, r.TLS.PeerCertificates[0]))
		return "", false
	}
	if check := s.peerKey.Load(); check != nil {
		leaf := r.TLS.PeerCertificates[0]
		if err := (*check)(peerID, leaf); err != nil {
			// After a fresh join of the ID an old process is refused here,
			// not as deleted: the same mark tells it (self_deleted.go).
			mark := s.peerDeleteMark.Load()
			WritePeerKeyRefused(w, err, mark != nil && errors.Is(err, ErrPeerKeyRevoked) && (*mark)(peerID, leaf))
			return "", false
		}
	}
	authorizer := s.peerAuth.Load()
	if authorizer == nil {
		// Boot window: the listener is bound but gossip has not been
		// constructed yet, so there is no membership to check against. Fail
		// closed, but as a retryable "not ready" — the same shape the
		// delegated path already returns before AttachInternalHandler fires.
		http.Error(w, "cluster: peer membership not yet available", http.StatusServiceUnavailable)
		return "", false
	}
	if !(*authorizer)(peerID) {
		RecordMTLSUnknownPeer()
		http.Error(w, PeerNotInMembershipMessage, http.StatusForbidden)
		return "", false
	}
	return peerID, true
}

// SetPeerAuthorizer installs the live-membership check after gossip starts.
func (s *internalServer) SetPeerAuthorizer(fn internalPeerAuthorizer) {
	if s == nil {
		return
	}
	if fn == nil {
		s.peerAuth.Store(nil)
		return
	}
	s.peerAuth.Store(&fn)
}

// SetPeerDenyCheck installs the deleted-node check. fn reports (and records)
// a refusal; nil removes the check.
func (s *internalServer) SetPeerDenyCheck(fn internalPeerAuthorizer) {
	if s == nil {
		return
	}
	if fn == nil {
		s.peerDenied.Store(nil)
		return
	}
	s.peerDenied.Store(&fn)
}

// peerDeleteCovers reports whether the deny record of nodeID covers leaf.
type peerDeleteCovers func(nodeID string, leaf *x509.Certificate) bool

// SetPeerDeleteMark installs the rule that marks a deleted-node refusal;
// nil removes it.
func (s *internalServer) SetPeerDeleteMark(fn peerDeleteCovers) {
	if s == nil {
		return
	}
	if fn == nil {
		s.peerDeleteMark.Store(nil)
		return
	}
	s.peerDeleteMark.Store(&fn)
}

// SetExtraHandler installs the http.Handler used for every non-/internal/apply
// path. Safe to call concurrently with serving — the load is atomic. Pass nil
// to detach (the listener then 503s every non-apply path again).
func (s *internalServer) SetExtraHandler(h http.Handler) {
	if s == nil {
		return
	}
	if h == nil {
		s.extra.Store(nil)
		return
	}
	s.extra.Store(&h)
}

// cellGenerationProbePattern is the probe's route on this listener.
const cellGenerationProbePattern = "GET " + InternalCellGenerationPath

// SetCellGenerationGate installs the cell generation rules (New, with the
// Cluster). Until then, and on a server built by hand in tests, every route
// answers as before.
func (s *internalServer) SetCellGenerationGate(g cellGenerationGate) {
	if s == nil {
		return
	}
	if g == nil {
		s.cellGen.Store(nil)
		return
	}
	s.cellGen.Store(&g)
}

func (s *internalServer) cellGenerationGate() cellGenerationGate {
	if p := s.cellGen.Load(); p != nil {
		return *p
	}
	return nil
}

// cellGenerationMarkerPending reports a marker held by the server behind
// the gate (the read index's flag). A gate with no marker, or none, is false.
func (s *internalServer) cellGenerationMarkerPending() bool {
	m, ok := s.cellGenerationGate().(interface{ cellGenerationMarkerPending() bool })
	return ok && m.cellGenerationMarkerPending()
}

func (s *internalServer) logError(msg string, args ...any) {
	if s.logger != nil {
		s.logger.Error(msg, args...)
	}
}

// SetReadIndexHandler installs the InternalReadIndexPath handler.
func (s *internalServer) SetReadIndexHandler(fn readIndexFunc) {
	if s == nil {
		return
	}
	if fn == nil {
		s.readIndex.Store(nil)
		return
	}
	s.readIndex.Store(&fn)
}

// SetCapacityPushHandler installs the InternalCapacityPushPath hook; nil
// removes it.
func (s *internalServer) SetCapacityPushHandler(fn capacityPushFunc) {
	if s == nil {
		return
	}
	if fn == nil {
		s.capacityPush.Store(nil)
		return
	}
	s.capacityPush.Store(&fn)
}

// serveCapacityPush answers a push from peerID, whose request the peer
// checks already passed.
func (s *internalServer) serveCapacityPush(w http.ResponseWriter, r *http.Request, peerID string) {
	fn := s.capacityPush.Load()
	if fn == nil {
		http.Error(w, "cluster: this node takes no capacity push", http.StatusNotFound)
		return
	}
	r.Body = http.MaxBytesReader(w, r.Body, capacityPushMaxBytes)
	var push CapacityPush
	if err := json.NewDecoder(r.Body).Decode(&push); err != nil {
		http.Error(w, "decode capacity push: "+err.Error(), http.StatusBadRequest)
		return
	}
	mark, err := (*fn)(peerID, r.TLS.PeerCertificates[0], push)
	if err != nil {
		http.Error(w, err.Error(), http.StatusForbidden)
		return
	}
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(mark)
}

// SetEdgeReportHandler installs the InternalEdgeStatePath hook; nil
// removes it.
func (s *internalServer) SetEdgeReportHandler(fn edgeReportFunc) {
	if s == nil {
		return
	}
	if fn == nil {
		s.edgeReport.Store(nil)
		return
	}
	s.edgeReport.Store(&fn)
}

// serveEdgeReport answers a gateway's edge state report from peerID,
// whose request the peer checks already passed. Refusals are JSON
// (edgedns.ErrorBody), so the gateway can say the code on its /health.
func (s *internalServer) serveEdgeReport(w http.ResponseWriter, r *http.Request, peerID string) {
	fn := s.edgeReport.Load()
	if fn == nil {
		http.Error(w, "cluster: this node takes no edge state report", http.StatusNotFound)
		return
	}
	r.Body = http.MaxBytesReader(w, r.Body, edgedns.MaxReportFileBytes)
	raw, err := io.ReadAll(r.Body)
	if err != nil {
		writeEdgeReportError(w, &edgeReportError{http.StatusBadRequest, edgedns.ErrCodeInvalidReport, "read body: " + err.Error()})
		return
	}
	rep, err := edgedns.DecodeReport(raw)
	if err != nil {
		writeEdgeReportError(w, &edgeReportError{http.StatusBadRequest, edgedns.ErrCodeInvalidReport, err.Error()})
		return
	}
	st, err := (*fn)(r, peerID, r.TLS.PeerCertificates[0], rep)
	var re *edgeReportError
	switch {
	case errors.As(err, &re):
		writeEdgeReportError(w, re)
	case errors.Is(err, ErrNotLeader):
		writeEdgeReportError(w, edgeNotLeader())
	case err != nil:
		writeEdgeReportError(w, &edgeReportError{http.StatusInternalServerError, edgeCodeInternal, err.Error()})
	default:
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(st)
	}
}

func writeEdgeReportError(w http.ResponseWriter, e *edgeReportError) {
	switch e.status {
	case http.StatusTooManyRequests:
		w.Header().Set("Retry-After", "10")
	case http.StatusServiceUnavailable:
		w.Header().Set("Retry-After", "1")
	}
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(e.status)
	_ = json.NewEncoder(w).Encode(edgeRefusal{ErrorBody: edgedns.ErrorBody{Error: e.code, Reason: e.reason}, Route: InternalEdgeStatePath})
}

func (s *internalServer) Addr() string { return s.listener.Addr().String() }

// linkCallHandler serves "call" streams from the link (BYOC Phase 1 item
// 3) on this same server. Each stream is a TLS connection from a gateway
// or a worker behind one, so the handshake, the peer checks and every
// route are exactly those of the TCP listener.
func (s *internalServer) linkCallHandler() LinkStreamHandler {
	return func(ctx context.Context, _, _ string) (func(net.Conn), error) {
		s.linkOnce.Do(func() {
			s.linkLn = newLinkListener(s.listener.Addr())
			go func() { _ = s.srv.Serve(s.linkLn) }()
		})
		return func(c net.Conn) {
			nc := &notifyCloseConn{Conn: c, closed: make(chan struct{})}
			if !s.linkLn.push(ctx, s.ct.serverConn(nc, s.tlsCfg)) {
				return
			}
			select {
			case <-nc.closed:
			case <-ctx.Done():
			}
		}, nil
	}
}

// linkListener hands link streams to http.Server.Serve.
type linkListener struct {
	conns chan net.Conn
	done  chan struct{}
	once  sync.Once
	addr  net.Addr
}

func newLinkListener(addr net.Addr) *linkListener {
	return &linkListener{conns: make(chan net.Conn), done: make(chan struct{}), addr: addr}
}

func (l *linkListener) push(ctx context.Context, c net.Conn) bool {
	select {
	case l.conns <- c:
		return true
	case <-l.done:
	case <-ctx.Done():
	}
	_ = c.Close()
	return false
}

func (l *linkListener) Accept() (net.Conn, error) {
	select {
	case c := <-l.conns:
		return c, nil
	case <-l.done:
		return nil, net.ErrClosed
	}
}

func (l *linkListener) Close() error {
	l.once.Do(func() { close(l.done) })
	return nil
}

func (l *linkListener) Addr() net.Addr { return l.addr }

// notifyCloseConn tells the stream's handler when http.Server is done
// with the connection, so the link does not close it early.
type notifyCloseConn struct {
	net.Conn
	once   sync.Once
	closed chan struct{}
}

// LocalAddr marks every request on this stream as one that came over the
// link (ArrivedOverLink): http.Server puts the connection's local address
// on each request's context.
func (c *notifyCloseConn) LocalAddr() net.Addr { return linkCallAddr{c.Conn.LocalAddr()} }

func (c *notifyCloseConn) Close() error {
	err := c.Conn.Close()
	c.once.Do(func() { close(c.closed) })
	return err
}

// Close stops the listener and waits up to 5s for in-flight applies to drain.
func (s *internalServer) Close() error {
	if s == nil || s.srv == nil {
		return nil
	}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	return s.srv.Shutdown(ctx)
}
