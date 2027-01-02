package cluster

// Role pins (plans/managed-sandbox-plane.md Phase 4h, CEO-D8): the
// customer owns data-plane identity.
//
// In BYOC the customer's root CA issues two sub-CAs: one for its gateways
// and workers, kept on its side, and one for Aerol's orchestrator nodes.
// Every node trusts the root (ca.crt), so the cluster id, the root's hash,
// never changes. On top, every node reads SB_CLUSTER_CA_PINS_FILE
// (config.CAPinsFile), which says which sub-CA may sign which role:
//
//	peer certificate ─► chained to ca.crt (stdlib) ─► node:<id> SAN
//	  ─► exactly one role ─► some verified chain has, above the leaf, a CA
//	     whose hash is on that role's list
//	        server           ─► orchestrator
//	        worker, ingress  ─► data_plane
//	  ─► else refused, at the handshake (ErrCAPinRefused)
//
// So Aerol's sub-CA can sign an orchestrator node and nothing else: a
// worker or gateway it signs is refused by every node, on every channel.
// The check sits in the TLS configs every cluster channel is built from
// (serverConfig, clientConfig): the internal listener and the link's call
// streams, Raft, the link listener and its dial, and the peer HTTP
// clients. The join port takes calls without a client certificate, so its
// by-certificate handler checks the same chains itself (join_server.go).
//
// The file is re-read when it changes (a stat at each handshake, and a
// poll), so the take-home swap of the orchestrator pin (Phase 7 item 6)
// needs no restart. A change closes every live connection whose peer the
// new pins refuse (pinnedConns): a handshake check alone would leave an
// open link session, a Raft stream or a pooled peer connection working.
// A file that fails is refused and the last good pins stay; a file can
// never turn pinning off (config.ParseCAPinsFile refuses an empty list).
//
// Without the file nothing here runs: no stat, no tracking, and every
// helper below is the plain crypto/tls call.

import (
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/pem"
	"errors"
	"expvar"
	"fmt"
	"log/slog"
	"net"
	"net/http"
	"os"
	"runtime"
	"sync"
	"time"
	"weak"

	"github.com/aerol-ai/microvm/internal/config"
)

// ErrCAPinRefused is a peer certificate whose CA may not sign the role it
// names (SB_CLUSTER_CA_PINS_FILE).
var ErrCAPinRefused = errors.New("cluster: this certificate's CA may not sign the role it names (SB_CLUSTER_CA_PINS_FILE)")

// errTrackedNoTLSConfig is a tracked transport's dial with no TLS config,
// which would skip the pins check (dialTransport).
var errTrackedNoTLSConfig = errors.New("cluster: a tracked transport has no TLS config")

var (
	// caPinRefusals counts refused peers by the role their certificate
	// names ("none" for no single role).
	caPinRefusals = expvar.NewMap("aerolvm_cluster_ca_pin_refusals_total")
	// caPinClosed counts live connections a pins change closed.
	caPinClosed         = expvar.NewInt("aerolvm_cluster_ca_pin_connections_closed_total")
	caPinsReloads       = expvar.NewInt("aerolvm_cluster_ca_pins_reloads_total")
	caPinsReloadRefused = expvar.NewInt("aerolvm_cluster_ca_pins_reload_failures_total")
	// caPinsBad is 1 while the file on disk is not the one in use.
	caPinsBad = expvar.NewInt("aerolvm_cluster_ca_pins_bad")
)

// caPinsEvery is how often a node re-reads its pins file with no handshake
// to prompt it. It bounds how long a connection the new pins refuse stays
// open after the file changes.
var caPinsEvery = 5 * time.Second

// caPins is a loaded pins file: CA hashes (CACertHash) by role.
type caPins struct {
	orchestrator map[string]bool
	dataPlane    map[string]bool
	// raw is the file the pins came from, to tell a changed file from a
	// touched one.
	raw []byte
}

func newCAPins(f config.CAPinsFile, raw []byte) *caPins {
	p := &caPins{orchestrator: map[string]bool{}, dataPlane: map[string]bool{}, raw: raw}
	for _, h := range f.Orchestrator {
		p.orchestrator[h] = true
	}
	for _, h := range f.DataPlane {
		p.dataPlane[h] = true
	}
	return p
}

// allowed is the list role's CA must be on, nil for a role no CA may sign.
func (p *caPins) allowed(role string) map[string]bool {
	switch role {
	case JoinRoleServer:
		return p.orchestrator
	case JoinRoleWorker, JoinRoleIngress:
		return p.dataPlane
	}
	return nil
}

// check passes chains (a peer's verified chains, leaf first) when the role
// the leaf names may be signed by a CA in one of them.
func (p *caPins) check(chains [][]*x509.Certificate) error {
	if len(chains) == 0 || len(chains[0]) == 0 {
		return fmt.Errorf("%w: no verified chain", ErrCAPinRefused)
	}
	role := ExtractPeerRole(chains[0][0])
	allowed := p.allowed(role)
	if allowed == nil {
		return fmt.Errorf("%w: the certificate names no single role", ErrCAPinRefused)
	}
	for _, chain := range chains {
		for _, ca := range chain[1:] {
			if allowed[CACertHash(ca)] {
				return nil
			}
		}
	}
	list := "data_plane"
	if role == JoinRoleServer {
		list = "orchestrator"
	}
	return fmt.Errorf("%w: role %s needs a CA on the %s list", ErrCAPinRefused, role, list)
}

// JoinServerCheck is a joining node's check of the join port in
// external-CA mode (nodejoin's join by certificate), for its TLS config's
// VerifyConnection: the port must show a server's certificate and, with
// pins (nil for none), one a CA on the orchestrator list signed. The TLS
// config checks only the chain and the name, which every role's
// certificate carries, so without this a gateway's or a worker's
// certificate could answer a join (4h review J1).
func JoinServerCheck(pins *config.CAPinsFile) func(tls.ConnectionState) error {
	var p *caPins
	if pins != nil {
		p = newCAPins(*pins, nil)
	}
	return func(cs tls.ConnectionState) error {
		if len(cs.VerifiedChains) == 0 || len(cs.VerifiedChains[0]) == 0 {
			return errors.New("cluster tls: the join port showed no verified certificate")
		}
		if role := ExtractPeerRole(cs.VerifiedChains[0][0]); role != JoinRoleServer {
			return fmt.Errorf("%w: the join port's certificate is a %q certificate", ErrPeerCertNotServer, role)
		}
		if p != nil {
			return p.check(cs.VerifiedChains)
		}
		return nil
	}
}

// pinRole is the label a refusal counts under.
func pinRole(chains [][]*x509.Certificate) string {
	if len(chains) > 0 && len(chains[0]) > 0 {
		if role := ExtractPeerRole(chains[0][0]); role != "" {
			return role
		}
	}
	return "none"
}

// pinned reports whether this node runs with a pins file.
func (t *ClusterTLS) pinned() bool { return t != nil && t.pinsPath != "" }

// usePins loads the pins file at boot. It fails, and the node does not
// start, when the file does not check out, pins the trust anchor, or would
// refuse this node's own certificate (peers with the same file would
// refuse it too). "" leaves pinning off.
func (t *ClusterTLS) usePins(path string, logger *slog.Logger) error {
	if path == "" {
		return nil
	}
	if t == nil {
		return errors.New("cluster tls: SB_CLUSTER_CA_PINS_FILE needs the cluster's TLS material (SB_CLUSTER_TLS_DIR)")
	}
	t.logger = logger
	// The stat first: a file changed between the two is read again at the
	// first handshake, never missed.
	info, err := os.Stat(path)
	if err != nil {
		return fmt.Errorf("cluster tls: ca pins file: %w", err)
	}
	raw, err := os.ReadFile(path)
	if err != nil {
		return fmt.Errorf("cluster tls: ca pins file: %w", err)
	}
	p, err := t.loadPins(raw)
	if err != nil {
		return err
	}
	t.pinsPath = path
	t.pinsMark = fileMark(info)
	t.pins.Store(p)
	t.conns = &pinnedConns{m: map[*pinnedConn]struct{}{}}
	return nil
}

// loadPins parses raw and checks it against this node's trust and own
// certificate.
func (t *ClusterTLS) loadPins(raw []byte) (*caPins, error) {
	f, err := config.ParseCAPinsFile(raw)
	if err != nil {
		return nil, fmt.Errorf("cluster tls: %w", err)
	}
	p := newCAPins(f, raw)
	for _, h := range t.trustAnchors() {
		if p.orchestrator[h] || p.dataPlane[h] {
			return nil, fmt.Errorf("cluster tls: the ca pins file pins %s, a root in ca.crt: every certificate chains to it, so any sub-CA could hold the role; pin the sub-CAs", h)
		}
	}
	cert := t.current.Load()
	if cert == nil {
		cert = &t.nodeCert
	}
	if _, _, chains, err := verifyClusterNodeCertificate(cert, t.roots()); err != nil {
		return nil, err
	} else if err := p.check(chains); err != nil {
		return nil, fmt.Errorf("cluster tls: this node's own certificate fails the ca pins file: %w", err)
	}
	return p, nil
}

// trustAnchors are the hashes of the roots in ca.crt: its first
// certificate (the cluster id) and every self-signed one.
func (t *ClusterTLS) trustAnchors() []string {
	var out []string
	raw := t.bundle()
	for first := true; len(raw) > 0; {
		block, rest := pem.Decode(raw)
		if block == nil {
			break
		}
		raw = rest
		if block.Type != "CERTIFICATE" {
			continue
		}
		cert, err := x509.ParseCertificate(block.Bytes)
		if err != nil {
			continue
		}
		if first || (bytes.Equal(cert.RawIssuer, cert.RawSubject) && cert.CheckSignatureFrom(cert) == nil) {
			out = append(out, CACertHash(cert))
		}
		first = false
	}
	return out
}

// fileMark tells one version of the pins file from another. Not the
// inode's whole stat, which the certificate's mark held before #2797
// (tls_reload.go tlsFileMark now leaves the access time out too): reading
// the file moves its access time, so a refused file would be read,
// counted and logged again. A Secret or ConfigMap update writes a new file, with a
// new modification time.
func fileMark(info os.FileInfo) string {
	return fmt.Sprintf("%d:%d", info.ModTime().UnixNano(), info.Size())
}

// currentPins is the pins in use, after re-reading the file if it changed.
// A file that fails keeps the last good pins: counted, and the gauge says
// so until a good file comes. A change that checks out closes the live
// connections it refuses.
func (t *ClusterTLS) currentPins() *caPins {
	if !t.pinned() {
		return nil
	}
	// A file that cannot be read gets a mark of its own, so it is counted
	// and logged once, not at every handshake.
	mark := "unreadable"
	if info, err := os.Stat(t.pinsPath); err == nil {
		mark = fileMark(info)
	}
	t.pinsMu.RLock()
	same := (mark == t.pinsMark && t.pinsBadMark == "") || mark == t.pinsBadMark
	t.pinsMu.RUnlock()
	if same {
		return t.pins.Load()
	}
	t.pinsMu.Lock()
	if mark == t.pinsBadMark {
		t.pinsMu.Unlock()
		return t.pins.Load()
	}
	old := t.pins.Load()
	if mark == t.pinsMark {
		// Back to the file in use, after a bad one.
		t.pinsBadMark = ""
		t.pinsMu.Unlock()
		caPinsBad.Set(0)
		return old
	}
	raw, err := os.ReadFile(t.pinsPath)
	if err == nil && old != nil && bytes.Equal(raw, old.raw) {
		t.pinsMark, t.pinsBadMark = mark, ""
		t.pinsMu.Unlock()
		caPinsBad.Set(0)
		return old
	}
	var next *caPins
	if err == nil {
		next, err = t.loadPins(raw)
	}
	if err != nil {
		t.pinsBadMark = mark
		t.pinsMu.Unlock()
		t.pinsRefused(err.Error())
		return old
	}
	t.pins.Store(next)
	t.pinsMark, t.pinsBadMark = mark, ""
	t.pinsMu.Unlock()
	caPinsBad.Set(0)
	caPinsReloads.Add(1)
	closed := t.conns.sweep(next)
	if t.logger != nil {
		t.logger.Info("cluster tls: ca pins file reloaded", "path", t.pinsPath, "closed_connections", closed)
	}
	return next
}

// pinsRefused records a pins file that could not be used.
func (t *ClusterTLS) pinsRefused(why string) {
	caPinsReloadRefused.Add(1)
	caPinsBad.Set(1)
	if t.logger != nil {
		t.logger.Warn("cluster tls: refused the ca pins file; kept the last good pins", "path", t.pinsPath, "error", why)
	}
}

// checkPeerChains is the pin check on a peer's verified chains: nil when
// pinning is off or the pins allow the peer's role.
func (t *ClusterTLS) checkPeerChains(chains [][]*x509.Certificate) error {
	p := t.currentPins()
	if p == nil {
		return nil
	}
	if err := p.check(chains); err != nil {
		caPinRefusals.Add(pinRole(chains), 1)
		return err
	}
	return nil
}

// watchPins re-reads the pins file every every (caPinsEvery) until ctx
// ends, so a change closes the connections it refuses even when no new
// handshake comes. A no-op without pins.
func (t *ClusterTLS) watchPins(ctx context.Context, every time.Duration) {
	if !t.pinned() {
		return
	}
	tick := time.NewTicker(every)
	defer tick.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-tick.C:
			t.currentPins()
		}
	}
}

// startPinsWatch runs watchPins and returns its stop, nil without pins.
func (t *ClusterTLS) startPinsWatch() context.CancelFunc {
	if !t.pinned() {
		return nil
	}
	ctx, cancel := context.WithCancel(context.Background())
	// Read once, here, on the caller's goroutine: nothing joins the watch
	// (the stop cancels, it does not wait), so it must not read the
	// package value a test sets, or puts back when it ends.
	go t.watchPins(ctx, caPinsEvery)
	return cancel
}

// pinnedConns are the live cluster connections of a node with pins, each
// with the chains its peer showed, so a pins change can close the ones it
// refuses.
type pinnedConns struct {
	mu sync.Mutex
	m  map[*pinnedConn]struct{}
}

// pinnedConn is the raw connection under one cluster TLS connection. It
// leaves the set when closed, whoever closes it.
type pinnedConn struct {
	net.Conn
	set    *pinnedConns
	mu     sync.Mutex
	chains [][]*x509.Certificate
}

func (c *pinnedConn) Close() error {
	c.set.drop(c)
	return c.Conn.Close()
}

func (c *pinnedConn) setChains(chains [][]*x509.Certificate) {
	c.mu.Lock()
	c.chains = chains
	c.mu.Unlock()
}

func (s *pinnedConns) add(raw net.Conn) *pinnedConn {
	c := &pinnedConn{Conn: raw, set: s}
	s.mu.Lock()
	s.m[c] = struct{}{}
	s.mu.Unlock()
	return c
}

func (s *pinnedConns) drop(c *pinnedConn) {
	s.mu.Lock()
	delete(s.m, c)
	s.mu.Unlock()
}

func (s *pinnedConns) len() int {
	s.mu.Lock()
	defer s.mu.Unlock()
	return len(s.m)
}

// sweep closes every connection whose peer p refuses. One still in its
// handshake has no chains yet; its own check reads p.
func (s *pinnedConns) sweep(p *caPins) int {
	if s == nil || p == nil {
		return 0
	}
	s.mu.Lock()
	all := make([]*pinnedConn, 0, len(s.m))
	for c := range s.m {
		all = append(all, c)
	}
	s.mu.Unlock()
	closed := 0
	for _, c := range all {
		c.mu.Lock()
		chains := c.chains
		c.mu.Unlock()
		if chains == nil || p.check(chains) == nil {
			continue
		}
		caPinRefusals.Add(pinRole(chains), 1)
		_ = c.Close()
		closed++
	}
	caPinClosed.Add(int64(closed))
	return closed
}

// recordChains is cfg for one tracked connection: its peer's chains are
// recorded before cfg's own checks run. The order closes a race with a
// pins change: either the change's sweep finds the chains, or the check
// after them reads the new pins.
func recordChains(cfg *tls.Config, c *pinnedConn) *tls.Config {
	out := cfg.Clone()
	verify := cfg.VerifyConnection
	out.VerifyConnection = func(cs tls.ConnectionState) error {
		c.setChains(cs.VerifiedChains)
		if verify != nil {
			return verify(cs)
		}
		return nil
	}
	if get := cfg.GetConfigForClient; get != nil {
		out.GetConfigForClient = func(hello *tls.ClientHelloInfo) (*tls.Config, error) {
			next, err := get(hello)
			if err != nil || next == nil {
				return next, err
			}
			return recordChains(next, c), nil
		}
	}
	return out
}

// serverConn is tls.Server for a cluster peer's connection.
func (t *ClusterTLS) serverConn(raw net.Conn, cfg *tls.Config) *tls.Conn {
	cfg = t.withRoots(cfg)
	if !t.pinned() {
		return tls.Server(raw, cfg)
	}
	c := t.conns.add(raw)
	return tls.Server(c, recordChains(cfg, c))
}

// clientConn is tls.Client for a connection to a cluster peer.
func (t *ClusterTLS) clientConn(raw net.Conn, cfg *tls.Config) *tls.Conn {
	cfg = t.withRoots(cfg)
	if !t.pinned() {
		return tls.Client(raw, cfg)
	}
	c := t.conns.add(raw)
	return tls.Client(c, recordChains(cfg, c))
}

// clientConnTo is clientConn for a dial to addr that sends addr's host
// name as SNI (EndpointSNI). The name check goes around the tracked
// config, so the chains it finds are the ones recorded for a pins change.
func (t *ClusterTLS) clientConnTo(raw net.Conn, cfg *tls.Config, addr string) *tls.Conn {
	cfg = t.withRoots(cfg)
	if !t.pinned() {
		return tls.Client(raw, EndpointSNI(cfg, addr))
	}
	c := t.conns.add(raw)
	return tls.Client(c, EndpointSNI(recordChains(cfg, c), addr))
}

// listen is tls.Listen for a cluster listener. A node with pins, or one
// that reads ca.crt again, takes each connection through serverConn, so
// each gets the pool in force then.
func (t *ClusterTLS) listen(network, addr string, cfg *tls.Config) (net.Listener, error) {
	if !t.pinned() && !t.reloads() {
		return tls.Listen(network, addr, cfg)
	}
	ln, err := net.Listen(network, addr)
	if err != nil {
		return nil, err
	}
	return &pinnedListener{Listener: ln, t: t, cfg: cfg}, nil
}

type pinnedListener struct {
	net.Listener
	t   *ClusterTLS
	cfg *tls.Config
}

func (l *pinnedListener) Accept() (net.Conn, error) {
	raw, err := l.Listener.Accept()
	if err != nil {
		return nil, err
	}
	return l.t.serverConn(raw, l.cfg), nil
}

// dial is tls.DialWithDialer to a cluster peer.
func (t *ClusterTLS) dial(dialer *net.Dialer, network, addr string, cfg *tls.Config) (net.Conn, error) {
	cfg = t.withRoots(cfg)
	if !t.pinned() {
		conn, err := tls.DialWithDialer(dialer, network, addr, cfg)
		if err != nil {
			// A nil *tls.Conn in a net.Conn is not a nil net.Conn.
			return nil, err
		}
		return conn, nil
	}
	ctx := context.Background()
	if dialer.Timeout != 0 {
		var cancel context.CancelFunc
		ctx, cancel = context.WithTimeout(ctx, dialer.Timeout)
		defer cancel()
	}
	raw, err := dialer.DialContext(ctx, network, addr)
	if err != nil {
		return nil, err
	}
	return handshakeClient(ctx, t.clientConn(raw, withServerName(cfg, addr)))
}

func handshakeClient(ctx context.Context, conn *tls.Conn) (net.Conn, error) {
	if err := conn.HandshakeContext(ctx); err != nil {
		_ = conn.Close()
		return nil, err
	}
	return conn, nil
}

// withServerName names addr's host as the server when cfg names none, as
// crypto/tls's dial does.
func withServerName(cfg *tls.Config, addr string) *tls.Config {
	if cfg.ServerName != "" {
		return cfg
	}
	host, _, err := net.SplitHostPort(addr)
	if err != nil {
		host = addr
	}
	out := cfg.Clone()
	out.ServerName = host
	return out
}

// pinnedTransports maps a peer HTTP transport this package tracks to its
// node's TLS, so ClientForPeer's clones are tracked too. Weak keys: a
// clone made per call leaves no entry behind once it is garbage.
var pinnedTransports sync.Map // weak.Pointer[http.Transport] -> *ClusterTLS

// trackTransport makes tr's TLS connections tracked (dialTransport): the
// stdlib's own TLS dial gives no hold on the connection, so a pins change
// could not close a pooled one. A no-op without pins, unless the node
// reads ca.crt again.
func (t *ClusterTLS) trackTransport(tr *http.Transport) {
	// A node that reads ca.crt again dials through clientConn as well, so
	// a pooled transport built at boot verifies its next peer under the
	// pool in force (withRoots); clones follow it (trackClone).
	if (!t.pinned() && !t.reloads()) || tr == nil {
		return
	}
	key := weak.Make(tr)
	pinnedTransports.Store(key, t)
	runtime.AddCleanup(tr, func(k weak.Pointer[http.Transport]) { pinnedTransports.Delete(k) }, key)
	tr.DialTLSContext = func(ctx context.Context, network, addr string) (net.Conn, error) {
		return t.dialTransport(ctx, tr, network, addr)
	}
}

// trackClone tracks clone, made from tr by Clone with its own TLS config,
// when tr is tracked. A clone of a transport it cannot place dials with
// the stdlib (untracked, but with clone's own checks): the copied dial
// would use tr's config, without clone's.
func trackClone(tr, clone *http.Transport) {
	if v, ok := pinnedTransports.Load(weak.Make(tr)); ok {
		v.(*ClusterTLS).trackTransport(clone)
		return
	}
	clone.DialTLSContext = nil
}

// dialTransport is a tracked transport's TLS dial: its own raw dial (the
// link hook included) and TLS config, its handshake timeout.
func (t *ClusterTLS) dialTransport(ctx context.Context, tr *http.Transport, network, addr string) (net.Conn, error) {
	// The pins check is the cluster client config's VerifyConnection. Every
	// transport this package tracks carries that config
	// (newInternalTransport, peerTransport); one with none would check the
	// peer against the system roots and no pins, so it is refused, not
	// dialed.
	cfg := tr.TLSClientConfig
	if cfg == nil {
		return nil, errTrackedNoTLSConfig
	}
	dial := tr.DialContext
	if dial == nil {
		dial = (&net.Dialer{}).DialContext
	}
	raw, err := dial(ctx, network, addr)
	if err != nil {
		return nil, err
	}
	hctx := ctx
	if tr.TLSHandshakeTimeout > 0 {
		var cancel context.CancelFunc
		hctx, cancel = context.WithTimeout(ctx, tr.TLSHandshakeTimeout)
		defer cancel()
	}
	return handshakeClient(hctx, t.clientConn(raw, withServerName(cfg, addr)))
}
