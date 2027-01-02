package cluster

import (
	"bytes"
	"context"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"expvar"
	"fmt"
	"net"
	"os"
	"time"

	"github.com/aerol-ai/microvm/pkg/subcawire"
)

// ca.crt, read again while the node runs (#2797).
//
// A cell's root can be signed again on its own key. The key stays, so the
// cluster id and the role pins hold, but crypto/x509 checks a trust
// anchor's dates: once the old certificate's NotAfter passes, a node whose
// pool still holds the old copy refuses every peer on a new handshake, and
// a peer that sends the new copy cannot help it. Node Secrets move to the
// new copy when the operator has them issued again; this is how a running
// node takes it, without a restart (a worker's restart would end its
// sandboxes).
//
// ca.crt, node.crt and node.key are read in one pass whenever any of them
// changed (the kubelet swaps a Secret volume's files at once), checked
// together, and swapped as one pointer (liveTLS): no handshake sees a new
// pool with an old certificate, or the reverse. A pass runs at each
// handshake, as node.crt's did before, and on a timer, so a node with no
// new handshakes still moves and its CA-expiry metric clears.
//
// A new ca.crt is taken only when it trusts exactly what the loaded one
// did: the same set of CAs by name and key, each changed certificate a
// renewal of the one it replaces (subcawire.CheckAnchorCopy: the same key,
// name and key id, no wider, ending later, self-signed when the old one
// was), and this node's own certificate verifies under it. Trust is never
// added or taken away while the node runs: a CA rotation (another key)
// still needs a restart, as before. Anything else keeps the last good
// state and counts a reload failure.
//
// Every TLS config of a cluster channel passes through this node's
// wrappers (serverConn, clientConn, clientConnTo, dial, listen, the join
// listener, tracked transports), which put the current pool in place of
// one this node trusted before (withRoots). So a listener, a Raft stream
// layer or a transport built at boot verifies its next peer under the
// current pool. Live connections keep the chains they checked.

// liveTLS is the node's TLS material as the last good pass read it.
type liveTLS struct {
	pool *x509.CertPool
	pem  []byte
	cas  []*x509.Certificate
	cert *tls.Certificate
	// pairSum is pairSum of node.crt and node.key as read for cert.
	pairSum [sha256.Size]byte
	mark    string
}

// AnchorReload is one CA certificate in ca.crt moved to a renewed copy:
// the audit record of a change of trust (the same key, a later end).
type AnchorReload struct {
	File string
	// Key is the CA's key hash (CACertHash), the same before and after.
	Key         string
	Subject     string
	OldNotAfter time.Time
	NewNotAfter time.Time
	// SHA256 is the hex SHA-256 of the new copy's DER.
	SHA256 string
}

// Detail is the record's fields, as the audit log keeps them.
func (e AnchorReload) Detail() []string {
	return []string{
		"file=" + e.File,
		"anchor_key=" + e.Key,
		"anchor_sha256=" + e.SHA256,
		"anchor_old_not_after=" + e.OldNotAfter.UTC().Format(time.RFC3339),
		"anchor_new_not_after=" + e.NewNotAfter.UTC().Format(time.RFC3339),
	}
}

var (
	// tlsReloadEvery is how often a node reads its TLS files again when no
	// handshake asked.
	tlsReloadEvery = time.Minute
	// clusterTLSCAReloads counts ca.crt changes a node took.
	clusterTLSCAReloads = expvar.NewInt("aerolvm_cluster_mtls_ca_reloads_total")
)

// reloads reports whether this node reads ca.crt again: only one loaded
// from files.
func (t *ClusterTLS) reloads() bool {
	return t != nil && t.caPath != "" && t.certPath != "" && t.keyPath != ""
}

// roots is the CA pool in force: the last good pass's, or the boot one.
func (t *ClusterTLS) roots() *x509.CertPool {
	if t == nil {
		return nil
	}
	if l := t.live.Load(); l != nil {
		return l.pool
	}
	return t.caPool
}

// bundle is ca.crt as in force: the join service hands it out and MACs it.
func (t *ClusterTLS) bundle() []byte {
	if t == nil {
		return nil
	}
	if l := t.live.Load(); l != nil {
		return l.pem
	}
	return t.caPEM
}

// ours reports whether p is a pool this node trusted at some point: only
// those are swapped for the current one, never a pool someone else set.
func (t *ClusterTLS) ours(p *x509.CertPool) bool {
	if p == t.caPool {
		return true
	}
	_, ok := t.ourPools.Load(p)
	return ok
}

// withRoots is cfg with the current pool in place of one this node trusted
// before, as RootCAs and ClientCAs; cfg itself when nothing changed. It
// reads the files first (a stat when none changed), so the connection it
// is for uses the pool they hold now.
func (t *ClusterTLS) withRoots(cfg *tls.Config) *tls.Config {
	if !t.reloads() || cfg == nil {
		return cfg
	}
	_, _ = t.certificateForHandshake()
	pool := t.roots()
	swapRoots := cfg.RootCAs != nil && cfg.RootCAs != pool && t.ours(cfg.RootCAs)
	swapClients := cfg.ClientCAs != nil && cfg.ClientCAs != pool && t.ours(cfg.ClientCAs)
	if !swapRoots && !swapClients {
		return cfg
	}
	out := cfg.Clone()
	if swapRoots {
		out.RootCAs = pool
	}
	if swapClients {
		out.ClientCAs = pool
	}
	return out
}

// tlsListener is tls.NewListener for a listener that does not go through
// listen (the join port): when this node reads ca.crt again, each
// connection gets the pool in force then.
func (t *ClusterTLS) tlsListener(inner net.Listener, cfg *tls.Config) net.Listener {
	if !t.reloads() {
		return tls.NewListener(inner, cfg)
	}
	return &rootsListener{Listener: inner, t: t, cfg: cfg}
}

type rootsListener struct {
	net.Listener
	t   *ClusterTLS
	cfg *tls.Config
}

func (l *rootsListener) Accept() (net.Conn, error) {
	raw, err := l.Listener.Accept()
	if err != nil {
		return nil, err
	}
	return tls.Server(raw, l.t.withRoots(l.cfg)), nil
}

// filesMark is the stat of node.crt, node.key and (when this node reads it
// again) ca.crt: a change in any of them starts a pass. Each file's key is
// its modification time, size and fileChange (device, inode, change
// time), never its access time. Before #2797 the key held the whole
// stat (fi.Sys()), access time included, so on Linux every read was
// followed by one more read of the same files.
func (t *ClusterTLS) filesMark() (string, error) {
	certInfo, err := os.Stat(t.certPath)
	if err != nil {
		return "", fmt.Errorf("cluster tls: stat node certificate: %w", err)
	}
	keyInfo, err := os.Stat(t.keyPath)
	if err != nil {
		return "", fmt.Errorf("cluster tls: stat node key: %w", err)
	}
	mark := tlsFileMark(certInfo) + ";" + tlsFileMark(keyInfo)
	if t.caPath != "" {
		caInfo, err := os.Stat(t.caPath)
		if err != nil {
			return "", fmt.Errorf("cluster tls: stat ca: %w", err)
		}
		mark += ";" + tlsFileMark(caInfo)
	}
	return mark, nil
}

// tlsFileMark is one TLS file's key: the pins file's (fileMark, ca_pins.go)
// and, beside it, the device, inode and change time.
func tlsFileMark(fi os.FileInfo) string {
	return fmt.Sprintf("%d:%d:%s", fi.ModTime().UnixNano(), fi.Size(), fileChange(fi))
}

// pairSum names the node's certificate and key as read, without keeping a
// second copy of the key: a pass whose files hold the same bytes changes
// nothing.
func pairSum(certPEM, keyPEM []byte) [sha256.Size]byte {
	h := sha256.New()
	h.Write(certPEM)
	h.Write([]byte{0})
	h.Write(keyPEM)
	var out [sha256.Size]byte
	copy(out[:], h.Sum(nil))
	return out
}

// reload is one pass: when a file changed, it reads all three, checks
// them together and swaps them in as one; otherwise it returns the
// certificate in force. A pass that fails keeps the last good state.
func (t *ClusterTLS) reload() (*tls.Certificate, error) {
	mark, err := t.filesMark()
	if err != nil {
		return t.lastGoodCertificate(err)
	}
	if cert, ok := t.unchanged(mark); ok {
		return cert, nil
	}
	t.reloadMu.Lock()
	defer t.reloadMu.Unlock()
	// Again under the lock: another handshake may have just done it.
	if cert, ok := t.unchanged(mark); ok {
		return cert, nil
	}
	pool, caPEM, cas := t.caPool, t.caPEM, []*x509.Certificate(nil)
	if l := t.live.Load(); l != nil {
		pool, caPEM, cas = l.pool, l.pem, l.cas
	}
	var moved []AnchorReload
	if t.caPath != "" {
		raw, err := os.ReadFile(t.caPath)
		if err != nil {
			return t.lastGoodCertificate(fmt.Errorf("cluster tls: read ca: %w", err))
		}
		if !bytes.Equal(raw, caPEM) {
			if cas == nil {
				if cas, err = parseCAs(caPEM); err != nil {
					return t.lastGoodCertificate(fmt.Errorf("cluster tls: the loaded ca: %w", err))
				}
			}
			next, err := parseCAs(raw)
			if err != nil {
				return t.lastGoodCertificate(fmt.Errorf("cluster tls: reload ca: %w", err))
			}
			if moved, err = anchorMoves(cas, next, time.Now()); err != nil {
				return t.lastGoodCertificate(fmt.Errorf("cluster tls: reload ca: %w", err))
			}
			pool = x509.NewCertPool()
			for _, c := range next {
				pool.AddCert(c)
			}
			caPEM, cas = raw, next
			for i := range moved {
				moved[i].File = t.caPath
			}
		}
	}
	certPEM, err := os.ReadFile(t.certPath)
	if err != nil {
		return t.lastGoodCertificate(fmt.Errorf("cluster tls: reload node keypair: %w", err))
	}
	keyPEM, err := os.ReadFile(t.keyPath)
	if err != nil {
		return t.lastGoodCertificate(fmt.Errorf("cluster tls: reload node keypair: %w", err))
	}
	sum := pairSum(certPEM, keyPEM)
	if l := t.live.Load(); l != nil && len(moved) == 0 && bytes.Equal(caPEM, l.pem) && sum == l.pairSum {
		// The same bytes (a file written again as it was, a volume swapped
		// with the same content): nothing to take. The served certificate
		// and pool stay the same objects; only the mark moves. No metric,
		// no log, no audit record.
		next := *l
		next.mark = mark
		t.certMu.Lock()
		t.live.Store(&next)
		t.certMark = mark
		t.certMu.Unlock()
		return l.cert, nil
	}
	cert, err := tls.X509KeyPair(certPEM, keyPEM)
	if err != nil {
		return t.lastGoodCertificate(fmt.Errorf("cluster tls: reload node keypair: %w", err))
	}
	// The proof before the swap: this node's own certificate verifies
	// under the pool it is about to trust.
	nodeID, expiry, chains, err := verifyClusterNodeCertificate(&cert, pool)
	if err != nil {
		return t.lastGoodCertificate(err)
	}
	// A renewed certificate the pins refuse would be refused by every
	// peer: keep the last good one, which still works until it expires,
	// and let the reload counter page.
	if p := t.pins.Load(); p != nil {
		if err := p.check(chains); err != nil {
			return t.lastGoodCertificate(fmt.Errorf("cluster tls: rotated certificate fails the ca pins file: %w", err))
		}
	}
	if nodeID != t.nodeID {
		return t.lastGoodCertificate(fmt.Errorf("cluster tls: rotated certificate identity %q does not match node id %q", nodeID, t.nodeID))
	}
	t.ourPools.Store(pool, struct{}{})
	t.certMu.Lock()
	t.live.Store(&liveTLS{pool: pool, pem: caPEM, cas: cas, cert: &cert, pairSum: sum, mark: mark})
	t.current.Store(&cert)
	t.certMark = mark
	t.certMu.Unlock()
	clusterMTLSCertNotAfterUnix.Set(expiry.Unix())
	if len(moved) > 0 {
		if at, err := earliestPEMCertificateExpiry(caPEM); err == nil {
			clusterMTLSCANotAfterUnix.Set(at.Unix())
		}
		clusterTLSCAReloads.Add(1)
		for _, ev := range moved {
			if t.logger != nil {
				t.logger.Info("cluster tls: took a renewed CA certificate from ca.crt",
					"subject", ev.Subject, "key", ev.Key, "old_not_after", ev.OldNotAfter, "new_not_after", ev.NewNotAfter, "sha256", ev.SHA256)
			}
			if f := t.anchorAudit.Load(); f != nil {
				(*f)(ev)
			}
		}
	}
	return &cert, nil
}

// unchanged is the certificate in force when the files still have mark.
func (t *ClusterTLS) unchanged(mark string) (*tls.Certificate, bool) {
	if l := t.live.Load(); l != nil {
		return l.cert, l.mark == mark
	}
	t.certMu.RLock()
	defer t.certMu.RUnlock()
	if mark != t.certMark {
		return nil, false
	}
	if cert := t.current.Load(); cert != nil {
		return cert, true
	}
	return &t.nodeCert, true
}

// setAnchorAudit makes f write the audit record of each move. A move
// before it is set is logged only (the service's writer attaches after
// boot; a move needs a changed ca.crt, which boot does not make).
func (t *ClusterTLS) setAnchorAudit(f func(AnchorReload)) {
	if t != nil && f != nil {
		t.anchorAudit.Store(&f)
	}
}

// anchorAuditEvent is the upgrade audit record of one move: the route the
// service's audit log files it under, and the move's fields.
func anchorAuditEvent(nodeID string, ev AnchorReload) UpgradeAuditEvent {
	return UpgradeAuditEvent{Route: "trust-anchor-reload", NodeID: nodeID, Result: "success", Detail: ev.Detail()}
}

// startReloadWatch runs a pass every tlsReloadEvery until its stop is
// called; nil when this node does not read its files again.
func (t *ClusterTLS) startReloadWatch() context.CancelFunc {
	if !t.reloads() {
		return nil
	}
	ctx, cancel := context.WithCancel(context.Background())
	// Read once, here: nothing joins the watch (the stop cancels, it does
	// not wait), so it must not read the package value a test sets.
	go t.watchReload(ctx, tlsReloadEvery)
	return cancel
}

func (t *ClusterTLS) watchReload(ctx context.Context, every time.Duration) {
	tick := time.NewTicker(every)
	defer tick.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-tick.C:
			_, _ = t.certificateForHandshake()
		}
	}
}

// parseCAs reads ca.crt: every certificate in it must be a CA
// (subcawire.ParseCABundle).
func parseCAs(raw []byte) ([]*x509.Certificate, error) { return subcawire.ParseCABundle(raw) }

// anchorMoves checks next, a new ca.crt, against cur, the loaded one
// (subcawire.CheckAnchorBundle: the file is this node's own source), and
// names each certificate that moved for its audit record.
func anchorMoves(cur, next []*x509.Certificate, now time.Time) ([]AnchorReload, error) {
	moves, err := subcawire.CheckAnchorBundle(cur, next, now)
	if err != nil {
		return nil, err
	}
	out := make([]AnchorReload, 0, len(moves))
	for _, m := range moves {
		out = append(out, AnchorReload{Key: CACertHash(m.New), Subject: m.New.Subject.String(),
			OldNotAfter: m.Old.NotAfter, NewNotAfter: m.New.NotAfter, SHA256: m.SHA256()})
	}
	return out, nil
}
