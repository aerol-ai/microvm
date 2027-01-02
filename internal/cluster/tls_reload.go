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

	"github.com/aerol-ai/microvm/internal/filemark"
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

// Detail is the record's fields, as the audit log keeps them. A move
// that came in a sub-CA renewal names no file.
func (e AnchorReload) Detail() []string {
	var out []string
	if e.File != "" {
		out = append(out, "file="+e.File)
	}
	return append(out,
		"anchor_key="+e.Key,
		"anchor_sha256="+e.SHA256,
		"anchor_old_not_after="+e.OldNotAfter.UTC().Format(time.RFC3339),
		"anchor_new_not_after="+e.NewNotAfter.UTC().Format(time.RFC3339),
	)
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
// filemark.Of: its modification time, size, device, inode and change
// time, never its access time. Before #2797 the key held the whole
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

// tlsFileMark is one TLS file's change key (internal/filemark: the one
// toolboxd's worker CA uses too).
func tlsFileMark(fi os.FileInfo) string { return filemark.Of(fi) }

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

// reload is a pass at a handshake, an Accept or a dial (reloadPass).
func (t *ClusterTLS) reload() (*tls.Certificate, error) { return t.reloadPass(false) }

// reloadPass is one pass: when a file changed, it reads all three, checks
// them together and swaps in what passed; otherwise it returns the
// certificate in force.
//
// A pass that refuses something keeps the last good state and remembers
// the files' mark (badMark). A handshake, an Accept or a dial then only
// stats the files: it reads them again only at a new mark. The timer
// (retry) reads a refused mark again once a minute, for a refusal that
// time clears (a renewed copy a moment ahead of this clock). So a refused
// file costs each connection three stats, never a read and a parse.
//
// A refused ca.crt does not hold node.crt and node.key back: they move
// under the pool in force, as before #2797, so cert-manager's renewal of
// the node certificate still lands while ca.crt waits for a person.
func (t *ClusterTLS) reloadPass(retry bool) (*tls.Certificate, error) {
	mark, err := t.filesMark()
	if err != nil {
		return t.lastGoodCertificate(err)
	}
	if cert, ok := t.settled(mark, retry); ok {
		return cert, nil
	}
	t.reloadMu.Lock()
	defer t.reloadMu.Unlock()
	// Again under the lock: another handshake may have just done it.
	if cert, ok := t.settled(mark, retry); ok {
		return cert, nil
	}
	pool, caPEM, cas := t.caPool, t.caPEM, []*x509.Certificate(nil)
	if l := t.live.Load(); l != nil {
		pool, caPEM, cas = l.pool, l.pem, l.cas
	}
	var moved []AnchorReload
	var caErr error
	if t.caPath != "" {
		raw, err := t.read(t.caPath)
		switch {
		case err != nil:
			caErr = fmt.Errorf("cluster tls: read ca: %w", err)
		case !bytes.Equal(raw, caPEM):
			next, mv, err := nextCAs(cas, caPEM, raw)
			if err != nil {
				caErr = err
				break
			}
			pool = x509.NewCertPool()
			for _, c := range next {
				pool.AddCert(c)
			}
			caPEM, cas, moved = raw, next, mv
			for i := range moved {
				moved[i].File = t.caPath
			}
		}
	}
	// A refused node.crt or node.key does not hold a good ca.crt back
	// either (the other half of the rule above): the renewed pool goes in
	// under the proof of the certificate in force, which stays. So a node
	// whose new certificate stays refused still moves off a root copy that
	// runs out.
	keyRefused := func(err error) (*tls.Certificate, error) {
		if len(moved) == 0 {
			return t.refuse(mark, err)
		}
		cur := t.inForce()
		_, _, chains, verr := verifyClusterNodeCertificate(cur, pool)
		if verr == nil {
			if p := t.pins.Load(); p != nil {
				verr = p.check(chains)
			}
		}
		if verr != nil {
			return t.refuse(mark, err)
		}
		var kept [sha256.Size]byte
		if l := t.live.Load(); l != nil {
			kept = l.pairSum
		}
		t.ourPools.Store(pool, struct{}{})
		t.certMu.Lock()
		t.live.Store(&liveTLS{pool: pool, pem: caPEM, cas: cas, cert: cur, pairSum: kept, mark: mark})
		t.certMu.Unlock()
		t.reportCAMoves(moved, caPEM)
		return t.refuse(mark, err)
	}
	certPEM, err := t.read(t.certPath)
	if err != nil {
		return keyRefused(fmt.Errorf("cluster tls: reload node keypair: %w", err))
	}
	keyPEM, err := t.read(t.keyPath)
	if err != nil {
		return keyRefused(fmt.Errorf("cluster tls: reload node keypair: %w", err))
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
		t.badMark = ""
		t.certMu.Unlock()
		if caErr != nil {
			return t.refuse(mark, caErr)
		}
		return l.cert, nil
	}
	cert, err := tls.X509KeyPair(certPEM, keyPEM)
	if err != nil {
		return keyRefused(fmt.Errorf("cluster tls: reload node keypair: %w", err))
	}
	// The proof before the swap: this node's own certificate verifies
	// under the pool it is about to trust.
	nodeID, expiry, chains, err := verifyClusterNodeCertificate(&cert, pool)
	if err != nil {
		return keyRefused(err)
	}
	// A renewed certificate the pins refuse would be refused by every
	// peer: keep the last good one, which still works until it expires,
	// and let the reload counter page.
	if p := t.pins.Load(); p != nil {
		if err := p.check(chains); err != nil {
			return keyRefused(fmt.Errorf("cluster tls: rotated certificate fails the ca pins file: %w", err))
		}
	}
	if nodeID != t.nodeID {
		return keyRefused(fmt.Errorf("cluster tls: rotated certificate identity %q does not match node id %q", nodeID, t.nodeID))
	}
	t.ourPools.Store(pool, struct{}{})
	t.certMu.Lock()
	t.live.Store(&liveTLS{pool: pool, pem: caPEM, cas: cas, cert: &cert, pairSum: sum, mark: mark})
	t.current.Store(&cert)
	t.certMark = mark
	t.badMark = ""
	t.certMu.Unlock()
	clusterMTLSCertNotAfterUnix.Set(expiry.Unix())
	if caErr != nil {
		// node.crt moved under the pool in force; ca.crt stays refused,
		// and the timer reads it again.
		_, _ = t.refuse(mark, caErr)
	}
	t.reportCAMoves(moved, caPEM)
	return &cert, nil
}

// reportCAMoves tells each CA certificate ca.crt moved to a renewed copy:
// the CA-expiry metric, the reload counter, a log line and the audit
// record. Nothing when none moved.
func (t *ClusterTLS) reportCAMoves(moved []AnchorReload, caPEM []byte) {
	if len(moved) == 0 {
		return
	}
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

// inForce is the certificate the node serves now: the last good pass's,
// else the one rotated in, else the boot one.
func (t *ClusterTLS) inForce() *tls.Certificate {
	if l := t.live.Load(); l != nil {
		return l.cert
	}
	if cert := t.current.Load(); cert != nil {
		return cert
	}
	return &t.nodeCert
}

// settled is the certificate in force when a pass at mark has nothing to
// do: the files still have the mark of the last good pass, or the mark a
// pass refused (unless retry: the timer reads that again).
func (t *ClusterTLS) settled(mark string, retry bool) (*tls.Certificate, bool) {
	t.certMu.RLock()
	bad := t.badMark != "" && t.badMark == mark
	t.certMu.RUnlock()
	if !bad {
		return t.unchanged(mark)
	}
	if retry {
		return nil, false
	}
	return t.inForce(), true
}

// refuse keeps what is in force for a pass at mark that refused err: the
// mark is remembered, so only a new one (or the timer) reads the files
// again. Each refusal counts once (lastGoodCertificate) and is logged the
// first time for its mark.
func (t *ClusterTLS) refuse(mark string, err error) (*tls.Certificate, error) {
	t.certMu.Lock()
	first := t.badMark != mark
	t.badMark = mark
	t.certMu.Unlock()
	if first && t.logger != nil {
		t.logger.Warn("cluster tls: a changed TLS file was refused; the last good certificate and CA pool stay in force", "err", err)
	}
	return t.lastGoodCertificate(err)
}

// read reads one of the node's TLS files (readFile in tests).
func (t *ClusterTLS) read(path string) ([]byte, error) {
	if t.readFile != nil {
		return t.readFile(path)
	}
	return os.ReadFile(path)
}

// nextCAs checks raw, a new ca.crt, against cas (caPEM parsed, when it
// has been) and names what moved.
func nextCAs(cas []*x509.Certificate, caPEM, raw []byte) ([]*x509.Certificate, []AnchorReload, error) {
	if cas == nil {
		var err error
		if cas, err = parseCAs(caPEM); err != nil {
			return nil, nil, fmt.Errorf("cluster tls: the loaded ca: %w", err)
		}
	}
	next, err := parseCAs(raw)
	if err != nil {
		return nil, nil, fmt.Errorf("cluster tls: reload ca: %w", err)
	}
	moved, err := anchorMoves(cas, next, time.Now())
	if err != nil {
		return nil, nil, fmt.Errorf("cluster tls: reload ca: %w", err)
	}
	return next, moved, nil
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
			_, _ = t.reloadPass(true)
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
