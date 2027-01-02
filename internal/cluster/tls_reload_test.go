package cluster

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"math/big"
	"net"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

// anchorPKI is a cell root on one key, in copies that end at different
// times, and node certificates it signs: #2797's renewal in place.
type anchorPKI struct {
	t      *testing.T
	key    *ecdsa.PrivateKey
	serial int64
}

func newAnchorPKI(t *testing.T) *anchorPKI {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	return &anchorPKI{t: t, key: key, serial: 1}
}

// root is a copy of the root ending at notAfter, on p's key (or on key,
// when not nil), edited by edit.
func (p *anchorPKI) root(notAfter time.Time, key *ecdsa.PrivateKey, edit func(*x509.Certificate)) *x509.Certificate {
	p.t.Helper()
	if key == nil {
		key = p.key
	}
	p.serial++
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(p.serial), Subject: pkix.Name{CommonName: "AerolVM test root"},
		NotBefore: time.Now().Add(-2 * time.Hour), NotAfter: notAfter,
		IsCA: true, BasicConstraintsValid: true, MaxPathLen: 1,
		KeyUsage: x509.KeyUsageCertSign | x509.KeyUsageCRLSign, SubjectKeyId: []byte{7, 7, 7},
	}
	if edit != nil {
		edit(tmpl)
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		p.t.Fatal(err)
	}
	c, err := x509.ParseCertificate(der)
	if err != nil {
		p.t.Fatal(err)
	}
	return c
}

// node signs a node certificate for id under issuer with signer.
func (p *anchorPKI) node(id string, issuer *x509.Certificate, signer *ecdsa.PrivateKey) (certPEM, keyPEM []byte) {
	p.t.Helper()
	return p.nodeWith(id, issuer, signer, nil)
}

// nodeWith is node with edit applied to the template first (an expired
// certificate, say).
func (p *anchorPKI) nodeWith(id string, issuer *x509.Certificate, signer *ecdsa.PrivateKey, edit func(*x509.Certificate)) (certPEM, keyPEM []byte) {
	p.t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		p.t.Fatal(err)
	}
	p.serial++
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(p.serial), Subject: pkix.Name{CommonName: id},
		NotBefore: time.Now().Add(-2 * time.Hour), NotAfter: time.Now().Add(72 * time.Hour),
		KeyUsage:    x509.KeyUsageDigitalSignature,
		ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth, x509.ExtKeyUsageClientAuth},
		DNSNames:    []string{clusterServerName, "localhost", nodeIDSANprefix + id},
		IPAddresses: []net.IP{net.ParseIP("127.0.0.1")},
	}
	if edit != nil {
		edit(tmpl)
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, issuer, &key.PublicKey, signer)
	if err != nil {
		p.t.Fatal(err)
	}
	kder, err := x509.MarshalECPrivateKey(key)
	if err != nil {
		p.t.Fatal(err)
	}
	return pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}), pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: kder})
}

func certsPEMOf(certs ...*x509.Certificate) []byte {
	var out []byte
	for _, c := range certs {
		out = append(out, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: c.Raw})...)
	}
	return out
}

// writeTLSFiles writes a node's TLS dir. Each write moves the file's time
// ahead, so the next pass sees the change whatever the file system's clock
// grain.
func writeTLSFiles(t *testing.T, dir string, files map[string][]byte) {
	t.Helper()
	at := time.Now().Add(time.Duration(len(files)) * time.Second)
	if fi, err := os.Stat(filepath.Join(dir, tlsCAFile)); err == nil && !fi.ModTime().Before(at) {
		at = fi.ModTime().Add(time.Second)
	}
	for name, raw := range files {
		path := filepath.Join(dir, name)
		if err := os.WriteFile(path, raw, 0o600); err != nil {
			t.Fatal(err)
		}
		if err := os.Chtimes(path, at, at); err != nil {
			t.Fatal(err)
		}
	}
}

// anchorNode is a node dir whose ca.crt is ca and whose certificate the
// root's key signed.
func (p *anchorPKI) anchorNode(id string, ca ...*x509.Certificate) string {
	p.t.Helper()
	dir := p.t.TempDir()
	cert, key := p.node(id, ca[0], p.key)
	writeTLSFiles(p.t, dir, map[string][]byte{tlsCAFile: certsPEMOf(ca...), tlsNodeCertFile: cert, tlsNodeKeyFile: key})
	return dir
}

// A root signed again on its own key reaches a running node: the next pass
// takes the renewed ca.crt, swaps pool and certificate as one, moves the
// CA-expiry metric, counts the reload and writes the audit record.
func TestClusterTLSReloadTakesARenewedRoot(t *testing.T) {
	p := newAnchorPKI(t)
	old := p.root(time.Now().Add(time.Hour), nil, nil)
	dir := p.anchorNode("node-a", old)
	ct, err := loadClusterTLS(dir)
	if err != nil {
		t.Fatal(err)
	}
	if !ct.reloads() {
		t.Fatal("a node loaded from files reads ca.crt again")
	}
	boot := ct.roots()
	var mu sync.Mutex
	var got []UpgradeAuditEvent
	ct.setAnchorAudit(func(ev AnchorReload) {
		mu.Lock()
		defer mu.Unlock()
		got = append(got, anchorAuditEvent("node-a", ev))
	})
	// Nothing changed: the same pool, no record.
	if _, err := ct.certificateForHandshake(); err != nil || ct.roots() != boot {
		t.Fatalf("an unchanged pass: %v, pool moved %v", err, ct.roots() != boot)
	}
	renewed := p.root(time.Now().Add(100*time.Hour), nil, nil)
	reloadsBefore := clusterTLSCAReloads.Value()
	writeTLSFiles(t, dir, map[string][]byte{tlsCAFile: certsPEMOf(renewed)})
	if _, err := ct.certificateForHandshake(); err != nil {
		t.Fatalf("pass after the renewal: %v", err)
	}
	if ct.roots() == boot || !slices.Equal(ct.bundle(), certsPEMOf(renewed)) {
		t.Fatal("the renewed ca.crt was not taken")
	}
	if got := clusterMTLSCANotAfterUnix.Value(); got != renewed.NotAfter.Unix() {
		t.Errorf("CA expiry metric = %d, want the renewed copy's %d", got, renewed.NotAfter.Unix())
	}
	if clusterTLSCAReloads.Value() != reloadsBefore+1 {
		t.Errorf("reloads counter = %d, want %d", clusterTLSCAReloads.Value(), reloadsBefore+1)
	}
	mu.Lock()
	defer mu.Unlock()
	if len(got) != 1 || got[0].Route != "trust-anchor-reload" || got[0].NodeID != "node-a" {
		t.Fatalf("audit records = %+v, want one trust-anchor-reload", got)
	}
	detail := strings.Join(got[0].Detail, " ")
	for _, want := range []string{"anchor_key=" + CACertHash(renewed), "anchor_old_not_after=" + old.NotAfter.UTC().Format(time.RFC3339),
		"anchor_new_not_after=" + renewed.NotAfter.UTC().Format(time.RFC3339), "file=" + filepath.Join(dir, tlsCAFile), "anchor_sha256="} {
		if !strings.Contains(detail, want) {
			t.Errorf("audit detail %q lacks %q", detail, want)
		}
	}
	// The cluster id stays: the key is the same.
	if ids := ct.CellIDs(); len(ids) != 1 || ids[0] != CACertHash(old) {
		t.Errorf("CellIDs = %v, want the one key's hash", ids)
	}
}

// Trust is never added or taken away, and no copy that is not a renewal
// of the loaded one is taken: each refused pass keeps the last good pool
// and certificate and counts a failure.
func TestClusterTLSReloadRefusesOtherCAFiles(t *testing.T) {
	p := newAnchorPKI(t)
	other := newAnchorPKI(t)
	later := time.Now().Add(100 * time.Hour)
	for _, tc := range []struct {
		name string
		ca   func(old *x509.Certificate) []byte
	}{
		{"another key", func(*x509.Certificate) []byte { return certsPEMOf(other.root(later, nil, nil)) }},
		{"a CA added", func(old *x509.Certificate) []byte {
			return certsPEMOf(old, other.root(later, nil, func(c *x509.Certificate) { c.Subject.CommonName = "other root" }))
		}},
		{"an older copy", func(*x509.Certificate) []byte { return certsPEMOf(p.root(time.Now().Add(30*time.Minute), nil, nil)) }},
		{"the path length lifted", func(*x509.Certificate) []byte {
			return certsPEMOf(p.root(later, nil, func(c *x509.Certificate) { c.MaxPathLen = -1 }))
		}},
		// Narrower, so no wider: still refused while the node runs, since
		// its proof is its own chain only (subcawire.SameLimits).
		{"the path length cut", func(*x509.Certificate) []byte {
			return certsPEMOf(p.root(later, nil, func(c *x509.Certificate) { c.MaxPathLen, c.MaxPathLenZero = 0, true }))
		}},
		{"a key usage dropped", func(*x509.Certificate) []byte {
			return certsPEMOf(p.root(later, nil, func(c *x509.Certificate) { c.KeyUsage = x509.KeyUsageCertSign }))
		}},
		{"not a CA", func(*x509.Certificate) []byte {
			return certsPEMOf(p.root(later, nil, func(c *x509.Certificate) { c.IsCA, c.MaxPathLen = false, -1 }))
		}},
		{"not PEM certificates", func(*x509.Certificate) []byte { return []byte("not a certificate") }},
		{"a certificate that does not parse", func(*x509.Certificate) []byte {
			return []byte("-----BEGIN CERTIFICATE-----\nAAAA\n-----END CERTIFICATE-----\n")
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			old := p.root(time.Now().Add(time.Hour), nil, nil)
			dir := p.anchorNode("node-a", old)
			ct, err := loadClusterTLS(dir)
			if err != nil {
				t.Fatal(err)
			}
			boot, cert := ct.roots(), ct.live.Load().cert
			failures := clusterTLSReloadFailures.Value()
			writeTLSFiles(t, dir, map[string][]byte{tlsCAFile: tc.ca(old)})
			got, err := ct.certificateForHandshake()
			if err != nil || got != cert {
				t.Fatalf("a refused pass must keep serving the last good certificate: %v", err)
			}
			if ct.roots() != boot || !slices.Equal(ct.bundle(), certsPEMOf(old)) {
				t.Fatal("a refused ca.crt was taken")
			}
			if clusterTLSReloadFailures.Value() <= failures {
				t.Error("a refused pass must count a reload failure")
			}
		})
	}
	// A CA taken away: a node that trusts two keeps both.
	t.Run("a CA taken away", func(t *testing.T) {
		old := p.root(time.Now().Add(time.Hour), nil, nil)
		second := other.root(later, nil, func(c *x509.Certificate) { c.Subject.CommonName = "other root" })
		dir := p.anchorNode("node-a", old, second)
		ct, err := loadClusterTLS(dir)
		if err != nil {
			t.Fatal(err)
		}
		boot := ct.roots()
		writeTLSFiles(t, dir, map[string][]byte{tlsCAFile: certsPEMOf(p.root(later, nil, nil))})
		if _, err := ct.certificateForHandshake(); err != nil || ct.roots() != boot {
			t.Fatalf("dropping a CA must be refused: %v", err)
		}
	})
}

// ca.crt and node.crt move in one pass, and neither holds the other back:
// a good ca.crt with a node certificate that does not verify under it
// moves the pool under the certificate in force, which stays, and a good
// pair then swaps the certificate too.
func TestClusterTLSReloadIsOnePass(t *testing.T) {
	p := newAnchorPKI(t)
	old := p.root(time.Now().Add(time.Hour), nil, nil)
	dir := p.anchorNode("node-a", old)
	ct, err := loadClusterTLS(dir)
	if err != nil {
		t.Fatal(err)
	}
	boot, bootCert := ct.roots(), ct.live.Load().cert
	renewed := p.root(time.Now().Add(100*time.Hour), nil, nil)
	stranger := newAnchorPKI(t)
	foreignCA := stranger.root(time.Now().Add(100*time.Hour), nil, nil)
	badCert, badKey := stranger.node("node-a", foreignCA, stranger.key)
	writeTLSFiles(t, dir, map[string][]byte{tlsCAFile: certsPEMOf(renewed), tlsNodeCertFile: badCert, tlsNodeKeyFile: badKey})
	if got, _ := ct.certificateForHandshake(); got != bootCert || ct.roots() == boot || !slices.Equal(ct.bundle(), certsPEMOf(renewed)) {
		t.Fatal("a pass whose node certificate fails must move the pool and keep the certificate in force")
	}
	goodCert, goodKey := p.node("node-a", renewed, p.key)
	writeTLSFiles(t, dir, map[string][]byte{tlsNodeCertFile: goodCert, tlsNodeKeyFile: goodKey})
	got, err := ct.certificateForHandshake()
	if err != nil {
		t.Fatal(err)
	}
	l := ct.live.Load()
	if got == bootCert || l.cert != got || l.pool == boot || ct.roots() != l.pool {
		t.Fatal("a good pass must swap the pool and the certificate together")
	}
}

// The other half: a refused node.crt or node.key does not hold a good
// ca.crt back. The renewed pool goes in under the proof of the
// certificate in force, which stays; the move is counted and audited, the
// refusal is counted, and a good pair later swaps the certificate. A node
// whose new certificate stays refused still moves off a copy that ends.
func TestClusterTLSReloadMovesTheCAWhileTheNodeCertificateIsRefused(t *testing.T) {
	for _, tc := range []struct {
		name  string
		files func(p *anchorPKI, root *x509.Certificate) map[string][]byte
	}{
		{"a node key that does not load", func(*anchorPKI, *x509.Certificate) map[string][]byte {
			return map[string][]byte{tlsNodeKeyFile: []byte("not a key")}
		}},
		{"a node certificate for another node", func(p *anchorPKI, root *x509.Certificate) map[string][]byte {
			cert, key := p.node("node-b", root, p.key)
			return map[string][]byte{tlsNodeCertFile: cert, tlsNodeKeyFile: key}
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			p := newAnchorPKI(t)
			dir := p.anchorNode("node-a", p.root(time.Now().Add(time.Hour), nil, nil))
			ct, err := loadClusterTLS(dir)
			if err != nil {
				t.Fatal(err)
			}
			var audited []AnchorReload
			ct.setAnchorAudit(func(ev AnchorReload) { audited = append(audited, ev) })
			boot, bootCert := ct.roots(), ct.live.Load().cert
			failures, reloads := clusterTLSReloadFailures.Value(), clusterTLSCAReloads.Value()
			renewed := p.root(time.Now().Add(100*time.Hour), nil, nil)
			files := tc.files(p, renewed)
			files[tlsCAFile] = certsPEMOf(renewed)
			writeTLSFiles(t, dir, files)
			got, err := ct.certificateForHandshake()
			if err != nil || got != bootCert {
				t.Fatalf("the certificate in force must stay: %v", err)
			}
			if ct.roots() == boot || !slices.Equal(ct.bundle(), certsPEMOf(renewed)) {
				t.Fatal("the renewed ca.crt was held back by a refused node certificate")
			}
			if clusterTLSCAReloads.Value() != reloads+1 || len(audited) != 1 || clusterTLSReloadFailures.Value() != failures+1 {
				t.Fatalf("reloads %d→%d, audited %d, failures %d→%d", reloads, clusterTLSCAReloads.Value(), len(audited), failures, clusterTLSReloadFailures.Value())
			}
			goodCert, goodKey := p.node("node-a", renewed, p.key)
			writeTLSFiles(t, dir, map[string][]byte{tlsNodeCertFile: goodCert, tlsNodeKeyFile: goodKey})
			if got, err := ct.certificateForHandshake(); err != nil || got == bootCert || len(audited) != 1 {
				t.Fatalf("a good pair after it: %v, audited %d", err, len(audited))
			}
		})
	}
}

// countReads makes ct count its reads of the TLS files.
func countReads(ct *ClusterTLS) *atomic.Int64 {
	var n atomic.Int64
	ct.readFile = func(path string) ([]byte, error) {
		n.Add(1)
		return os.ReadFile(path)
	}
	return &n
}

// A connection reads no file unless the files changed: in the steady
// state, and after a refused change, each handshake, Accept and dial is
// three stats. A refused mark is read once, counted once, and read again
// only by the timer or at a new mark.
func TestClusterTLSReloadReadsARefusedMarkOnce(t *testing.T) {
	p := newAnchorPKI(t)
	other := newAnchorPKI(t)
	dir := p.anchorNode("node-a", p.root(time.Now().Add(time.Hour), nil, nil))
	ct, err := loadClusterTLS(dir)
	if err != nil {
		t.Fatal(err)
	}
	reads := countReads(ct)
	cfg := ct.serverConfig()
	connect := func(n int) {
		t.Helper()
		for range n {
			if _, err := ct.certificateForHandshake(); err != nil {
				t.Fatal(err)
			}
			_ = ct.withRoots(cfg)
		}
	}
	connect(50)
	if n := reads.Load(); n != 0 {
		t.Fatalf("the steady state read the files %d times", n)
	}
	failures := clusterTLSReloadFailures.Value()
	writeTLSFiles(t, dir, map[string][]byte{tlsCAFile: certsPEMOf(other.root(time.Now().Add(100*time.Hour), nil, nil))})
	connect(50)
	if n := reads.Load(); n != 3 {
		t.Fatalf("100 passes over a refused mark read %d files; want one pass (3)", n)
	}
	if d := clusterTLSReloadFailures.Value() - failures; d != 1 {
		t.Fatalf("a refused mark counted %d failures; want 1", d)
	}
	// The timer reads it again (a refusal time may clear).
	if _, err := ct.reloadPass(true); err != nil {
		t.Fatal(err)
	}
	if n := reads.Load(); n != 6 {
		t.Fatalf("the timer's pass read %d files in all; want 6", n)
	}
	// A new mark is read at the next connection, and a good one is taken.
	renewed := p.root(time.Now().Add(100*time.Hour), nil, nil)
	writeTLSFiles(t, dir, map[string][]byte{tlsCAFile: certsPEMOf(renewed)})
	connect(1)
	if !slices.Equal(ct.bundle(), certsPEMOf(renewed)) {
		t.Fatal("a good ca.crt after a refused one was not taken")
	}
	before := reads.Load()
	connect(20)
	if _, err := ct.reloadPass(true); err != nil {
		t.Fatal(err)
	}
	if n := reads.Load(); n != before {
		t.Fatalf("after a good pass, connections and the timer read %d more files", n-before)
	}
}

// The timer takes what a handshake would not read again: a pass refused
// for a moment (here a read that failed once) is retried at the same mark
// by the reload watch.
func TestClusterTLSReloadTimerRetriesARefusedMark(t *testing.T) {
	p := newAnchorPKI(t)
	dir := p.anchorNode("node-a", p.root(time.Now().Add(time.Hour), nil, nil))
	ct, err := loadClusterTLS(dir)
	if err != nil {
		t.Fatal(err)
	}
	boot := ct.roots()
	var fail atomic.Bool
	fail.Store(true)
	ct.readFile = func(path string) ([]byte, error) {
		if fail.Load() && path == ct.caPath {
			return nil, os.ErrPermission
		}
		return os.ReadFile(path)
	}
	writeTLSFiles(t, dir, map[string][]byte{tlsCAFile: certsPEMOf(p.root(time.Now().Add(100*time.Hour), nil, nil))})
	if _, err := ct.certificateForHandshake(); err != nil || ct.roots() != boot {
		t.Fatalf("a pass that could not read ca.crt must keep the pool: %v", err)
	}
	fail.Store(false)
	if _, err := ct.certificateForHandshake(); err != nil || ct.roots() != boot {
		t.Fatalf("a handshake must not read a refused mark again: %v", err)
	}
	prev := tlsReloadEvery
	tlsReloadEvery = 10 * time.Millisecond
	stop := ct.startReloadWatch()
	tlsReloadEvery = prev
	defer stop()
	deadline := time.Now().Add(5 * time.Second)
	for ct.roots() == boot {
		if time.Now().After(deadline) {
			t.Fatal("the reload watch did not read the refused mark again")
		}
		time.Sleep(10 * time.Millisecond)
	}
}

// A refused ca.crt does not hold the node's own certificate back:
// cert-manager's renewal of node.crt, on the same key or a new one, lands
// under the pool in force, and ca.crt stays refused.
func TestClusterTLSReloadRotatesTheNodeCertificateWhileCAIsRefused(t *testing.T) {
	p := newAnchorPKI(t)
	other := newAnchorPKI(t)
	old := p.root(time.Now().Add(time.Hour), nil, nil)
	dir := p.anchorNode("node-a", old)
	ct, err := loadClusterTLS(dir)
	if err != nil {
		t.Fatal(err)
	}
	boot, bootCert := ct.roots(), ct.live.Load().cert
	failures := clusterTLSReloadFailures.Value()
	certPEM, keyPEM := p.node("node-a", old, p.key)
	writeTLSFiles(t, dir, map[string][]byte{
		tlsCAFile:       certsPEMOf(other.root(time.Now().Add(100*time.Hour), nil, nil)),
		tlsNodeCertFile: certPEM, tlsNodeKeyFile: keyPEM,
	})
	got, err := ct.certificateForHandshake()
	if err != nil {
		t.Fatal(err)
	}
	block, _ := pem.Decode(certPEM)
	if got == bootCert || !slices.Equal(got.Certificate[0], block.Bytes) {
		t.Fatal("the renewed node certificate did not land while ca.crt was refused")
	}
	if ct.roots() != boot || !slices.Equal(ct.bundle(), certsPEMOf(old)) {
		t.Fatal("the refused ca.crt was taken")
	}
	if d := clusterTLSReloadFailures.Value() - failures; d != 1 {
		t.Fatalf("the refused ca.crt counted %d failures; want 1", d)
	}
	// ca.crt is still refused: handshakes do not read it, the timer does.
	reads := countReads(ct)
	for range 10 {
		if again, err := ct.certificateForHandshake(); err != nil || again != got {
			t.Fatalf("a handshake after it: %v", err)
		}
	}
	if n := reads.Load(); n != 0 {
		t.Fatalf("handshakes read %d files", n)
	}
	if _, err := ct.reloadPass(true); err != nil || reads.Load() != 3 || ct.roots() != boot {
		t.Fatalf("the timer's pass: %v, %d reads, pool moved %v", err, reads.Load(), ct.roots() != boot)
	}
}

// A refused ca.crt lets a new node.crt in only on its own proof: it must
// still verify under the pool in force. One from another CA, or one that
// has ended, is refused as it would be with ca.crt good, and the last good
// certificate and the pool stay, at the handshake and at the timer's pass.
func TestClusterTLSReloadRefusesABadNodeCertificateWhileCAIsRefused(t *testing.T) {
	for _, tc := range []struct {
		name string
		node func(p, other *anchorPKI, inPool *x509.Certificate) (certPEM, keyPEM []byte)
	}{
		{"from another CA", func(p, other *anchorPKI, _ *x509.Certificate) ([]byte, []byte) {
			return other.node("node-a", other.root(time.Now().Add(100*time.Hour), nil, nil), other.key)
		}},
		{"ended", func(p, _ *anchorPKI, inPool *x509.Certificate) ([]byte, []byte) {
			return p.nodeWith("node-a", inPool, p.key, func(c *x509.Certificate) {
				c.NotBefore, c.NotAfter = time.Now().Add(-3*time.Hour), time.Now().Add(-time.Hour)
			})
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			p := newAnchorPKI(t)
			other := newAnchorPKI(t)
			old := p.root(time.Now().Add(time.Hour), nil, nil)
			dir := p.anchorNode("node-a", old)
			ct, err := loadClusterTLS(dir)
			if err != nil {
				t.Fatal(err)
			}
			boot, bootCert := ct.roots(), ct.live.Load().cert
			failures := clusterTLSReloadFailures.Value()
			certPEM, keyPEM := tc.node(p, other, old)
			writeTLSFiles(t, dir, map[string][]byte{
				tlsCAFile:       certsPEMOf(other.root(time.Now().Add(100*time.Hour), nil, nil)),
				tlsNodeCertFile: certPEM, tlsNodeKeyFile: keyPEM,
			})
			got, err := ct.certificateForHandshake()
			if err != nil {
				t.Fatal(err)
			}
			if got != bootCert || ct.live.Load().cert != bootCert || ct.current.Load() != bootCert {
				t.Fatal("a node certificate that fails the pool in force was taken while ca.crt was refused")
			}
			if ct.roots() != boot || !slices.Equal(ct.bundle(), certsPEMOf(old)) {
				t.Fatal("the refused ca.crt was taken")
			}
			if d := clusterTLSReloadFailures.Value() - failures; d != 1 {
				t.Fatalf("the refused pass counted %d failures; want 1", d)
			}
			if again, err := ct.reloadPass(true); err != nil || again != bootCert || ct.roots() != boot {
				t.Fatalf("the timer's pass: %v, the certificate kept %v, the pool kept %v", err, again == bootCert, ct.roots() == boot)
			}
		})
	}
}

// The regression #2797 is about: two nodes whose root's old copy has run
// out cannot handshake, and once ca.crt holds the renewed copy they can,
// on the listener and the dial built before, with no restart. The clock
// both sides check with is moved past the old copy's end.
func TestClusterTLSReloadHandshakeAfterTheOldCopyEnds(t *testing.T) {
	p := newAnchorPKI(t)
	old := p.root(time.Now().Add(time.Hour), nil, nil)
	dirA, dirB := p.anchorNode("node-a", old), p.anchorNode("node-b", old)
	a, err := loadClusterTLS(dirA)
	if err != nil {
		t.Fatal(err)
	}
	b, err := loadClusterTLS(dirB)
	if err != nil {
		t.Fatal(err)
	}
	after := func() time.Time { return time.Now().Add(2 * time.Hour) }
	srvCfg := a.serverConfig()
	srvCfg.Time = after
	ln, err := a.listen("tcp", "127.0.0.1:0", srvCfg)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = ln.Close() }()
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func() {
				defer func() { _ = c.Close() }()
				if tc, ok := c.(*tls.Conn); ok && tc.Handshake() == nil {
					_, _ = tc.Write([]byte("ok"))
				}
			}()
		}
	}()
	cliCfg := b.clientConfig()
	cliCfg.Time = after
	try := func() error {
		conn, err := b.dial(&net.Dialer{Timeout: 5 * time.Second}, "tcp", ln.Addr().String(), cliCfg)
		if err != nil {
			return err
		}
		defer func() { _ = conn.Close() }()
		buf := make([]byte, 2)
		_ = conn.SetReadDeadline(time.Now().Add(5 * time.Second))
		_, err = conn.Read(buf)
		return err
	}
	if err := try(); err == nil || !strings.Contains(err.Error(), "expired") {
		t.Fatalf("with the old copy past its end: %v; want a certificate-expired failure", err)
	}
	renewed := p.root(time.Now().Add(100*time.Hour), nil, nil)
	writeTLSFiles(t, dirA, map[string][]byte{tlsCAFile: certsPEMOf(renewed)})
	writeTLSFiles(t, dirB, map[string][]byte{tlsCAFile: certsPEMOf(renewed)})
	if err := try(); err != nil {
		t.Fatalf("after both nodes took the renewed copy: %v", err)
	}
}

// Reading the files is not a change, and the same bytes written again are
// nothing to take: the mark has no access time, and a pass over equal
// bytes keeps the served certificate and pool, moves no metric, counts no
// reload and writes no audit record.
func TestClusterTLSReloadSameBytesIsNoChange(t *testing.T) {
	p := newAnchorPKI(t)
	old := p.root(time.Now().Add(time.Hour), nil, nil)
	dir := p.anchorNode("node-a", old)
	ct, err := loadClusterTLS(dir)
	if err != nil {
		t.Fatal(err)
	}
	audited := 0
	ct.setAnchorAudit(func(AnchorReload) { audited++ })
	before, err := ct.filesMark()
	if err != nil {
		t.Fatal(err)
	}
	for _, name := range []string{tlsCAFile, tlsNodeCertFile, tlsNodeKeyFile} {
		_ = mustRead(t, filepath.Join(dir, name))
	}
	if after, _ := ct.filesMark(); after != before {
		t.Fatalf("a read changed the mark:\n%s\n%s", before, after)
	}
	cert, pool := ct.live.Load().cert, ct.roots()
	reloads, failures := clusterTLSCAReloads.Value(), clusterTLSReloadFailures.Value()
	writeTLSFiles(t, dir, map[string][]byte{
		tlsCAFile:       mustRead(t, filepath.Join(dir, tlsCAFile)),
		tlsNodeCertFile: mustRead(t, filepath.Join(dir, tlsNodeCertFile)),
		tlsNodeKeyFile:  mustRead(t, filepath.Join(dir, tlsNodeKeyFile)),
	})
	if m, _ := ct.filesMark(); m == before {
		t.Fatal("a rewrite did not move the mark")
	}
	got, err := ct.certificateForHandshake()
	if err != nil || got != cert || ct.live.Load().cert != cert || ct.roots() != pool {
		t.Fatalf("the same bytes swapped the certificate or the pool: %v", err)
	}
	if m, _ := ct.filesMark(); ct.live.Load().mark != m {
		t.Fatal("the mark must move, so the next pass is a stat only")
	}
	if clusterTLSCAReloads.Value() != reloads || clusterTLSReloadFailures.Value() != failures || audited != 0 {
		t.Fatalf("the same bytes counted or audited: reloads %d→%d failures %d→%d audited %d",
			reloads, clusterTLSCAReloads.Value(), failures, clusterTLSReloadFailures.Value(), audited)
	}
}

// A node that missed the date recovers with no restart: its root's old
// copy has already run out when the renewed one arrives, and the pass
// checks the node's certificate under the new copy, the one it is about
// to trust (under the old one it would refuse).
func TestClusterTLSReloadRecoversAfterTheOldCopyEnded(t *testing.T) {
	p := newAnchorPKI(t)
	old := p.root(time.Now().Add(2*time.Second), nil, nil)
	dir := p.anchorNode("node-a", old)
	ct, err := loadClusterTLS(dir)
	if err != nil {
		t.Fatal(err)
	}
	boot := ct.roots()
	time.Sleep(time.Until(old.NotAfter) + 1500*time.Millisecond)
	writeTLSFiles(t, dir, map[string][]byte{tlsCAFile: certsPEMOf(p.root(time.Now().Add(100*time.Hour), nil, nil))})
	if _, err := ct.certificateForHandshake(); err != nil || ct.roots() == boot {
		t.Fatalf("a node past its old copy's end must take the renewed one: %v, moved %v", err, ct.roots() != boot)
	}
}

// Every way a pass can fail keeps the last good state; a node built
// without a boot pass takes its first pass from the files; a boot ca.crt
// that is not all CAs is trusted as read and never read again.
func TestClusterTLSReloadFailsClosed(t *testing.T) {
	var nilTLS *ClusterTLS
	if nilTLS.roots() != nil || nilTLS.bundle() != nil || nilTLS.reloads() {
		t.Fatal("no TLS: no pool, no bundle, no reloads")
	}
	p := newAnchorPKI(t)
	old := p.root(time.Now().Add(time.Hour), nil, nil)
	for _, name := range []string{tlsNodeCertFile, tlsNodeKeyFile, tlsCAFile} {
		t.Run("missing "+name, func(t *testing.T) {
			dir := p.anchorNode("node-a", old)
			ct, err := loadClusterTLS(dir)
			if err != nil {
				t.Fatal(err)
			}
			cert := ct.live.Load().cert
			if err := os.Rename(filepath.Join(dir, name), filepath.Join(dir, name+".gone")); err != nil {
				t.Fatal(err)
			}
			if got, err := ct.certificateForHandshake(); err != nil || got != cert {
				t.Fatalf("a missing %s must keep the last good certificate: %v", name, err)
			}
		})
	}
	t.Run("ca.crt unreadable", func(t *testing.T) {
		dir := p.anchorNode("node-a", old)
		ct, err := loadClusterTLS(dir)
		if err != nil {
			t.Fatal(err)
		}
		if err := os.Chmod(filepath.Join(dir, tlsCAFile), 0o000); err != nil {
			t.Fatal(err)
		}
		defer func() { _ = os.Chmod(filepath.Join(dir, tlsCAFile), 0o600) }()
		writeTLSFiles(t, dir, map[string][]byte{tlsNodeKeyFile: mustRead(t, filepath.Join(dir, tlsNodeKeyFile))})
		if os.Geteuid() == 0 {
			t.Skip("root reads any file")
		}
		if _, err := ct.certificateForHandshake(); err != nil || ct.roots() == nil {
			t.Fatalf("an unreadable ca.crt must keep the last good state: %v", err)
		}
	})
	t.Run("a key pair that does not load", func(t *testing.T) {
		dir := p.anchorNode("node-a", old)
		ct, err := loadClusterTLS(dir)
		if err != nil {
			t.Fatal(err)
		}
		cert := ct.live.Load().cert
		writeTLSFiles(t, dir, map[string][]byte{tlsNodeKeyFile: []byte("not a key")})
		if got, err := ct.certificateForHandshake(); err != nil || got != cert {
			t.Fatalf("a bad key must keep the last good certificate: %v", err)
		}
	})
	t.Run("built without a boot pass", func(t *testing.T) {
		dir := p.anchorNode("node-a", old)
		boot, err := loadClusterTLS(dir)
		if err != nil {
			t.Fatal(err)
		}
		ct := &ClusterTLS{caPool: boot.caPool, caPEM: boot.caPEM, nodeCert: boot.nodeCert, nodeID: "node-a",
			certPath: boot.certPath, keyPath: boot.keyPath, caPath: boot.caPath}
		first, err := ct.certificateForHandshake()
		if err != nil || ct.live.Load() == nil {
			t.Fatalf("the first pass reads the files: %v", err)
		}
		// The same certificate object: the first pass's reads moved no
		// mark (no access time in it), and equal bytes swap nothing.
		if again, err := ct.certificateForHandshake(); err != nil || again != first {
			t.Fatalf("an unchanged second pass: %v", err)
		}
		// A loaded ca.crt that is not a CA bundle: the pass cannot compare,
		// so it keeps the pool it has, and counts the refusal. The node
		// certificate still moves, under that pool.
		bad := &ClusterTLS{caPool: boot.caPool, caPEM: []byte("junk"), nodeCert: boot.nodeCert, nodeID: "node-a",
			certPath: boot.certPath, keyPath: boot.keyPath, caPath: boot.caPath}
		failures := clusterTLSReloadFailures.Value()
		if _, err := bad.certificateForHandshake(); err != nil || bad.roots() != boot.caPool || string(bad.bundle()) != "junk" {
			t.Fatalf("a pass over a loaded ca.crt that does not parse must keep its pool: %v", err)
		}
		if clusterTLSReloadFailures.Value() != failures+1 {
			t.Fatal("the refused ca.crt must count one failure")
		}
	})
	t.Run("a boot ca.crt that is not all CAs", func(t *testing.T) {
		leafCA := p.root(time.Now().Add(time.Hour), nil, func(c *x509.Certificate) { c.IsCA, c.MaxPathLen = false, -1 })
		dir := p.anchorNode("node-a", old)
		writeTLSFiles(t, dir, map[string][]byte{tlsCAFile: certsPEMOf(old, leafCA)})
		ct, err := loadClusterTLS(dir)
		if err != nil {
			t.Fatal(err)
		}
		if ct.reloads() || ct.live.Load() != nil {
			t.Fatal("a ca.crt that is not all CAs is trusted as read, never read again")
		}
	})
}

func mustRead(t *testing.T, path string) []byte {
	t.Helper()
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	return raw
}

// The timer moves a node with no handshakes, and stops when told.
func TestClusterTLSReloadWatch(t *testing.T) {
	if stop := (*ClusterTLS)(nil).startReloadWatch(); stop != nil {
		t.Fatal("no TLS: no watch")
	}
	if stop := (&ClusterTLS{}).startReloadWatch(); stop != nil {
		t.Fatal("TLS not from files: no watch")
	}
	p := newAnchorPKI(t)
	old := p.root(time.Now().Add(time.Hour), nil, nil)
	dir := p.anchorNode("node-a", old)
	ct, err := loadClusterTLS(dir)
	if err != nil {
		t.Fatal(err)
	}
	prev := tlsReloadEvery
	tlsReloadEvery = 10 * time.Millisecond
	stop := ct.startReloadWatch()
	tlsReloadEvery = prev
	defer stop()
	boot := ct.roots()
	writeTLSFiles(t, dir, map[string][]byte{tlsCAFile: certsPEMOf(p.root(time.Now().Add(100*time.Hour), nil, nil))})
	deadline := time.Now().Add(5 * time.Second)
	for ct.roots() == boot {
		if time.Now().After(deadline) {
			t.Fatal("the watch did not take the renewed ca.crt")
		}
		time.Sleep(10 * time.Millisecond)
	}
}

// withRoots swaps only a pool this node trusted, and leaves a config alone
// when nothing changed or the node reads no files.
func TestWithRoots(t *testing.T) {
	if cfg := (&ClusterTLS{}).withRoots(&tls.Config{}); cfg == nil {
		t.Fatal("no files: the config as given")
	}
	p := newAnchorPKI(t)
	old := p.root(time.Now().Add(time.Hour), nil, nil)
	dir := p.anchorNode("node-a", old)
	ct, err := loadClusterTLS(dir)
	if err != nil {
		t.Fatal(err)
	}
	if ct.withRoots(nil) != nil {
		t.Fatal("nil stays nil")
	}
	boot := ct.roots()
	base := &tls.Config{RootCAs: boot, ClientCAs: boot}
	if ct.withRoots(base) != base {
		t.Fatal("nothing changed: the same config")
	}
	writeTLSFiles(t, dir, map[string][]byte{tlsCAFile: certsPEMOf(p.root(time.Now().Add(100*time.Hour), nil, nil))})
	got := ct.withRoots(base)
	if got == base || got.RootCAs != ct.roots() || got.ClientCAs != ct.roots() || base.RootCAs != boot {
		t.Fatal("a config on the old pool gets the new one, in a copy")
	}
	foreign := x509.NewCertPool()
	mine := &tls.Config{RootCAs: foreign}
	if ct.withRoots(mine) != mine {
		t.Fatal("a pool this node never trusted is left alone")
	}
}

// The join listener takes the current pool per connection too; without
// reloads it is the stdlib listener.
func TestTLSListener(t *testing.T) {
	inner, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = inner.Close() }()
	if _, ok := (&ClusterTLS{}).tlsListener(inner, &tls.Config{}).(*rootsListener); ok {
		t.Fatal("no reloads: the stdlib listener")
	}
	p := newAnchorPKI(t)
	ct, err := loadClusterTLS(p.anchorNode("node-a", p.root(time.Now().Add(time.Hour), nil, nil)))
	if err != nil {
		t.Fatal(err)
	}
	ln := ct.tlsListener(inner, ct.serverConfig())
	if _, ok := ln.(*rootsListener); !ok {
		t.Fatal("with reloads: each connection through withRoots")
	}
	go func() {
		c, err := net.Dial("tcp", inner.Addr().String())
		if err == nil {
			_ = c.Close()
		}
	}()
	c, err := ln.Accept()
	if err != nil {
		t.Fatal(err)
	}
	if _, ok := c.(*tls.Conn); !ok {
		t.Fatal("Accept gives a TLS connection")
	}
	_ = c.Close()
	_ = inner.Close()
	if _, err := ln.Accept(); err == nil {
		t.Fatal("a closed listener's Accept fails")
	}
}
