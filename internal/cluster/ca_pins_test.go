package cluster

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"encoding/pem"
	"errors"
	"io"
	"log/slog"
	"math/big"
	"net"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/aerol-ai/microvm/internal/config"
)

// The test PKI of a BYOC cell (Phase 4h): the customer's root, which every
// node trusts and which names the cluster; Aerol's orchestrator sub-CA;
// the customer's data-plane sub-CA; and, for the take-home, the
// customer's own orchestrator sub-CA. ECDSA keys: an RSA key per node
// would cost seconds per test.

var pinSerial atomic.Int64

type pinCA struct {
	cert   *x509.Certificate
	key    *ecdsa.PrivateKey
	parent *pinCA
}

func newPinCA(t *testing.T, name string, parent *pinCA) *pinCA {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(pinSerial.Add(1)), Subject: pkix.Name{CommonName: name},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(24 * time.Hour),
		KeyUsage: x509.KeyUsageCertSign | x509.KeyUsageCRLSign, BasicConstraintsValid: true, IsCA: true,
	}
	issuer, issuerKey := tmpl, key
	if parent != nil {
		issuer, issuerKey = parent.cert, parent.key
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, issuer, &key.PublicKey, issuerKey)
	if err != nil {
		t.Fatal(err)
	}
	cert, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	return &pinCA{cert: cert, key: key, parent: parent}
}

func (ca *pinCA) pin() string { return CACertHash(ca.cert) }

func (ca *pinCA) pem() []byte {
	return pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: ca.cert.Raw})
}

// chain is ca and the CAs above it, without the root: what a node sends
// after its leaf.
func (ca *pinCA) chain() [][]byte {
	var out [][]byte
	for c := ca; c != nil && c.parent != nil; c = c.parent {
		out = append(out, c.cert.Raw)
	}
	return out
}

// leaf issues a node certificate as cert-manager does in external-CA
// mode: URI SANs node:<id> and aerolvm-role:<role> for each role, the
// cluster's server name, and the chain up to the root.
func (ca *pinCA) leaf(t *testing.T, id string, roles ...string) tls.Certificate {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	uris := []*url.URL{{Scheme: "node", Opaque: id}}
	for _, r := range roles {
		uris = append(uris, &url.URL{Scheme: "aerolvm-role", Opaque: r})
	}
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(pinSerial.Add(1)), Subject: pkix.Name{CommonName: id},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(24 * time.Hour),
		KeyUsage:    x509.KeyUsageDigitalSignature,
		ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth, x509.ExtKeyUsageClientAuth},
		DNSNames:    []string{clusterServerName},
		URIs:        uris,
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, ca.cert, &key.PublicKey, ca.key)
	if err != nil {
		t.Fatal(err)
	}
	leaf, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	return tls.Certificate{Certificate: append([][]byte{der}, ca.chain()...), PrivateKey: key, Leaf: leaf}
}

type pinWorld struct {
	root, aerol, data, own *pinCA
	mtime                  atomic.Int64
}

func newPinWorld(t *testing.T) *pinWorld {
	t.Helper()
	w := &pinWorld{root: newPinCA(t, "customer root", nil)}
	w.aerol = newPinCA(t, "aerol orchestrator", w.root)
	w.data = newPinCA(t, "customer data plane", w.root)
	w.own = newPinCA(t, "customer orchestrator", w.root)
	w.mtime.Store(time.Now().Add(-time.Hour).Unix())
	return w
}

// tlsDir writes a node's TLS dir: ca.crt the root (and extra), node.crt
// the leaf and its chain, node.key.
func (w *pinWorld) tlsDir(t *testing.T, pair tls.Certificate, extraCA ...[]byte) string {
	t.Helper()
	keyDER, err := x509.MarshalPKCS8PrivateKey(pair.PrivateKey)
	if err != nil {
		t.Fatal(err)
	}
	var certPEM []byte
	for _, der := range pair.Certificate {
		certPEM = append(certPEM, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})...)
	}
	caPEM := w.root.pem()
	for _, extra := range extraCA {
		caPEM = append(caPEM, extra...)
	}
	dir := t.TempDir()
	for name, data := range map[string][]byte{
		tlsCAFile:       caPEM,
		tlsNodeCertFile: certPEM,
		tlsNodeKeyFile:  pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: keyDER}),
	} {
		if err := os.WriteFile(filepath.Join(dir, name), data, 0o600); err != nil {
			t.Fatal(err)
		}
	}
	return dir
}

// load is a node with no pins: what a node Aerol's sub-CA forged would
// run.
func (w *pinWorld) load(t *testing.T, ca *pinCA, id, role string) *ClusterTLS {
	t.Helper()
	ct, err := loadClusterTLS(w.tlsDir(t, ca.leaf(t, id, role)))
	if err != nil {
		t.Fatal(err)
	}
	return ct
}

// node is a node of the cell, with the pins file at pins.
func (w *pinWorld) node(t *testing.T, ca *pinCA, id, role, pins string) *ClusterTLS {
	t.Helper()
	ct := w.load(t, ca, id, role)
	if err := ct.usePins(pins, slog.New(slog.NewTextHandler(io.Discard, nil))); err != nil {
		t.Fatal(err)
	}
	return ct
}

// writePins writes the pins file at path, each write with a later
// modification time, so a reload sees each one.
func (w *pinWorld) writePins(t *testing.T, path string, orch, data []*pinCA) {
	t.Helper()
	f := config.CAPinsFile{}
	for _, ca := range orch {
		f.Orchestrator = append(f.Orchestrator, ca.pin())
	}
	for _, ca := range data {
		f.DataPlane = append(f.DataPlane, ca.pin())
	}
	body, err := json.Marshal(f)
	if err != nil {
		t.Fatal(err)
	}
	w.writeRaw(t, path, body)
}

func (w *pinWorld) writeRaw(t *testing.T, path string, body []byte) {
	t.Helper()
	if err := os.WriteFile(path, body, 0o600); err != nil {
		t.Fatal(err)
	}
	when := time.Unix(w.mtime.Add(1), 0)
	if err := os.Chtimes(path, when, when); err != nil {
		t.Fatal(err)
	}
}

// pinsPath is a pins file with orch and data, in a new directory.
func (w *pinWorld) pinsPath(t *testing.T, orch, data []*pinCA) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), "ca-pins.json")
	w.writePins(t, path, orch, data)
	return path
}

// chains verifies pair against the root, as a TLS handshake does.
func (w *pinWorld) chains(t *testing.T, pair tls.Certificate) [][]*x509.Certificate {
	t.Helper()
	roots, inter := x509.NewCertPool(), x509.NewCertPool()
	roots.AddCert(w.root.cert)
	for _, der := range pair.Certificate[1:] {
		c, err := x509.ParseCertificate(der)
		if err != nil {
			t.Fatal(err)
		}
		inter.AddCert(c)
	}
	chains, err := pair.Leaf.Verify(x509.VerifyOptions{Roots: roots, Intermediates: inter, KeyUsages: []x509.ExtKeyUsage{x509.ExtKeyUsageAny}})
	if err != nil {
		t.Fatal(err)
	}
	return chains
}

func cas(list ...*pinCA) []*pinCA { return list }

// TestCAPinsCheck: each role must come from a CA its list names, anywhere
// in a verified chain above the leaf; a certificate with no single role is
// never taken. This is the rule every channel applies.
func TestCAPinsCheck(t *testing.T) {
	w := newPinWorld(t)
	issuing := newPinCA(t, "customer data plane issuing", w.data)
	p := newCAPins(config.CAPinsFile{Orchestrator: []string{w.aerol.pin()}, DataPlane: []string{w.data.pin()}}, nil)
	for _, tc := range []struct {
		name  string
		ca    *pinCA
		roles []string
		want  string // "" = taken
	}{
		{"aerol server", w.aerol, []string{JoinRoleServer}, ""},
		{"aerol worker", w.aerol, []string{JoinRoleWorker}, "role worker needs a CA on the data_plane list"},
		{"aerol gateway", w.aerol, []string{JoinRoleIngress}, "role ingress needs a CA on the data_plane list"},
		{"data worker", w.data, []string{JoinRoleWorker}, ""},
		{"data gateway", w.data, []string{JoinRoleIngress}, ""},
		{"data server", w.data, []string{JoinRoleServer}, "role server needs a CA on the orchestrator list"},
		{"below the data plane", issuing, []string{JoinRoleWorker}, ""},
		{"unpinned server", w.own, []string{JoinRoleServer}, "orchestrator list"},
		{"root signs a worker", w.root, []string{JoinRoleWorker}, "data_plane list"},
		{"no role", w.data, nil, "no single role"},
		{"two roles", w.aerol, []string{JoinRoleServer, JoinRoleWorker}, "no single role"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			err := p.check(w.chains(t, tc.ca.leaf(t, "n-1", tc.roles...)))
			if tc.want == "" {
				if err != nil {
					t.Fatal(err)
				}
				return
			}
			if !errors.Is(err, ErrCAPinRefused) || !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("check = %v, want %q", err, tc.want)
			}
		})
	}
	if err := p.check(nil); !errors.Is(err, ErrCAPinRefused) {
		t.Fatalf("no chain = %v", err)
	}
	if err := p.check([][]*x509.Certificate{{}}); !errors.Is(err, ErrCAPinRefused) {
		t.Fatalf("an empty chain = %v", err)
	}

	// checkPeerChains counts a refusal by the role the certificate names.
	node := w.node(t, w.data, "wkr-1", JoinRoleWorker, w.pinsPath(t, cas(w.aerol), cas(w.data)))
	before, none := expvarMapInt(caPinRefusals, JoinRoleWorker), expvarMapInt(caPinRefusals, "none")
	if err := node.checkPeerChains(w.chains(t, w.aerol.leaf(t, "aw", JoinRoleWorker))); !errors.Is(err, ErrCAPinRefused) {
		t.Fatalf("an Aerol-signed worker = %v", err)
	}
	if err := node.checkPeerChains(nil); !errors.Is(err, ErrCAPinRefused) {
		t.Fatalf("no chain = %v", err)
	}
	if got := expvarMapInt(caPinRefusals, JoinRoleWorker); got != before+1 {
		t.Fatalf("worker refusals %d, want %d", got, before+1)
	}
	if got := expvarMapInt(caPinRefusals, "none"); got != none+1 {
		t.Fatalf("no-role refusals %d, want %d", got, none+1)
	}
	if err := node.checkPeerChains(w.chains(t, w.data.leaf(t, "dw", JoinRoleWorker))); err != nil {
		t.Fatal(err)
	}
}

// TestCAPinsAtBoot: the file is read once at the start, and a node does not
// start on a file that does not check out, that pins a root (every
// certificate chains to it, so it would pin nothing), or that refuses the
// node's own certificate (every peer with the same file would refuse it).
func TestCAPinsAtBoot(t *testing.T) {
	w := newPinWorld(t)
	quiet := slog.New(slog.NewTextHandler(io.Discard, nil))
	good := w.pinsPath(t, cas(w.aerol), cas(w.data))

	var nilTLS *ClusterTLS
	if err := nilTLS.usePins("", quiet); err != nil || nilTLS.pinned() {
		t.Fatalf("no file on no TLS = %v", err)
	}
	if err := nilTLS.usePins(good, quiet); err == nil || !strings.Contains(err.Error(), "SB_CLUSTER_TLS_DIR") {
		t.Fatalf("a file on no TLS = %v", err)
	}
	off := w.load(t, w.data, "wkr-off", JoinRoleWorker)
	if err := off.usePins("", quiet); err != nil || off.pinned() || off.conns != nil || off.pins.Load() != nil {
		t.Fatalf("no file = %v; pinned %v", err, off.pinned())
	}

	// A second root in ca.crt is a trust anchor too.
	other := newPinCA(t, "another root", nil)
	bad := filepath.Join(t.TempDir(), "bad.json")
	for _, tc := range []struct {
		name  string
		node  *pinCA
		role  string
		write func()
		want  string
	}{
		{"missing", w.data, JoinRoleWorker, func() {}, "ca pins file"},
		{"a directory", w.data, JoinRoleWorker, func() {
			if err := os.Mkdir(bad, 0o700); err != nil {
				t.Fatal(err)
			}
		}, "ca pins file"},
		{"not json", w.data, JoinRoleWorker, func() {
			if err := os.Remove(bad); err != nil {
				t.Fatal(err)
			}
			w.writeRaw(t, bad, []byte("{"))
		}, "ca pins file"},
		{"pins the root", w.data, JoinRoleWorker, func() { w.writePins(t, bad, cas(w.root), cas(w.data)) }, "a root in ca.crt"},
		{"pins another root", w.data, JoinRoleWorker, func() { w.writePins(t, bad, cas(w.aerol), cas(w.data, other)) }, "a root in ca.crt"},
		{"refuses an Aerol-signed worker", w.aerol, JoinRoleWorker, func() { w.writePins(t, bad, cas(w.aerol), cas(w.data)) }, "own certificate fails"},
		{"refuses a data-plane server", w.data, JoinRoleServer, func() { w.writePins(t, bad, cas(w.aerol), cas(w.data)) }, "own certificate fails"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			tc.write()
			ct, err := loadClusterTLS(w.tlsDir(t, tc.node.leaf(t, "n-1", tc.role), other.pem()))
			if err != nil {
				t.Fatal(err)
			}
			if err := ct.usePins(bad, quiet); err == nil || !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("usePins = %v, want %q", err, tc.want)
			}
			if ct.pinned() {
				t.Fatal("pinned after a refused file")
			}
		})
	}
	// Its own certificate no longer chaining to ca.crt fails too.
	broken := w.load(t, w.data, "wkr-broken", JoinRoleWorker)
	// The boot read is also the first reload pass (tls_reload.go), so the
	// pool in force is its copy: take both away.
	broken.caPool = x509.NewCertPool()
	broken.live.Store(nil)
	if _, err := broken.loadPins([]byte(`{"orchestrator":["` + w.aerol.pin() + `"],"data_plane":["` + w.data.pin() + `"]}`)); err == nil {
		t.Fatal("pins taken for a certificate that does not verify")
	}

	ct := w.node(t, w.data, "wkr-1", JoinRoleWorker, good)
	if !ct.pinned() || ct.conns == nil || ct.pins.Load() == nil || ct.currentPins() != ct.pins.Load() {
		t.Fatal("not pinned after a good file")
	}
	// A ClusterTLS that never served a handshake checks its loaded cert.
	bare := &ClusterTLS{caPEM: ct.caPEM, caPool: ct.caPool, nodeCert: ct.nodeCert}
	if _, err := bare.loadPins(ct.pins.Load().raw); err != nil {
		t.Fatal(err)
	}
}

// TestCAPinsTrustAnchors: the first certificate of ca.crt (the cluster id)
// and every self-signed one are roots; anything that is no certificate is
// skipped.
func TestCAPinsTrustAnchors(t *testing.T) {
	w := newPinWorld(t)
	other := newPinCA(t, "another root", nil)
	var caPEM []byte
	caPEM = append(caPEM, w.data.pem()...) // first: the cluster id, even if not self-signed
	caPEM = append(caPEM, pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: []byte("x")})...)
	caPEM = append(caPEM, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: []byte("not der")})...)
	caPEM = append(caPEM, w.aerol.pem()...)
	caPEM = append(caPEM, other.pem()...)
	caPEM = append(caPEM, []byte("trailing text")...)
	got := (&ClusterTLS{caPEM: caPEM}).trustAnchors()
	if len(got) != 2 || got[0] != w.data.pin() || got[1] != other.pin() {
		t.Fatalf("anchors = %v, want the first and the other root", got)
	}
}

// TestCAPinsReload: a changed file is taken at the next handshake or poll;
// a touched one is not reloaded; a bad one is refused once and the last
// good pins stay, until a good file comes.
func TestCAPinsReload(t *testing.T) {
	w := newPinWorld(t)
	path := w.pinsPath(t, cas(w.aerol), cas(w.data))
	node := w.node(t, w.data, "wkr-1", JoinRoleWorker, path)
	aerolSrv := w.chains(t, w.aerol.leaf(t, "orch-a", JoinRoleServer))
	ownSrv := w.chains(t, w.own.leaf(t, "orch-own", JoinRoleServer))
	dataGw := w.chains(t, w.data.leaf(t, "gw-1", JoinRoleIngress))
	if node.checkPeerChains(aerolSrv) != nil || node.checkPeerChains(ownSrv) == nil {
		t.Fatal("pins before the swap")
	}
	reloads, refused := caPinsReloads.Value(), caPinsReloadRefused.Value()
	first := node.pins.Load()

	// Touched, same bytes: nothing reloads.
	w.writePins(t, path, cas(w.aerol), cas(w.data))
	if node.currentPins() != first || caPinsReloads.Value() != reloads {
		t.Fatal("a touched file was reloaded")
	}

	// The take-home swap: Aerol's orchestrator certificates are refused,
	// the customer's are taken, the data plane is unchanged.
	w.writePins(t, path, cas(w.own), cas(w.data))
	if err := node.checkPeerChains(aerolSrv); !errors.Is(err, ErrCAPinRefused) {
		t.Fatalf("Aerol's orchestrator after the swap = %v", err)
	}
	if node.checkPeerChains(ownSrv) != nil || node.checkPeerChains(dataGw) != nil {
		t.Fatal("the customer's nodes refused after the swap")
	}
	if caPinsReloads.Value() != reloads+1 || caPinsBad.Value() != 0 {
		t.Fatalf("reloads %d bad %d", caPinsReloads.Value()-reloads, caPinsBad.Value())
	}
	swapped := node.pins.Load()

	// Bad files: refused once each, the swapped pins stay.
	for _, bad := range []struct {
		name  string
		write func()
	}{
		{"not json", func() { w.writeRaw(t, path, []byte("not json")) }},
		{"pins the root", func() { w.writePins(t, path, cas(w.own), cas(w.root)) }},
		{"refuses this node", func() { w.writePins(t, path, cas(w.aerol), cas(w.own)) }},
	} {
		t.Run(bad.name, func(t *testing.T) {
			before := caPinsReloadRefused.Value()
			bad.write()
			for range 3 {
				if node.currentPins() != swapped {
					t.Fatal("a bad file replaced the pins")
				}
			}
			if caPinsReloadRefused.Value() != before+1 || caPinsBad.Value() != 1 {
				t.Fatalf("refused %d times, bad %d; want once, 1", caPinsReloadRefused.Value()-before, caPinsBad.Value())
			}
		})
	}
	if node.checkPeerChains(aerolSrv) == nil {
		t.Fatal("Aerol's orchestrator taken while the file is bad")
	}

	// The good file back, same bytes: no reload, the gauge clears.
	w.writePins(t, path, cas(w.own), cas(w.data))
	if node.currentPins() != swapped || caPinsBad.Value() != 0 || caPinsReloads.Value() != reloads+1 {
		t.Fatalf("the good file back: bad %d reloads %d", caPinsBad.Value(), caPinsReloads.Value()-reloads)
	}

	// A file that cannot be read is refused once; the same file in use
	// coming back clears it with no read.
	before := caPinsReloadRefused.Value()
	node.pinsPath = filepath.Join(t.TempDir(), "gone.json")
	node.currentPins()
	node.currentPins()
	if caPinsReloadRefused.Value() != before+1 || caPinsBad.Value() != 1 || node.pins.Load() != swapped {
		t.Fatalf("unreadable: refused %d, bad %d", caPinsReloadRefused.Value()-before, caPinsBad.Value())
	}
	node.pinsPath = path
	if node.currentPins() != swapped || caPinsBad.Value() != 0 {
		t.Fatal("the file in use back did not clear the gauge")
	}
	if caPinsReloadRefused.Value() != refused+4 {
		t.Fatalf("refused %d files in all, want 4", caPinsReloadRefused.Value()-refused)
	}
}

// TestCAPinsWatchReadsItsTickOnce (the loop audit after #2270): the watch
// gets caPinsEvery from startPinsWatch, on the caller's goroutine, and
// keeps it. Nothing joins the watch (its stop cancels, it does not wait),
// so a watch that read the package value itself could read it while a
// later test sets it or puts it back, which -race reports. The test starts
// the watch on a short tick and writes the value at once, as a test's
// cleanup does, before anything syncs with the watch. With no handshake to
// prompt a reload, only the watch's tick takes the new file.
func TestCAPinsWatchReadsItsTickOnce(t *testing.T) {
	old := caPinsEvery
	t.Cleanup(func() { caPinsEvery = old })
	w := newPinWorld(t)
	path := w.pinsPath(t, cas(w.aerol, w.own), cas(w.data))
	ct := w.node(t, w.data, "gw-tick", JoinRoleIngress, path)

	caPinsEvery = 20 * time.Millisecond
	stop := ct.startPinsWatch()
	t.Cleanup(stop)
	caPinsEvery = time.Hour

	before := ct.pins.Load()
	w.writePins(t, path, cas(w.own), cas(w.data))
	deadline := time.Now().Add(2 * time.Second)
	for ct.pins.Load() == before && time.Now().Before(deadline) {
		time.Sleep(5 * time.Millisecond)
	}
	if ct.pins.Load() == before {
		t.Fatal("the watch did not tick at the value it started with")
	}
}

// TestCAPinsOff: with no pins file nothing new runs: no check, no stat,
// no tracking, the configs as before.
func TestCAPinsOff(t *testing.T) {
	w := newPinWorld(t)
	ct := w.load(t, w.aerol, "wkr-off", JoinRoleWorker) // a role no pin would allow
	if ct.pinned() || ct.currentPins() != nil || ct.checkPeerChains(nil) != nil || ct.startPinsWatch() != nil {
		t.Fatal("pins on with no file")
	}
	ct.watchPins(context.Background(), caPinsEvery) // returns at once
	srv, cli := ct.serverConfig(), ct.clientConfig()
	if srv.SessionTicketsDisabled || cli.VerifyConnection != nil || cli.ClientSessionCache != nil {
		t.Fatal("configs changed with no pins")
	}
	tr := newInternalTransport(cli)
	ct.trackTransport(tr)
	// A node loaded from files reads ca.crt again (#2797), so its
	// transports dial through clientConn for the pool in force, pins or
	// not; one that reads no files is not tracked without pins.
	if tracked := tr.DialTLSContext != nil; tracked != ct.reloads() {
		t.Fatalf("a transport with no pins tracked = %v, want %v (reads ca.crt again)", tracked, ct.reloads())
	}
	bare := &ClusterTLS{caPool: ct.caPool}
	tr2 := newInternalTransport(cli)
	bare.trackTransport(tr2)
	if tr2.DialTLSContext != nil {
		t.Fatal("a transport tracked with no pins and no files")
	}
	ln, err := ct.listen("tcp", "127.0.0.1:0", srv)
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	// Its connections go through serverConn for the pool in force when the
	// node reads ca.crt again (#2797); serverConn tracks nothing without
	// pins (conns stays nil).
	if _, ok := ln.(*pinnedListener); ok != ct.reloads() {
		t.Fatalf("a wrapped listener with no pins = %v, want %v (reads ca.crt again)", ok, ct.reloads())
	}
	if ct.conns != nil {
		t.Fatal("connections tracked with no pins")
	}
	go func() {
		c, err := ln.Accept()
		if err != nil {
			return
		}
		defer c.Close()
		_, _ = io.Copy(c, c)
	}()
	conn, err := ct.dial(&net.Dialer{Timeout: 5 * time.Second}, "tcp", ln.Addr().String(), cli)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	if got, err := roundTrip(t, conn, "ping", 4); err != nil || got != "ping" {
		t.Fatalf("round trip = %q, %v", got, err)
	}
	raw1, raw2 := net.Pipe()
	defer raw1.Close()
	defer raw2.Close()
	if ct.serverConn(raw1, srv) == nil || ct.clientConn(raw2, cli) == nil {
		t.Fatal("no conn")
	}
	// A clone of a transport no node tracks dials with the stdlib.
	untracked := newInternalTransport(cli)
	untracked.DialTLSContext = func(context.Context, string, string) (net.Conn, error) { return nil, errors.New("stale") }
	peer := ClientForPeer(&http.Client{Transport: untracked}, "orch-1")
	if peer.Transport.(*http.Transport).DialTLSContext != nil {
		t.Fatal("a clone kept a dial with its parent's config")
	}
}

// TestCAPinsSessionResumption (Addition B): a resumed TLS session carries
// the chains checked when it began. Go runs VerifyConnection on a
// resumption too, so a session resumed after the pins narrow is refused,
// on either side. A pinned server also issues no session tickets, so no
// session of a cluster channel resumes at all.
func TestCAPinsSessionResumption(t *testing.T) {
	w := newPinWorld(t)
	data2 := newPinCA(t, "customer data plane 2", w.root)

	// serve accepts until ln closes; each conn writes one byte.
	serve := func(ln net.Listener, cfg *tls.Config) {
		for {
			raw, err := ln.Accept()
			if err != nil {
				return
			}
			go func() {
				c := tls.Server(raw, cfg)
				defer c.Close()
				if c.Handshake() == nil {
					_, _ = c.Write([]byte{1})
					_, _ = c.Read(make([]byte, 1))
				}
			}()
		}
	}
	// connect reads the byte, which also takes the session ticket.
	connect := func(addr string, cfg *tls.Config) (tls.ConnectionState, error) {
		raw, err := net.Dial("tcp", addr)
		if err != nil {
			t.Fatal(err)
		}
		c := tls.Client(raw, cfg)
		defer c.Close()
		_ = c.SetDeadline(time.Now().Add(5 * time.Second))
		if err := c.Handshake(); err != nil {
			return tls.ConnectionState{}, err
		}
		_, err = c.Read(make([]byte, 1))
		return c.ConnectionState(), err
	}
	listen := func(cfg *tls.Config) string {
		ln, err := net.Listen("tcp", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = ln.Close() })
		go serve(ln, cfg)
		return ln.Addr().String()
	}

	t.Run("pinned servers issue no tickets", func(t *testing.T) {
		srv := w.node(t, w.aerol, "orch-1", JoinRoleServer, w.pinsPath(t, cas(w.aerol), cas(w.data)))
		cfg := srv.serverConfig()
		if !cfg.SessionTicketsDisabled || srv.clientConfig().ClientSessionCache != nil {
			t.Fatal("tickets on in pinned mode")
		}
		addr := listen(cfg)
		cli := w.load(t, w.data, "wkr-1", JoinRoleWorker).clientConfig()
		cli.ClientSessionCache = tls.NewLRUClientSessionCache(4)
		for i := range 2 {
			cs, err := connect(addr, cli)
			if err != nil {
				t.Fatalf("conn %d: %v", i, err)
			}
			if cs.DidResume {
				t.Fatalf("conn %d resumed", i)
			}
		}
	})

	t.Run("server refuses a resumed session", func(t *testing.T) {
		path := w.pinsPath(t, cas(w.aerol), cas(w.data, data2))
		srv := w.node(t, w.aerol, "orch-1", JoinRoleServer, path)
		cfg := srv.serverConfig()
		cfg.SessionTicketsDisabled = false
		var mu sync.Mutex
		var resumed, resumedRefused int
		verify := cfg.VerifyConnection
		cfg.VerifyConnection = func(cs tls.ConnectionState) error {
			err := verify(cs)
			mu.Lock()
			defer mu.Unlock()
			if cs.DidResume {
				resumed++
				if errors.Is(err, ErrCAPinRefused) {
					resumedRefused++
				}
			}
			return err
		}
		addr := listen(cfg)
		cli := w.load(t, w.data, "wkr-1", JoinRoleWorker).clientConfig()
		cli.ClientSessionCache = tls.NewLRUClientSessionCache(4)
		if _, err := connect(addr, cli); err != nil {
			t.Fatal(err)
		}
		if cs, err := connect(addr, cli); err != nil || !cs.DidResume {
			t.Fatalf("no resumption before the pins narrowed: %v", err)
		}
		w.writePins(t, path, cas(w.aerol), cas(data2))
		if cs, err := connect(addr, cli); err == nil {
			t.Fatalf("a resumed session was taken after the pins narrowed (resumed %v)", cs.DidResume)
		}
		mu.Lock()
		defer mu.Unlock()
		if resumed < 2 || resumedRefused != 1 {
			t.Fatalf("resumed %d, refused on resumption %d; want the narrowed one refused", resumed, resumedRefused)
		}
	})

	t.Run("client refuses a resumed session", func(t *testing.T) {
		// Aerol's orchestrator, no pins, tickets on.
		addr := listen(w.load(t, w.aerol, "orch-a", JoinRoleServer).serverConfig())
		path := w.pinsPath(t, cas(w.aerol, w.own), cas(w.data))
		gw := w.node(t, w.data, "gw-1", JoinRoleIngress, path)
		cli := gw.clientConfig()
		cli.ClientSessionCache = tls.NewLRUClientSessionCache(4)
		var resumedRefused atomic.Int32
		verify := cli.VerifyConnection
		cli.VerifyConnection = func(cs tls.ConnectionState) error {
			err := verify(cs)
			if cs.DidResume && errors.Is(err, ErrCAPinRefused) {
				resumedRefused.Add(1)
			}
			return err
		}
		if _, err := connect(addr, cli); err != nil {
			t.Fatal(err)
		}
		if cs, err := connect(addr, cli); err != nil || !cs.DidResume {
			t.Fatalf("no resumption before the swap: %v", err)
		}
		w.writePins(t, path, cas(w.own), cas(w.data))
		if _, err := connect(addr, cli); !errors.Is(err, ErrCAPinRefused) {
			t.Fatalf("resumed session after the swap = %v", err)
		}
		if resumedRefused.Load() != 1 {
			t.Fatalf("refused on resumption %d times, want 1", resumedRefused.Load())
		}
	})
}

// TestPinnedConnsSweep: a sweep closes the connections the pins refuse and
// leaves the rest, and the ones still in their handshake, alone.
func TestPinnedConnsSweep(t *testing.T) {
	w := newPinWorld(t)
	set := &pinnedConns{m: map[*pinnedConn]struct{}{}}
	open := func(chains [][]*x509.Certificate) (*pinnedConn, net.Conn) {
		a, b := net.Pipe()
		t.Cleanup(func() { _ = a.Close(); _ = b.Close() })
		c := set.add(a)
		c.setChains(chains)
		return c, b
	}
	_, refusedPeer := open(w.chains(t, w.aerol.leaf(t, "aw", JoinRoleWorker)))
	_, keptPeer := open(w.chains(t, w.data.leaf(t, "dw", JoinRoleWorker)))
	_, newPeer := open(nil)
	p := newCAPins(config.CAPinsFile{Orchestrator: []string{w.aerol.pin()}, DataPlane: []string{w.data.pin()}}, nil)
	closed := caPinClosed.Value()
	if n := set.sweep(p); n != 1 || set.len() != 2 || caPinClosed.Value() != closed+1 {
		t.Fatalf("sweep closed %d, left %d", n, set.len())
	}
	if _, err := refusedPeer.Read(make([]byte, 1)); err == nil {
		t.Fatal("the refused connection is open")
	}
	for _, peer := range []net.Conn{keptPeer, newPeer} {
		_ = peer.SetReadDeadline(time.Now().Add(50 * time.Millisecond))
		if _, err := peer.Read(make([]byte, 1)); !errors.Is(err, os.ErrDeadlineExceeded) {
			t.Fatalf("a kept connection = %v", err)
		}
	}
	if (*pinnedConns)(nil).sweep(p) != 0 || set.sweep(nil) != 0 {
		t.Fatal("a sweep with nothing to do closed something")
	}
}

// TestCAPinsRotatedCertificate: cert-manager renews the node's certificate
// in place. A renewal the pins refuse (every peer would refuse it) is not
// taken: the node keeps serving its last good certificate and counts the
// failed reload. A renewal the pins allow is taken.
func TestCAPinsRotatedCertificate(t *testing.T) {
	w := newPinWorld(t)
	node := w.node(t, w.data, "wkr-1", JoinRoleWorker, w.pinsPath(t, cas(w.aerol), cas(w.data)))
	first, err := node.certificateForHandshake()
	if err != nil {
		t.Fatal(err)
	}
	rotate := func(pair tls.Certificate) {
		t.Helper()
		var certPEM []byte
		for _, der := range pair.Certificate {
			certPEM = append(certPEM, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})...)
		}
		keyDER, err := x509.MarshalPKCS8PrivateKey(pair.PrivateKey)
		if err != nil {
			t.Fatal(err)
		}
		w.writeRaw(t, node.certPath, certPEM)
		w.writeRaw(t, node.keyPath, pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: keyDER}))
	}
	failures := clusterTLSReloadFailures.Value()
	rotate(w.aerol.leaf(t, "wkr-1", JoinRoleWorker))
	got, err := node.certificateForHandshake()
	if err != nil || got != first || clusterTLSReloadFailures.Value() != failures+1 {
		t.Fatalf("a renewal the pins refuse: served the new one %v, %v; failures %d", got != first, err, clusterTLSReloadFailures.Value()-failures)
	}
	renewed := w.data.leaf(t, "wkr-1", JoinRoleWorker)
	rotate(renewed)
	if got, err := node.certificateForHandshake(); err != nil || string(got.Certificate[0]) != string(renewed.Certificate[0]) {
		t.Fatalf("a good renewal was not taken: %v", err)
	}
}

// TestCAPinsDialEdges: the tracked dials behave as the stdlib ones they
// replace: a server name from the address when the config has none, no
// deadline with no timeout, and a failed dial or handshake leaves nothing
// tracked.
func TestCAPinsDialEdges(t *testing.T) {
	if got := withServerName(&tls.Config{}, "node.example:7002"); got.ServerName != "node.example" {
		t.Fatalf("server name = %q", got.ServerName)
	}
	if got := withServerName(&tls.Config{}, "no-port"); got.ServerName != "no-port" {
		t.Fatalf("server name = %q", got.ServerName)
	}
	named := &tls.Config{ServerName: "kept"}
	if withServerName(named, "other:1") != named {
		t.Fatal("a named config was copied")
	}

	w := newPinWorld(t)
	node := w.node(t, w.data, "gw-1", JoinRoleIngress, w.pinsPath(t, cas(w.aerol), cas(w.data)))
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	closed := ln.Addr().String()
	_ = ln.Close()
	if _, err := node.dial(&net.Dialer{}, "tcp", closed, node.clientConfig()); err == nil {
		t.Fatal("a dial to a closed port worked")
	}
	tr := &http.Transport{TLSClientConfig: node.clientConfig()}
	node.trackTransport(tr)
	if _, err := tr.DialTLSContext(context.Background(), "tcp", closed); err == nil {
		t.Fatal("a transport dial to a closed port worked")
	}
	// No TLS config would skip the pins check: refused before any dial (the
	// port is closed, so a dial would fail with another error).
	bare := &http.Transport{}
	node.trackTransport(bare)
	if _, err := bare.DialTLSContext(context.Background(), "tcp", closed); !errors.Is(err, errTrackedNoTLSConfig) {
		t.Fatalf("a tracked transport with no TLS config: %v", err)
	}
	// A config that does not trust the cluster's root: the handshake fails
	// and nothing stays tracked.
	tr = &http.Transport{TLSClientConfig: &tls.Config{RootCAs: x509.NewCertPool(), MinVersion: tls.VersionTLS12}}
	node.trackTransport(tr)
	srv := w.load(t, w.aerol, "orch-1", JoinRoleServer)
	sln, err := srv.listen("tcp", "127.0.0.1:0", srv.serverConfig())
	if err != nil {
		t.Fatal(err)
	}
	defer sln.Close()
	if _, err := node.listen("tcp", sln.Addr().String(), node.serverConfig()); err == nil {
		t.Fatal("a tracked listener took a busy address")
	}
	go func() {
		c, err := sln.Accept()
		if err == nil {
			_ = c.(*tls.Conn).Handshake()
			_ = c.Close()
		}
	}()
	if _, err := tr.DialTLSContext(context.Background(), "tcp", sln.Addr().String()); err == nil {
		t.Fatal("a handshake with no trust worked")
	}
	if node.conns.len() != 0 {
		t.Fatalf("%d failed connections still tracked", node.conns.len())
	}

	// A config with no checks of its own still records the peer.
	a, b := net.Pipe()
	defer a.Close()
	defer b.Close()
	pc := node.conns.add(a)
	defer pc.Close()
	cfg := recordChains(&tls.Config{}, pc)
	if err := cfg.VerifyConnection(tls.ConnectionState{}); err != nil {
		t.Fatal(err)
	}
}
