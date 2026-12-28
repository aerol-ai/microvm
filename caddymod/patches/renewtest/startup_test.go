//go:build caddypatches

package renewtest

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"errors"
	"fmt"
	"math/big"
	"net"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/caddyserver/certmagic"
	"go.uber.org/zap"
)

const name = "www.renewtest.test"

// interval is the caches' RenewCheckInterval. The start-up scan comes after
// a twentieth of it (1 s) plus up to as long again, and the first regular
// scan only at 20 s, after every check here.
const interval = 20 * time.Second

// issuer signs with a throwaway CA. Each Issue takes delay (a stand-in for
// a DNS-01 order), honours ctx, and is logged with when it ended.
type issuer struct {
	caKey   *ecdsa.PrivateKey
	caCert  *x509.Certificate
	expired atomic.Bool // issue an already-expired certificate
	delay   time.Duration

	mu  sync.Mutex
	log []issued
}

type issued struct {
	at  time.Time
	err error
}

// String keeps a failure message readable: the time of day and the error.
func (i issued) String() string {
	return fmt.Sprintf("%s err=%v", i.at.Format("15:04:05.000"), i.err)
}

func newIssuer(t *testing.T) *issuer {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(1),
		Subject:               pkix.Name{CommonName: "renewtest CA"},
		NotBefore:             time.Now().Add(-24 * time.Hour),
		NotAfter:              time.Now().Add(24 * time.Hour),
		IsCA:                  true,
		BasicConstraintsValid: true,
		KeyUsage:              x509.KeyUsageCertSign,
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	ca, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	return &issuer{caKey: key, caCert: ca, delay: 500 * time.Millisecond}
}

func (*issuer) IssuerKey() string { return "renewtest" }

func (is *issuer) Issue(ctx context.Context, csr *x509.CertificateRequest) (*certmagic.IssuedCertificate, error) {
	notBefore, notAfter := time.Now().Add(-time.Hour), time.Now().Add(90*24*time.Hour)
	if is.expired.Load() {
		notBefore, notAfter = time.Now().Add(-91*24*time.Hour), time.Now().Add(-time.Hour)
	} else {
		select {
		case <-ctx.Done():
			is.record(ctx.Err())
			return nil, ctx.Err()
		case <-time.After(is.delay):
		}
	}
	der, err := x509.CreateCertificate(rand.Reader, &x509.Certificate{
		SerialNumber: big.NewInt(time.Now().UnixNano()),
		Subject:      pkix.Name{CommonName: csr.DNSNames[0]},
		DNSNames:     csr.DNSNames,
		NotBefore:    notBefore,
		NotAfter:     notAfter,
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}, is.caCert, csr.PublicKey, is.caKey)
	if err != nil {
		return nil, err
	}
	is.record(nil)
	return &certmagic.IssuedCertificate{Certificate: pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})}, nil
}

func (is *issuer) record(err error) {
	is.mu.Lock()
	defer is.mu.Unlock()
	is.log = append(is.log, issued{at: time.Now(), err: err})
}

func (is *issuer) issued() []issued {
	is.mu.Lock()
	defer is.mu.Unlock()
	return append([]issued(nil), is.log...)
}

// edge stands in for Caddy's TLS app: one cache for the process, and one
// certmagic.Config per loaded config, managing name under that config's
// own context. scans counts the renewal scans: only they call the cache's
// config callback while the OCSP scan waits an hour.
type edge struct {
	t       *testing.T
	cache   *certmagic.Cache
	storage certmagic.Storage
	issuer  *issuer
	scans   atomic.Int32

	mu     sync.Mutex
	cfg    *certmagic.Config
	cancel context.CancelFunc
}

func (e *edge) config() *certmagic.Config {
	e.mu.Lock()
	defer e.mu.Unlock()
	return e.cfg
}

// load is a config load, as Caddy does one: start the new config, then
// stop the old one by cancelling its context.
func (e *edge) load() {
	cfg := certmagic.New(e.cache, certmagic.Config{
		Storage:    e.storage,
		Issuers:    []certmagic.Issuer{e.issuer},
		DisableARI: true,
		OCSP:       certmagic.OCSPConfig{DisableStapling: true},
		Logger:     zap.NewNop(),
	})
	ctx, cancel := context.WithCancel(context.Background())
	if err := cfg.ManageAsync(ctx, []string{name}); err != nil {
		e.t.Fatal(err)
	}
	e.mu.Lock()
	old := e.cancel
	e.cfg, e.cancel = cfg, cancel
	e.mu.Unlock()
	if old != nil {
		old()
	}
}

// start starts an edge on storage: a new cache and the first config load.
func start(t *testing.T, storage certmagic.Storage, is *issuer) *edge {
	e := &edge{t: t, storage: storage, issuer: is}
	e.cache = certmagic.NewCache(certmagic.CacheOptions{
		GetConfigForCert: func(certmagic.Certificate) (*certmagic.Config, error) {
			e.scans.Add(1)
			return e.config(), nil
		},
		RenewCheckInterval: interval,
		OCSPCheckInterval:  time.Hour,
		Logger:             zap.NewNop(),
	})
	t.Cleanup(func() {
		e.mu.Lock()
		if e.cancel != nil {
			e.cancel()
		}
		e.mu.Unlock()
		e.cache.Stop()
	})
	e.load()
	return e
}

// store puts a certificate for name in storage, expired or not, the way
// certmagic stores one it obtained.
func store(t *testing.T, is *issuer, expired bool) certmagic.Storage {
	t.Helper()
	storage := &certmagic.FileStorage{Path: t.TempDir()}
	cache := certmagic.NewCache(certmagic.CacheOptions{
		GetConfigForCert:   func(certmagic.Certificate) (*certmagic.Config, error) { return nil, nil },
		RenewCheckInterval: time.Hour,
		Logger:             zap.NewNop(),
	})
	defer cache.Stop()
	cfg := certmagic.New(cache, certmagic.Config{
		Storage:    storage,
		Issuers:    []certmagic.Issuer{is},
		DisableARI: true,
		OCSP:       certmagic.OCSPConfig{DisableStapling: true},
		Logger:     zap.NewNop(),
	})
	is.expired.Store(expired)
	defer is.expired.Store(false)
	if err := cfg.ObtainCertSync(context.Background(), name); err != nil {
		t.Fatalf("storing the certificate: %v", err)
	}
	is.mu.Lock()
	is.log = nil
	is.mu.Unlock()
	return storage
}

// served is the certificate a handshake for name gets. certmagic logs the
// client's address on every handshake, so the ClientHelloInfo needs a
// connection: one end of a pipe.
func served(e *edge) (*x509.Certificate, error) {
	conn, peer := net.Pipe()
	defer conn.Close()
	defer peer.Close()
	got, err := e.config().GetCertificate(&tls.ClientHelloInfo{ServerName: name, Conn: conn})
	if err != nil {
		return nil, err
	}
	if got == nil || len(got.Certificate) == 0 {
		return nil, errors.New("no certificate")
	}
	return x509.ParseCertificate(got.Certificate[0])
}

func servedNotAfter(t *testing.T, e *edge) time.Time {
	t.Helper()
	leaf, err := served(e)
	if err != nil {
		t.Fatalf("GetCertificate: %v", err)
	}
	return leaf.NotAfter
}

// waitLoaded waits up to 2 s for the stored certificate to be served:
// ManageAsync loads it in a goroutine of its own, as in Caddy.
func waitLoaded(e *edge) {
	for deadline := time.Now().Add(2 * time.Second); time.Now().Before(deadline); time.Sleep(10 * time.Millisecond) {
		if _, err := served(e); err == nil {
			return
		}
	}
}

// TestExpiredAtStartRenewedDespiteReloads: #2488. Caddy starts with an
// expired certificate in storage, and sandboxd's route writes reload it
// within a second, then keep reloading it. Each reload cancels the context
// of the config before it. Stock certmagic loses the start-up renewal to
// the first reload and serves the expired certificate until the first
// regular scan (here 20 s, in Caddy 10 minutes). The patch's start-up scan
// renews it between 1 and 2 s after the start (a twentieth of the
// interval, plus up to as long again), and the renewal it starts finishes
// although reloads cancel every config's context meanwhile: it runs under
// maintenance's own context.
func TestExpiredAtStartRenewedDespiteReloads(t *testing.T) {
	t.Parallel()
	is := newIssuer(t)
	storage := store(t, is, true)
	began := time.Now()
	e := start(t, storage, is)
	waitLoaded(e)
	if na := servedNotAfter(t, e); time.Now().Before(na) {
		t.Fatalf("the stored certificate should be expired at the start; it is valid until %v", na)
	}
	// Reloads every 200 ms for 4 s, the first at 200 ms: before the
	// 500 ms start-up renewal finishes, and on through the scan's.
	for time.Since(began) < 4*time.Second {
		time.Sleep(200 * time.Millisecond)
		e.load()
	}
	if na := servedNotAfter(t, e); time.Now().After(na) {
		t.Fatalf("still serving the expired certificate 4 s after the start (issues: %+v); the next try is the regular scan at %v", is.issued(), interval)
	}
	var renewed time.Time
	for _, i := range is.issued() {
		if i.err == nil {
			renewed = i.at
			break
		}
	}
	if renewed.IsZero() {
		t.Fatalf("no successful issue: %+v", is.issued())
	}
	// The renewal ManageAsync queued is cancelled by the first reload, so
	// the one that worked is the start-up scan's: not before 1 s (its
	// earliest start) plus the issue's 500 ms.
	if d := renewed.Sub(began); d < interval/20+is.delay {
		t.Errorf("renewed %v after the start: before the start-up scan could have run, so this test no longer shows the scan (issues: %+v)", d, is.issued())
	}
}

// TestStartupScanRunsOnce: the start-up scan is one scan per cache, not
// one per config load. Caddy keeps one cache for the life of the process
// and loads a new config on every admin API write, so a scan per load
// would scan every managed certificate on every route write. The
// certificate is valid, so no scan renews it, and the cache's config
// callback is called once per renewal scan.
func TestStartupScanRunsOnce(t *testing.T) {
	t.Parallel()
	is := newIssuer(t)
	storage := store(t, is, false)
	began := time.Now()
	e := start(t, storage, is)
	for time.Since(began) < 4*time.Second {
		time.Sleep(200 * time.Millisecond)
		e.load()
	}
	// 4 s: past the start-up scan's latest time (2 s), before the first
	// regular scan (20 s).
	if got := e.scans.Load(); got != 1 {
		t.Fatalf("%d renewal scans in the first 4 s, with 20 config loads; want 1, the start-up scan", got)
	}
	if got := is.issued(); len(got) != 0 {
		t.Fatalf("a valid certificate was renewed: %+v", got)
	}
}
