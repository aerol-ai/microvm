//go:build caddypatches

package locktest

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
	"math/big"
	"sync/atomic"
	"testing"
	"time"

	"github.com/caddyserver/certmagic"
	"go.uber.org/zap"
)

// A maintenance scan whose config callback panics must release the cache's
// read lock. maintainAssets recovers the panic and starts again; stock
// certmagic v0.25.6 leaves the lock held, so the next writer (caching a
// certificate, as a config reload does) waits forever, and every reader
// queues behind that writer. The wedge test (../wedgetest) cannot reach
// this on its own once the Caddy patch stops the panic, so this checks the
// certmagic patch directly, for both scans.
func TestScanPanicReleasesTheCacheLock(t *testing.T) {
	for _, tc := range []struct {
		name    string
		managed bool // the renewal scan looks at managed certificates only
	}{
		{name: "OCSP scan", managed: false},
		{name: "renewal scan", managed: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			// The first three calls panic; later ones fail plainly, so
			// maintenance keeps running and the cache can stop at the end.
			var calls atomic.Int32
			opts := certmagic.CacheOptions{
				GetConfigForCert: func(certmagic.Certificate) (*certmagic.Config, error) {
					if calls.Add(1) <= 3 {
						panic("GetConfigForCert panic")
					}
					return nil, errors.New("no config")
				},
				OCSPCheckInterval:  time.Hour,
				RenewCheckInterval: time.Hour,
				// The panics are the point; their stacks are noise.
				Logger: zap.NewNop(),
			}
			if tc.managed {
				opts.RenewCheckInterval = 20 * time.Millisecond
			} else {
				opts.OCSPCheckInterval = 20 * time.Millisecond
			}
			cache := certmagic.NewCache(opts)
			wedged := false
			defer func() {
				if !wedged {
					cache.Stop()
				}
			}()

			storage := &certmagic.FileStorage{Path: t.TempDir()}
			cfg := certmagic.New(cache, certmagic.Config{
				Storage: storage,
				Issuers: []certmagic.Issuer{issuer{}},
				OCSP:    certmagic.OCSPConfig{DisableStapling: true},
				Logger:  zap.NewNop(),
			})
			ctx := context.Background()
			if tc.managed {
				storeManaged(t, storage, "managed.test")
				if _, err := cfg.CacheManagedCertificate(ctx, "managed.test"); err != nil {
					t.Fatalf("caching the managed certificate: %v", err)
				}
			} else if _, err := cfg.CacheUnmanagedTLSCertificate(ctx, newCert(t, "manual.test").tls, nil); err != nil {
				t.Fatalf("caching the manual certificate: %v", err)
			}

			// A fourth call means the three panics have been recovered.
			deadline := time.Now().Add(10 * time.Second)
			for calls.Load() < 4 {
				if time.Now().After(deadline) {
					t.Fatalf("the %s called the config callback %d times in 10s, want 4", tc.name, calls.Load())
				}
				time.Sleep(5 * time.Millisecond)
			}

			// Caching another certificate takes the write lock.
			next := newCert(t, "next.test")
			done := make(chan error, 1)
			go func() {
				_, err := cfg.CacheUnmanagedTLSCertificate(ctx, next.tls, nil)
				done <- err
			}()
			select {
			case err := <-done:
				if err != nil {
					t.Fatalf("caching a certificate after the panics: %v", err)
				}
			case <-time.After(10 * time.Second):
				wedged = true
				t.Fatalf("caching a certificate waited 10s for the cache's write lock: the %s's panics left the read lock held", tc.name)
			}
		})
	}
}

type issuer struct{}

func (issuer) IssuerKey() string { return "locktest" }

func (issuer) Issue(context.Context, *x509.CertificateRequest) (*certmagic.IssuedCertificate, error) {
	return nil, errors.New("locktest issues nothing")
}

type testCert struct {
	tls             tls.Certificate
	certPEM, keyPEM []byte
}

// newCert makes a self-signed 30-day certificate for name.
func newCert(t *testing.T, name string) testCert {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject:      pkix.Name{CommonName: name},
		DNSNames:     []string{name},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(30 * 24 * time.Hour),
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	keyDER, err := x509.MarshalECPrivateKey(key)
	if err != nil {
		t.Fatal(err)
	}
	c := testCert{
		certPEM: pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}),
		keyPEM:  pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: keyDER}),
	}
	if c.tls, err = tls.X509KeyPair(c.certPEM, c.keyPEM); err != nil {
		t.Fatal(err)
	}
	return c
}

// storeManaged puts a certificate for name in storage where certmagic looks
// for one the issuer obtained.
func storeManaged(t *testing.T, storage certmagic.Storage, name string) {
	t.Helper()
	c := newCert(t, name)
	key := issuer{}.IssuerKey()
	for k, v := range map[string][]byte{
		certmagic.StorageKeys.SiteCert(key, name):       c.certPEM,
		certmagic.StorageKeys.SitePrivateKey(key, name): c.keyPEM,
		certmagic.StorageKeys.SiteMeta(key, name):       []byte(`{}`),
	} {
		if err := storage.Store(context.Background(), k, v); err != nil {
			t.Fatal(err)
		}
	}
}
