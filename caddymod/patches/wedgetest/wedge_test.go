//go:build caddypatches

package wedgetest

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/caddyserver/caddy/v2"
	_ "github.com/caddyserver/caddy/v2/modules/caddyhttp"
	_ "github.com/caddyserver/caddy/v2/modules/filestorage"
	_ "github.com/caddyserver/caddy/v2/modules/logging"
)

const serverName = "edge.test"

// TestRefusedCertificateReloadKeepsServing replays the edge lab failure in
// caddymod/patches/README.md, with the hour between OCSP scans cut to 50ms:
//
//  1. Caddy serves certificate A.
//  2. A reload whose certificate and key do not match is refused.
//  3. Certificate maintenance scans run. The OCSP scan calls the cache's
//     config callback for every certificate, so a manual one is enough.
//  4. A second refused reload must still answer, and a handshake must still
//     get certificate A.
//  5. A good reload with certificate C must work.
//
// Stock Caddy points the cache's callback at the refused config in step 2,
// so every scan panics in it. Stock certmagic then keeps the cache's read
// lock, so the reload in step 4 waits forever for the write lock, and every
// handshake waits behind it. The certificates' OCSP URL is a local
// responder that answers with an error: each scan that gets past the
// callback asks it, which shows the scans ran and found the live config.
func TestRefusedCertificateReloadKeepsServing(t *testing.T) {
	t.Setenv("XDG_CONFIG_HOME", t.TempDir())
	t.Setenv("XDG_DATA_HOME", t.TempDir())

	var asked atomic.Int64
	responder := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		asked.Add(1)
		http.Error(w, "no staple here", http.StatusServiceUnavailable)
	}))
	t.Cleanup(responder.Close)

	ca := newCA(t)
	certA := ca.leaf(t, responder.URL, 1)
	certC := ca.leaf(t, responder.URL, 3)
	mismatched := keyPair{chainPEM: certA.chainPEM, keyPEM: certC.keyPEM}

	adminAddr, edgeAddr := freeAddr(t), freeAddr(t)
	logFile := filepath.Join(t.TempDir(), "caddy.log")
	storage := t.TempDir()
	config := func(p keyPair, first bool) []byte {
		tlsApp := map[string]any{
			"certificates":          map[string]any{"load_pem": []any{map[string]any{"certificate": p.chainPEM, "key": p.keyPEM}}},
			"disable_storage_clean": true,
		}
		if first {
			// The cache takes its scan intervals from the TLS app that
			// creates it. The later configs have no automation block, like
			// the edge's, so a config that fails to load has none either.
			tlsApp["automation"] = map[string]any{"ocsp_interval": "50ms", "renew_interval": "50ms"}
		}
		raw, err := json.Marshal(map[string]any{
			"admin":   map[string]any{"listen": adminAddr, "config": map[string]any{"persist": false}},
			"logging": map[string]any{"logs": map[string]any{"default": map[string]any{"writer": map[string]any{"output": "file", "filename": logFile}}}},
			"storage": map[string]any{"module": "file_system", "root": storage},
			"apps": map[string]any{
				"tls": tlsApp,
				"http": map[string]any{"servers": map[string]any{"edge": map[string]any{
					"listen":                  []string{edgeAddr},
					"automatic_https":         map[string]any{"disable": true},
					"tls_connection_policies": []any{map[string]any{}},
					"routes":                  []any{map[string]any{"handle": []any{map[string]any{"handler": "static_response", "body": "ok"}}}},
				}}},
			},
		})
		if err != nil {
			t.Fatal(err)
		}
		return raw
	}

	if err := caddy.Load(config(certA, true), true); err != nil {
		t.Fatalf("loading certificate A: %v", err)
	}
	// A wedged Caddy cannot stop: Stop would wait for the same lock.
	wedged := false
	t.Cleanup(func() {
		if !wedged {
			_ = caddy.Stop()
		}
	})
	wantCert(t, edgeAddr, ca.pool, certA, "before any reload")

	// 2. Refused.
	if answered, err := reload(config(mismatched, false)); !answered {
		wedged = true
		t.Fatalf("the first refused reload did not answer in %s", reloadWait)
	} else if err == nil {
		t.Fatal("Caddy took a certificate whose key does not match it")
	}

	// 3. The scans keep running against the live config. Report, and go on
	// to step 4, so a failing run shows every symptom.
	scansReachStapling(t, &asked, "after the refused reload", logFile)

	// 4. A second refused reload answers, and handshakes still work.
	if answered, err := reload(config(mismatched, false)); !answered {
		wedged = true
		_, herr := handshake(edgeAddr, ca.pool)
		t.Fatalf("the second refused reload did not answer in %s: Caddy is wedged, as in the lab. A handshake then: %v. Logged: %s",
			reloadWait, herr, maintenancePanics(logFile))
	} else if err == nil {
		t.Fatal("Caddy took a certificate whose key does not match it")
	}
	wantCert(t, edgeAddr, ca.pool, certA, "after two refused reloads")
	scansReachStapling(t, &asked, "after the second refused reload", logFile)

	// 5. A good reload still works.
	if answered, err := reload(config(certC, false)); !answered {
		wedged = true
		t.Fatalf("the good reload did not answer in %s. Logged: %s", reloadWait, maintenancePanics(logFile))
	} else if err != nil {
		t.Fatalf("the good reload was refused: %v", err)
	}
	wantCert(t, edgeAddr, ca.pool, certC, "after the good reload")

	if p := maintenancePanics(logFile); p != "none" {
		t.Errorf("certificate maintenance panicked: %s", p)
	}
}

// reloadWait is how long a reload may take. A healthy one takes
// milliseconds; a wedged one never answers.
const reloadWait = 20 * time.Second

// reload loads cfg and waits up to reloadWait for Caddy's answer.
func reload(cfg []byte) (answered bool, err error) {
	done := make(chan error, 1)
	go func() { done <- caddy.Load(cfg, true) }()
	select {
	case err := <-done:
		return true, err
	case <-time.After(reloadWait):
		return false, nil
	}
}

// scansReachStapling waits for three more OCSP requests: three maintenance
// scans that got past the cache's config callback.
func scansReachStapling(t *testing.T, asked *atomic.Int64, when, logFile string) {
	t.Helper()
	start := asked.Load()
	deadline := time.Now().Add(5 * time.Second)
	for asked.Load() < start+3 {
		if time.Now().After(deadline) {
			t.Errorf("%s, maintenance scans stopped reaching the live config's certificate (%d OCSP requests in 5s). Logged: %s",
				when, asked.Load()-start, maintenancePanics(logFile))
			return
		}
		time.Sleep(10 * time.Millisecond)
	}
}

// wantCert does a handshake and checks the server sent want.
func wantCert(t *testing.T, addr string, roots *x509.CertPool, want keyPair, when string) {
	t.Helper()
	got, err := handshake(addr, roots)
	if err != nil {
		t.Fatalf("handshake %s: %v", when, err)
	}
	if got.SerialNumber.Cmp(want.serial) != 0 {
		t.Fatalf("handshake %s got certificate serial %v, want %v", when, got.SerialNumber, want.serial)
	}
}

// handshake gives up after 5s: a wedged Caddy never answers a ClientHello.
func handshake(addr string, roots *x509.CertPool) (*x509.Certificate, error) {
	conn, err := tls.DialWithDialer(&net.Dialer{Timeout: 5 * time.Second}, "tcp", addr,
		&tls.Config{ServerName: serverName, RootCAs: roots, MinVersion: tls.VersionTLS12})
	if err != nil {
		return nil, err
	}
	defer conn.Close()
	return conn.ConnectionState().PeerCertificates[0], nil
}

// maintenancePanics returns the panics certificate maintenance logged, or
// "none".
func maintenancePanics(logFile string) string {
	raw, err := os.ReadFile(logFile)
	if err != nil {
		return fmt.Sprintf("(reading %s: %v)", logFile, err)
	}
	var found []string
	for _, line := range strings.Split(string(raw), "\n") {
		if strings.Contains(line, `"logger":"tls.cache.maintenance"`) && strings.Contains(line, `"msg":"panic"`) {
			var entry struct {
				Error string `json:"error"`
			}
			_ = json.Unmarshal([]byte(line), &entry)
			found = append(found, entry.Error)
		}
	}
	if len(found) == 0 {
		return "none"
	}
	return fmt.Sprintf("%d maintenance panics, the first: %s", len(found), found[0])
}

type authority struct {
	cert *x509.Certificate
	key  *ecdsa.PrivateKey
	pem  string
	pool *x509.CertPool
}

type keyPair struct {
	chainPEM, keyPEM string
	serial           *big.Int
}

func newCA(t *testing.T) authority {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(100),
		Subject:               pkix.Name{CommonName: "wedgetest CA"},
		NotBefore:             time.Now().Add(-time.Hour),
		NotAfter:              time.Now().Add(90 * 24 * time.Hour),
		IsCA:                  true,
		BasicConstraintsValid: true,
		KeyUsage:              x509.KeyUsageCertSign,
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	cert, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	pool := x509.NewCertPool()
	pool.AddCert(cert)
	return authority{cert: cert, key: key, pem: string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})), pool: pool}
}

// leaf issues a 30-day certificate for serverName whose OCSP URL is
// ocspURL. The chain carries the CA, so certmagic can build an OCSP request
// without fetching the issuer.
func (a authority) leaf(t *testing.T, ocspURL string, serial int64) keyPair {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(serial),
		Subject:      pkix.Name{CommonName: serverName},
		DNSNames:     []string{serverName},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(30 * 24 * time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		OCSPServer:   []string{ocspURL},
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, a.cert, &key.PublicKey, a.key)
	if err != nil {
		t.Fatal(err)
	}
	keyDER, err := x509.MarshalECPrivateKey(key)
	if err != nil {
		t.Fatal(err)
	}
	return keyPair{
		chainPEM: string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})) + a.pem,
		keyPEM:   string(pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: keyDER})),
		serial:   big.NewInt(serial),
	}
}

func freeAddr(t *testing.T) string {
	t.Helper()
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()
	return l.Addr().String()
}
