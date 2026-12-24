package caddymod

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"encoding/pem"
	"errors"
	"io"
	"math/big"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/caddyserver/caddy/v2"
	"github.com/caddyserver/caddy/v2/modules/caddytls"
)

// writePair writes a fresh self-signed certificate and its key to dir as
// name.crt and name.key. With noNames the certificate names nothing.
func writePair(t *testing.T, dir, name string, noNames bool) (certFile, keyFile string) {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(time.Hour),
	}
	if !noNames {
		tmpl.Subject = pkix.Name{CommonName: "edge.example.test"}
		tmpl.DNSNames = []string{"edge.example.test", "*.edge.example.test"}
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	keyDER, err := x509.MarshalPKCS8PrivateKey(key)
	if err != nil {
		t.Fatal(err)
	}
	certFile, keyFile = filepath.Join(dir, name+".crt"), filepath.Join(dir, name+".key")
	writeFile(t, certFile, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}))
	writeFile(t, keyFile, pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: keyDER}))
	return certFile, keyFile
}

func writeFile(t *testing.T, path string, b []byte) {
	t.Helper()
	if err := os.WriteFile(path, b, 0o600); err != nil {
		t.Fatal(err)
	}
}

// certsConfig is a TLS certificates config that loads pairs, as
// sandboxd reads it from GET /config/apps/tls/certificates.
func certsConfig(pairs ...[2]string) string {
	type pair struct {
		Certificate string `json:"certificate"`
		Key         string `json:"key"`
	}
	var cfg struct {
		LoadFiles []pair `json:"load_files"`
	}
	for _, p := range pairs {
		cfg.LoadFiles = append(cfg.LoadFiles, pair{p[0], p[1]})
	}
	b, _ := json.Marshal(cfg)
	return string(b)
}

// The check takes what Caddy would take and refuses, with Caddy's reason,
// what Caddy would refuse: a key that is not the certificate's (the
// #1958 trigger), a missing file, an empty or encrypted key, and a
// certificate that names nothing.
func TestCheckPairs(t *testing.T) {
	dir := t.TempDir()
	good := [2]string{}
	good[0], good[1] = writePair(t, dir, "good", false)
	other := [2]string{}
	other[0], other[1] = writePair(t, dir, "other", false)
	nameless := [2]string{}
	nameless[0], nameless[1] = writePair(t, dir, "nameless", true)
	empty := filepath.Join(dir, "empty.key")
	writeFile(t, empty, nil)
	encrypted := filepath.Join(dir, "encrypted.key")
	writeFile(t, encrypted, []byte("-----BEGIN ENCRYPTED PRIVATE KEY-----\nMIIFHzBJBgkqhkiG9w0BBQ0wPDAbBgkqhkiG9w0BBQwwDgQI\n-----END ENCRYPTED PRIVATE KEY-----\n"))
	t.Setenv("AEROLVM_TEST_TLS_DIR", dir)

	for _, tc := range []struct {
		name    string
		method  string
		body    string
		status  int // 0: 200
		checked int
		want    string // in the error
	}{
		{name: "a matching pair", body: certsConfig(good), checked: 1},
		{name: "two matching pairs", body: certsConfig(good, other), checked: 2},
		{name: "a path with a placeholder", body: certsConfig([2]string{"{env.AEROLVM_TEST_TLS_DIR}/good.crt", "{env.AEROLVM_TEST_TLS_DIR}/good.key"}), checked: 1},
		{name: "no load_files", body: `{"automate":["edge.example.test"]}`, checked: 0},
		{name: "the second pair's key is another certificate's", body: certsConfig(good, [2]string{good[0], other[1]}),
			status: 422, want: "load_files[1] (certificate " + good[0] + ", key " + other[1] + "): tls: private key does not match public key"},
		{name: "a missing key file", body: certsConfig([2]string{good[0], filepath.Join(dir, "missing.key")}), status: 422, want: "no such file"},
		{name: "an empty key file", body: certsConfig([2]string{good[0], empty}), status: 422, want: "failed to find any PEM data in key input"},
		{name: "an encrypted key", body: certsConfig([2]string{good[0], encrypted}), status: 422, want: "encrypted private keys are not supported"},
		{name: "a certificate that names nothing", body: certsConfig(nameless), status: 422, want: "certificate has no names"},
		{name: "not JSON", body: "{", status: 400, want: "decoding the certificates config"},
		{name: "a GET", method: http.MethodGet, status: 405, want: "method not allowed"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			method := tc.method
			if method == "" {
				method = http.MethodPost
			}
			rec := httptest.NewRecorder()
			err := checkPairs(rec, httptest.NewRequest(method, PairsPath, strings.NewReader(tc.body)))
			if tc.status != 0 {
				var apiErr caddy.APIError
				if !errors.As(err, &apiErr) || apiErr.HTTPStatus != tc.status || !strings.Contains(apiErr.Err.Error(), tc.want) {
					t.Fatalf("err = %v, want HTTP %d with %q", err, tc.status, tc.want)
				}
				return
			}
			if err != nil {
				t.Fatal(err)
			}
			var got pairsResult
			if err := json.NewDecoder(rec.Body).Decode(&got); err != nil || got.Checked != tc.checked {
				t.Fatalf("answer %+v (%v), want %d checked", got, err, tc.checked)
			}
		})
	}
}

// A key pair loaded with GODEBUG=x509keypairleaf=0 has no Leaf: the check
// parses the certificate itself, with the same result.
func TestCheckPairsWithoutLeaf(t *testing.T) {
	t.Setenv("GODEBUG", "x509keypairleaf=0")
	dir := t.TempDir()
	good := [2]string{}
	good[0], good[1] = writePair(t, dir, "good", false)
	nameless := [2]string{}
	nameless[0], nameless[1] = writePair(t, dir, "nameless", true)
	if err := loadPair(pairOf(good)); err != nil {
		t.Fatalf("a matching pair: %v", err)
	}
	if err := loadPair(pairOf(nameless)); err == nil || err.Error() != "certificate has no names" {
		t.Fatalf("a certificate that names nothing: %v", err)
	}
}

func TestPairsModuleRegistered(t *testing.T) {
	if _, err := caddy.GetModule(PairsModuleID); err != nil {
		t.Fatal(err)
	}
	if routes := (adminPairs{}).Routes(); len(routes) != 1 || routes[0].Pattern != PairsPath {
		t.Fatalf("admin routes = %+v", routes)
	}
}

// Through a real Caddy's admin API, as sandboxd asks it: the body of GET
// /config/apps/tls/certificates goes back to PairsPath. A matching pair
// is 200; after the key file changes to another certificate's, 422 with
// Caddy's {"error": ...} body, and Caddy still runs the config it had.
func TestPairsThroughCaddy(t *testing.T) {
	t.Setenv("XDG_CONFIG_HOME", t.TempDir())
	t.Setenv("XDG_DATA_HOME", t.TempDir())
	dir := t.TempDir()
	certFile, keyFile := writePair(t, dir, "edge", false)
	_, otherKey := writePair(t, dir, "other", false)
	adminAddr := freeAddr(t)
	cfg := map[string]any{
		"admin":   map[string]any{"listen": adminAddr, "config": map[string]any{"persist": false}},
		"logging": map[string]any{"logs": map[string]any{"default": map[string]any{"writer": map[string]any{"output": "discard"}}}},
		"apps": map[string]any{"tls": map[string]any{
			"certificates": map[string]any{"load_files": []any{map[string]any{"certificate": certFile, "key": keyFile}}},
			// No OCSP fetch to a responder that does not exist.
			"disable_ocsp_stapling": true,
		}},
	}
	raw, _ := json.Marshal(cfg)
	if err := caddy.Load(raw, true); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = caddy.Stop() })

	admin := "http://" + adminAddr
	resp, err := http.Get(admin + "/config/apps/tls/certificates")
	if err != nil {
		t.Fatal(err)
	}
	certs, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	check := func() (int, string) {
		t.Helper()
		resp, err := http.Post(admin+PairsPath, "application/json", bytes.NewReader(certs))
		if err != nil {
			t.Fatal(err)
		}
		defer resp.Body.Close()
		body, _ := io.ReadAll(resp.Body)
		return resp.StatusCode, string(body)
	}
	if status, body := check(); status != http.StatusOK || !strings.Contains(body, `"checked":1`) {
		t.Fatalf("a matching pair: %d %s", status, body)
	}

	b, err := os.ReadFile(otherKey)
	if err != nil {
		t.Fatal(err)
	}
	writeFile(t, keyFile, b)
	status, body := check()
	var apiErr struct {
		Error string `json:"error"`
	}
	if status != http.StatusUnprocessableEntity || json.Unmarshal([]byte(body), &apiErr) != nil ||
		!strings.Contains(apiErr.Error, "private key does not match public key") {
		t.Fatalf("a key that is not the certificate's: %d %s", status, body)
	}
	resp, err = http.Get(admin + "/config/apps/tls/certificates")
	if err != nil {
		t.Fatal(err)
	}
	after, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	if !bytes.Equal(after, certs) {
		t.Fatalf("the check changed Caddy's config: %s, was %s", after, certs)
	}
}

func pairOf(p [2]string) caddytls.CertKeyFilePair {
	return caddytls.CertKeyFilePair{Certificate: p[0], Key: p[1]}
}
