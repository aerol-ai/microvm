package aerolapi

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"math/big"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"
)

func certPEM(srv *httptest.Server) []byte {
	return pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: srv.Certificate().Raw})
}

// otherCA is a CA of its own: every httptest server shares one
// certificate, so a second server is no other CA.
func otherCA(t *testing.T) []byte {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tpl := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "other"},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour), IsCA: true, BasicConstraintsValid: true,
		KeyUsage: x509.KeyUsageCertSign}
	der, err := x509.CreateCertificate(rand.Reader, tpl, tpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	return pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
}

// A remote cell's API is trusted by its CA bundle alone: its own
// certificate answers; another CA's, or a bundle with no certificate,
// fails closed instead of falling back to the system roots. One bundle
// shares one transport, so a client made per pass reuses connections.
func TestTrustOnly(t *testing.T) {
	ok := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { w.WriteHeader(http.StatusOK) })
	cell := httptest.NewTLSServer(ok)
	defer cell.Close()

	plain := New(cell.URL, "tok")
	if plain.Ready(context.Background()) {
		t.Fatal("the cell's own CA is trusted without its bundle")
	}
	c := New(cell.URL, "tok")
	c.TrustOnly(certPEM(cell))
	if !c.Ready(context.Background()) {
		t.Fatal("the cell's bundle does not trust the cell")
	}
	if c.HTTP.Timeout != EvacuateTimeout {
		t.Fatalf("timeout = %v, want the client's own", c.HTTP.Timeout)
	}
	wrong := New(cell.URL, "tok")
	wrong.TrustOnly(otherCA(t))
	if wrong.Ready(context.Background()) {
		t.Fatal("another CA's bundle trusts the cell")
	}
	empty := New(cell.URL, "tok")
	empty.TrustOnly([]byte("no certificate here"))
	if empty.Ready(context.Background()) {
		t.Fatal("a bundle with no certificate fell back to some trust")
	}
	again := New(cell.URL, "tok")
	again.TrustOnly(certPEM(cell))
	if again.HTTP.Transport != c.HTTP.Transport {
		t.Fatal("one bundle made two transports")
	}
	if wrong.HTTP.Transport == c.HTTP.Transport {
		t.Fatal("two bundles share a transport")
	}
}
