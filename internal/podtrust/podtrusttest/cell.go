// Package podtrusttest makes worker CAs and node certificates for tests,
// shaped like the cluster's own (internal/cluster SignNodeCert: the SANs
// aerolvm-cluster-node, node:<id> and role:<role>, server and client use)
// but made with the standard library only. Code whose tests must not link
// internal/cluster (the kubepod kind test binary is built without cgo, and
// the cluster package needs it through the store) uses it; its own test
// holds its certificates to the cluster's rules.
package podtrusttest

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"math/big"
	"testing"
	"time"
)

// Cell is a worker CA.
type Cell struct {
	// CertPEM is the CA's certificate, as the worker CA ConfigMap holds it.
	CertPEM []byte
	// Pool trusts the CA.
	Pool *x509.CertPool
	cert *x509.Certificate
	key  *ecdsa.PrivateKey
	next int64
}

// check fails the test on err. Nothing here fails unless the machine's
// crypto does.
func check(t testing.TB, err error) {
	t.Helper()
	if err != nil {
		t.Fatal(err)
	}
}

// NewCell makes a CA.
func NewCell(t testing.TB) *Cell {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	check(t, err)
	tmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(1),
		Subject:               pkix.Name{CommonName: "test-cell"},
		NotBefore:             time.Now().Add(-time.Hour),
		NotAfter:              time.Now().Add(24 * time.Hour),
		IsCA:                  true,
		BasicConstraintsValid: true,
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageDigitalSignature,
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	check(t, err)
	cert, err := x509.ParseCertificate(der)
	check(t, err)
	pool := x509.NewCertPool()
	pool.AddCert(cert)
	return &Cell{
		CertPEM: pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}),
		Pool:    pool,
		cert:    cert,
		key:     key,
		next:    2,
	}
}

// Node signs a node certificate for id with role, and returns it as a TLS
// pair and as PEM (certificate, PKCS#8 key).
func (c *Cell) Node(t testing.TB, id, role string) (pair tls.Certificate, certPEM, keyPEM []byte) {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	check(t, err)
	c.next++
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(c.next),
		Subject:      pkix.Name{CommonName: id, Organization: []string{"AerolVM Cluster Node"}},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(24 * time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth, x509.ExtKeyUsageClientAuth},
		DNSNames:     []string{"aerolvm-cluster-node", "node:" + id, "role:" + role},
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, c.cert, &key.PublicKey, c.key)
	check(t, err)
	pkcs8, err := x509.MarshalPKCS8PrivateKey(key)
	check(t, err)
	certPEM = pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
	keyPEM = pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: pkcs8})
	pair, err = tls.X509KeyPair(certPEM, keyPEM)
	check(t, err)
	return pair, certPEM, keyPEM
}
