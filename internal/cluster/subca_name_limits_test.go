package cluster

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"math/big"
	"net/url"
	"strings"
	"testing"
	"time"
)

// M2 runs the orchestrator sub-CA, and every CA above it, with no name
// limits (option A). A node certificate names its node and role in URIs
// with no host (node:<id>, aerolvm-role:<role>), and Go's verifier
// (go1.26) refuses such a URI under a CA with any name limit at all: a DNS
// limit, an excluded name, not only a URI limit. So one limit anywhere in
// the chain stops every node. This pins it on the certificates the
// operator asks cert-manager for (operator externalca.go
// nodeCertificate), checked the way a node checks a peer. Should a later
// Go accept them, this fails, and option A can be weighed again.
func TestNodeCertUnderSubCANameLimits(t *testing.T) {
	none := func(*x509.Certificate) {}
	for _, tc := range []struct {
		name   string
		limits func(*x509.Certificate)
		ok     bool
		onRoot bool // the limit is on the customer's root, not the sub-CA
	}{
		{name: "no name limits (option A)", limits: none, ok: true},
		{name: "permitted DNS aerolvm-cluster-node", limits: func(c *x509.Certificate) {
			c.PermittedDNSDomains = []string{"aerolvm-cluster-node", "localhost"}
		}},
		{name: "permitted DNS and URI", limits: func(c *x509.Certificate) {
			c.PermittedDNSDomains = []string{"cell-1.aerol.example"}
			c.PermittedURIDomains = []string{"cell-1.aerol.example"}
		}},
		{name: "permitted URI only", limits: func(c *x509.Certificate) { c.PermittedURIDomains = []string{"cell-1.aerol.example"} }},
		{name: "excluded URI only", limits: func(c *x509.Certificate) { c.ExcludedURIDomains = []string{"evil.example"} }},
		{name: "excluded DNS only", limits: func(c *x509.Certificate) { c.ExcludedDNSDomains = []string{"evil.example"} }},
		{name: "a DNS limit on the root", onRoot: true, limits: func(c *x509.Certificate) {
			c.PermittedDNSDomains = []string{"aerolvm-cluster-node", "svc"}
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			rootLimits, subLimits := none, tc.limits
			if tc.onRoot {
				rootLimits, subLimits = tc.limits, none
			}
			root := limitedCA(t, "customer root", nil, rootLimits)
			sub := limitedCA(t, "aerol orchestrator", root, subLimits)
			for _, leaf := range []struct {
				role string
				dns  []string
			}{
				// A server's certificate also names its pod.
				{"server", []string{clusterServerName, "srv-0.aerol-servers.aerolvm-system.svc"}},
				{"worker", []string{clusterServerName}},
			} {
				pair := operatorNodeCert(t, sub, "n-"+leaf.role, leaf.role, leaf.dns)
				pool := x509.NewCertPool()
				pool.AddCert(root.cert)
				id, _, _, err := verifyClusterNodeCertificate(&pair, pool)
				switch {
				case tc.ok && (err != nil || id != "n-"+leaf.role):
					t.Errorf("%s: id %q, err %v; want it to verify", leaf.role, id, err)
				case !tc.ok && (err == nil || !strings.Contains(err.Error(), `URI with empty host ("node:n-`+leaf.role+`")`)):
					t.Errorf("%s: err %v; want the node: URI refused", leaf.role, err)
				}
			}
		})
	}
}

// limitedCA is a CA under parent (self-signed when nil) with the name
// limits limits sets; under a parent, path length 0, as the orchestrator
// sub-CA has it.
func limitedCA(t *testing.T, name string, parent *pinCA, limits func(*x509.Certificate)) *pinCA {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(pinSerial.Add(1)), Subject: pkix.Name{CommonName: name},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(24 * time.Hour),
		KeyUsage: x509.KeyUsageCertSign | x509.KeyUsageCRLSign, BasicConstraintsValid: true, IsCA: true,
		MaxPathLenZero: parent != nil,
	}
	limits(tmpl)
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

// operatorNodeCert is the certificate externalca.go nodeCertificate asks
// for: common name the node, dns, and URIs node:<id> and
// aerolvm-role:<role>.
func operatorNodeCert(t *testing.T, ca *pinCA, id, role string, dns []string) tls.Certificate {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(pinSerial.Add(1)), Subject: pkix.Name{CommonName: id},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(24 * time.Hour),
		KeyUsage:    x509.KeyUsageDigitalSignature,
		ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth, x509.ExtKeyUsageClientAuth},
		DNSNames:    dns,
		URIs:        []*url.URL{{Scheme: "node", Opaque: id}, {Scheme: "aerolvm-role", Opaque: role}},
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
