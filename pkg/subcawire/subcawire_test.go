package subcawire

import (
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"math/big"
	"net"
	"strings"
	"testing"
	"time"
)

// pki is a root and an orchestrator sub-CA under it, the way BYOC has
// them: the sub-CA with path length 0 and a name limit.
type pki struct {
	rootKey *ecdsa.PrivateKey
	root    *x509.Certificate
	subKey  *ecdsa.PrivateKey
	sub     *x509.Certificate
	csr     *x509.CertificateRequest
}

func newKey(t *testing.T) *ecdsa.PrivateKey {
	t.Helper()
	k, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	return k
}

func sign(t *testing.T, tmpl, parent *x509.Certificate, pub crypto.PublicKey, priv crypto.Signer) *x509.Certificate {
	t.Helper()
	if parent == nil { // self-signed
		parent = tmpl
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, parent, pub, priv)
	if err != nil {
		t.Fatal(err)
	}
	c, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	return c
}

// subTemplate is the sub-CA's template: edit changes it before signing.
func subTemplate(serial int64, notAfter time.Time, edit func(*x509.Certificate)) *x509.Certificate {
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(serial), Subject: pkix.Name{CommonName: "aerol orchestrator"},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: notAfter,
		IsCA: true, BasicConstraintsValid: true, MaxPathLen: 0, MaxPathLenZero: true,
		KeyUsage:            x509.KeyUsageCertSign | x509.KeyUsageCRLSign | x509.KeyUsageDigitalSignature,
		PermittedDNSDomains: []string{"cell-1.aerol.example"},
		PermittedURIDomains: []string{"cell-1.aerol.example"},
	}
	if edit != nil {
		edit(tmpl)
	}
	return tmpl
}

func newPKI(t *testing.T, edit func(*x509.Certificate)) *pki {
	t.Helper()
	p := &pki{rootKey: newKey(t), subKey: newKey(t)}
	p.root = sign(t, &x509.Certificate{
		SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "bank root"},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(10 * 365 * 24 * time.Hour),
		IsCA: true, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign,
	}, nil, &p.rootKey.PublicKey, p.rootKey)
	p.sub = sign(t, subTemplate(2, time.Now().Add(30*24*time.Hour), edit), p.root, &p.subKey.PublicKey, p.rootKey)
	der, err := x509.CreateCertificateRequest(rand.Reader, &x509.CertificateRequest{Subject: p.sub.Subject}, p.subKey)
	if err != nil {
		t.Fatal(err)
	}
	if p.csr, err = x509.ParseCertificateRequest(der); err != nil {
		t.Fatal(err)
	}
	return p
}

// renew signs a new sub-CA certificate on pub with the root.
func (p *pki) renew(t *testing.T, pub crypto.PublicKey, edit func(*x509.Certificate)) *x509.Certificate {
	return sign(t, subTemplate(3, time.Now().Add(365*24*time.Hour), edit), p.root, pub, p.rootKey)
}

func pemOf(kind string, der []byte) string {
	return string(pem.EncodeToMemory(&pem.Block{Type: kind, Bytes: der}))
}

func TestState(t *testing.T) {
	for _, tc := range []struct {
		r    Renewal
		want string
	}{
		{Renewal{ID: "a"}, StatePending},
		{Renewal{ID: "a", Certificate: "c"}, StateSigned},
		{Renewal{ID: "a", Certificate: "c", InstalledAt: 1}, StateInstalled},
	} {
		if got := tc.r.State(); got != tc.want {
			t.Errorf("%+v: %s, want %s", tc.r, got, tc.want)
		}
	}
}

func TestParseCSR(t *testing.T) {
	p := newPKI(t, nil)
	good := pemOf("CERTIFICATE REQUEST", p.csr.Raw)
	broken := append([]byte(nil), p.csr.Raw...)
	broken[len(broken)-1] ^= 0xff // the signature's last byte
	for _, tc := range []struct {
		name, in, err string
	}{
		{"a CSR", good, ""},
		{"too large", strings.Repeat("x", MaxPEMBytes+1), "too large"},
		{"not PEM", "hello", "not a PEM CERTIFICATE REQUEST"},
		{"a certificate", pemOf("CERTIFICATE", p.sub.Raw), "not a PEM CERTIFICATE REQUEST"},
		{"two blocks", good + good, "more than one PEM block"},
		{"not a CSR inside", pemOf("CERTIFICATE REQUEST", []byte("junk")), "parse the CSR"},
		{"a bad signature", pemOf("CERTIFICATE REQUEST", broken), "signature"},
	} {
		csr, err := ParseCSR(tc.in)
		if tc.err == "" {
			if err != nil || RenewalID(csr) == "" || len(RenewalID(csr)) != 64 {
				t.Errorf("%s: %v", tc.name, err)
			}
			continue
		}
		if err == nil || !strings.Contains(err.Error(), tc.err) {
			t.Errorf("%s: err = %v, want %q", tc.name, err, tc.err)
		}
	}
}

func TestParseChain(t *testing.T) {
	p := newPKI(t, nil)
	one := pemOf("CERTIFICATE", p.sub.Raw)
	for _, tc := range []struct {
		name, in string
		n        int
		err      string
	}{
		{"one", one, 1, ""},
		{"with the CA above", one + pemOf("CERTIFICATE", p.root.Raw), 2, ""},
		{"too large", strings.Repeat("x", MaxPEMBytes+1), 0, "too large"},
		{"none", "hello", 0, "not PEM certificates"},
		{"a key among them", one + pemOf("EC PRIVATE KEY", []byte("k")), 0, "EC PRIVATE KEY"},
		{"junk inside", pemOf("CERTIFICATE", []byte("junk")), 0, "parse a certificate"},
		{"text after", one + "trailing", 0, "not PEM certificates"},
	} {
		got, err := ParseChain(tc.in)
		if tc.err == "" {
			if err != nil || len(got) != tc.n {
				t.Errorf("%s: %d certs, %v", tc.name, len(got), err)
			}
			continue
		}
		if err == nil || !strings.Contains(err.Error(), tc.err) {
			t.Errorf("%s: err = %v, want %q", tc.name, err, tc.err)
		}
	}
}

func TestKeyHash(t *testing.T) {
	p := newPKI(t, nil)
	if h := KeyHash(p.sub.RawSubjectPublicKeyInfo); !strings.HasPrefix(h, "sha256:") || len(h) != 71 || h != KeyHash(p.csr.RawSubjectPublicKeyInfo) {
		t.Fatalf("KeyHash = %s", h)
	}
}

// What a signed certificate must hold. Each row changes one thing from a
// good renewal.
func TestCheckRenewal(t *testing.T) {
	p := newPKI(t, nil)
	other := newKey(t)
	notCA := newPKI(t, func(c *x509.Certificate) {
		c.IsCA, c.MaxPathLen, c.MaxPathLenZero, c.KeyUsage = false, -1, false, x509.KeyUsageDigitalSignature
	})
	otherRoot := newPKI(t, nil)
	for _, tc := range []struct {
		name    string
		current *x509.Certificate
		issued  *x509.Certificate
		err     string
	}{
		{"a good renewal", p.sub, p.renew(t, &p.subKey.PublicKey, nil), ""},
		{"a renewal with no path length, the old one had 0", p.sub, p.renew(t, &p.subKey.PublicKey, func(c *x509.Certificate) { c.MaxPathLenZero = false }), "longer path (none) than the current one (0)"},
		{"path length 1, the old one had 0", p.sub, p.renew(t, &p.subKey.PublicKey, func(c *x509.Certificate) { c.MaxPathLen = 1 }), "longer path (1)"},
		{"no name limit", p.sub, p.renew(t, &p.subKey.PublicKey, func(c *x509.Certificate) { c.PermittedDNSDomains = nil }), "permitted DNS"},
		{"another name limit", p.sub, p.renew(t, &p.subKey.PublicKey, func(c *x509.Certificate) { c.PermittedURIDomains = []string{"other.example"} }), "permitted URI"},
		{"an IP limit added", p.sub, p.renew(t, &p.subKey.PublicKey, func(c *x509.Certificate) {
			c.ExcludedIPRanges = []*net.IPNet{{IP: net.IPv4(10, 0, 0, 0), Mask: net.CIDRMask(8, 32)}}
		}), "excluded IP"},
		{"the critical flag", p.sub, p.renew(t, &p.subKey.PublicKey, func(c *x509.Certificate) { c.PermittedDNSDomainsCritical = true }), "critical flag"},
		{"another key", p.sub, p.renew(t, &other.PublicKey, nil), "not on the CSR's key"},
		{"not a CA", p.sub, p.renew(t, &p.subKey.PublicKey, func(c *x509.Certificate) { c.IsCA, c.MaxPathLenZero = false, false }), "not a CA"},
		{"cannot sign", p.sub, p.renew(t, &p.subKey.PublicKey, func(c *x509.Certificate) { c.KeyUsage = x509.KeyUsageDigitalSignature }), "may not sign"},
		{"ends before the current one", p.sub, p.renew(t, &p.subKey.PublicKey, func(c *x509.Certificate) { c.NotAfter = time.Now().Add(24 * time.Hour) }), "not after the current one"},
		{"another root signed it", p.sub, otherRoot.renew(t, &p.subKey.PublicKey, nil), "another CA"},
		{"the current one is not a CA", notCA.sub, notCA.renew(t, &notCA.subKey.PublicKey, nil), "current certificate is not a CA"},
	} {
		csr := p.csr
		if tc.current == notCA.sub {
			csr = notCA.csr
		}
		err := CheckRenewal(csr, tc.current, tc.issued)
		if tc.err == "" {
			if err != nil {
				t.Errorf("%s: %v", tc.name, err)
			}
			continue
		}
		if err == nil || !strings.Contains(err.Error(), tc.err) {
			t.Errorf("%s: err = %v, want %q", tc.name, err, tc.err)
		}
	}
	// A CSR on another key than the current certificate.
	q := newPKI(t, nil)
	if err := CheckRequest(q.csr, p.sub); err == nil || !strings.Contains(err.Error(), "not on the current sub-CA's key") {
		t.Fatalf("another key's CSR: %v", err)
	}
}

// cert-manager's CA issuer drops the path length (the trial default): an
// old certificate with none and a new one with none is no wider, and a
// new one with 0 is narrower, which is fine.
func TestNoWiderWithoutPathLength(t *testing.T) {
	p := newPKI(t, func(c *x509.Certificate) { c.MaxPathLenZero = false })
	if err := CheckRenewal(p.csr, p.sub, p.renew(t, &p.subKey.PublicKey, func(c *x509.Certificate) { c.MaxPathLenZero = false })); err != nil {
		t.Fatalf("none vs none: %v", err)
	}
	if err := CheckRenewal(p.csr, p.sub, p.renew(t, &p.subKey.PublicKey, nil)); err != nil {
		t.Fatalf("0 vs none: %v", err)
	}
	two := newPKI(t, func(c *x509.Certificate) { c.MaxPathLen = 2 })
	if err := CheckRenewal(two.csr, two.sub, two.renew(t, &two.subKey.PublicKey, func(c *x509.Certificate) { c.MaxPathLen = 1 })); err != nil {
		t.Fatalf("1 vs 2: %v", err)
	}
}
