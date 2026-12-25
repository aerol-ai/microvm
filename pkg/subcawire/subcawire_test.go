package subcawire

import (
	"bytes"
	"crypto"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"encoding/pem"
	"math/big"
	"net"
	"strings"
	"testing"
	"time"
)

// pki is a root and an orchestrator sub-CA under it: the sub-CA with path
// length 0 and name limits. BYOC's sub-CA has none, since a node
// certificate does not verify under any (internal/cluster
// TestNodeCertUnderSubCANameLimits); these have them so the checks that
// keep a limit are tested. noLimits below is BYOC's.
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
			if err != nil || len(RenewalID(csr, p.sub)) != 64 {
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

// With an RSA or Ed25519 key a CSR's signature has no randomness: next
// year's CSR, made from the renewed certificate with the same name, is
// this year's byte for byte. The ID names the current certificate too, so
// the two renewals differ, and the same request again keeps its ID.
func TestRenewalIDNamesTheCurrentCertificate(t *testing.T) {
	rsaKey, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	_, edKey, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	for name, key := range map[string]crypto.Signer{"rsa": rsaKey, "ed25519": edKey} {
		t.Run(name, func(t *testing.T) {
			p := newPKI(t, nil)
			thisYear := sign(t, subTemplate(2, time.Now().Add(30*24*time.Hour), nil), p.root, key.Public(), p.rootKey)
			nextYear := p.renew(t, key.Public(), nil)
			csr := func(cur *x509.Certificate) *x509.CertificateRequest {
				der, err := x509.CreateCertificateRequest(rand.Reader, &x509.CertificateRequest{RawSubject: cur.RawSubject}, key)
				if err != nil {
					t.Fatal(err)
				}
				out, err := x509.ParseCertificateRequest(der)
				if err != nil {
					t.Fatal(err)
				}
				return out
			}
			a, b := csr(thisYear), csr(nextYear)
			if !bytes.Equal(a.Raw, b.Raw) {
				t.Fatal("the two years' CSRs differ: this test needs a key whose signatures have no randomness")
			}
			if RenewalID(a, thisYear) == RenewalID(b, nextYear) {
				t.Fatal("next year's renewal has this year's ID")
			}
			if RenewalID(a, thisYear) != RenewalID(csr(thisYear), thisYear) {
				t.Fatal("the same request again has another ID")
			}
		})
	}
}

// CheckStarted takes a certificate valid now, or within ClockSkew.
func TestCheckStarted(t *testing.T) {
	p := newPKI(t, nil)
	now := time.Now()
	for _, tc := range []struct {
		name  string
		start time.Time
		ok    bool
	}{
		{"started an hour ago", now.Add(-time.Hour), true},
		{"starts within the clock skew", now.Add(ClockSkew - time.Minute), true},
		{"starts in an hour", now.Add(time.Hour), false},
	} {
		c := p.renew(t, &p.subKey.PublicKey, func(c *x509.Certificate) { c.NotBefore = tc.start })
		if err := CheckStarted(c, now); (err == nil) != tc.ok {
			t.Errorf("%s: %v", tc.name, err)
		}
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
	// A sub-CA limited to server and client auth, and one private use.
	private := asn1.ObjectIdentifier{1, 3, 6, 1, 4, 1, 99999, 1}
	eku := newPKI(t, func(c *x509.Certificate) {
		c.ExtKeyUsage = []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth, x509.ExtKeyUsageClientAuth}
		c.UnknownExtKeyUsage = []asn1.ObjectIdentifier{private}
	})
	ekuRenew := func(edit func(*x509.Certificate)) *x509.Certificate {
		return eku.renew(t, &eku.subKey.PublicKey, func(c *x509.Certificate) {
			c.ExtKeyUsage, c.UnknownExtKeyUsage = eku.sub.ExtKeyUsage, eku.sub.UnknownExtKeyUsage
			if edit != nil {
				edit(c)
			}
		})
	}
	noKU := newPKI(t, func(c *x509.Certificate) { c.KeyUsage = 0 })
	unlimited := func(c *x509.Certificate) { c.PermittedDNSDomains, c.PermittedURIDomains = nil, nil }
	noLimits := newPKI(t, unlimited)
	noLimitsRenew := func(edit func(*x509.Certificate)) *x509.Certificate {
		return noLimits.renew(t, &noLimits.subKey.PublicKey, func(c *x509.Certificate) {
			unlimited(c)
			if edit != nil {
				edit(c)
			}
		})
	}
	// A current certificate with no authority key ID: only the issuer's
	// name tells a renewal from another CA apart from it.
	unkeyedRoot := *p.root
	unkeyedRoot.SubjectKeyId = nil
	noAKID := sign(t, subTemplate(2, time.Now().Add(30*24*time.Hour), nil), &unkeyedRoot, &p.subKey.PublicKey, p.rootKey)
	if len(noAKID.AuthorityKeyId) != 0 {
		t.Fatal("the test certificate has an authority key ID")
	}
	elsewhereKey := newKey(t)
	elsewhere := sign(t, &x509.Certificate{
		SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "another root"},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(10 * 365 * 24 * time.Hour),
		IsCA: true, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign,
	}, nil, &elsewhereKey.PublicKey, elsewhereKey)
	csrs := map[*x509.Certificate]*x509.CertificateRequest{p.sub: p.csr, notCA.sub: notCA.csr, eku.sub: eku.csr, noKU.sub: noKU.csr, noAKID: p.csr, noLimits.sub: noLimits.csr}
	ipNet := func(s string) []*net.IPNet {
		_, n, err := net.ParseCIDR(s)
		if err != nil {
			t.Fatal(err)
		}
		return []*net.IPNet{n}
	}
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
		{"another name", p.sub, p.renew(t, &p.subKey.PublicKey, func(c *x509.Certificate) { c.Subject.CommonName = "another orchestrator" }), "names"},
		{"another CA, and no authority key ID to tell", noAKID, sign(t, subTemplate(3, time.Now().Add(365*24*time.Hour), nil), elsewhere, &p.subKey.PublicKey, elsewhereKey), "another CA"},
		// BYOC's sub-CA, with no name limits: a renewal adds none.
		{"no name limits, renewed with none", noLimits.sub, noLimitsRenew(nil), ""},
		{"a name limit added to a sub-CA with none", noLimits.sub, noLimitsRenew(func(c *x509.Certificate) { c.ExcludedDNSDomains = []string{"x.example"} }), "excluded DNS"},
		// Each name limit, added where the current one has none.
		{"an excluded DNS name added", p.sub, p.renew(t, &p.subKey.PublicKey, func(c *x509.Certificate) { c.ExcludedDNSDomains = []string{"x.example"} }), "excluded DNS"},
		{"a permitted IP range added", p.sub, p.renew(t, &p.subKey.PublicKey, func(c *x509.Certificate) { c.PermittedIPRanges = ipNet("10.0.0.0/8") }), "permitted IP"},
		{"a permitted email added", p.sub, p.renew(t, &p.subKey.PublicKey, func(c *x509.Certificate) { c.PermittedEmailAddresses = []string{"x.example"} }), "permitted email"},
		{"an excluded email added", p.sub, p.renew(t, &p.subKey.PublicKey, func(c *x509.Certificate) { c.ExcludedEmailAddresses = []string{"x.example"} }), "excluded email"},
		{"an excluded URI added", p.sub, p.renew(t, &p.subKey.PublicKey, func(c *x509.Certificate) { c.ExcludedURIDomains = []string{"x.example"} }), "excluded URI"},
		// Key usage: none added.
		{"fewer key usages", p.sub, p.renew(t, &p.subKey.PublicKey, func(c *x509.Certificate) { c.KeyUsage = x509.KeyUsageCertSign }), ""},
		{"a key usage added", p.sub, p.renew(t, &p.subKey.PublicKey, func(c *x509.Certificate) { c.KeyUsage |= x509.KeyUsageKeyEncipherment }), "key usages"},
		{"the current one has no key usage: any is no wider", noKU.sub, noKU.renew(t, &noKU.subKey.PublicKey, func(c *x509.Certificate) { c.KeyUsage = x509.KeyUsageCertSign | x509.KeyUsageKeyEncipherment }), ""},
		// Extended key usage: within the current one's.
		{"the same extended key usages", eku.sub, ekuRenew(nil), ""},
		{"fewer extended key usages", eku.sub, ekuRenew(func(c *x509.Certificate) { c.ExtKeyUsage, c.UnknownExtKeyUsage = c.ExtKeyUsage[:1], nil }), ""},
		{"no extended key usage", eku.sub, ekuRenew(func(c *x509.Certificate) { c.ExtKeyUsage, c.UnknownExtKeyUsage = nil, nil }), "every use"},
		{"any", eku.sub, ekuRenew(func(c *x509.Certificate) { c.ExtKeyUsage = []x509.ExtKeyUsage{x509.ExtKeyUsageAny} }), "every use"},
		{"code signing added", eku.sub, ekuRenew(func(c *x509.Certificate) {
			c.ExtKeyUsage = []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth, x509.ExtKeyUsageClientAuth, x509.ExtKeyUsageCodeSigning}
		}), "extended key usage"},
		{"another private use", eku.sub, ekuRenew(func(c *x509.Certificate) {
			c.UnknownExtKeyUsage = []asn1.ObjectIdentifier{{1, 3, 6, 1, 4, 1, 99999, 2}}
		}), "1.3.6.1.4.1.99999.2"},
		{"the current one has none: any use is no wider", p.sub, p.renew(t, &p.subKey.PublicKey, func(c *x509.Certificate) { c.ExtKeyUsage = []x509.ExtKeyUsage{x509.ExtKeyUsageAny} }), ""},
	} {
		csr := csrs[tc.current]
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
	// No key usage extension allows every use: wider than any list.
	// CheckRenewal stops such a CA earlier (it may not sign), so NoWider
	// is asked alone.
	if err := NoWider(p.renew(t, &p.subKey.PublicKey, func(c *x509.Certificate) { c.KeyUsage = 0 }), p.sub); err == nil ||
		!strings.Contains(err.Error(), "allows key usages the current one does not: every key usage (it has no key usage extension)") {
		t.Fatalf("no key usage: %v", err)
	}
}

// TestKeyUsageNames: a refusal names the usages, not "KeyUsage(97)",
// which is what x509.KeyUsage's own String gives a set of them.
func TestKeyUsageNames(t *testing.T) {
	for _, tc := range []struct {
		ku   x509.KeyUsage
		want string
	}{
		{0, "none"},
		{x509.KeyUsageCertSign, "keyCertSign"},
		{x509.KeyUsageDigitalSignature | x509.KeyUsageCertSign | x509.KeyUsageCRLSign, "digitalSignature, keyCertSign, cRLSign"},
		{x509.KeyUsageDecipherOnly | x509.KeyUsageKeyEncipherment, "keyEncipherment, decipherOnly"},
	} {
		if got := keyUsageNames(tc.ku); got != tc.want {
			t.Errorf("keyUsageNames(%d) = %q; want %q", tc.ku, got, tc.want)
		}
	}
	old := &x509.Certificate{KeyUsage: x509.KeyUsageCertSign | x509.KeyUsageCRLSign}
	err := NoWider(&x509.Certificate{KeyUsage: old.KeyUsage | x509.KeyUsageDigitalSignature}, old)
	if err == nil || err.Error() != "the signed certificate allows key usages the current one does not: digitalSignature (the current one allows keyCertSign, cRLSign)" {
		t.Fatalf("NoWider = %v", err)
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

// Stranded: which certificate in the CA Secret strands an open renewal of
// p.sub, pending or signed with a one-year renewal. A certificate made by
// hand on the same key, ending before the signed one, strands nothing
// (ac1591b's probe on #2135): the signed one still installs over it.
func TestStranded(t *testing.T) {
	p := newPKI(t, nil)
	signed := p.renew(t, &p.subKey.PublicKey, nil)
	onKey := func(days int, edit func(*x509.Certificate)) *x509.Certificate {
		return sign(t, subTemplate(5, time.Now().Add(time.Duration(days)*24*time.Hour), edit), p.root, &p.subKey.PublicKey, p.rootKey)
	}
	otherKey := newKey(t)
	// Another root under the same name: only the authority key ID tells.
	sameName := newPKI(t, nil)
	elsewhereKey := newKey(t)
	elsewhere := sign(t, &x509.Certificate{
		SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "another root"},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(10 * 365 * 24 * time.Hour),
		IsCA: true, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign,
	}, nil, &elsewhereKey.PublicKey, elsewhereKey)
	// A renewal of a current certificate with no authority key ID: the
	// signed one's CA is known only by its name.
	unkeyedRoot := *p.root
	unkeyedRoot.SubjectKeyId = nil
	noAKID := sign(t, subTemplate(2, time.Now().Add(30*24*time.Hour), nil), &unkeyedRoot, &p.subKey.PublicKey, p.rootKey)
	// Another root with no subject key ID either: its certificates carry
	// no authority key ID, so only the issuer's name tells it apart.
	elsewhereUnkeyed := *elsewhere
	elsewhereUnkeyed.SubjectKeyId = nil

	csrPEM := pemOf("CERTIFICATE REQUEST", p.csr.Raw)
	pending := Renewal{ID: "r", CSR: csrPEM, Current: pemOf("CERTIFICATE", p.sub.Raw)}
	withCert := pending
	withCert.Certificate = pemOf("CERTIFICATE", signed.Raw)
	installed := withCert
	installed.InstalledAt = 1
	unkeyed := Renewal{ID: "r", CSR: csrPEM, Current: pemOf("CERTIFICATE", noAKID.Raw)}
	bad := func(edit func(*Renewal)) Renewal {
		r := withCert
		edit(&r)
		return r
	}
	// A signed certificate wider than its own current one: the cell would
	// not take it, and the operator refuses to install it. Its current is
	// still not stranded: a person acts on the refusal.
	wider := bad(func(r *Renewal) {
		r.Certificate = pemOf("CERTIFICATE", p.renew(t, &p.subKey.PublicKey, func(c *x509.Certificate) { c.PermittedDNSDomains = nil }).Raw)
	})

	handMade := onKey(20, nil)
	for _, tc := range []struct {
		name    string
		rec     Renewal
		current *x509.Certificate
		want    bool
	}{
		{"pending, its own current", pending, p.sub, false},
		{"pending, made by hand on the key", pending, handMade, false},
		{"pending, made by hand on the key, ending late", pending, onKey(400, nil), false},
		{"pending, narrower by hand: the signature tells", pending, onKey(20, func(c *x509.Certificate) { c.PermittedDNSDomains = []string{"a.cell-1.aerol.example"} }), false},
		{"pending, another key", pending, sign(t, subTemplate(5, time.Now().Add(20*24*time.Hour), nil), p.root, &otherKey.PublicKey, p.rootKey), true},
		{"pending, another name on the key", pending, onKey(20, func(c *x509.Certificate) { c.Subject.CommonName = "another orchestrator" }), true},
		{"pending, another root's name", pending, sign(t, subTemplate(5, time.Now().Add(20*24*time.Hour), nil), elsewhere, &p.subKey.PublicKey, elsewhereKey), true},
		{"pending, another root under the same name", pending, sign(t, subTemplate(5, time.Now().Add(20*24*time.Hour), nil), sameName.root, &p.subKey.PublicKey, sameName.rootKey), true},
		{"pending, no authority key ID to tell another root by", unkeyed, sign(t, subTemplate(5, time.Now().Add(20*24*time.Hour), nil), sameName.root, &p.subKey.PublicKey, sameName.rootKey), false},
		// Neither side has an authority key ID: the issuer's name alone
		// says this is another root (#2151 a).
		{"pending, another root's name, no authority key IDs", unkeyed, sign(t, subTemplate(5, time.Now().Add(20*24*time.Hour), nil), &elsewhereUnkeyed, &p.subKey.PublicKey, elsewhereKey), true},
		// Only the record's current certificate has an authority key ID:
		// one side alone tells nothing, and the same root signed both (#2151 b).
		{"pending, the Secret's certificate has no authority key ID", pending, sign(t, subTemplate(5, time.Now().Add(20*24*time.Hour), nil), &unkeyedRoot, &p.subKey.PublicKey, p.rootKey), false},
		{"signed, its own current", withCert, p.sub, false},
		{"signed, its own current, the certificate refused against it", wider, p.sub, false},
		{"signed, the refused certificate against one made by hand", wider, handMade, true},
		{"signed, its own certificate (put in)", withCert, signed, false},
		{"signed, made by hand on the key, ending before it", withCert, handMade, false},
		{"signed, made by hand on the key, far from its end", withCert, onKey(200, nil), false},
		{"signed, overtaken by one that ends later", withCert, onKey(400, nil), false},
		{"signed, wider than one made by hand", withCert, onKey(20, func(c *x509.Certificate) { c.PermittedDNSDomains = []string{"a.cell-1.aerol.example"} }), true},
		{"signed, another key", withCert, sign(t, subTemplate(5, time.Now().Add(20*24*time.Hour), nil), p.root, &otherKey.PublicKey, p.rootKey), true},
		{"signed, another name on the key", withCert, onKey(20, func(c *x509.Certificate) { c.Subject.CommonName = "another orchestrator" }), true},
		{"signed, another root under the same name", withCert, sign(t, subTemplate(5, time.Now().Add(20*24*time.Hour), nil), sameName.root, &p.subKey.PublicKey, sameName.rootKey), true},
		{"installed", installed, sign(t, subTemplate(5, time.Now().Add(20*24*time.Hour), nil), p.root, &otherKey.PublicKey, p.rootKey), false},
		{"no current certificate", withCert, nil, false},
		{"a current that does not parse", bad(func(r *Renewal) { r.Current = "x" }), handMade, false},
		{"a CSR that does not parse", bad(func(r *Renewal) { r.CSR = "x" }), handMade, false},
		{"a certificate that does not parse", bad(func(r *Renewal) { r.Certificate = "x" }), handMade, false},
	} {
		if got := Stranded(tc.rec, tc.current); got != tc.want {
			t.Errorf("%s = %v, want %v", tc.name, got, tc.want)
		}
	}
	// The probe itself: what Stranded calls not stranded, the install
	// check takes.
	if err := CheckRenewal(p.csr, handMade, signed); err != nil {
		t.Fatalf("the signed certificate does not install over one made by hand on its key: %v", err)
	}
}
