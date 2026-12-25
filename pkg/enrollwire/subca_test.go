package enrollwire_test

import (
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"math/big"
	"net"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/aerol-ai/microvm/pkg/enrollwire"
	"github.com/aerol-ai/microvm/pkg/enrollwire/enrolltest"
	"github.com/aerol-ai/microvm/pkg/subcawire"
)

var idBasicConstraints = asn1.ObjectIdentifier{2, 5, 29, 19}

// limits is enrolltest.Limits() after edit.
func limits(edit func(*x509.Certificate)) *x509.Certificate {
	l := enrolltest.Limits()
	if edit != nil {
		edit(l)
	}
	return l
}

// without is ext less the extension id.
func without(ext []pkix.Extension, id asn1.ObjectIdentifier) []pkix.Extension {
	var out []pkix.Extension
	for _, e := range ext {
		if !e.Id.Equal(id) {
			out = append(out, e)
		}
	}
	return out
}

// csrWith is a CSR named as every sub-CA's is, asking for the contract's
// limits after edit.
// extension is an extension whose value is v in DER.
func extension(t *testing.T, id asn1.ObjectIdentifier, v any) pkix.Extension {
	t.Helper()
	der, err := asn1.Marshal(v)
	if err != nil {
		t.Fatal(err)
	}
	return pkix.Extension{Id: id, Value: der}
}

func csrWith(t *testing.T, edit func(*x509.Certificate)) string {
	t.Helper()
	return enrolltest.CSR(t, enrolltest.Key(t), enrolltest.SubCAName, limits(edit))
}

// Name limits of each form a CSR or a signed CA might carry. Any one of
// them is refused.
var (
	permitDNS = func(c *x509.Certificate) {
		c.PermittedDNSDomains, c.PermittedDNSDomainsCritical = []string{"cell.example"}, true
	}
	excludeEveryIP = func(c *x509.Certificate) {
		c.ExcludedIPRanges = []*net.IPNet{
			{IP: net.IPv4zero.To4(), Mask: net.CIDRMask(0, 32)},
			{IP: net.IPv6zero, Mask: net.CIDRMask(0, 128)},
		}
	}
	excludeDNS   = func(c *x509.Certificate) { c.ExcludedDNSDomains = []string{"bank.example"} }
	permitURI    = func(c *x509.Certificate) { c.PermittedURIDomains = []string{"cell.example"} }
	excludeEmail = func(c *x509.Certificate) { c.ExcludedEmailAddresses = []string{"bank.example"} }
)

func TestCheckCSR(t *testing.T) {
	good := enrolltest.Extensions(t, enrolltest.Limits())
	for _, tc := range []struct {
		name string
		csr  string
		want string // "" = accepted
	}{
		{"as every enrollment makes it", enrolltest.NewPKI(t).CSR, ""},
		{"no key usage named", csrWith(t, func(l *x509.Certificate) { l.KeyUsage = 0 }), ""},
		{"not PEM", "nope", "not a PEM CERTIFICATE REQUEST"},
		{"another organization", enrolltest.CSR(t, enrolltest.Key(t), pkix.Name{CommonName: "x", Organization: []string{"Other"}}, limits(nil)), `organization "AerolVM"`},
		{"two organizations", enrolltest.CSR(t, enrolltest.Key(t), pkix.Name{CommonName: "x", Organization: []string{"AerolVM", "Other"}}, limits(nil)), `organization "AerolVM"`},
		{"no common name", enrolltest.CSR(t, enrolltest.Key(t), pkix.Name{Organization: []string{"AerolVM"}}, limits(nil)), "a common name"},
		{"no basic constraints", csrWith(t, func(l *x509.Certificate) { l.BasicConstraintsValid, l.IsCA, l.MaxPathLenZero = false, false, false }), "does not ask for a CA"},
		{"not a CA", csrWith(t, func(l *x509.Certificate) { l.IsCA, l.MaxPathLenZero = false, false }), "does not ask for a CA"},
		{"no path length", csrWith(t, func(l *x509.Certificate) { l.MaxPathLen, l.MaxPathLenZero = -1, false }), "path length 0"},
		{"path length 1", csrWith(t, func(l *x509.Certificate) { l.MaxPathLen, l.MaxPathLenZero = 1, false }), "path length 0"},
		{"permitted DNS names", csrWith(t, permitDNS), "asks for name limits"},
		{"every IP excluded, nothing else", csrWith(t, excludeEveryIP), "asks for name limits"},
		{"an excluded DNS name", csrWith(t, excludeDNS), "asks for name limits"},
		{"permitted URI domains", csrWith(t, permitURI), "asks for name limits"},
		{"an excluded email domain", csrWith(t, excludeEmail), "Go 1.26"},
		{"no extended key usage", csrWith(t, func(l *x509.Certificate) { l.ExtKeyUsage = nil }), "not exactly server and client"},
		{"server only", csrWith(t, func(l *x509.Certificate) { l.ExtKeyUsage = []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth} }), "not exactly server and client"},
		{"code signing too", csrWith(t, func(l *x509.Certificate) { l.ExtKeyUsage = append(l.ExtKeyUsage, x509.ExtKeyUsageCodeSigning) }), "not exactly server and client"},
		{"an unknown usage too", csrWith(t, func(l *x509.Certificate) { l.UnknownExtKeyUsage = []asn1.ObjectIdentifier{{1, 2, 3}} }), "not exactly server and client"},
		{"key usages without signing", csrWith(t, func(l *x509.Certificate) { l.KeyUsage = x509.KeyUsageDigitalSignature }), "leave out certificate signing"},
		{"a subject key identifier too", enrolltest.RawCSR(t, enrolltest.Key(t), enrolltest.SubCAName, append(good, extension(t, asn1.ObjectIdentifier{2, 5, 29, 14}, []byte{1, 2, 3}))...), ""},
		{"a subject alternative name too", enrolltest.RawCSR(t, enrolltest.Key(t), enrolltest.SubCAName, append(good, extension(t, asn1.ObjectIdentifier{2, 5, 29, 17},
			[]asn1.RawValue{{Tag: 2, Class: asn1.ClassContextSpecific, Bytes: []byte("cell.example")}}))...), "asks for extension 2.5.29.17, which nothing here checks"},
		{"certificate policies too", enrolltest.RawCSR(t, enrolltest.Key(t), enrolltest.SubCAName, append(good, extension(t, asn1.ObjectIdentifier{2, 5, 29, 32},
			[]struct{ ID asn1.ObjectIdentifier }{{asn1.ObjectIdentifier{2, 5, 29, 32, 0}}}))...), "asks for extension 2.5.29.32"},
		{"the same extension twice", enrolltest.RawCSR(t, enrolltest.Key(t), enrolltest.SubCAName, append(good, good[0])...), "duplicate requested extensions"},
		{"basic constraints that do not parse", enrolltest.RawCSR(t, enrolltest.Key(t), enrolltest.SubCAName,
			append(without(good, idBasicConstraints), pkix.Extension{Id: idBasicConstraints, Critical: true, Value: []byte{1, 2}})...), "the CSR's extensions"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			csr, err := enrollwire.CheckCSR(tc.csr)
			if tc.want == "" {
				if err != nil || csr == nil {
					t.Fatalf("CheckCSR = %v, %v; want accepted", csr, err)
				}
				return
			}
			if err == nil || !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("CheckCSR error = %v; want one containing %q", err, tc.want)
			}
		})
	}
}

// verifyNode signs a node certificate as cluster nodes carry them (DNS
// name aerolvm-cluster-node, URIs node:<name> and aerolvm-role:<role>)
// with the sub-CA of back, and verifies it to back's anchor the way
// cluster TLS does.
func verifyNode(t *testing.T, p *enrolltest.PKI, back enrollwire.SignBack) error {
	t.Helper()
	sub, err := subcawire.ParseChain(back.Certificate)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now()
	leaf := enrolltest.Sign(t, &x509.Certificate{
		SerialNumber: big.NewInt(20), Subject: pkix.Name{CommonName: "n1"},
		NotBefore: now.Add(-time.Hour), NotAfter: now.Add(time.Hour),
		KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth, x509.ExtKeyUsageClientAuth},
		DNSNames: []string{"aerolvm-cluster-node"},
		URIs:     []*url.URL{{Scheme: "node", Opaque: "n1"}, {Scheme: "aerolvm-role", Opaque: "server"}},
	}, sub[0], enrolltest.Key(t).Public(), p.SubKey)
	roots, inter := x509.NewCertPool(), x509.NewCertPool()
	roots.AddCert(p.Root)
	inter.AddCert(sub[0])
	_, err = leaf.Verify(x509.VerifyOptions{Roots: roots, Intermediates: inter, DNSName: "aerolvm-cluster-node",
		KeyUsages: []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth}})
	return err
}

// TestNodeCertificatesUnderTheSubCA: a sub-CA CheckSubCA accepts signs node
// certificates that verify. One with name limits signs certificates no node
// accepts, which is why the contract refuses name limits.
func TestNodeCertificatesUnderTheSubCA(t *testing.T) {
	p := enrolltest.NewPKI(t)
	back := p.SignBack(t, nil)
	if _, err := enrollwire.CheckSubCA(p.CSR, back, time.Now()); err != nil {
		t.Fatal(err)
	}
	if err := verifyNode(t, p, back); err != nil {
		t.Fatalf("a node certificate under an accepted sub-CA: %v", err)
	}
	for name, edit := range map[string]func(*x509.Certificate){
		"permitted DNS names": func(c *x509.Certificate) {
			permitDNS(c)
			c.PermittedDNSDomains = []string{"aerolvm-cluster-node"}
		},
		"every IP excluded": excludeEveryIP,
	} {
		err := verifyNode(t, p, p.SignBack(t, edit))
		if err == nil {
			// Go may one day match host-less URIs against DNS or IP
			// limits; then name limits could come back to the contract.
			t.Logf("%s: Go now verifies node certificates under name limits; errNameLimits can be revisited", name)
			continue
		}
		if !strings.Contains(err.Error(), "URI with empty host") {
			t.Errorf("%s: %v; want Go's host-less URI refusal", name, err)
		}
	}
}

func TestCheckSubCA(t *testing.T) {
	p := enrolltest.NewPKI(t)
	other := enrolltest.NewPKI(t)
	now := time.Now()
	day := 24 * time.Hour

	// A sub-CA with no path length, and a CA it signed: the only way to
	// put a data-plane CA under the orchestrator's.
	loose := p.SignBack(t, func(c *x509.Certificate) { c.MaxPathLen, c.MaxPathLenZero = -1, false })
	looseSub, err := subcawire.ParseChain(loose.Certificate)
	if err != nil {
		t.Fatal(err)
	}
	underSub := enrolltest.Sign(t, &x509.Certificate{
		SerialNumber: big.NewInt(9), Subject: pkix.Name{CommonName: "under the sub-CA"},
		NotBefore: now.Add(-time.Hour), NotAfter: now.Add(day),
		IsCA: true, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign,
	}, looseSub[0], enrolltest.Key(t).Public(), p.SubKey)

	// An intermediate between the root and the sub-CA.
	interKey := enrolltest.Key(t)
	inter := enrolltest.Sign(t, &x509.Certificate{
		SerialNumber: big.NewInt(10), Subject: pkix.Name{CommonName: "customer intermediate"},
		NotBefore: now.Add(-time.Hour), NotAfter: now.Add(365 * day),
		IsCA: true, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign,
	}, p.Root, interKey.Public(), p.RootKey)
	csr, err := enrollwire.CheckCSR(p.CSR)
	if err != nil {
		t.Fatal(err)
	}
	subTemplate := func(edit func(*x509.Certificate)) *x509.Certificate {
		c := enrolltest.Limits()
		c.SerialNumber, c.Subject = big.NewInt(11), csr.Subject
		c.NotBefore, c.NotAfter = now.Add(-time.Hour), now.Add(365*day)
		if edit != nil {
			edit(c)
		}
		return c
	}
	viaInter := enrolltest.Sign(t, subTemplate(nil), inter, csr.PublicKey, interKey)

	// A sub-CA under an anchor on its own key: whoever holds the sub-CA's
	// key could have made both.
	selfAnchor := enrolltest.Sign(t, &x509.Certificate{
		SerialNumber: big.NewInt(12), Subject: pkix.Name{CommonName: "self"},
		NotBefore: now.Add(-time.Hour), NotAfter: now.Add(day),
		IsCA: true, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign,
	}, nil, csr.PublicKey, p.SubKey)
	selfSub := enrolltest.Sign(t, subTemplate(nil), selfAnchor, csr.PublicKey, p.SubKey)

	leaf := enrolltest.Sign(t, &x509.Certificate{
		SerialNumber: big.NewInt(13), Subject: pkix.Name{CommonName: "a leaf"},
		NotBefore: now.Add(-time.Hour), NotAfter: now.Add(day),
	}, p.Root, enrolltest.Key(t).Public(), p.RootKey)

	// A data-plane CA that is a CA but may not sign certificates.
	dpNoSign := enrolltest.Sign(t, &x509.Certificate{
		SerialNumber: big.NewInt(17), Subject: pkix.Name{CommonName: "a data plane that may not sign"},
		NotBefore: now.Add(-time.Hour), NotAfter: now.Add(day),
		IsCA: true, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageDigitalSignature,
	}, p.Root, enrolltest.Key(t).Public(), p.RootKey)

	// CAs with name limits, anywhere in a sign-back.
	limitedCA := func(cn string, serial int64, parent *x509.Certificate, edit func(*x509.Certificate)) *x509.Certificate {
		c := &x509.Certificate{
			SerialNumber: big.NewInt(serial), Subject: pkix.Name{CommonName: cn},
			NotBefore: now.Add(-time.Hour), NotAfter: now.Add(day),
			IsCA: true, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign,
		}
		edit(c)
		return enrolltest.Sign(t, c, parent, enrolltest.Key(t).Public(), p.RootKey)
	}
	limitedRoot := limitedCA("limited root", 14, nil, excludeDNS)
	limitedInter := limitedCA("limited intermediate", 15, p.Root, permitDNS)
	limitedDP := limitedCA("limited data plane", 16, p.Root, excludeEveryIP)

	with := func(edit func(*enrollwire.SignBack)) enrollwire.SignBack {
		b := p.SignBack(t, nil)
		edit(&b)
		return b
	}
	for _, tc := range []struct {
		name     string
		csr      string
		back     enrollwire.SignBack
		want     string // "" = accepted
		warnings int
	}{
		{name: "as asked", back: p.SignBack(t, nil)},
		{name: "through an intermediate", back: enrollwire.SignBack{Certificate: enrolltest.PEM(viaInter), Chain: enrolltest.PEM(inter, p.Root), DataPlaneCA: enrolltest.PEM(p.DataPlane)}},
		{name: "starts a minute ahead", back: p.SignBack(t, func(c *x509.Certificate) { c.NotBefore = now.Add(time.Minute) })},
		{name: "no path length warns", back: loose, warnings: 1},
		{name: "the same name in another encoding", back: p.SignBack(t, func(c *x509.Certificate) {
			// UTF8String where Go writes PrintableString.
			c.Subject = pkix.Name{ExtraNames: []pkix.AttributeTypeAndValue{
				{Type: asn1.ObjectIdentifier{2, 5, 4, 10}, Value: asn1.RawValue{Tag: asn1.TagUTF8String, Bytes: []byte(enrollwire.SubCAOrganization)}},
				{Type: asn1.ObjectIdentifier{2, 5, 4, 3}, Value: asn1.RawValue{Tag: asn1.TagUTF8String, Bytes: []byte("orchestrator sub-CA")}},
			}}
		})},

		{name: "a CSR CheckCSR refuses", csr: "nope", back: p.SignBack(t, nil), want: "sub-CA: not a PEM CERTIFICATE REQUEST"},
		{name: "certificate not PEM", back: with(func(b *enrollwire.SignBack) { b.Certificate = "x" }), want: "sub-CA: certificate: not PEM certificates"},
		{name: "chain not PEM", back: with(func(b *enrollwire.SignBack) { b.Chain = "" }), want: "sub-CA: chain: not PEM certificates"},
		{name: "dataPlaneCA not PEM", back: with(func(b *enrollwire.SignBack) { b.DataPlaneCA = "x" }), want: "sub-CA: dataPlaneCA: not PEM certificates"},
		{name: "two certificates", back: with(func(b *enrollwire.SignBack) { b.Certificate += enrolltest.PEM(p.Root) }), want: "certificate holds 2 certificates"},
		{name: "another key", back: with(func(b *enrollwire.SignBack) {
			b.Certificate = enrolltest.PEM(enrolltest.Sign(t, subTemplate(nil), p.Root, enrolltest.Key(t).Public(), p.RootKey))
		}), want: "not on the CSR's key"},
		{name: "another name", back: p.SignBack(t, func(c *x509.Certificate) { c.Subject.CommonName = "something else" }), want: "not the CSR's"},
		{name: "not a CA", back: p.SignBack(t, func(c *x509.Certificate) { c.IsCA, c.MaxPathLenZero = false, false }), want: "is not a CA"},
		{name: "may not sign", back: p.SignBack(t, func(c *x509.Certificate) { c.KeyUsage = x509.KeyUsageCRLSign }), want: "may not sign certificates"},
		{name: "path length 1", back: p.SignBack(t, func(c *x509.Certificate) { c.MaxPathLen, c.MaxPathLenZero = 1, false }), want: "allows a longer path"},
		{name: "signed with permitted DNS names", back: p.SignBack(t, permitDNS), want: `sub-CA: certificate: "CN=orchestrator sub-CA,O=AerolVM" carries name limits`},
		{name: "signed with every IP excluded", back: p.SignBack(t, excludeEveryIP), want: "Go 1.26"},
		{name: "signed with an excluded DNS name", back: p.SignBack(t, excludeDNS), want: "carries name limits"},
		{name: "signed with permitted URI domains", back: p.SignBack(t, permitURI), want: "carries name limits"},
		{name: "an anchor with name limits", back: with(func(b *enrollwire.SignBack) { b.Chain = enrolltest.PEM(limitedRoot) }), want: `sub-CA: chain: "CN=limited root" carries name limits`},
		{name: "an intermediate with name limits", back: with(func(b *enrollwire.SignBack) { b.Chain = enrolltest.PEM(limitedInter, p.Root) }), want: `sub-CA: chain: "CN=limited intermediate" carries name limits`},
		{name: "a data-plane CA with name limits", back: with(func(b *enrollwire.SignBack) { b.DataPlaneCA = enrolltest.PEM(limitedDP) }), want: `sub-CA: dataPlaneCA: "CN=limited data plane" carries name limits`},
		{name: "a key usage the CSR did not ask", back: p.SignBack(t, func(c *x509.Certificate) {
			c.KeyUsage = enrollwire.SubCAKeyUsage | x509.KeyUsageKeyEncipherment
		}), want: "allows key usages the current one does not: keyEncipherment (the current one allows digitalSignature, keyCertSign, cRLSign)"},
		// AWS Private CA's sub-CA templates set these three whatever the
		// CSR asks, and override the CSR's own.
		{name: "signed with AWS Private CA's key usages", back: p.SignBack(t, func(c *x509.Certificate) {
			c.KeyUsage = x509.KeyUsageDigitalSignature | x509.KeyUsageCertSign | x509.KeyUsageCRLSign
		})},
		{name: "signed with certificate signing alone", back: p.SignBack(t, func(c *x509.Certificate) { c.KeyUsage = x509.KeyUsageCertSign })},
		{name: "no extended key usage", back: p.SignBack(t, func(c *x509.Certificate) { c.ExtKeyUsage = nil }), want: "allows every use"},
		{name: "code signing too", back: p.SignBack(t, func(c *x509.Certificate) { c.ExtKeyUsage = append(c.ExtKeyUsage, x509.ExtKeyUsageCodeSigning) }), want: "allows extended key usage"},
		{name: "starts an hour ahead", back: p.SignBack(t, func(c *x509.Certificate) { c.NotBefore = now.Add(time.Hour) }), want: "valid only from"},
		{name: "run out", back: p.SignBack(t, func(c *x509.Certificate) { c.NotBefore, c.NotAfter = now.Add(-2*day), now.Add(-day) }), want: "does not chain to the anchor"},
		{name: "another root signed it", back: with(func(b *enrollwire.SignBack) {
			b.Certificate = enrolltest.PEM(enrolltest.Sign(t, subTemplate(nil), other.Root, csr.PublicKey, other.RootKey))
		}), want: "the signed certificate does not chain to the anchor"},
		{name: "an anchor that is not a CA", back: with(func(b *enrollwire.SignBack) { b.Chain = enrolltest.PEM(leaf) }), want: "the anchor every node trusts, is not a CA"},
		{name: "an anchor on the sub-CA's own key", back: enrollwire.SignBack{Certificate: enrolltest.PEM(selfSub), Chain: enrolltest.PEM(selfAnchor), DataPlaneCA: enrolltest.PEM(p.DataPlane)}, want: "only through a CA on its own key"},
		{name: "data-plane CA not a CA", back: with(func(b *enrollwire.SignBack) { b.DataPlaneCA = enrolltest.PEM(leaf) }), want: "dataPlaneCA: its first certificate is not a CA"},
		{name: "data-plane CA that may not sign certificates", back: with(func(b *enrollwire.SignBack) { b.DataPlaneCA = enrolltest.PEM(dpNoSign) }), want: "dataPlaneCA: its first certificate is not a CA that may sign certificates"},
		{name: "data-plane CA under another root", back: with(func(b *enrollwire.SignBack) { b.DataPlaneCA = enrolltest.PEM(other.DataPlane) }), want: "dataPlaneCA does not chain to the anchor"},
		{name: "data-plane CA is the anchor", back: with(func(b *enrollwire.SignBack) { b.DataPlaneCA = enrolltest.PEM(p.Root) }), want: "is the orchestrator sub-CA or a CA above it"},
		{name: "data-plane CA is an intermediate above the sub-CA", back: enrollwire.SignBack{Certificate: enrolltest.PEM(viaInter), Chain: enrolltest.PEM(inter, p.Root), DataPlaneCA: enrolltest.PEM(inter)}, want: "is the orchestrator sub-CA or a CA above it"},
		{name: "data-plane CA is the sub-CA", back: with(func(b *enrollwire.SignBack) { b.DataPlaneCA = b.Certificate }), want: "is the orchestrator sub-CA or a CA above it"},
		{name: "data-plane CA under the sub-CA", back: enrollwire.SignBack{Certificate: loose.Certificate, Chain: loose.Chain, DataPlaneCA: enrolltest.PEM(underSub) + loose.Certificate}, want: "is under the orchestrator sub-CA"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			csrPEM := p.CSR
			if tc.csr != "" {
				csrPEM = tc.csr
			}
			sub, err := enrollwire.CheckSubCA(csrPEM, tc.back, now)
			if tc.want != "" {
				if err == nil || !strings.Contains(err.Error(), tc.want) {
					t.Fatalf("CheckSubCA error = %v; want one containing %q", err, tc.want)
				}
				return
			}
			if err != nil {
				t.Fatalf("CheckSubCA: %v", err)
			}
			if len(sub.Warnings) != tc.warnings {
				t.Fatalf("warnings = %q; want %d", sub.Warnings, tc.warnings)
			}
			if sub.Anchor.Equal(p.Root) != true {
				t.Fatalf("anchor = %s; want the customer root", sub.Anchor.Subject)
			}
			if want := subcawire.KeyHash(sub.Certificate.RawSubjectPublicKeyInfo); sub.OrchestratorPin != want || want != subcawire.KeyHash(csr.RawSubjectPublicKeyInfo) {
				t.Fatalf("orchestrator pin = %s; want %s, the CSR key's", sub.OrchestratorPin, want)
			}
			if want := subcawire.KeyHash(p.DataPlane.RawSubjectPublicKeyInfo); sub.DataPlanePin != want {
				t.Fatalf("data-plane pin = %s; want %s", sub.DataPlanePin, want)
			}
		})
	}
}

// TestCheckSubCAWarningSaysWhy: the one warning names what is missing and
// what still holds, so the operator can put it in an event as it is.
func TestCheckSubCAWarningSaysWhy(t *testing.T) {
	p := enrolltest.NewPKI(t)
	sub, err := enrollwire.CheckSubCA(p.CSR, p.SignBack(t, func(c *x509.Certificate) { c.MaxPathLen, c.MaxPathLenZero = -1, false }), time.Now())
	if err != nil {
		t.Fatal(err)
	}
	if len(sub.Warnings) != 1 || !strings.Contains(sub.Warnings[0], "no path length limit") || !strings.Contains(sub.Warnings[0], "role pins") {
		t.Fatalf("warnings = %q", sub.Warnings)
	}
}
