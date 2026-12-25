package enrollwire_test

import (
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"encoding/pem"
	"math/big"
	"strings"
	"testing"
	"time"

	"github.com/aerol-ai/microvm/pkg/enrollwire"
	"github.com/aerol-ai/microvm/pkg/enrollwire/enrolltest"
	"github.com/aerol-ai/microvm/pkg/subcawire"
)

var (
	idBasicConstraints = asn1.ObjectIdentifier{2, 5, 29, 19}
	idNameConstraints  = asn1.ObjectIdentifier{2, 5, 29, 30}
	idKeyUsage         = asn1.ObjectIdentifier{2, 5, 29, 15}
	orchestratorName   = pkix.Name{CommonName: "orchestrator sub-CA", Organization: []string{enrollwire.SubCAOrganization}}
)

// rawCSR is a PEM CSR for subject with exactly the extensions ext.
func rawCSR(t *testing.T, subject pkix.Name, ext ...pkix.Extension) string {
	t.Helper()
	der, err := x509.CreateCertificateRequest(rand.Reader, &x509.CertificateRequest{Subject: subject, ExtraExtensions: ext}, enrolltest.Key(t))
	if err != nil {
		t.Fatal(err)
	}
	return string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE REQUEST", Bytes: der}))
}

func basicConstraints(t *testing.T, isCA bool, pathLen int) pkix.Extension {
	t.Helper()
	der, err := asn1.Marshal(struct {
		IsCA    bool `asn1:"optional"`
		PathLen int  `asn1:"optional,default:-1"`
	}{isCA, pathLen})
	if err != nil {
		t.Fatal(err)
	}
	return pkix.Extension{Id: idBasicConstraints, Critical: true, Value: der}
}

func keyUsage(t *testing.T, ku x509.KeyUsage) pkix.Extension {
	t.Helper()
	// KeyUsage bit n is BIT STRING bit n, counted from the first byte's
	// top bit.
	var b [2]byte
	n := 0
	for i := 0; i < 9; i++ {
		if ku&(1<<i) != 0 {
			b[i/8] |= 0x80 >> (i % 8)
			n = i + 1
		}
	}
	der, err := asn1.Marshal(asn1.BitString{Bytes: b[:(n+7)/8], BitLength: n})
	if err != nil {
		t.Fatal(err)
	}
	return pkix.Extension{Id: idKeyUsage, Critical: true, Value: der}
}

func TestCheckCSR(t *testing.T) {
	names := enrolltest.NameConstraints(t, []string{"cell.example"})
	nc := pkix.Extension{Id: idNameConstraints, Critical: true, Value: names}
	for _, tc := range []struct {
		name string
		csr  string
		want string // "" = accepted
	}{
		{"as every enrollment makes it", enrolltest.NewPKI(t).CSR, ""},
		{"key usages that include signing", rawCSR(t, orchestratorName, basicConstraints(t, true, 0), nc, keyUsage(t, x509.KeyUsageCertSign|x509.KeyUsageCRLSign)), ""},
		{"not PEM", "nope", "not a PEM CERTIFICATE REQUEST"},
		{"another organization", rawCSR(t, pkix.Name{CommonName: "x", Organization: []string{"Other"}}, basicConstraints(t, true, 0), nc), `organization "AerolVM"`},
		{"two organizations", rawCSR(t, pkix.Name{CommonName: "x", Organization: []string{"AerolVM", "Other"}}, basicConstraints(t, true, 0), nc), `organization "AerolVM"`},
		{"no common name", rawCSR(t, pkix.Name{Organization: []string{"AerolVM"}}, basicConstraints(t, true, 0), nc), "a common name"},
		{"no basic constraints", rawCSR(t, orchestratorName, nc), "does not ask for a CA"},
		{"not a CA", rawCSR(t, orchestratorName, basicConstraints(t, false, -1), nc), "does not ask for a CA"},
		{"no path length", rawCSR(t, orchestratorName, basicConstraints(t, true, -1), nc), "path length 0"},
		{"path length 1", rawCSR(t, orchestratorName, basicConstraints(t, true, 1), nc), "path length 0"},
		{"no name limits", rawCSR(t, orchestratorName, basicConstraints(t, true, 0)), "no permitted DNS name limits"},
		{"key usages without signing", rawCSR(t, orchestratorName, basicConstraints(t, true, 0), nc, keyUsage(t, x509.KeyUsageDigitalSignature)), "leave out certificate signing"},
		{"the same extension twice", rawCSR(t, orchestratorName, basicConstraints(t, true, 0), basicConstraints(t, true, 0), nc), "duplicate requested extensions"},
		{"basic constraints that do not parse", rawCSR(t, orchestratorName, pkix.Extension{Id: idBasicConstraints, Critical: true, Value: []byte{1, 2}}, nc), "the CSR's extensions"},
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
		c := &x509.Certificate{
			SerialNumber: big.NewInt(11), Subject: csr.Subject,
			NotBefore: now.Add(-time.Hour), NotAfter: now.Add(365 * day),
			IsCA: true, BasicConstraintsValid: true, MaxPathLenZero: true,
			KeyUsage: x509.KeyUsageCertSign, PermittedDNSDomains: p.Names, PermittedDNSDomainsCritical: true,
		}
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

	// A CSR that names key usages: the signer may not add one.
	kuPKI := enrolltest.NewPKI(t)
	kuPKI.CSR = rawCSR(t, orchestratorName, basicConstraints(t, true, 0),
		pkix.Extension{Id: idNameConstraints, Critical: true, Value: enrolltest.NameConstraints(t, kuPKI.Names)},
		keyUsage(t, x509.KeyUsageCertSign|x509.KeyUsageCRLSign))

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
		{name: "other name limits", back: p.SignBack(t, func(c *x509.Certificate) { c.PermittedDNSDomains = []string{"other.example"} }), want: "name limits differ"},
		{name: "no name limits", back: p.SignBack(t, func(c *x509.Certificate) { c.PermittedDNSDomains = nil }), want: "name limits differ"},
		{name: "name limits not critical", back: p.SignBack(t, func(c *x509.Certificate) { c.PermittedDNSDomainsCritical = false }), want: "compared with what the CSR asked for: the signed certificate's name limits differ from the current one's (the name limits' critical flag)"},
		{name: "a key usage the CSR did not ask", csr: kuPKI.CSR, back: kuPKI.SignBack(t, func(c *x509.Certificate) {
			c.KeyUsage = x509.KeyUsageCertSign | x509.KeyUsageCRLSign | x509.KeyUsageDigitalSignature
		}), want: "allows key usages"},
		{name: "starts an hour ahead", back: p.SignBack(t, func(c *x509.Certificate) { c.NotBefore = now.Add(time.Hour) }), want: "valid only from"},
		{name: "run out", back: p.SignBack(t, func(c *x509.Certificate) { c.NotBefore, c.NotAfter = now.Add(-2*day), now.Add(-day) }), want: "does not chain to the anchor"},
		{name: "another root signed it", back: with(func(b *enrollwire.SignBack) {
			b.Certificate = enrolltest.PEM(enrolltest.Sign(t, subTemplate(nil), other.Root, csr.PublicKey, other.RootKey))
		}), want: "the signed certificate does not chain to the anchor"},
		{name: "an anchor that is not a CA", back: with(func(b *enrollwire.SignBack) { b.Chain = enrolltest.PEM(leaf) }), want: "the anchor every node trusts, is not a CA"},
		{name: "an anchor on the sub-CA's own key", back: enrollwire.SignBack{Certificate: enrolltest.PEM(selfSub), Chain: enrolltest.PEM(selfAnchor), DataPlaneCA: enrolltest.PEM(p.DataPlane)}, want: "only through a CA on its own key"},
		{name: "data-plane CA not a CA", back: with(func(b *enrollwire.SignBack) { b.DataPlaneCA = enrolltest.PEM(leaf) }), want: "dataPlaneCA: its first certificate is not a CA"},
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
