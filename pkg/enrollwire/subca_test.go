package enrollwire_test

import (
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"math/big"
	"net"
	"strings"
	"testing"
	"time"

	"github.com/aerol-ai/microvm/pkg/enrollwire"
	"github.com/aerol-ai/microvm/pkg/enrollwire/enrolltest"
	"github.com/aerol-ai/microvm/pkg/subcawire"
)

var idBasicConstraints = asn1.ObjectIdentifier{2, 5, 29, 19}

// limits is enrolltest.Limits(names) after edit.
func limits(names []string, edit func(*x509.Certificate)) *x509.Certificate {
	l := enrolltest.Limits(names)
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
func csrWith(t *testing.T, edit func(*x509.Certificate)) string {
	t.Helper()
	return enrolltest.CSR(t, enrolltest.Key(t), enrolltest.SubCAName, limits([]string{"cell.example"}, edit))
}

func TestCheckCSR(t *testing.T) {
	good := enrolltest.Extensions(t, enrolltest.Limits([]string{"cell.example"}))
	v4only := []*net.IPNet{{IP: net.IPv4zero.To4(), Mask: net.CIDRMask(0, 32)}}
	for _, tc := range []struct {
		name string
		csr  string
		want string // "" = accepted
	}{
		{"as every enrollment makes it", enrolltest.NewPKI(t).CSR, ""},
		{"no key usage named", csrWith(t, func(l *x509.Certificate) { l.KeyUsage = 0 }), ""},
		{"more IP ranges excluded", csrWith(t, func(l *x509.Certificate) {
			l.ExcludedIPRanges = append(l.ExcludedIPRanges, &net.IPNet{IP: net.IPv4(10, 0, 0, 0).To4(), Mask: net.CIDRMask(8, 32)})
		}), ""},
		{"not PEM", "nope", "not a PEM CERTIFICATE REQUEST"},
		{"another organization", enrolltest.CSR(t, enrolltest.Key(t), pkix.Name{CommonName: "x", Organization: []string{"Other"}}, limits([]string{"cell.example"}, nil)), `organization "AerolVM"`},
		{"two organizations", enrolltest.CSR(t, enrolltest.Key(t), pkix.Name{CommonName: "x", Organization: []string{"AerolVM", "Other"}}, limits([]string{"cell.example"}, nil)), `organization "AerolVM"`},
		{"no common name", enrolltest.CSR(t, enrolltest.Key(t), pkix.Name{Organization: []string{"AerolVM"}}, limits([]string{"cell.example"}, nil)), "a common name"},
		{"no basic constraints", csrWith(t, func(l *x509.Certificate) { l.BasicConstraintsValid, l.IsCA, l.MaxPathLenZero = false, false, false }), "does not ask for a CA"},
		{"not a CA", csrWith(t, func(l *x509.Certificate) { l.IsCA, l.MaxPathLenZero = false, false }), "does not ask for a CA"},
		{"no path length", csrWith(t, func(l *x509.Certificate) { l.MaxPathLen, l.MaxPathLenZero = -1, false }), "path length 0"},
		{"path length 1", csrWith(t, func(l *x509.Certificate) { l.MaxPathLen, l.MaxPathLenZero = 1, false }), "path length 0"},
		{"no DNS name limits", csrWith(t, func(l *x509.Certificate) { l.PermittedDNSDomains = nil }), "no permitted DNS name limits"},
		{"name limits not critical", csrWith(t, func(l *x509.Certificate) { l.PermittedDNSDomainsCritical = false }), "not marked critical"},
		{"IP addresses left open", csrWith(t, func(l *x509.Certificate) { l.ExcludedIPRanges = nil }), "do not exclude every IP address"},
		{"only IPv4 excluded", csrWith(t, func(l *x509.Certificate) { l.ExcludedIPRanges = v4only }), "do not exclude every IP address"},
		{"no extended key usage", csrWith(t, func(l *x509.Certificate) { l.ExtKeyUsage = nil }), "not exactly server and client"},
		{"server only", csrWith(t, func(l *x509.Certificate) { l.ExtKeyUsage = []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth} }), "not exactly server and client"},
		{"code signing too", csrWith(t, func(l *x509.Certificate) { l.ExtKeyUsage = append(l.ExtKeyUsage, x509.ExtKeyUsageCodeSigning) }), "not exactly server and client"},
		{"an unknown usage too", csrWith(t, func(l *x509.Certificate) { l.UnknownExtKeyUsage = []asn1.ObjectIdentifier{{1, 2, 3}} }), "not exactly server and client"},
		{"key usages without signing", csrWith(t, func(l *x509.Certificate) { l.KeyUsage = x509.KeyUsageDigitalSignature }), "leave out certificate signing"},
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

// TestCheckCSRNames: a CSR may permit only the names the operator knows
// the cell by, or names under them.
func TestCheckCSRNames(t *testing.T) {
	cell := []string{"aerolvm-cluster-node", "cell-a.link.example", "api.cell-a.example"}
	for _, tc := range []struct {
		name      string
		permitted []string
		want      string // "" = accepted
	}{
		{"exactly the cell's names", cell, ""},
		{"fewer names", []string{"aerolvm-cluster-node"}, ""},
		{"a name under one", []string{"node-1.cell-a.link.example"}, ""},
		{"subdomains only, written with a dot", []string{".cell-a.link.example"}, ""},
		{"another case", []string{"API.Cell-A.example"}, ""},
		{"the customer's own domain", []string{"aerolvm-cluster-node", "bank.example"}, `"bank.example"`},
		{"a parent of a cell name", []string{"link.example"}, `"link.example"`},
		{"a name that only ends the same", []string{"evilcell-a.link.example"}, `"evilcell-a.link.example"`},
	} {
		t.Run(tc.name, func(t *testing.T) {
			raw := enrolltest.CSR(t, enrolltest.Key(t), enrolltest.SubCAName, limits(tc.permitted, nil))
			csr, err := enrollwire.CheckCSRNames(raw, cell)
			if tc.want == "" {
				if err != nil || csr == nil {
					t.Fatalf("CheckCSRNames = %v; want accepted", err)
				}
				return
			}
			if err == nil || !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("CheckCSRNames error = %v; want one naming %s", err, tc.want)
			}
		})
	}
	if _, err := enrollwire.CheckCSRNames("nope", cell); err == nil {
		t.Fatal("CheckCSRNames passed a CSR CheckCSR refuses")
	}
	if _, err := enrollwire.CheckCSRNames(enrolltest.NewPKI(t).CSR, []string{""}); err == nil {
		t.Fatal("an empty name allowed everything")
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
		c := enrolltest.Limits(p.Names)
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
		{name: "a key usage the CSR did not ask", back: p.SignBack(t, func(c *x509.Certificate) {
			c.KeyUsage = x509.KeyUsageCertSign | x509.KeyUsageCRLSign | x509.KeyUsageDigitalSignature
		}), want: "allows key usages"},
		{name: "IP addresses left open", back: p.SignBack(t, func(c *x509.Certificate) { c.ExcludedIPRanges = nil }), want: "name limits differ from the current one's (excluded IP"},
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
