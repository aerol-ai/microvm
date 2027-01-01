package enrollwire_test

import (
	"bytes"
	"crypto"
	"crypto/x509"
	"crypto/x509/pkix"
	"fmt"
	"math/big"
	"strings"
	"testing"
	"time"

	"github.com/aerol-ai/microvm/pkg/enrollwire"
	"github.com/aerol-ai/microvm/pkg/enrollwire/enrolltest"
	"github.com/aerol-ai/microvm/pkg/subcawire"
)

// PathLimited, shape by shape. A root with path length 1 limits the CA
// directly under it, and no further; one with path length 2 limits the CA
// two below it. A root with none limits nothing, and a chain that does
// not lead to sub's issuer proves nothing (#2783).
func TestPathLimited(t *testing.T) {
	p1 := enrolltest.NewPKIWithRoot(t, func(c *x509.Certificate) { c.MaxPathLen = 1 })
	none := enrolltest.NewPKI(t)
	p2 := enrolltest.NewPKIWithRoot(t, func(c *x509.Certificate) { c.MaxPathLen = 2 })
	sub := func(p *enrolltest.PKI) *x509.Certificate {
		c, err := subcawire.ParseChain(p.SignBack(t, func(c *x509.Certificate) { c.MaxPathLen, c.MaxPathLenZero = -1, false }).Certificate)
		if err != nil {
			t.Fatal(err)
		}
		return c[0]
	}
	// A second copy of p1's root: the same name and key, with no limit.
	// A verifier that trusts it takes a CA under the sub-CA.
	open := enrolltest.Sign(t, &x509.Certificate{
		SerialNumber: p1.Root.SerialNumber, Subject: p1.Root.Subject, NotBefore: p1.Root.NotBefore, NotAfter: p1.Root.NotAfter,
		IsCA: true, BasicConstraintsValid: true, MaxPathLen: -1, KeyUsage: x509.KeyUsageCertSign | x509.KeyUsageCRLSign,
	}, nil, p1.RootKey.Public(), p1.RootKey)
	if open.MaxPathLen != -1 || !bytes.Equal(open.RawSubject, p1.Root.RawSubject) {
		t.Fatalf("the open copy: path length %d", open.MaxPathLen)
	}
	limitedToo := enrolltest.Sign(t, &x509.Certificate{
		SerialNumber: p1.Root.SerialNumber, Subject: p1.Root.Subject, NotBefore: p1.Root.NotBefore, NotAfter: p1.Root.NotAfter,
		IsCA: true, BasicConstraintsValid: true, MaxPathLen: 1, KeyUsage: x509.KeyUsageCertSign | x509.KeyUsageCRLSign,
	}, nil, p1.RootKey.Public(), p1.RootKey)
	s1 := sub(p1)
	for _, tc := range []struct {
		name  string
		sub   *x509.Certificate
		above []*x509.Certificate
		want  bool
	}{
		// Two copies of one root, one limited and one open: not limited,
		// in either order (#2799 review).
		{"the limited copy first, then an open one", s1, []*x509.Certificate{p1.Root, open}, false},
		{"an open copy first, then the limited one", s1, []*x509.Certificate{open, p1.Root}, false},
		{"two limited copies", s1, []*x509.Certificate{p1.Root, limitedToo}, true},
		{"under a root with path length 1", sub(p1), []*x509.Certificate{p1.Root}, true},
		{"the same, the root among others", sub(p1), []*x509.Certificate{none.Root, p1.DataPlane, p1.Root}, true},
		{"under a root with none", sub(none), []*x509.Certificate{none.Root}, false},
		{"directly under a root with path length 2", sub(p2), []*x509.Certificate{p2.Root}, false},
		{"no chain", sub(p1), nil, false},
		{"another root's certificate", sub(p1), []*x509.Certificate{none.Root}, false},
	} {
		if got := enrollwire.PathLimited(tc.sub, tc.above); got != tc.want {
			t.Errorf("%s: %v, want %v", tc.name, got, tc.want)
		}
	}
}

// A chain of many copies of each CA: the walk stays bounded, where one
// that tried every path would try 8^12 of them. And two CAs that sign each
// other (a loop) end as not limited, not as a walk that never ends.
func TestPathLimitedIsBounded(t *testing.T) {
	const layers, copies = 12, 8
	ca := func(name string, serial int64, pathLen int) *x509.Certificate {
		return &x509.Certificate{
			SerialNumber: big.NewInt(serial), Subject: pkix.Name{CommonName: name},
			NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour),
			IsCA: true, BasicConstraintsValid: true, MaxPathLen: pathLen, KeyUsage: x509.KeyUsageCertSign,
		}
	}
	keys := make([]crypto.Signer, layers)
	for l := range keys {
		keys[l] = enrolltest.Key(t)
	}
	// Layer layers-1 is the root, limited at its distance from sub; the
	// layers under it have no limit of their own.
	var above []*x509.Certificate
	for l := 0; l < layers; l++ {
		for c := 0; c < copies; c++ {
			tmpl := ca(fmt.Sprintf("layer %d", l), int64(l*copies+c+1), -1)
			parent := ca(fmt.Sprintf("layer %d", l+1), 1, -1)
			signer := keys[min(l+1, layers-1)]
			if l == layers-1 {
				tmpl.MaxPathLen, parent, signer = layers, nil, keys[l]
			}
			above = append(above, enrolltest.Sign(t, tmpl, parent, keys[l].Public(), signer))
		}
	}
	sub := enrolltest.Sign(t, ca("sub", 1, -1), ca("layer 0", 1, -1), enrolltest.Key(t).Public(), keys[0])
	done := make(chan bool, 1)
	go func() { done <- enrollwire.PathLimited(sub, above) }()
	select {
	case limited := <-done:
		if !limited {
			t.Fatal("every path ends at the limited root: want limited")
		}
	case <-time.After(10 * time.Second):
		t.Fatal("still walking after 10s: the walk is not bounded")
	}

	// A and B sign each other; sub is under A.
	ka, kb := enrolltest.Key(t), enrolltest.Key(t)
	a := enrolltest.Sign(t, ca("A", 1, -1), ca("B", 1, -1), ka.Public(), kb)
	b := enrolltest.Sign(t, ca("B", 2, -1), ca("A", 1, -1), kb.Public(), ka)
	loopSub := enrolltest.Sign(t, ca("sub", 3, -1), ca("A", 1, -1), enrolltest.Key(t).Public(), ka)
	if enrollwire.PathLimited(loopSub, []*x509.Certificate{a, b}) {
		t.Fatal("a loop: want not limited")
	}
}

// Under a root with path length 1, a sub-CA cert-manager signs (no path
// length) passes with no warning: a CA it signed would verify nowhere.
// Under a root with none it passes with the warning, as before (#2783).
func TestCheckSubCAWarnsOnlyUnderAnUnlimitedRoot(t *testing.T) {
	loose := func(c *x509.Certificate) { c.MaxPathLen, c.MaxPathLenZero = -1, false }
	p1 := enrolltest.NewPKIWithRoot(t, func(c *x509.Certificate) { c.MaxPathLen = 1 })
	sub, err := enrollwire.CheckSubCA(p1.CSR, p1.SignBack(t, loose), time.Now())
	if err != nil || len(sub.Warnings) != 0 {
		t.Fatalf("under a root with path length 1: %v %q", err, sub.Warnings)
	}
	none := enrolltest.NewPKI(t)
	sub, err = enrollwire.CheckSubCA(none.CSR, none.SignBack(t, loose), time.Now())
	if err != nil || len(sub.Warnings) != 1 || !strings.Contains(sub.Warnings[0], "no path length limit") {
		t.Fatalf("under a root with none: %v %q", err, sub.Warnings)
	}
}
