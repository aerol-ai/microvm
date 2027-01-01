package enrollwire_test

import (
	"crypto/x509"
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
	for _, tc := range []struct {
		name  string
		sub   *x509.Certificate
		above []*x509.Certificate
		want  bool
	}{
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
