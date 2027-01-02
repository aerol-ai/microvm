package subcawire

import (
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"strings"
	"testing"
	"time"
)

func bundlePEM(certs ...*x509.Certificate) []byte {
	var out []byte
	for _, c := range certs {
		out = append(out, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: c.Raw})...)
	}
	return out
}

func TestParseCABundle(t *testing.T) {
	key := newKey(t)
	root := rootCopy(t, key, 1, time.Now().Add(time.Hour), nil, nil, nil)
	keyBlock := pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: []byte{1}})
	got, err := ParseCABundle(append(keyBlock, bundlePEM(root)...))
	if err != nil || len(got) != 1 || !got[0].Equal(root) {
		t.Fatalf("a key block then a CA: %v, %d certificates", err, len(got))
	}
	leaf := rootCopy(t, key, 2, time.Now().Add(time.Hour), func(c *x509.Certificate) { c.IsCA, c.MaxPathLen = false, -1 }, nil, nil)
	for _, tc := range []struct {
		name string
		raw  []byte
		want string
	}{
		{"nothing", nil, "no PEM certificate"},
		{"not PEM", []byte("junk"), "no PEM certificate"},
		{"does not parse", []byte("-----BEGIN CERTIFICATE-----\nAAAA\n-----END CERTIFICATE-----\n"), "x509"},
		{"not a CA", bundlePEM(root, leaf), "is not a CA"},
	} {
		if _, err := ParseCABundle(tc.raw); err == nil || !strings.Contains(err.Error(), tc.want) {
			t.Errorf("%s: %v; want %q", tc.name, err, tc.want)
		}
	}
}

// A process takes a new bundle only when it trusts the same CAs, each
// changed one a renewal of the newest loaded copy.
func TestCheckAnchorBundle(t *testing.T) {
	now := time.Now()
	key, otherKey := newKey(t), newKey(t)
	old := rootCopy(t, key, 1, now.Add(time.Hour), nil, nil, nil)
	older := rootCopy(t, key, 2, now.Add(30*time.Minute), nil, nil, nil)
	renewed := rootCopy(t, key, 3, now.Add(100*time.Hour), nil, nil, nil)
	other := rootCopy(t, otherKey, 4, now.Add(100*time.Hour), func(c *x509.Certificate) { c.Subject = pkix.Name{CommonName: "other root"} }, nil, nil)

	moves, err := CheckAnchorBundle([]*x509.Certificate{old, other}, []*x509.Certificate{old, other}, now)
	if err != nil || len(moves) != 0 {
		t.Fatalf("the same bundle: %v, %d moves", err, len(moves))
	}
	moves, err = CheckAnchorBundle([]*x509.Certificate{old, other}, []*x509.Certificate{renewed, other}, now)
	if err != nil || len(moves) != 1 || moves[0].Old != old || moves[0].New != renewed {
		t.Fatalf("one root renewed: %v, %+v", err, moves)
	}
	if sum := moves[0].SHA256(); len(sum) != 64 {
		t.Errorf("SHA256 = %q, want 64 hex digits", sum)
	}
	// Two loaded copies of one root: the new one is checked against the
	// newest, so a copy between them is refused.
	if _, err := CheckAnchorBundle([]*x509.Certificate{older, old}, []*x509.Certificate{rootCopy(t, key, 5, now.Add(45*time.Minute), nil, nil, nil)}, now); err == nil || !strings.Contains(err.Error(), "not after the current one") {
		t.Fatalf("a copy older than the newest loaded one: %v", err)
	}
	for _, tc := range []struct {
		name      string
		cur, next []*x509.Certificate
		want      string
	}{
		{"a CA added", []*x509.Certificate{old}, []*x509.Certificate{old, other}, "it adds"},
		{"a CA taken away", []*x509.Certificate{old, other}, []*x509.Certificate{old}, "no longer holds"},
		{"another key under the same name", []*x509.Certificate{old}, []*x509.Certificate{rootCopy(t, otherKey, 6, now.Add(100*time.Hour), nil, nil, nil)}, "it adds"},
		{"an older copy", []*x509.Certificate{old}, []*x509.Certificate{older}, "not after the current one"},
	} {
		if _, err := CheckAnchorBundle(tc.cur, tc.next, now); err == nil || !strings.Contains(err.Error(), tc.want) {
			t.Errorf("%s: %v; want %q", tc.name, err, tc.want)
		}
	}
}
