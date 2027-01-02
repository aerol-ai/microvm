package subcawire

import (
	"bytes"
	"crypto/sha256"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"encoding/hex"
	"encoding/pem"
	"errors"
	"fmt"
	"time"
)

// A running process that trusts a CA bundle from a file (sandboxd's
// ca.crt, toolboxd's worker CA) takes a new one only when it trusts
// exactly what the loaded one did (#2797): the same CAs by name and key,
// none added and none taken away, and each certificate that changed a
// renewal of the one it replaces (CheckAnchorCopy: the file is the
// process's own source) that sets the same limits (SameLimits). So a
// renewed root reaches it without a restart, and nothing else does:
// another CA, or other limits, still need one.

// AnchorMove is one certificate of a bundle moved to a renewed copy.
type AnchorMove struct {
	Old, New *x509.Certificate
}

// SHA256 is the hex SHA-256 of the new copy's DER: the fingerprint an
// audit record names.
func (m AnchorMove) SHA256() string {
	sum := sha256.Sum256(m.New.Raw)
	return hex.EncodeToString(sum[:])
}

// ErrAnchorLimits is a renewed copy that sets other limits than the copy it
// replaces.
var ErrAnchorLimits = errors.New("the renewed copy sets other limits than the loaded one")

// limitExtensions are the extensions that set what a CA may sign, with
// the names an error gives them.
var limitExtensions = []struct {
	id   asn1.ObjectIdentifier
	name string
}{
	{asn1.ObjectIdentifier{2, 5, 29, 19}, "basic constraints (the path length)"},
	{asn1.ObjectIdentifier{2, 5, 29, 15}, "key usage"},
	{asn1.ObjectIdentifier{2, 5, 29, 37}, "extended key usage"},
	{asn1.ObjectIdentifier{2, 5, 29, 30}, "name constraints"},
}

// SameLimits checks that b sets exactly a's limits: its basic constraints,
// key usage, extended key usage and name constraints each in both, with
// the same criticality and the same value, or in neither.
//
// CheckAnchorCopy refuses a copy that signs more (no wider); a running
// process needs the same, not just no more. Its proof before the swap is
// its own chain only, and a narrower copy could refuse a peer of another
// role that this node never checks: tighter name constraints, or an
// extended key usage a role's certificates need. A copy with other limits
// is taken at a restart, where a person is at hand.
func SameLimits(a, b *x509.Certificate) error {
	for _, l := range limitExtensions {
		ea, eb := extensionOf(a, l.id), extensionOf(b, l.id)
		if ea == nil && eb == nil {
			continue
		}
		if ea == nil || eb == nil || ea.Critical != eb.Critical || !bytes.Equal(ea.Value, eb.Value) {
			return fmt.Errorf("%w: its %s differ", ErrAnchorLimits, l.name)
		}
	}
	return nil
}

func extensionOf(c *x509.Certificate, id asn1.ObjectIdentifier) *pkix.Extension {
	for i := range c.Extensions {
		if c.Extensions[i].Id.Equal(id) {
			return &c.Extensions[i]
		}
	}
	return nil
}

// ParseCABundle reads a CA bundle: every certificate in it must be a CA.
// Blocks of another type are skipped, as crypto/x509's AppendCertsFromPEM
// does.
func ParseCABundle(raw []byte) ([]*x509.Certificate, error) {
	var out []*x509.Certificate
	for len(raw) > 0 {
		var block *pem.Block
		if block, raw = pem.Decode(raw); block == nil {
			break
		}
		if block.Type != "CERTIFICATE" {
			continue
		}
		c, err := x509.ParseCertificate(block.Bytes)
		if err != nil {
			return nil, err
		}
		if !c.IsCA || !c.BasicConstraintsValid {
			return nil, fmt.Errorf("%q is not a CA", c.Subject)
		}
		out = append(out, c)
	}
	if len(out) == 0 {
		return nil, errors.New("no PEM certificate")
	}
	return out, nil
}

// CheckAnchorBundle checks next, a new bundle, against cur, the loaded
// one, and returns each certificate that moved. A certificate that is in
// cur byte for byte has not moved; one that changed must pass
// CheckAnchorCopy against the newest loaded copy of it (by name and key).
func CheckAnchorBundle(cur, next []*x509.Certificate, now time.Time) ([]AnchorMove, error) {
	key := func(c *x509.Certificate) string {
		return string(c.RawSubject) + "\x00" + string(c.RawSubjectPublicKeyInfo)
	}
	loaded := map[string][]*x509.Certificate{}
	for _, c := range cur {
		loaded[key(c)] = append(loaded[key(c)], c)
	}
	kept := map[string]bool{}
	var out []AnchorMove
	for _, n := range next {
		k := key(n)
		olds := loaded[k]
		if len(olds) == 0 {
			return nil, fmt.Errorf("it adds %q (%s), which the loaded bundle does not hold: a running process never takes a new CA; restart it to trust another", n.Subject, KeyHash(n.RawSubjectPublicKeyInfo))
		}
		kept[k] = true
		newest, same := olds[0], false
		for _, o := range olds {
			if bytes.Equal(o.Raw, n.Raw) {
				same = true
			}
			if o.NotAfter.After(newest.NotAfter) {
				newest = o
			}
		}
		if same {
			continue
		}
		if err := CheckAnchorCopy(newest, n, now); err != nil {
			return nil, fmt.Errorf("%q (%s): %w", n.Subject, KeyHash(n.RawSubjectPublicKeyInfo), err)
		}
		if err := SameLimits(newest, n); err != nil {
			return nil, fmt.Errorf("%q (%s): %w", n.Subject, KeyHash(n.RawSubjectPublicKeyInfo), err)
		}
		out = append(out, AnchorMove{Old: newest, New: n})
	}
	for _, c := range cur {
		if !kept[key(c)] {
			return nil, fmt.Errorf("it no longer holds %q (%s): a running process never stops trusting a CA; restart it to", c.Subject, KeyHash(c.RawSubjectPublicKeyInfo))
		}
	}
	return out, nil
}
