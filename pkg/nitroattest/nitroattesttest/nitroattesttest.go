// Package nitroattesttest makes Nitro attestation documents for tests: a
// test root, a zonal intermediate and a signing certificate in the Nitro
// shape, and documents they sign, so code that checks documents
// (pkg/nitroattest and its callers) is tested offline, every check
// included. Like net/http/httptest, only tests import it.
package nitroattesttest

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/sha512"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/hex"
	"math/big"
	"sync/atomic"
	"testing"
	"time"
)

// Map is a CBOR map that keeps its order, and may hold a key twice, so a
// test can write what a forger would.
type Map []Pair

// Pair is one key and value of a Map: Pair{key, value}.
type Pair [2]any

// Tag is a tagged item.
type Tag struct {
	Number uint64
	Value  any
}

// Raw goes into an encoding as it is.
type Raw []byte

// Encode writes v in CBOR with definite lengths: nil, bool, int, uint64,
// []byte, string, []any, Map, Tag and Raw. It panics on any other type: a
// test's own mistake.
func Encode(v any) []byte {
	switch x := v.(type) {
	case nil:
		return []byte{0xF6}
	case bool:
		if x {
			return []byte{0xF5}
		}
		return []byte{0xF4}
	case int:
		if x < 0 {
			return head(nil, 1, uint64(-1-x))
		}
		return head(nil, 0, uint64(x))
	case uint64:
		return head(nil, 0, x)
	case []byte:
		return append(head(nil, 2, uint64(len(x))), x...)
	case string:
		return append(head(nil, 3, uint64(len(x))), x...)
	case []any:
		b := head(nil, 4, uint64(len(x)))
		for _, e := range x {
			b = append(b, Encode(e)...)
		}
		return b
	case Map:
		b := head(nil, 5, uint64(len(x)))
		for _, p := range x {
			b = append(b, Encode(p[0])...)
			b = append(b, Encode(p[1])...)
		}
		return b
	case Tag:
		return append(head(nil, 6, x.Number), Encode(x.Value)...)
	case Raw:
		return x
	}
	panic("nitroattesttest: Encode has no encoding for this type")
}

func head(b []byte, major byte, n uint64) []byte {
	switch {
	case n < 24:
		return append(b, major<<5|byte(n))
	case n < 1<<8:
		return append(b, major<<5|24, byte(n))
	case n < 1<<16:
		return append(b, major<<5|25, byte(n>>8), byte(n))
	case n < 1<<32:
		return append(b, major<<5|26, byte(n>>24), byte(n>>16), byte(n>>8), byte(n))
	}
	return append(b, major<<5|27, byte(n>>56), byte(n>>48), byte(n>>40), byte(n>>32), byte(n>>24), byte(n>>16), byte(n>>8), byte(n))
}

// CA is a test PKI of the Nitro shape: Root signs Inter, Inter signs Leaf,
// and LeafKey signs documents. All keys are P-384, as AWS's.
type CA struct {
	RootKey, InterKey, LeafKey *ecdsa.PrivateKey
	// Root, Inter and Leaf are the certificates, in DER.
	Root, Inter, Leaf []byte
}

// P384Key is a new P-384 key.
func P384Key(t testing.TB) *ecdsa.PrivateKey {
	t.Helper()
	k, err := ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	return k
}

var serial atomic.Int64

// Cert makes a certificate for pub, signed by signer as parent (self-signed
// when parent is nil), valid from from to to.
func Cert(t testing.TB, cn string, ca bool, from, to time.Time, pub any, parent *x509.Certificate, signer any) []byte {
	t.Helper()
	tmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(serial.Add(1)),
		Subject:               pkix.Name{CommonName: cn, Organization: []string{"AerolVM test"}},
		NotBefore:             from,
		NotAfter:              to,
		BasicConstraintsValid: true,
		IsCA:                  ca,
		KeyUsage:              x509.KeyUsageDigitalSignature,
	}
	if ca {
		tmpl.KeyUsage |= x509.KeyUsageCertSign
	}
	if parent == nil {
		parent = tmpl
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, parent, pub, signer)
	if err != nil {
		t.Fatal(err)
	}
	return der
}

// NewCA makes a PKI: a root for 2020 to 2049, an intermediate for 2020 to
// 2040, and a signing certificate from leafFrom to leafTo.
func NewCA(t testing.TB, leafFrom, leafTo time.Time) *CA {
	t.Helper()
	c := &CA{RootKey: P384Key(t), InterKey: P384Key(t), LeafKey: P384Key(t)}
	c.Root = Cert(t, "test.nitro-enclaves", true, time.Date(2020, 1, 1, 0, 0, 0, 0, time.UTC), time.Date(2049, 1, 1, 0, 0, 0, 0, time.UTC), &c.RootKey.PublicKey, nil, c.RootKey)
	c.Inter = Cert(t, "zonal.test.nitro-enclaves", true, time.Date(2020, 1, 1, 0, 0, 0, 0, time.UTC), time.Date(2040, 1, 1, 0, 0, 0, 0, time.UTC), &c.InterKey.PublicKey, c.parsed(t, c.Root), c.RootKey)
	c.Leaf = Cert(t, "i-test-enc0.test", false, leafFrom, leafTo, &c.LeafKey.PublicKey, c.parsed(t, c.Inter), c.InterKey)
	return c
}

// InterCert is the intermediate, parsed, to sign other test certificates.
func (c *CA) InterCert(t testing.TB) *x509.Certificate {
	return c.parsed(t, c.Inter)
}

func (c *CA) parsed(t testing.TB, der []byte) *x509.Certificate {
	t.Helper()
	cert, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	return cert
}

// RootSHA256 is the root's fingerprint, the value a checker pins.
func (c *CA) RootSHA256() string {
	sum := sha256.Sum256(c.Root)
	return hex.EncodeToString(sum[:])
}

// Doc is a document's payload.
type Doc struct {
	ModuleID  string // "" is "i-test-enc0"
	Digest    string // "" is "SHA384"
	Timestamp time.Time
	PCRs      map[int][]byte
	Nonce     []byte
	PublicKey []byte
	UserData  []byte
}

// Payload is d's payload map, in the NSM's field order, with c's signing
// certificate and chain.
func (c *CA) Payload(d Doc) Map {
	if d.ModuleID == "" {
		d.ModuleID = "i-test-enc0"
	}
	if d.Digest == "" {
		d.Digest = "SHA384"
	}
	pcrs := Map{}
	for i := 0; i < 32; i++ {
		if v, ok := d.PCRs[i]; ok {
			pcrs = append(pcrs, Pair{uint64(i), v})
		}
	}
	opt := func(b []byte) any {
		if b == nil {
			return nil
		}
		return b
	}
	return Map{
		{"module_id", d.ModuleID},
		{"digest", d.Digest},
		{"timestamp", uint64(d.Timestamp.UnixMilli())},
		{"pcrs", pcrs},
		{"certificate", c.Leaf},
		{"cabundle", []any{c.Root, c.Inter}},
		{"public_key", opt(d.PublicKey)},
		{"user_data", opt(d.UserData)},
		{"nonce", opt(d.Nonce)},
	}
}

// ES384Header is the protected header the NSM signs with: {1: -35}.
func ES384Header() []byte {
	return Encode(Map{{uint64(1), -35}})
}

// Signature is key's ES384 signature (r || s, 48 bytes each) of the
// COSE_Sign1 Sig_structure over protected and payload.
func Signature(t testing.TB, key *ecdsa.PrivateKey, protected, payload []byte) []byte {
	t.Helper()
	h := sha512.Sum384(Encode([]any{"Signature1", protected, []byte{}, payload}))
	r, s, err := ecdsa.Sign(rand.Reader, key, h[:])
	if err != nil {
		t.Fatal(err)
	}
	sig := make([]byte, 96)
	r.FillBytes(sig[:48])
	s.FillBytes(sig[48:])
	return sig
}

// Sign is d as a document c signs: an untagged COSE_Sign1, as the NSM
// sends it.
func (c *CA) Sign(t testing.TB, d Doc) []byte {
	t.Helper()
	protected, payload := ES384Header(), Encode(c.Payload(d))
	return Encode([]any{protected, Map{}, payload, Signature(t, c.LeafKey, protected, payload)})
}

// NSMAnswer is the NSM's answer around doc: {"Attestation": {"document":
// doc}}, what the guest init forwards on a DOC line.
func NSMAnswer(doc []byte) []byte {
	return Encode(Map{{"Attestation", Map{{"document", doc}}}})
}

// NSMError is the NSM's error answer: {"Error": code}.
func NSMError(code string) []byte {
	return Encode(Map{{"Error", code}})
}
