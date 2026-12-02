package nitroattest

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"encoding/hex"
	"strings"
	"testing"
	"time"

	nat "github.com/aerol-ai/microvm/pkg/nitroattest/nitroattesttest"
)

// Crafted documents: a test PKI of the Nitro shape (a root, a zonal
// intermediate, a signing certificate) signs documents built here, each
// broken in one way, so every check is seen to refuse what it should.

// Short names for the test-support package's CBOR builders.
type (
	kv   = nat.Pair
	cmap = nat.Map
)

var enc = nat.Encode

// The document's time, and the PKI's dates around it.
var craftedAt = time.Date(2026, 12, 2, 8, 30, 0, 0, time.UTC)

func newPKI(t *testing.T, leafFrom, leafTo time.Time) *nat.CA {
	return nat.NewCA(t, leafFrom, leafTo)
}

var (
	craftedNonce = bytes.Repeat([]byte{0x5a}, 32)
	craftedPCR0  = bytes.Repeat([]byte{0xa8}, 48)
	craftedPCR16 = bytes.Repeat([]byte{0x16}, 48)
)

// craft is a document under construction: the payload's pairs, the
// protected header, and who signs.
type craft struct {
	payload     cmap
	protected   []byte
	unprotected any
	signer      *ecdsa.PrivateKey
	sigLen      int    // 0 is ES384's 96
	tag         uint64 // 0 is no tag
	parts       []any  // replaces the COSE array when set
}

func newCraft(p *nat.CA) *craft {
	return &craft{
		payload: p.Payload(nat.Doc{
			Timestamp: craftedAt,
			PCRs:      map[int][]byte{0: craftedPCR0, 1: bytes.Repeat([]byte{1}, 48), 16: craftedPCR16},
			Nonce:     craftedNonce,
		}),
		protected:   nat.ES384Header(),
		unprotected: cmap{},
		signer:      p.LeafKey,
	}
}

// set replaces the payload's key (or adds it).
func (c *craft) set(key string, v any) {
	for i := range c.payload {
		if c.payload[i][0] == key {
			c.payload[i][1] = v
			return
		}
	}
	c.payload = append(c.payload, kv{key, v})
}

func (c *craft) drop(key string) {
	out := c.payload[:0]
	for _, p := range c.payload {
		if p[0] != key {
			out = append(out, p)
		}
	}
	c.payload = out
}

func (c *craft) bytes(t *testing.T) []byte {
	t.Helper()
	payload := enc(c.payload)
	sig := nat.Signature(t, c.signer, c.protected, payload)
	if c.sigLen != 0 {
		sig = sig[:c.sigLen]
	}
	parts := c.parts
	if parts == nil {
		parts = []any{c.protected, c.unprotected, payload, sig}
	}
	var v any = parts
	if c.tag != 0 {
		v = nat.Tag{Number: c.tag, Value: parts}
	}
	return enc(v)
}

func craftedWant(p *nat.CA) Want {
	return Want{
		Nonce:      craftedNonce,
		PCRs:       map[int][]byte{0: craftedPCR0, 16: craftedPCR16},
		NotBefore:  craftedAt.Add(-time.Minute),
		NotAfter:   craftedAt.Add(time.Minute),
		RootSHA256: p.RootSHA256(),
	}
}

func TestVerifyCrafted(t *testing.T) {
	leafFrom, leafTo := craftedAt.Add(-time.Hour), craftedAt.Add(2*time.Hour)
	p := newPKI(t, leafFrom, leafTo)
	other := newPKI(t, leafFrom, leafTo)
	expired := newPKI(t, craftedAt.Add(-4*time.Hour), craftedAt.Add(-time.Hour))
	early := newPKI(t, craftedAt.Add(time.Hour), craftedAt.Add(4*time.Hour))

	// A leaf with a P-256 key and one with an RSA key, both under p's
	// intermediate: the chain holds, the key cannot sign ES384.
	inter := p.InterCert(t)
	p256, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	p256Leaf := nat.Cert(t, "p256", false, leafFrom, leafTo, &p256.PublicKey, inter, p.InterKey)
	rsaKey, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	rsaLeaf := nat.Cert(t, "rsa", false, leafFrom, leafTo, &rsaKey.PublicKey, inter, p.InterKey)

	for _, tc := range []struct {
		name  string
		pki   *nat.CA
		edit  func(*craft)
		want  func(*Want)
		check Check // "" passes
	}{
		{name: "a good document"},
		{name: "a good document, tagged COSE_Sign1", edit: func(c *craft) { c.tag = 18 }},
		{name: "a good document with fields this reader does not know", edit: func(c *craft) { c.set("future_field", "x") }},
		{name: "public key and user data", edit: func(c *craft) {
			c.set("public_key", []byte("pk"))
			c.set("user_data", []byte("ud"))
		}},

		// The root and the chain.
		{name: "the chain starts at another root", edit: func(c *craft) { c.set("cabundle", []any{other.Root, p.Inter}) }, check: CheckRoot},
		{name: "the pinned fingerprint is another root's", want: func(w *Want) { w.RootSHA256 = other.RootSHA256() }, check: CheckRoot},
		{name: "the root is not a certificate", edit: func(c *craft) { c.set("cabundle", []any{[]byte("not a cert"), p.Inter}) },
			want: func(w *Want) {
				sum := sha256.Sum256([]byte("not a cert"))
				w.RootSHA256 = hex.EncodeToString(sum[:])
			}, check: CheckRoot},
		{name: "another PKI's signing certificate", edit: func(c *craft) {
			c.set("certificate", other.Leaf)
			c.signer = other.LeafKey
		}, check: CheckChain},
		{name: "the intermediate is missing", edit: func(c *craft) { c.set("cabundle", []any{p.Root}) }, check: CheckChain},
		{name: "an intermediate that is not a certificate", edit: func(c *craft) { c.set("cabundle", []any{p.Root, []byte("junk")}) }, check: CheckChain},
		{name: "a signing certificate that is not one", edit: func(c *craft) { c.set("certificate", []byte("junk")) }, check: CheckChain},
		{name: "the signing certificate expired before the document", pki: expired, check: CheckCertificateDates},
		{name: "the signing certificate starts after the document", pki: early, check: CheckCertificateDates},

		// The signature.
		{name: "signed by another key", edit: func(c *craft) { c.signer = other.LeafKey }, check: CheckSignature},
		{name: "a P-256 signing certificate", edit: func(c *craft) { c.set("certificate", p256Leaf) }, check: CheckSignature},
		{name: "an RSA signing certificate", edit: func(c *craft) { c.set("certificate", rsaLeaf) }, check: CheckSignature},
		{name: "a signature of 64 bytes", edit: func(c *craft) { c.sigLen = 64 }, check: CheckMalformed},
		{name: "ES256 in the header", edit: func(c *craft) { c.protected = enc(cmap{{uint64(1), -7}}) }, check: CheckMalformed},
		{name: "no algorithm in the header", edit: func(c *craft) { c.protected = enc(cmap{}) }, check: CheckMalformed},
		{name: "the algorithm only in the unprotected header", edit: func(c *craft) {
			c.protected = enc(cmap{})
			c.unprotected = cmap{{uint64(1), -35}}
		}, check: CheckMalformed},
		{name: "critical fields in the header", edit: func(c *craft) { c.protected = enc(cmap{{uint64(1), -35}, {uint64(2), []any{uint64(99)}}}) }, check: CheckMalformed},
		{name: "a header that is not CBOR", edit: func(c *craft) { c.protected = []byte{0xFF} }, check: CheckMalformed},
		{name: "a header that is not a map", edit: func(c *craft) { c.protected = enc([]any{}) }, check: CheckMalformed},

		// The document's own fields.
		{name: "digest SHA256", edit: func(c *craft) { c.set("digest", "SHA256") }, check: CheckDigest},
		{name: "a timestamp an hour early", edit: func(c *craft) { c.set("timestamp", uint64(craftedAt.Add(-time.Hour).UnixMilli())) }, check: CheckTimestamp},
		{name: "another nonce", edit: func(c *craft) { c.set("nonce", bytes.Repeat([]byte{1}, 32)) }, check: CheckNonce},
		{name: "no nonce", edit: func(c *craft) { c.set("nonce", nil) }, check: CheckNonce},
		{name: "debug mode: PCR0 of zeros", edit: func(c *craft) {
			c.set("pcrs", cmap{{uint64(0), make([]byte, 48)}, {uint64(16), craftedPCR16}})
		}, check: CheckDebugMode},
		{name: "another PCR16", edit: func(c *craft) {
			c.set("pcrs", cmap{{uint64(0), craftedPCR0}, {uint64(16), bytes.Repeat([]byte{0x17}, 48)}})
		}, check: CheckPCR},
		{name: "no PCR0", edit: func(c *craft) { c.set("pcrs", cmap{{uint64(16), craftedPCR16}}) }, check: CheckPCR},

		// Shapes a forger or a broken module could send.
		{name: "tag 17", edit: func(c *craft) { c.tag = 17 }, check: CheckMalformed},
		{name: "three parts", edit: func(c *craft) { c.parts = []any{c.protected, cmap{}, []byte{}} }, check: CheckMalformed},
		{name: "a part of the wrong kind", edit: func(c *craft) { c.unprotected = "x" }, check: CheckMalformed},
		{name: "a payload that is not CBOR", edit: func(c *craft) {
			c.parts = []any{c.protected, cmap{}, []byte{0x1c}, make([]byte, 96)}
		}, check: CheckMalformed},
		{name: "a payload that is not a map", edit: func(c *craft) {
			c.parts = []any{c.protected, cmap{}, enc([]any{}), make([]byte, 96)}
		}, check: CheckMalformed},
		{name: "a payload key that is not text", edit: func(c *craft) { c.payload = append(c.payload, kv{uint64(1), "x"}) }, check: CheckMalformed},
		{name: "a payload key given twice", edit: func(c *craft) { c.payload = append(c.payload, kv{"nonce", craftedNonce}) }, check: CheckMalformed},
		{name: "no module_id", edit: func(c *craft) { c.drop("module_id") }, check: CheckMalformed},
		{name: "an empty module_id", edit: func(c *craft) { c.set("module_id", "") }, check: CheckMalformed},
		{name: "a digest that is not text", edit: func(c *craft) { c.set("digest", uint64(384)) }, check: CheckMalformed},
		{name: "a timestamp of zero", edit: func(c *craft) { c.set("timestamp", uint64(0)) }, check: CheckMalformed},
		{name: "a timestamp past int64", edit: func(c *craft) { c.set("timestamp", uint64(1<<63)) }, check: CheckMalformed},
		{name: "no pcrs", edit: func(c *craft) { c.drop("pcrs") }, check: CheckMalformed},
		{name: "a PCR of 47 bytes", edit: func(c *craft) { c.set("pcrs", cmap{{uint64(0), make([]byte, 47)}}) }, check: CheckMalformed},
		{name: "PCR32", edit: func(c *craft) { c.set("pcrs", cmap{{uint64(32), craftedPCR0}}) }, check: CheckMalformed},
		{name: "a PCR index that is text", edit: func(c *craft) { c.set("pcrs", cmap{{"0", craftedPCR0}}) }, check: CheckMalformed},
		{name: "33 PCRs", edit: func(c *craft) {
			var m cmap
			for i := 0; i < 33; i++ {
				m = append(m, kv{"p" + strings.Repeat("x", i), craftedPCR0})
			}
			c.set("pcrs", m)
		}, check: CheckMalformed},
		{name: "no certificate", edit: func(c *craft) { c.drop("certificate") }, check: CheckMalformed},
		{name: "an empty cabundle", edit: func(c *craft) { c.set("cabundle", []any{}) }, check: CheckMalformed},
		{name: "a cabundle entry that is not bytes", edit: func(c *craft) { c.set("cabundle", []any{p.Root, "x"}) }, check: CheckMalformed},
		{name: "a cabundle of 17", edit: func(c *craft) {
			var b []any
			for i := 0; i < 17; i++ {
				b = append(b, p.Root)
			}
			c.set("cabundle", b)
		}, check: CheckMalformed},
		{name: "a nonce of 513 bytes", edit: func(c *craft) { c.set("nonce", make([]byte, 513)) }, check: CheckMalformed},
		{name: "user data that is text", edit: func(c *craft) { c.set("user_data", "x") }, check: CheckMalformed},
	} {
		t.Run(tc.name, func(t *testing.T) {
			pki := p
			if tc.pki != nil {
				pki = tc.pki
			}
			c := newCraft(pki)
			if tc.edit != nil {
				tc.edit(c)
			}
			w := craftedWant(pki)
			if tc.want != nil {
				tc.want(&w)
			}
			d, err := Verify(c.bytes(t), w)
			if got := CheckOf(err); got != tc.check {
				t.Fatalf("Verify = %v, want check %q", err, tc.check)
			}
			if tc.check == "" && (d == nil || d.ModuleID != "i-test-enc0" || !bytes.Equal(d.PCRs[16], craftedPCR16)) {
				t.Fatalf("document %+v", d)
			}
			if err != nil && !strings.HasPrefix(err.Error(), "attestation document refused ("+string(tc.check)+"): ") {
				t.Fatalf("error text %q", err)
			}
		})
	}
}

// A document past MaxDocumentSize is not read at all.
func TestVerifyRefusesAnOversizedDocument(t *testing.T) {
	p := newPKI(t, craftedAt.Add(-time.Hour), craftedAt.Add(time.Hour))
	if _, err := Verify(make([]byte, MaxDocumentSize+1), craftedWant(p)); CheckOf(err) != CheckMalformed {
		t.Fatalf("Verify = %v", err)
	}
	if _, err := Verify(nil, craftedWant(p)); CheckOf(err) != CheckMalformed {
		t.Fatalf("Verify(nil) = %v", err)
	}
}

// A caller must say what it expects; a Want missing a part is the
// caller's mistake, not a refused document.
func TestVerifyNeedsAWholeWant(t *testing.T) {
	p := newPKI(t, craftedAt.Add(-time.Hour), craftedAt.Add(time.Hour))
	doc := newCraft(p).bytes(t)
	for _, tc := range []struct {
		name string
		edit func(*Want)
		want string
	}{
		{"no nonce", func(w *Want) { w.Nonce = nil }, "no nonce"},
		{"a nonce too long", func(w *Want) { w.Nonce = make([]byte, 513) }, "longer than 512"},
		{"no window", func(w *Want) { w.NotBefore = time.Time{} }, "no timestamp window"},
		{"no end", func(w *Want) { w.NotAfter = time.Time{} }, "no timestamp window"},
		{"a window that ends first", func(w *Want) { w.NotAfter = w.NotBefore.Add(-time.Second) }, "no timestamp window"},
		{"no PCR0", func(w *Want) { delete(w.PCRs, 0) }, "no PCR0"},
		{"a zero PCR0", func(w *Want) { w.PCRs[0] = make([]byte, 48) }, "all zeros"},
		{"a PCR of 32 bytes", func(w *Want) { w.PCRs[16] = make([]byte, 32) }, "not SHA-384's 48"},
		{"a root that is not hex", func(w *Want) { w.RootSHA256 = strings.ToUpper(p.RootSHA256()) }, "lower-case hex"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			w := craftedWant(p)
			w.PCRs = map[int][]byte{0: craftedPCR0, 16: craftedPCR16}
			tc.edit(&w)
			d, err := Verify(doc, w)
			if err == nil || d != nil || CheckOf(err) != "" || !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("Verify = %v, %v; want a Want error saying %q", d, err, tc.want)
			}
		})
	}
}

// The default root is AWS's: a crafted chain, whatever it is, never
// passes without a test's own pin.
func TestVerifyDefaultsToAWSRoot(t *testing.T) {
	p := newPKI(t, craftedAt.Add(-time.Hour), craftedAt.Add(time.Hour))
	w := craftedWant(p)
	w.RootSHA256 = ""
	if _, err := Verify(newCraft(p).bytes(t), w); CheckOf(err) != CheckRoot || !strings.Contains(err.Error(), RootG1SHA256) {
		t.Fatalf("Verify = %v, want the AWS root's refusal", err)
	}
}

func TestFromNSMAnswer(t *testing.T) {
	doc := []byte{0x84, 0x01}
	for _, tc := range []struct {
		name   string
		answer []byte
		check  Check
		text   string
	}{
		{"an attestation", enc(cmap{{"Attestation", cmap{{"document", doc}}}}), "", ""},
		{"the NSM's error", enc(cmap{{"Error", "InvalidArgument"}}), CheckNSMError, "the error InvalidArgument"},
		{"an error code that is not a name", enc(cmap{{"Error", "bad code\n"}}), CheckNSMError, "answered an error"},
		{"an error code that is not text", enc(cmap{{"Error", uint64(3)}}), CheckNSMError, "answered an error"},
		{"another variant", enc(cmap{{"DescribePCR", cmap{}}}), CheckMalformed, "not answer an Attestation"},
		{"the variant's bare name", enc("Attestation"), CheckMalformed, "not one variant"},
		{"two variants", enc(cmap{{"Attestation", cmap{{"document", doc}}}, {"Error", "x"}}), CheckMalformed, "not one variant"},
		{"no document", enc(cmap{{"Attestation", cmap{}}}), CheckMalformed, "no document"},
		{"an empty document", enc(cmap{{"Attestation", cmap{{"document", []byte{}}}}}), CheckMalformed, "no document"},
		{"a document that is text", enc(cmap{{"Attestation", cmap{{"document", "x"}}}}), CheckMalformed, "no document"},
		{"not CBOR", []byte{0xA1}, CheckMalformed, "not CBOR"},
		{"nothing", nil, CheckMalformed, "of 0 bytes"},
		{"too long", make([]byte, MaxDocumentSize+65), CheckMalformed, "bytes"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			got, err := FromNSMAnswer(tc.answer)
			if CheckOf(err) != tc.check || (err != nil && !strings.Contains(err.Error(), tc.text)) {
				t.Fatalf("FromNSMAnswer = %v, want %q saying %q", err, tc.check, tc.text)
			}
			if tc.check == "" && !bytes.Equal(got, doc) {
				t.Fatalf("document % x", got)
			}
		})
	}
}

func TestCheckOfAndDocumentPCR(t *testing.T) {
	if CheckOf(nil) != "" || CheckOf(bytes.ErrTooLarge) != "" {
		t.Fatal("CheckOf of a non-refusal")
	}
	wrapped := &Error{Check: CheckNonce, Reason: "r"}
	if CheckOf(errorsJoin(wrapped)) != CheckNonce {
		t.Fatal("CheckOf does not see through wrapping")
	}
	var d *Document
	if d.PCR(0) != "" {
		t.Fatal("a nil document has a PCR")
	}
	if (&Document{PCRs: map[int][]byte{3: {0xab}}}).PCR(3) != "ab" {
		t.Fatal("PCR is not hex")
	}
}

type wrapErr struct{ err error }

func (w wrapErr) Error() string { return "wrapped: " + w.err.Error() }
func (w wrapErr) Unwrap() error { return w.err }

func errorsJoin(err error) error { return wrapErr{err} }
