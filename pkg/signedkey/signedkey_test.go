package signedkey

import (
	"bytes"
	"crypto"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"errors"
	"math/big"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/aerol-ai/microvm/pkg/secrets"
	"github.com/aerol-ai/microvm/pkg/signing"
)

var (
	rsaOnce sync.Once
	rsaKey  *rsa.PrivateKey
)

// identityKey is one RSA-2048 key for the whole package: making one takes
// a while.
func identityKey(t testing.TB) *rsa.PrivateKey {
	t.Helper()
	rsaOnce.Do(func() {
		var err error
		if rsaKey, err = rsa.GenerateKey(rand.Reader, 2048); err != nil {
			panic(err)
		}
	})
	return rsaKey
}

func tokenKey(b byte) ed25519.PublicKey {
	return ed25519.NewKeyFromSeed(bytes.Repeat([]byte{b}, ed25519.SeedSize)).Public().(ed25519.PublicKey)
}

func tokenEntry() Entry {
	return Entry{Use: UseSandboxToken, KeyID: "1073741825", Generation: 3, Public: tokenKey(1)}
}

func identityEntry(t *testing.T) Entry {
	return Entry{Use: UseCloudIdentity, KeyID: "Xy_9-abc", Generation: 3, Public: &identityKey(t).PublicKey}
}

func approvalEntry() Entry {
	return Entry{Use: UseApproval, KeyID: "1073741826", Generation: 3, Public: tokenKey(5)}
}

// ring is a data ring's signing key and the key set that checks it, made
// the way a node makes them: from the ring.
func ring(t *testing.T, b byte) (crypto.Signer, signing.KeySet) {
	t.Helper()
	c, err := secrets.NewCipherRing([]secrets.RingKey{{ID: 0, Key: bytes.Repeat([]byte{b}, 32), Current: true}})
	if err != nil {
		t.Fatal(err)
	}
	key, err := c.RingSigningKey()
	if err != nil {
		t.Fatal(err)
	}
	keys, err := signing.NewKeySet(c.RingVerifyKeys()...)
	if err != nil {
		t.Fatal(err)
	}
	return key, keys
}

func equalEntry(a, b Entry) bool {
	pa, ok := a.Public.(interface{ Equal(crypto.PublicKey) bool })
	return ok && a.Use == b.Use && a.KeyID == b.KeyID && a.Generation == b.Generation &&
		a.NotAfter.Equal(b.NotAfter) && pa.Equal(b.Public)
}

// An entry of each use, live and on its way out, comes back from its
// payload as it went in.
func TestRoundTrip(t *testing.T) {
	end := time.Unix(1_800_000_000, 0)
	for _, e := range []Entry{
		tokenEntry(),
		{Use: UseSandboxToken, KeyID: "1073741825", Generation: 1, Public: tokenKey(2)},
		{Use: UseSandboxToken, KeyID: "2147483647", Generation: ^uint64(0), NotAfter: end, Public: tokenKey(3)},
		identityEntry(t),
		approvalEntry(),
		{Use: UseApproval, KeyID: "2147483647", Generation: 2, NotAfter: end, Public: tokenKey(6)},
		{Use: UseCloudIdentity, KeyID: strings.Repeat("k", MaxKeyIDLen), Generation: 9, NotAfter: end, Public: &identityKey(t).PublicKey},
	} {
		p, err := Encode(e)
		if err != nil {
			t.Fatalf("Encode(%s %s): %v", e.Use, e.KeyID, err)
		}
		got, err := Decode(p)
		if err != nil {
			t.Fatalf("Decode(%s %s): %v", e.Use, e.KeyID, err)
		}
		if !equalEntry(got, e) {
			t.Fatalf("round trip of %s %s changed it: %+v", e.Use, e.KeyID, got)
		}
		if len(p) > maxPayloadSize || len(p) > signing.MaxPayloadSize {
			t.Fatalf("payload of %d bytes", len(p))
		}
	}
}

// Encode refuses every entry that breaks a rule, so a gateway can never
// sign one a reader would refuse.
func TestEncodeRefuses(t *testing.T) {
	small := &rsa.PublicKey{N: new(big.Int).Lsh(big.NewInt(1), 1023), E: rsaExponent}
	big5k := &rsa.PublicKey{N: new(big.Int).Lsh(big.NewInt(1), 4999), E: rsaExponent}
	e3 := &rsa.PublicKey{N: identityKey(t).N, E: 3}
	p256, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	// The identity point: a small-order Ed25519 key.
	smallOrder := ed25519.PublicKey(append([]byte{1}, make([]byte, 31)...))

	tok := func(f func(*Entry)) Entry { e := tokenEntry(); f(&e); return e }
	appr := func(f func(*Entry)) Entry { e := approvalEntry(); f(&e); return e }
	id := func(f func(*Entry)) Entry { e := identityEntry(t); f(&e); return e }
	cases := []struct {
		name string
		e    Entry
	}{
		{"generation 0", tok(func(e *Entry) { e.Generation = 0 })},
		{"not after 1970", tok(func(e *Entry) { e.NotAfter = time.Unix(0, 1) })},
		{"not after before 1970", tok(func(e *Entry) { e.NotAfter = time.Unix(-5, 0) })},
		{"unknown use", tok(func(e *Entry) { e.Use = 4 })},
		{"use 0", tok(func(e *Entry) { e.Use = 0 })},
		{"token kid empty", tok(func(e *Entry) { e.KeyID = "" })},
		{"token kid leading zero", tok(func(e *Entry) { e.KeyID = "07" })},
		{"token kid sign", tok(func(e *Entry) { e.KeyID = "+7" })},
		{"token kid not a number", tok(func(e *Entry) { e.KeyID = "7a" })},
		{"token kid over uint32", tok(func(e *Entry) { e.KeyID = "4294967296" })},
		{"token kid 11 digits", tok(func(e *Entry) { e.KeyID = "10000000000" })},
		// Each kind of token key has its own kid range, so an entry never
		// shadows a ring-derived or a server key.
		{"token kid 0", tok(func(e *Entry) { e.KeyID = "0" })},
		{"token kid a ring id", tok(func(e *Entry) { e.KeyID = "5" })},
		{"token kid below the gateways' range", tok(func(e *Entry) { e.KeyID = "1073741823" })},
		{"token kid the bare gateway bit", tok(func(e *Entry) { e.KeyID = "1073741824" })},
		{"token kid a server's", tok(func(e *Entry) { e.KeyID = strconv.FormatUint(uint64(secrets.ServerKeyIDBit|1), 10) })},
		{"token kid a server's with the gateway bit", tok(func(e *Entry) { e.KeyID = "3221225473" })},
		{"token kid the largest uint32", tok(func(e *Entry) { e.KeyID = "4294967295" })},
		// 2^32 + 2^30 + 1: a 64-bit parse would wrap it to 1073741825, so
		// two kid strings would name one key.
		{"token kid over uint32 that wraps into the range", tok(func(e *Entry) { e.KeyID = "5368709121" })},
		{"token key is RSA", tok(func(e *Entry) { e.Public = &identityKey(t).PublicKey })},
		{"token key is ECDSA", tok(func(e *Entry) { e.Public = &p256.PublicKey })},
		{"token key is nil", tok(func(e *Entry) { e.Public = nil })},
		{"token key is short", tok(func(e *Entry) { e.Public = ed25519.PublicKey{1, 2, 3} })},
		{"token key of small order", tok(func(e *Entry) { e.Public = smallOrder })},
		{"identity kid empty", id(func(e *Entry) { e.KeyID = "" })},
		{"identity kid too long", id(func(e *Entry) { e.KeyID = strings.Repeat("k", MaxKeyIDLen+1) })},
		{"identity kid with a dot", id(func(e *Entry) { e.KeyID = "a.b" })},
		{"identity kid with padding", id(func(e *Entry) { e.KeyID = "ab==" })},
		{"identity key is Ed25519", id(func(e *Entry) { e.Public = tokenKey(1) })},
		{"identity key is nil RSA", id(func(e *Entry) { e.Public = (*rsa.PublicKey)(nil) })},
		{"identity key with no modulus", id(func(e *Entry) { e.Public = &rsa.PublicKey{E: rsaExponent} })},
		{"identity key of 1024 bits", id(func(e *Entry) { e.Public = small })},
		{"identity key of 5000 bits", id(func(e *Entry) { e.Public = big5k })},
		{"identity key with exponent 3", id(func(e *Entry) { e.Public = e3 })},
		// An approval key keeps the sandbox-token key's rules: Ed25519, a
		// canonical decimal kid in the gateways' range, no small-order point.
		{"approval kid empty", appr(func(e *Entry) { e.KeyID = "" })},
		{"approval kid not a number", appr(func(e *Entry) { e.KeyID = "abc" })},
		{"approval kid a ring id", appr(func(e *Entry) { e.KeyID = "5" })},
		{"approval kid the bare gateway bit", appr(func(e *Entry) { e.KeyID = "1073741824" })},
		{"approval kid a server's", appr(func(e *Entry) { e.KeyID = strconv.FormatUint(uint64(secrets.ServerKeyIDBit|1), 10) })},
		{"approval key is RSA", appr(func(e *Entry) { e.Public = &identityKey(t).PublicKey })},
		{"approval key is ECDSA", appr(func(e *Entry) { e.Public = &p256.PublicKey })},
		{"approval key of small order", appr(func(e *Entry) { e.Public = smallOrder })},
		{"approval generation 0", appr(func(e *Entry) { e.Generation = 0 })},
	}
	for _, c := range cases {
		if p, err := Encode(c.e); !errors.Is(err, ErrMalformed) {
			t.Errorf("%s: Encode = %x, %v; want ErrMalformed", c.name, p, err)
		}
		if _, err := Sign(ed25519.NewKeyFromSeed(make([]byte, 32)), c.e); !errors.Is(err, ErrMalformed) {
			t.Errorf("%s: Sign = %v; want ErrMalformed", c.name, err)
		}
	}
}

// Decode refuses every payload Encode would not make: each cut of a good
// one, a byte more, another version or use, a length that does not match,
// and a key the rules refuse.
func TestDecodeRefuses(t *testing.T) {
	good, err := Encode(tokenEntry())
	if err != nil {
		t.Fatal(err)
	}
	for n := 0; n < len(good); n++ {
		if _, err := Decode(good[:n]); !errors.Is(err, ErrMalformed) {
			t.Fatalf("Decode of the first %d bytes = %v, want ErrMalformed", n, err)
		}
	}
	at := func(i int, b byte) []byte { p := bytes.Clone(good); p[i] = b; return p }
	kidAt := headerLen // the key id's length byte
	derLenAt := kidAt + 1 + len(tokenEntry().KeyID)
	der := good[derLenAt+2:]
	// The same Ed25519 key with its outer SEQUENCE length in long form:
	// valid BER, not DER.
	longForm := append([]byte{0x30, 0x81, der[1]}, der[2:]...)
	withDER := func(d []byte) []byte {
		p := bytes.Clone(good[:derLenAt])
		p = append(p, byte(len(d)>>8), byte(len(d)))
		return append(p, d...)
	}
	// A valid identity entry with the token use byte: its kid and its RSA
	// key both break the sandbox-token rules.
	idp, err := Encode(identityEntry(t))
	if err != nil {
		t.Fatal(err)
	}
	idp[1] = byte(UseSandboxToken)

	cases := []struct {
		name string
		p    []byte
	}{
		{"empty", nil},
		{"a byte more", append(bytes.Clone(good), 0)},
		{"version 0", at(0, 0)},
		{"version 2", at(0, 2)},
		{"use 0", at(1, 0)},
		{"use 4", at(1, 4)},
		{"generation 0", append(append(bytes.Clone(good[:2]), make([]byte, 8)...), good[10:]...)},
		{"not after before 1970", append(append(bytes.Clone(good[:10]), 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xfb), good[18:]...)},
		{"key id length past the end", at(kidAt, 0xff)},
		{"key id length 0", at(kidAt, 0)},
		{"key id not a number", at(kidAt+1, 'x')},
		// 1073741825 to 3073741825: bit 31 set, a server's range.
		{"key id outside the gateways' range", at(kidAt+1, '3')},
		{"key length too long", at(derLenAt+1, good[derLenAt+1]+1)},
		{"key length too short", at(derLenAt+1, good[derLenAt+1]-1)},
		{"key not DER", withDER([]byte{1, 2, 3})},
		{"key DER in long form", withDER(longForm)},
		{"identity entry under the token use", idp},
		{"too long", append(bytes.Clone(good), make([]byte, maxPayloadSize)...)},
	}
	for _, c := range cases {
		if e, err := Decode(c.p); !errors.Is(err, ErrMalformed) {
			t.Errorf("%s: Decode = %+v, %v; want ErrMalformed", c.name, e, err)
		}
	}
}

// Verify takes an entry the ring signed, for the use asked, and says which
// ring key signed it. It refuses an entry for the other use, an entry
// signed by any key the ring does not hold (a key the orchestrator adds),
// a changed byte, another kind's signature over a good payload, and a
// good signature over a bad payload.
func TestVerify(t *testing.T) {
	root, roots := ring(t, 1)
	other, _ := ring(t, 2)
	tok, id := tokenEntry(), identityEntry(t)

	signedTok, err := Sign(root, tok)
	if err != nil {
		t.Fatal(err)
	}
	signedID, err := Sign(root, id)
	if err != nil {
		t.Fatal(err)
	}
	appr := approvalEntry()
	signedAppr, err := Sign(root, appr)
	if err != nil {
		t.Fatal(err)
	}
	wantRoot, err := signing.KeyID(root.Public())
	if err != nil {
		t.Fatal(err)
	}
	for _, c := range []struct {
		signed []byte
		use    Use
		want   Entry
	}{{signedTok, UseSandboxToken, tok}, {signedID, UseCloudIdentity, id}, {signedAppr, UseApproval, appr}} {
		got, by, err := Verify(roots, c.use, c.signed)
		if err != nil || !equalEntry(got, c.want) || by != wantRoot {
			t.Fatalf("Verify(%s) = %+v, %s, %v", c.use, got, by, err)
		}
	}

	added, err := Sign(other, tok)
	if err != nil {
		t.Fatal(err)
	}
	payload, err := Encode(tok)
	if err != nil {
		t.Fatal(err)
	}
	otherKind, err := signing.Sign(root, signing.KindFleetTicket, payload)
	if err != nil {
		t.Fatal(err)
	}
	badPayload, err := signing.Sign(root, signing.KindSigningKey, []byte("not an entry"))
	if err != nil {
		t.Fatal(err)
	}
	changed := bytes.Clone(signedTok)
	changed[len(changed)-70] ^= 1 // a byte of the payload

	cases := []struct {
		name   string
		signed []byte
		use    Use
		want   error
	}{
		{"token entry asked as identity", signedTok, UseCloudIdentity, ErrWrongUse},
		{"identity entry asked as token", signedID, UseSandboxToken, ErrWrongUse},
		// An approval key never enters the sandbox-token key set, nor a
		// sandbox-token key the approval one: each signs only its own kind.
		{"approval entry asked as token", signedAppr, UseSandboxToken, ErrWrongUse},
		{"token entry asked as approval", signedTok, UseApproval, ErrWrongUse},
		{"identity entry asked as approval", signedID, UseApproval, ErrWrongUse},
		{"signed by a key the ring does not hold", added, UseSandboxToken, signing.ErrUnknownKey},
		{"a changed byte", changed, UseSandboxToken, signing.ErrBadSignature},
		{"another kind", otherKind, UseSandboxToken, signing.ErrWrongKind},
		{"a signed payload that is no entry", badPayload, UseSandboxToken, ErrMalformed},
		{"empty", nil, UseSandboxToken, signing.ErrMalformed},
		{"truncated", signedTok[:len(signedTok)/2], UseSandboxToken, signing.ErrMalformed},
	}
	for _, c := range cases {
		if e, by, err := Verify(roots, c.use, c.signed); !errors.Is(err, c.want) || by != "" {
			t.Errorf("%s: Verify = %+v, %q, %v; want %v", c.name, e, by, err, c.want)
		}
	}

	// VerifyFor takes an entry of any use it names, with one check, and
	// refuses the rest as Verify does.
	both := []Use{UseSandboxToken, UseApproval}
	for _, c := range []struct {
		signed []byte
		want   Entry
	}{{signedTok, tok}, {signedAppr, appr}} {
		if got, by, err := VerifyFor(roots, both, c.signed); err != nil || !equalEntry(got, c.want) || by != wantRoot {
			t.Fatalf("VerifyFor(%s) = %+v, %s, %v", c.want.Use, got, by, err)
		}
	}
	for _, c := range []struct {
		name   string
		signed []byte
		uses   []Use
		want   error
	}{
		{"identity entry, gateway uses", signedID, both, ErrWrongUse},
		{"no use", signedTok, nil, ErrWrongUse},
		{"not signed by the ring", added, both, signing.ErrUnknownKey},
		{"a changed byte", changed, both, signing.ErrBadSignature},
		{"no entry", badPayload, both, ErrMalformed},
	} {
		if e, by, err := VerifyFor(roots, c.uses, c.signed); !errors.Is(err, c.want) || by != "" {
			t.Errorf("%s: VerifyFor = %+v, %q, %v; want %v", c.name, e, by, err, c.want)
		}
	}
}

func TestEntryHelpers(t *testing.T) {
	now := time.Unix(1_800_000_000, 0)
	tok, id := tokenEntry(), identityEntry(t)
	if appr := approvalEntry(); tok.Alg() != "EdDSA" || id.Alg() != "RS256" || appr.Alg() != "EdDSA" {
		t.Fatalf("Alg = %s, %s, %s", tok.Alg(), id.Alg(), appr.Alg())
	}
	// An approval kid has a sandbox token's form, but the use keeps it out
	// of the token key set.
	if _, ok := approvalEntry().TokenKeyID(); ok {
		t.Fatal("an approval entry has a sandbox-token kid")
	}
	if kid, ok := tok.TokenKeyID(); !ok || kid != 1<<30|1 {
		t.Fatalf("TokenKeyID = %d, %v", kid, ok)
	}
	if _, ok := id.TokenKeyID(); ok {
		t.Fatal("an identity entry has a token kid")
	}
	bad := tokenEntry()
	bad.KeyID = "x"
	if _, ok := bad.TokenKeyID(); ok {
		t.Fatal("a bad kid parsed")
	}
	// An identity entry whose kid would pass as a token kid: the use, not
	// the kid's form, keeps it out of the token key set.
	numeric := identityEntry(t)
	numeric.KeyID = "1073741825"
	if _, err := Encode(numeric); err != nil {
		t.Fatalf("an all-digit identity kid: %v", err)
	}
	if _, ok := numeric.TokenKeyID(); ok {
		t.Fatal("an identity entry with an all-digit kid has a token kid")
	}
	// GatewayKeyID reads both kinds of key a gateway makes, and no other.
	if kid, ok := approvalEntry().GatewayKeyID(); !ok || kid != 1<<30|2 {
		t.Fatalf("approval GatewayKeyID = %d, %v", kid, ok)
	}
	if kid, ok := tokenEntry().GatewayKeyID(); !ok || kid != 1<<30|1 {
		t.Fatalf("token GatewayKeyID = %d, %v", kid, ok)
	}
	if _, ok := numeric.GatewayKeyID(); ok {
		t.Fatal("an identity entry has a gateway kid")
	}
	if _, ok := bad.GatewayKeyID(); ok {
		t.Fatal("a bad kid parsed as a gateway kid")
	}
	for _, c := range []struct {
		notAfter time.Time
		live     bool
	}{{time.Time{}, true}, {now.Add(time.Second), true}, {now, false}, {now.Add(-time.Second), false}} {
		tok.NotAfter = c.notAfter
		if got := tok.Live(now); got != c.live {
			t.Errorf("Live with not after %v = %v, want %v", c.notAfter, got, c.live)
		}
	}
	for u, want := range map[Use]string{UseSandboxToken: "sandbox-token", UseCloudIdentity: "cloud-identity", UseApproval: "approval", 7: "use-7"} {
		if u.String() != want {
			t.Errorf("Use(%d).String() = %q, want %q", u, u.String(), want)
		}
	}
}

// Decode never panics, and what it takes encodes back to the same bytes.
func FuzzDecode(f *testing.F) {
	// A token entry and an identity one, so the RSA path of the
	// one-encoding rule is fuzzed too.
	for _, e := range []Entry{tokenEntry(), approvalEntry(), {Use: UseSandboxToken, KeyID: "2147483647", Generation: 2, NotAfter: time.Unix(9, 0), Public: tokenKey(4)},
		{Use: UseCloudIdentity, KeyID: "123", Generation: 5, NotAfter: time.Unix(9, 0), Public: &identityKey(f).PublicKey}} {
		p, err := Encode(e)
		if err != nil {
			f.Fatal(err)
		}
		f.Add(p)
	}
	f.Add([]byte{})
	f.Fuzz(func(t *testing.T, p []byte) {
		e, err := Decode(p)
		if err != nil {
			return
		}
		again, err := Encode(e)
		if err != nil || !bytes.Equal(again, p) {
			t.Fatalf("Decode took %x, Encode gives %x, %v", p, again, err)
		}
	})
}
