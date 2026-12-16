package cloudidentity

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"errors"
	"math/big"
	"strings"
	"testing"
	"time"

	jose "github.com/go-jose/go-jose/v4"
)

func TestValidMinRole(t *testing.T) {
	for _, r := range []string{"runner", "admin"} {
		if !ValidMinRole(r) {
			t.Errorf("ValidMinRole(%q) = false", r)
		}
	}
	for _, r := range []string{"", "viewer", "auditor", "Runner", "admin "} {
		if ValidMinRole(r) {
			t.Errorf("ValidMinRole(%q) = true", r)
		}
	}
}

func TestPublishedOrdersRetiredKeysByWhenTheyStopped(t *testing.T) {
	k := keys(t, 3)
	now := time.Unix(1_800_000_000, 0)
	active := record(t, k[0], now)
	older := withRetired(record(t, k[1], now), now.Add(-2*time.Hour).UnixNano()+1)
	newer := withRetired(record(t, k[2], now), now.Add(-time.Minute).UnixNano())
	// Same rank (both retired, still inside the window): the newer
	// retirement is listed first.
	pub := (KeySet{Keys: []KeyRecord{active, older, newer}}).Published(now)
	if len(pub) != 3 || pub[0].ID != active.ID || pub[1].ID != newer.ID || pub[2].ID != older.ID {
		t.Fatalf("published = %v", ids(pub))
	}
}

func TestWithPendingAndPromoteRejectAnInvalidResult(t *testing.T) {
	k := keys(t, 3)
	now := time.Unix(1_800_000_000, 0)
	a, b := record(t, k[0], now), record(t, k[1], now)
	next := record(t, k[2], now)
	next.NotBeforeUnixNano = now.Add(time.Hour).UnixNano()
	// Two active keys stay active; adding a next key does not repair that.
	if _, err := (KeySet{Keys: []KeyRecord{a, b}}).WithPending(next, now); err == nil {
		t.Fatal("a set with two active keys was accepted")
	}
	pending := record(t, k[1], now)
	pending.NotBeforeUnixNano = now.Add(-time.Hour).UnixNano()
	// after reuses the active key's id. Promote retires that key and keeps
	// it, then appends after: the id is in the set twice.
	after := a.Clone()
	after.NotBeforeUnixNano = now.Add(time.Hour).UnixNano()
	after.RetiredUnixNano = 0
	if _, err := (KeySet{Keys: []KeyRecord{a, pending}}).Promote(after, now); err == nil {
		t.Fatal("a promotion that repeats a key id was accepted")
	}
}

func TestKeyParsingEdges(t *testing.T) {
	// Go 1.26 ignores the reader passed to rsa.GenerateKey unless this is
	// set, so the generate error would otherwise never run.
	t.Setenv("GODEBUG", "cryptocustomrand=1")
	if _, err := GenerateKey(brokenRand{}); err == nil {
		t.Fatal("a key was generated with no entropy")
	}
	if _, err := KeyID(&rsa.PublicKey{}); err == nil {
		t.Fatal("a key with no modulus got an id")
	}
	weak, err := rsa.GenerateKey(rand.Reader, 1024)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := NewKeyRecord(weak, time.Now(), fakeSeal); !errors.Is(err, ErrWeakKey) {
		t.Fatalf("weak key record: %v", err)
	}
	if _, err := NewKeyRecord(&rsa.PrivateKey{}, time.Now(), fakeSeal); err == nil {
		t.Fatal("a key with no public half was recorded")
	}
	der, err := x509.MarshalPKCS8PrivateKey(weak)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := ParsePrivateKey(der); !errors.Is(err, ErrWeakKey) {
		t.Fatalf("weak PKCS8: %v", err)
	}
	ec, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	ecDER, err := x509.MarshalPKCS8PrivateKey(ec)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := ParsePrivateKey(ecDER); err == nil || errors.Is(err, ErrWeakKey) {
		t.Fatalf("an EC key parsed as RSA: %v", err)
	}
	pubRaw, err := (&jose.JSONWebKey{Key: &weak.PublicKey}).MarshalJSON()
	if err != nil {
		t.Fatal(err)
	}
	if _, err := parsePublicJWK(pubRaw); !errors.Is(err, ErrWeakKey) {
		t.Fatalf("weak public JWK: %v", err)
	}
	ecRaw, err := (&jose.JSONWebKey{Key: &ec.PublicKey}).MarshalJSON()
	if err != nil {
		t.Fatal(err)
	}
	if _, err := parsePublicJWK(ecRaw); err == nil {
		t.Fatal("an EC public JWK parsed as RSA")
	}
	// A modulus large enough to pass the floor, and no private half:
	// encoding the private key is what fails.
	n := new(big.Int).Lsh(big.NewInt(1), KeyBits)
	broken := &rsa.PrivateKey{PublicKey: rsa.PublicKey{N: n, E: 65537}}
	if _, err := MarshalPrivateKey(broken); err == nil {
		t.Fatal("a private key with no exponent was encoded")
	}
	if _, err := NewKeyRecord(broken, time.Now(), fakeSeal); err == nil {
		t.Fatal("a private key with no exponent was recorded")
	}
}

func TestVerifyRejectsShapeTheSignatureDoesNot(t *testing.T) {
	k := keys(t, 1)[0]
	kid, err := KeyID(&k.PublicKey)
	if err != nil {
		t.Fatal(err)
	}
	jwk, err := PublicJWK(&k.PublicKey, kid)
	if err != nil {
		t.Fatal(err)
	}
	jwks, err := json.Marshal(map[string]any{"keys": []json.RawMessage{jwk}})
	if err != nil {
		t.Fatal(err)
	}
	signer, err := jose.NewSigner(jose.SigningKey{Algorithm: jose.RS256, Key: k},
		(&jose.SignerOptions{}).WithType("JWT").WithHeader(jose.HeaderKey("kid"), kid))
	if err != nil {
		t.Fatal(err)
	}
	// A signature over JSON that is not an object: verification succeeds
	// and the claims do not parse.
	signed, err := signer.Sign([]byte("[]"))
	if err != nil {
		t.Fatal(err)
	}
	raw, err := signed.CompactSerialize()
	if err != nil {
		t.Fatal(err)
	}
	if _, err := Verify(raw, jwks, time.Now()); err == nil || !bytes.Contains([]byte(err.Error()), []byte("claims")) {
		t.Fatalf("array payload: %v", err)
	}
	// No signatures: the parser accepts the JSON general form, and a token
	// must carry exactly one.
	none := `{"payload":"e30","signatures":[]}`
	if _, err := Verify(none, jwks, time.Now()); err == nil {
		t.Fatal("a token with no signature verified")
	}
	// Two signatures parse. A token is one signature; the check is that
	// count, before either signature is verified.
	protected := base64.RawURLEncoding.EncodeToString([]byte(`{"alg":"RS256"}`))
	sig := base64.RawURLEncoding.EncodeToString([]byte("not-a-real-signature"))
	payload := base64.RawURLEncoding.EncodeToString([]byte(`{}`))
	two := `{"payload":"` + payload + `","signatures":[{"protected":"` + protected + `","signature":"` + sig + `"},{"protected":"` + protected + `","signature":"` + sig + `"}]}`
	if _, err := Verify(two, jwks, time.Now()); err == nil || !strings.Contains(err.Error(), "exactly one") {
		t.Fatalf("two signatures: %v", err)
	}
}

// brokenRand is a reader the key generator cannot draw from.
type brokenRand struct{}

func (brokenRand) Read([]byte) (int, error) { return 0, errors.New("no entropy") }
