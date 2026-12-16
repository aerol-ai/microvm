package identitytest

import (
	"crypto"
	"crypto/rand"
	"errors"
	"io"
	"testing"

	jose "github.com/go-jose/go-jose/v4"
)

// stopTB turns Fatal into a panic so a helper's error branch can be
// reached without failing this test. The helpers stop at Fatal.
type stopTB struct{ testing.TB }

func (stopTB) Helper()               {}
func (stopTB) Fatal(...any)          { panic("fatal") }
func (stopTB) Fatalf(string, ...any) { panic("fatal") }
func (stopTB) Error(...any)          {}
func (stopTB) Errorf(string, ...any) {}
func (stopTB) Log(...any)            {}
func (stopTB) Logf(string, ...any)   {}
func (stopTB) Cleanup(func())        {}

func mustPanic(t *testing.T, fn func()) {
	t.Helper()
	defer func() {
		if recover() == nil {
			t.Fatal("helper returned")
		}
	}()
	fn()
}

// badKey is a signer go-jose does not know, so NewSigner refuses it.
type badKey struct{}

func (badKey) Public() crypto.PublicKey { return badKey{} }
func (badKey) Sign(io.Reader, []byte, crypto.SignerOpts) ([]byte, error) {
	return nil, errors.New("sign")
}

type boomReader struct{}

func (boomReader) Read([]byte) (int, error) { return 0, errors.New("no entropy") }

func TestMintAndKeyFailures(t *testing.T) {
	iss := New(t)
	claims := map[string]any{"sub": "u"}

	mustPanic(t, func() { (&Issuer{}).NewKey(stopTB{}, jose.HS256) })

	// GenerateKey only consults the reader when this is set.
	t.Setenv("GODEBUG", "cryptocustomrand=1")
	old := rand.Reader
	rand.Reader = boomReader{}
	t.Cleanup(func() { rand.Reader = old })
	mustPanic(t, func() { (&Issuer{}).NewKey(stopTB{}, jose.ES256) })

	mustPanic(t, func() {
		iss.MintWith(stopTB{}, claims, MintOptions{Key: &Key{Alg: jose.RS256, Private: badKey{}}})
	})
	mustPanic(t, func() {
		iss.MintWith(stopTB{}, map[string]any{"c": make(chan int)}, MintOptions{})
	})
	mustPanic(t, func() {
		iss.MintWith(stopTB{}, claims, MintOptions{Headers: map[jose.HeaderKey]any{"bad": make(chan int)}})
	})
	// HS256 refuses a key shorter than the hash, at sign time.
	mustPanic(t, func() { MintHMAC(stopTB{}, claims, []byte("short"), "k") })

	// RSA signing reads rand; put it back before a sign that must succeed
	// so only compact serialization fails.
	rand.Reader = old
	prev := compactSerialize
	compactSerialize = func(*jose.JSONWebSignature) (string, error) { return "", errors.New("compact") }
	t.Cleanup(func() { compactSerialize = prev })
	mustPanic(t, func() { iss.MintWith(stopTB{}, claims, MintOptions{}) })
	mustPanic(t, func() { MintHMAC(stopTB{}, claims, []byte("0123456789abcdef0123456789abcdef"), "k") })
}
