package attestbox

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"encoding/pem"
	"errors"
	"os"
	"strings"
	"testing"
)

func newKey(t *testing.T, bits int) (*rsa.PrivateKey, []byte) {
	t.Helper()
	k, err := rsa.GenerateKey(rand.Reader, bits)
	if err != nil {
		t.Fatal(err)
	}
	spki, err := x509.MarshalPKIXPublicKey(&k.PublicKey)
	if err != nil {
		t.Fatal(err)
	}
	return k, spki
}

func TestSealOpen(t *testing.T) {
	k, spki := newKey(t, 2048)
	box, err := Seal(rand.Reader, spki, []byte("the token"))
	if err != nil {
		t.Fatal(err)
	}
	if bytes.Contains(box, []byte("the token")) {
		t.Fatal("the box holds the secret in the clear")
	}
	got, err := Open(k, box)
	if err != nil || string(got) != "the token" {
		t.Fatalf("Open = %q, %v", got, err)
	}
	// Another guest's key opens nothing.
	other, _ := newKey(t, 2048)
	if _, err := Open(other, box); !errors.Is(err, ErrBox) || !strings.Contains(err.Error(), "not this guest's") {
		t.Errorf("Open with another key = %v", err)
	}
	// Any changed byte is refused: the key, the nonce, the ciphertext.
	for _, i := range []int{6, len(box) - 30, len(box) - 1} {
		bad := bytes.Clone(box)
		bad[i] ^= 1
		if _, err := Open(k, bad); !errors.Is(err, ErrBox) {
			t.Errorf("a box changed at byte %d opened: %v", i, err)
		}
	}
	for name, bad := range map[string][]byte{
		"empty":       nil,
		"not a box":   []byte("XX01aaaa"),
		"cut short":   box[:300],
		"long length": append([]byte("AB01\xff\xff"), box[6:]...),
	} {
		if _, err := Open(k, bad); !errors.Is(err, ErrBox) {
			t.Errorf("%s: Open = %v", name, err)
		}
	}
}

func TestSealRefuses(t *testing.T) {
	_, spki := newKey(t, 2048)
	ec, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	ecSPKI, _ := x509.MarshalPKIXPublicKey(&ec.PublicKey)
	_, small := newKey(t, 1024)
	for name, tc := range map[string]struct {
		spki, secret []byte
		want         string
	}{
		"not DER":          {[]byte("x"), []byte("s"), "not a SubjectPublicKeyInfo"},
		"an EC key":        {ecSPKI, []byte("s"), "not RSA"},
		"a short RSA key":  {small, []byte("s"), "1024 bits"},
		"no secret":        {spki, nil, "a secret of 0 bytes"},
		"too large secret": {spki, make([]byte, MaxSecret+1), "a secret of"},
	} {
		if _, err := Seal(rand.Reader, tc.spki, tc.secret); !errors.Is(err, ErrBox) || !strings.Contains(err.Error(), tc.want) {
			t.Errorf("%s: Seal = %v, want %q", name, err, tc.want)
		}
	}
	if _, err := Seal(bytes.NewReader(nil), spki, []byte("s")); err == nil {
		t.Error("Seal with no randomness succeeded")
	}
	// Randomness that runs out after the AES key, or after the RSA
	// padding: no box either way, never one with a zero nonce.
	for _, n := range []int{keyBytes, keyBytes + 32} {
		r := bytes.NewReader(bytes.Repeat([]byte{7}, n))
		if box, err := Seal(r, spki, []byte("s")); err == nil {
			t.Errorf("Seal with %d random bytes = %d-byte box", n, len(box))
		}
	}
}

// A box whose wrapped key is not an AES-256 key is refused before any
// decryption.
func TestOpenRefusesAShortKey(t *testing.T) {
	k, _ := newKey(t, 2048)
	wrapped, err := rsa.EncryptOAEP(sha256.New(), rand.Reader, &k.PublicKey, make([]byte, 16), nil)
	if err != nil {
		t.Fatal(err)
	}
	box := binary.BigEndian.AppendUint16([]byte(magic), uint16(len(wrapped)))
	box = append(append(box, wrapped...), make([]byte, nonceSize+32)...)
	if _, err := Open(k, box); !errors.Is(err, ErrBox) || !strings.Contains(err.Error(), "16-byte key") {
		t.Fatalf("Open = %v", err)
	}
}

// vector is testdata/vector.json: a key, a box sealed to it and its
// secret. The guest's init opens the same box with its own copy of Open
// (cmd/aerolvm-guest-init release_test.go).
type vector struct {
	KeyPEM string `json:"key_pem"`
	Box    string `json:"box"`
	Secret string `json:"secret"`
}

func TestVector(t *testing.T) {
	raw, err := os.ReadFile("testdata/vector.json")
	if os.Getenv("ATTESTBOX_WRITE_VECTOR") == "1" {
		k, spki := newKey(t, 2048)
		box, err := Seal(rand.Reader, spki, []byte("a sealed cloud-identity token"))
		if err != nil {
			t.Fatal(err)
		}
		der, _ := x509.MarshalPKCS8PrivateKey(k)
		raw, _ = json.MarshalIndent(vector{
			KeyPEM: string(pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: der})),
			Box:    base64.StdEncoding.EncodeToString(box), Secret: "a sealed cloud-identity token",
		}, "", "  ")
		if err := os.WriteFile("testdata/vector.json", append(raw, '\n'), 0o644); err != nil {
			t.Fatal(err)
		}
	} else if err != nil {
		t.Fatal(err)
	}
	var v vector
	if err := json.Unmarshal(raw, &v); err != nil {
		t.Fatal(err)
	}
	block, _ := pem.Decode([]byte(v.KeyPEM))
	key, err := x509.ParsePKCS8PrivateKey(block.Bytes)
	if err != nil {
		t.Fatal(err)
	}
	box, _ := base64.StdEncoding.DecodeString(v.Box)
	got, err := Open(key.(*rsa.PrivateKey), box)
	if err != nil || string(got) != v.Secret {
		t.Fatalf("the vector opens to %q, %v", got, err)
	}
}
