package fleetticket

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"encoding/base64"
	"strings"
	"testing"
)

// A region key as AWS KMS GetPublicKey gives it is taken; anything else is
// refused by what is wrong with it.
func TestParseKey(t *testing.T) {
	pub := ed25519.NewKeyFromSeed(bytes.Repeat([]byte{7}, ed25519.SeedSize)).Public().(ed25519.PublicKey)
	der, err := x509.MarshalPKIXPublicKey(pub)
	if err != nil {
		t.Fatal(err)
	}
	p256, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	ecDER, _ := x509.MarshalPKIXPublicKey(p256.Public())
	// The identity point: a key of small order, which would let a
	// signature verify without any private key.
	smallOrder, _ := x509.MarshalPKIXPublicKey(ed25519.PublicKey(append([]byte{1}, make([]byte, 31)...)))
	for _, tc := range []struct {
		name, raw, wantErr string
	}{
		{name: "a KMS key", raw: base64.StdEncoding.EncodeToString(der)},
		{name: "not base64", raw: "%%%", wantErr: "not base64"},
		{name: "not DER", raw: base64.StdEncoding.EncodeToString([]byte("raw bytes")), wantErr: "not a public key in DER"},
		{name: "a P-256 key", raw: base64.StdEncoding.EncodeToString(ecDER), wantErr: "need an Ed25519 key"},
		{name: "a key of small order", raw: base64.StdEncoding.EncodeToString(smallOrder), wantErr: "signing:"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			got, err := ParseKey(tc.raw)
			if tc.wantErr != "" {
				if err == nil || !strings.Contains(err.Error(), tc.wantErr) {
					t.Fatalf("err = %v, want %q", err, tc.wantErr)
				}
				return
			}
			if err != nil || !got.Equal(pub) {
				t.Fatalf("ParseKey = %x, %v; want %x", got, err, pub)
			}
		})
	}
}
