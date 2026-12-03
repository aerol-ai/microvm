package main

import (
	"bytes"
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"encoding/asn1"
	"strings"
	"testing"
)

// cmsOptions shape the EnvelopedData buildCMS writes, as KMS might.
type cmsOptions struct {
	ber        bool // indefinite lengths and the content in parts
	originator bool // an (empty) originatorInfo
	alg        asn1.ObjectIdentifier
	ivLen      int
	badPad     bool
}

// tlv writes one element, definite or (constructed) indefinite.
func tlv(tag byte, content []byte, indefinite bool) []byte {
	if indefinite {
		return append(append([]byte{tag, 0x80}, content...), 0, 0)
	}
	n := len(content)
	switch {
	case n < 0x80:
		return append([]byte{tag, byte(n)}, content...)
	case n < 0x100:
		return append([]byte{tag, 0x81, byte(n)}, content...)
	default:
		return append([]byte{tag, 0x82, byte(n >> 8), byte(n)}, content...)
	}
}

func oidBytes(oid asn1.ObjectIdentifier) []byte {
	b, _ := asn1.Marshal(oid)
	return b
}

// buildCMS is what KMS returns in CiphertextForRecipient: plain encrypted
// to pub.
func buildCMS(t testing.TB, pub *rsa.PublicKey, plain []byte, o cmsOptions) []byte {
	t.Helper()
	if o.alg == nil {
		o.alg = oidAES256CBC
	}
	if o.ivLen == 0 {
		o.ivLen = 16
	}
	cek := make([]byte, 32)
	iv := make([]byte, max(o.ivLen, 16))
	_, _ = rand.Read(cek)
	_, _ = rand.Read(iv)
	pad := aes.BlockSize - len(plain)%aes.BlockSize
	padded := append(append([]byte(nil), plain...), bytes.Repeat([]byte{byte(pad)}, pad)...)
	if o.badPad {
		padded[len(padded)-1] = 0
	}
	block, _ := aes.NewCipher(cek)
	ct := make([]byte, len(padded))
	cipher.NewCBCEncrypter(block, iv[:16]).CryptBlocks(ct, padded)
	ek, err := rsa.EncryptOAEP(sha256.New(), rand.Reader, pub, cek, nil)
	if err != nil {
		t.Fatal(err)
	}
	ind := o.ber
	seq := func(parts ...[]byte) []byte { return tlv(0x30, bytes.Join(parts, nil), ind) }
	ktri := seq(
		tlv(0x02, []byte{2}, false),
		tlv(0x80, []byte("subject key id"), false),
		seq(oidBytes(asn1.ObjectIdentifier{1, 2, 840, 113549, 1, 1, 7})),
		tlv(0x04, ek, false),
	)
	var content []byte
	if o.ber {
		half := len(ct) / 2 / aes.BlockSize * aes.BlockSize
		content = tlv(0xa0, append(tlv(0x04, ct[:half], false), tlv(0x04, ct[half:], false)...), true)
	} else {
		content = tlv(0x80, ct, false)
	}
	eci := seq(oidBytes(oidData), seq(oidBytes(o.alg), tlv(0x04, iv[:o.ivLen], false)), content)
	parts := [][]byte{tlv(0x02, []byte{2}, false)}
	if o.originator {
		parts = append(parts, tlv(0xa0, nil, false))
	}
	parts = append(parts, tlv(0x31, ktri, ind), eci)
	return seq(oidBytes(oidEnvelopedData), tlv(0xa0, seq(parts...), ind))
}

func TestOpenCMS(t *testing.T) {
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	plain := bytes.Repeat([]byte{0x42}, 64)
	for name, o := range map[string]cmsOptions{"DER": {}, "BER": {ber: true}, "an originatorInfo": {originator: true}} {
		got, err := openCMS(key, buildCMS(t, &key.PublicKey, plain, o))
		if err != nil || !bytes.Equal(got, plain) {
			t.Errorf("%s: %x, %v", name, got, err)
		}
	}
	other, _ := rsa.GenerateKey(rand.Reader, 2048)
	good := buildCMS(t, &key.PublicKey, plain, cmsOptions{})
	for name, tc := range map[string]struct {
		raw  []byte
		want string
	}{
		"another key's":        {buildCMS(t, &other.PublicKey, plain, cmsOptions{}), "not encrypted to this guest's key"},
		"AES-128":              {buildCMS(t, &key.PublicKey, plain, cmsOptions{alg: asn1.ObjectIdentifier{2, 16, 840, 1, 101, 3, 4, 1, 2}}), "not AES-256-CBC"},
		"a short IV":           {buildCMS(t, &key.PublicKey, plain, cmsOptions{ivLen: 8}), "IV"},
		"bad padding":          {buildCMS(t, &key.PublicKey, plain, cmsOptions{badPad: true}), "padding"},
		"empty":                {nil, "cut short"},
		"trailing bytes":       {append(append([]byte(nil), good...), 0), "not one SEQUENCE"},
		"not enveloped data":   {tlv(0x30, append(oidBytes(oidData), tlv(0xa0, nil, false)...), false), "not envelopedData"},
		"a cut answer":         {good[:len(good)-20], "cut short"},
		"too large":            {make([]byte, berMaxSize+1), "over"},
		"a multi-byte tag":     {[]byte{0x1f, 0x01, 0x00}, "multi-byte tag"},
		"a long length":        {[]byte{0x30, 0x85, 1, 2, 3, 4, 5}, "length too long"},
		"indefinite primitive": {[]byte{0x04, 0x80, 0, 0}, "indefinite length on a primitive"},
	} {
		if _, err := openCMS(key, tc.raw); err == nil || !strings.Contains(err.Error(), tc.want) {
			t.Errorf("%s: %v, want %q", name, err, tc.want)
		}
	}
	deep := []byte{}
	for i := 0; i < berMaxDepth+2; i++ {
		deep = append(deep, 0x30, 0x80)
	}
	if _, _, err := berRead(deep, 0); err == nil {
		t.Error("nesting past the bound was read")
	}
}
