package main

import (
	"bytes"
	"crypto/aes"
	"crypto/cipher"
	"crypto/rsa"
	"crypto/sha256"
	"encoding/asn1"
	"errors"
	"fmt"
)

// AWS KMS answers an attested call with CiphertextForRecipient: the
// plaintext in a CMS EnvelopedData (RFC 5652) for the public key of the
// attestation document. One KeyTransRecipientInfo carries the content key,
// encrypted with RSAES-OAEP and SHA-256 to that key; the content is
// AES-256-CBC with a 16-byte IV. AWS's own enclave SDK reads it as BER,
// definite or indefinite lengths, the encrypted content as one primitive
// [0] or as [0] constructed from octet strings
// (aws-nitro-enclaves-sdk-c source/cms.c); so does this reader. It is
// enough for that answer and refuses anything else.

var (
	oidEnvelopedData = asn1.ObjectIdentifier{1, 2, 840, 113549, 1, 7, 3}
	oidData          = asn1.ObjectIdentifier{1, 2, 840, 113549, 1, 7, 1}
	oidAES256CBC     = asn1.ObjectIdentifier{2, 16, 840, 1, 101, 3, 4, 1, 42}
)

// berMaxDepth bounds nesting; berMaxSize bounds the input: a key's answer
// is a few hundred bytes, KMS's limit is 6 KiB.
const (
	berMaxDepth = 16
	berMaxSize  = 64 << 10
)

// berTLV is one BER element: its tag byte, whether it is constructed, and
// its content (for an indefinite length, the content up to the end of
// contents).
type berTLV struct {
	tag         byte
	constructed bool
	content     []byte
}

// berRead reads one element from b and returns it and what follows.
func berRead(b []byte, depth int) (berTLV, []byte, error) {
	if depth > berMaxDepth {
		return berTLV{}, nil, errors.New("nested too deep")
	}
	if len(b) < 2 {
		return berTLV{}, nil, errors.New("cut short")
	}
	tag := b[0]
	if tag&0x1f == 0x1f {
		return berTLV{}, nil, errors.New("a multi-byte tag")
	}
	el := berTLV{tag: tag, constructed: tag&0x20 != 0}
	l := b[1]
	b = b[2:]
	switch {
	case l < 0x80:
		if int(l) > len(b) {
			return berTLV{}, nil, errors.New("cut short")
		}
		el.content = b[:l]
		return el, b[l:], nil
	case l == 0x80:
		// Indefinite: constructed only, ends with two zero bytes.
		if !el.constructed {
			return berTLV{}, nil, errors.New("an indefinite length on a primitive element")
		}
		start := b
		for {
			if len(b) >= 2 && b[0] == 0 && b[1] == 0 {
				el.content = start[:len(start)-len(b)]
				return el, b[2:], nil
			}
			var err error
			if _, b, err = berRead(b, depth+1); err != nil {
				return berTLV{}, nil, err
			}
		}
	default:
		size := int(l & 0x7f)
		if size > 4 || len(b) < size {
			return berTLV{}, nil, errors.New("a length too long")
		}
		n := 0
		for _, c := range b[:size] {
			n = n<<8 | int(c)
		}
		b = b[size:]
		if n > len(b) {
			return berTLV{}, nil, errors.New("cut short")
		}
		el.content = b[:n]
		return el, b[n:], nil
	}
}

// berChildren reads every element of a constructed element's content.
func berChildren(el berTLV, depth int) ([]berTLV, error) {
	if !el.constructed {
		return nil, errors.New("not a constructed element")
	}
	var out []berTLV
	b := el.content
	for len(b) > 0 {
		child, rest, err := berRead(b, depth+1)
		if err != nil {
			return nil, err
		}
		out = append(out, child)
		b = rest
	}
	return out, nil
}

// berOID reads an OBJECT IDENTIFIER element.
func berOID(el berTLV) (asn1.ObjectIdentifier, error) {
	if el.tag != 0x06 {
		return nil, fmt.Errorf("tag %#x, not an OID", el.tag)
	}
	var oid asn1.ObjectIdentifier
	der := append([]byte{0x06, byte(len(el.content))}, el.content...)
	if len(el.content) > 127 {
		return nil, errors.New("an OID too long")
	}
	if _, err := asn1.Unmarshal(der, &oid); err != nil {
		return nil, err
	}
	return oid, nil
}

// berOctets reads an OCTET STRING, primitive or constructed (its parts
// joined), with the given tag (0x04 universal, 0x80 a context [0]).
func berOctets(el berTLV, tag byte, depth int) ([]byte, error) {
	if el.tag&^0x20 != tag {
		return nil, fmt.Errorf("tag %#x, want %#x", el.tag, tag)
	}
	if !el.constructed {
		return el.content, nil
	}
	parts, err := berChildren(el, depth)
	if err != nil {
		return nil, err
	}
	var out []byte
	for _, p := range parts {
		b, err := berOctets(p, 0x04, depth+1)
		if err != nil {
			return nil, err
		}
		out = append(out, b...)
	}
	return out, nil
}

// openCMS takes the plaintext out of an EnvelopedData for priv's public
// key.
func openCMS(priv *rsa.PrivateKey, raw []byte) ([]byte, error) {
	if len(raw) > berMaxSize {
		return nil, fmt.Errorf("%d bytes, over %d", len(raw), berMaxSize)
	}
	fail := func(what string, err error) error { return fmt.Errorf("the CMS %s: %w", what, err) }
	top, rest, err := berRead(raw, 0)
	if err != nil {
		return nil, fail("ContentInfo", err)
	}
	if len(rest) != 0 || top.tag != 0x30 {
		return nil, fail("ContentInfo", errors.New("not one SEQUENCE"))
	}
	ci, err := berChildren(top, 0)
	if err != nil || len(ci) != 2 {
		return nil, fail("ContentInfo", errors.New("not a type and content"))
	}
	if oid, err := berOID(ci[0]); err != nil || !oid.Equal(oidEnvelopedData) {
		return nil, fail("ContentInfo", fmt.Errorf("type %v, not envelopedData", oid))
	}
	if ci[1].tag != 0xa0 {
		return nil, fail("content", errors.New("not [0] EXPLICIT"))
	}
	inner, err := berChildren(ci[1], 1)
	if err != nil || len(inner) != 1 || inner[0].tag != 0x30 {
		return nil, fail("EnvelopedData", errors.New("not one SEQUENCE"))
	}
	ed, err := berChildren(inner[0], 2)
	if err != nil || len(ed) < 3 {
		return nil, fail("EnvelopedData", errors.New("fewer than three parts"))
	}
	// version, [0] originatorInfo (optional), recipientInfos SET,
	// encryptedContentInfo, [1] unprotectedAttrs (optional, ignored).
	i := 1
	if ed[i].tag == 0xa0 {
		i++
	}
	if i+1 >= len(ed) || ed[i].tag != 0x31 {
		return nil, fail("EnvelopedData", errors.New("no recipientInfos SET"))
	}
	recipients, err := berChildren(ed[i], 3)
	if err != nil || len(recipients) != 1 || recipients[0].tag != 0x30 {
		return nil, fail("recipientInfos", errors.New("not one KeyTransRecipientInfo"))
	}
	ktri, err := berChildren(recipients[0], 4)
	if err != nil || len(ktri) != 4 || ktri[2].tag != 0x30 {
		return nil, fail("KeyTransRecipientInfo", errors.New("not version, rid, algorithm and key"))
	}
	encryptedKey, err := berOctets(ktri[3], 0x04, 5)
	if err != nil {
		return nil, fail("encryptedKey", err)
	}
	eci, err := berChildren(ed[i+1], 3)
	if err != nil || len(eci) < 2 {
		return nil, fail("EncryptedContentInfo", errors.New("not a type and algorithm"))
	}
	if oid, err := berOID(eci[0]); err != nil || !oid.Equal(oidData) {
		return nil, fail("EncryptedContentInfo", fmt.Errorf("type %v, not data", oid))
	}
	alg, err := berChildren(eci[1], 4)
	if err != nil || len(alg) != 2 {
		return nil, fail("contentEncryptionAlgorithm", errors.New("not an OID and an IV"))
	}
	if oid, err := berOID(alg[0]); err != nil || !oid.Equal(oidAES256CBC) {
		return nil, fail("contentEncryptionAlgorithm", fmt.Errorf("%v, not AES-256-CBC", oid))
	}
	iv, err := berOctets(alg[1], 0x04, 5)
	if err != nil || len(iv) != aes.BlockSize {
		return nil, fail("IV", fmt.Errorf("%d bytes, want 16 (%v)", len(iv), err))
	}
	if len(eci) != 3 {
		return nil, fail("EncryptedContentInfo", errors.New("no encrypted content"))
	}
	ct, err := berOctets(eci[2], 0x80, 4)
	if err != nil {
		return nil, fail("encryptedContent", err)
	}
	if len(ct) == 0 || len(ct)%aes.BlockSize != 0 {
		return nil, fail("encryptedContent", fmt.Errorf("%d bytes, not whole AES blocks", len(ct)))
	}
	cek, err := rsa.DecryptOAEP(sha256.New(), nil, priv, encryptedKey, nil)
	if err != nil {
		return nil, fail("content key", errors.New("not encrypted to this guest's key"))
	}
	defer clear(cek)
	if len(cek) != 32 {
		return nil, fail("content key", fmt.Errorf("%d bytes, not AES-256's 32", len(cek)))
	}
	block, err := aes.NewCipher(cek)
	if err != nil {
		return nil, err
	}
	out := make([]byte, len(ct))
	cipher.NewCBCDecrypter(block, iv).CryptBlocks(out, ct)
	pad := int(out[len(out)-1])
	if pad == 0 || pad > aes.BlockSize || !bytes.Equal(out[len(out)-pad:], bytes.Repeat([]byte{byte(pad)}, pad)) {
		clear(out)
		return nil, fail("content", errors.New("bad padding"))
	}
	plain := append([]byte(nil), out[:len(out)-pad]...)
	clear(out)
	return plain, nil
}
