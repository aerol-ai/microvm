// Package nitroattest checks an AWS Nitro attestation document: the
// signed statement the Nitro Secure Module (NSM, /dev/nsm) of a Nitro
// Enclave or a confidential Nitro Sandbox gives of what the VM booted
// (plans/security-gaps-m1-m4.md §5.2 point 4, "the server-side document
// checker").
//
// A document is a COSE_Sign1 (RFC 9052) in CBOR whose payload is a map:
// the module's ID, the digest the PCRs use, a timestamp, the PCRs, the
// certificate that signed it, the chain of certificates from AWS's root to
// that one (cabundle), and the optional public key, user data and nonce
// the request carried. Verify checks all of it the way AWS's guide
// ("Verifying the root of trust") and the live check (integration-tests/
// k8s/m2/spb_attest.py) do:
//
//   - the COSE_Sign1 shape, with ES384 as the only signature algorithm;
//   - the chain: cabundle's first certificate is AWS Nitro Enclaves
//     Root-G1, compared by its full SHA-256 fingerprint (RootG1SHA256),
//     and the signing certificate chains to it through the rest, every
//     certificate in date at the document's own timestamp;
//   - the ES384 signature, by the signing certificate's key;
//   - the digest is SHA384;
//   - the timestamp is within the caller's window;
//   - the nonce is the one the caller sent;
//   - PCR0 is not all zeros (a debug-mode VM's are), and every PCR the
//     caller pins equals its value.
//
// Every failure is an *Error naming the check (CheckOf), so a caller can
// record why without keeping the message, which may quote the document.
package nitroattest

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/sha256"
	"crypto/sha512"
	"crypto/x509"
	"encoding/hex"
	"errors"
	"fmt"
	"math"
	"math/big"
	"regexp"
	"slices"
	"time"
)

// RootG1SHA256 is the SHA-256 fingerprint of the AWS Nitro Enclaves
// Root-G1 certificate, as AWS publishes it (Nitro Enclaves User Guide,
// "Verifying the root of trust"), in lower-case hex. Nitro Sandboxes on
// EC2 sign with the same root: the live check matched it against the
// certificate in AWS's own download and against every document's cabundle
// (plans/security-gaps-m1-m4.md §4.2, SP-B step 3b). It is pinned here, in
// the code, so no setting can point a check at another root.
const RootG1SHA256 = "641a0321a3e244efe456463195d606317ed7cdcc3c1756e09893f3c68f79bb5b"

// MaxClockSkew is how far a document's timestamp may fall outside the time
// its request took: the NSM's clock and this machine's are not the same
// clock. The live check allows the same two minutes (spb_guest.py
// SKEW_MS).
const MaxClockSkew = 2 * time.Minute

// MaxDocumentSize bounds a document. The NSM's answers are at most 16 KiB;
// a document on a real machine is about 4.5 KiB.
const MaxDocumentSize = 64 << 10

// Limits on the payload's parts (aws-nitro-enclaves-nsm-api: user data and
// nonce 512 bytes, public key 1024, 32 PCRs); a cabundle is a handful of
// certificates.
const (
	maxNonce     = 512
	maxUserData  = 512
	maxPublicKey = 1024
	maxPCRs      = 32
	maxCABundle  = 16
)

// coseES384 is COSE's algorithm ID for ECDSA with SHA-384 (RFC 9053): the
// only one the NSM signs with.
const coseES384 = -35

// Check names one of Verify's checks: the reason a document was refused.
type Check string

// The checks, in the order Verify makes them.
const (
	// CheckNSMError: the NSM answered an error, not a document
	// (FromNSMAnswer).
	CheckNSMError Check = "nsm_error"
	// CheckMalformed: not a COSE_Sign1 with ES384 over a document's
	// payload, or a part of the payload missing or of the wrong kind.
	CheckMalformed Check = "malformed"
	// CheckRoot: cabundle's first certificate is not the pinned root.
	CheckRoot Check = "root"
	// CheckChain: the signing certificate does not chain to the root
	// through cabundle.
	CheckChain Check = "chain"
	// CheckCertificateDates: a certificate in the chain was not in date
	// at the document's timestamp.
	CheckCertificateDates Check = "certificate_dates"
	// CheckSignature: the signature is not the signing certificate's.
	CheckSignature Check = "signature"
	// CheckDigest: the PCRs' digest is not SHA384.
	CheckDigest Check = "digest"
	// CheckTimestamp: the timestamp is outside the caller's window.
	CheckTimestamp Check = "timestamp"
	// CheckNonce: not the nonce the caller sent.
	CheckNonce Check = "nonce"
	// CheckDebugMode: PCR0 is all zeros, as in a VM started in debug mode,
	// whose measurements mean nothing.
	CheckDebugMode Check = "debug_mode"
	// CheckPCR: a pinned PCR has another value, or none.
	CheckPCR Check = "pcr"
)

// Error is a refused document: which check refused it, and why in words.
type Error struct {
	Check  Check
	Reason string
}

func (e *Error) Error() string {
	return fmt.Sprintf("attestation document refused (%s): %s", e.Check, e.Reason)
}

// CheckOf is the check that refused a document in err, or "" when err is
// not a refusal (nil, or a caller's mistake in Want).
func CheckOf(err error) Check {
	var e *Error
	if errors.As(err, &e) {
		return e.Check
	}
	return ""
}

func refuse(c Check, format string, args ...any) *Error {
	return &Error{Check: c, Reason: fmt.Sprintf(format, args...)}
}

// Want is what a document must show.
type Want struct {
	// Nonce is the nonce the request carried; required, so a document
	// made for another request cannot be played back.
	Nonce []byte
	// PCRs are the values the document's PCRs must have, by index. PCR0
	// is required: it names the image, and AWS warns never to trust a
	// document by PCR3 or PCR4 alone.
	PCRs map[int][]byte
	// NotBefore and NotAfter bound the document's timestamp; both are
	// required. A caller that sent the request at t0 and had the answer at
	// t1 passes t0 - MaxClockSkew and t1 + MaxClockSkew.
	NotBefore, NotAfter time.Time
	// RootSHA256 is the root's fingerprint in hex; empty is RootG1SHA256,
	// the only root a production caller uses. Tests pass the fingerprint
	// of a root of their own.
	RootSHA256 string
}

func (w Want) check() error {
	if len(w.Nonce) == 0 {
		return errors.New("nitroattest: Want has no nonce")
	}
	if len(w.Nonce) > maxNonce {
		return fmt.Errorf("nitroattest: Want's nonce is longer than %d bytes", maxNonce)
	}
	if w.NotBefore.IsZero() || w.NotAfter.IsZero() || w.NotAfter.Before(w.NotBefore) {
		return errors.New("nitroattest: Want has no timestamp window")
	}
	if p0, ok := w.PCRs[0]; !ok || allZero(p0) {
		return errors.New("nitroattest: Want pins no PCR0, or a PCR0 of all zeros")
	}
	for i, v := range w.PCRs {
		if len(v) != sha512.Size384 {
			return fmt.Errorf("nitroattest: Want's PCR%d is %d bytes, not SHA-384's 48", i, len(v))
		}
	}
	if w.RootSHA256 != "" && !sha256HexRE.MatchString(w.RootSHA256) {
		return errors.New("nitroattest: Want's RootSHA256 is not a SHA-256 in lower-case hex")
	}
	return nil
}

var sha256HexRE = regexp.MustCompile(`^[0-9a-f]{64}$`)

// Document is an attestation document's payload, as read.
type Document struct {
	ModuleID  string
	Digest    string
	Timestamp time.Time
	// PCRs by index.
	PCRs map[int][]byte
	// Certificate is the signing certificate (DER); CABundle the chain
	// from the root (first) towards it.
	Certificate []byte
	CABundle    [][]byte
	// The request's optional fields, nil when it carried none.
	PublicKey []byte
	UserData  []byte
	Nonce     []byte
}

// PCR is the PCR's value in hex, or "" when the document has none.
func (d *Document) PCR(index int) string {
	if d == nil {
		return ""
	}
	return hex.EncodeToString(d.PCRs[index])
}

// Verify checks doc, a document as the NSM gives it (the COSE_Sign1's
// CBOR; FromNSMAnswer takes it out of the NSM's answer), against want. It
// returns the document read and nil only if every check passed. A failed
// check is an *Error; once the payload was read, the document comes back
// with it, as read and NOT trusted, so a caller can record what it
// claimed. An error that is not an *Error is a mistake in want.
func Verify(doc []byte, want Want) (*Document, error) {
	if err := want.check(); err != nil {
		return nil, err
	}
	root := want.RootSHA256
	if root == "" {
		root = RootG1SHA256
	}
	msg, err := parseSign1(doc)
	if err != nil {
		return nil, err
	}
	d, err := parsePayload(msg.payload)
	if err != nil {
		return nil, err
	}
	// The chain first: it says whose key may sign.
	leaf, err := verifyChain(d, root)
	if err != nil {
		return d, err
	}
	if err := verifySignature(msg, leaf); err != nil {
		return d, err
	}
	if d.Digest != "SHA384" {
		return d, refuse(CheckDigest, "the PCRs' digest is %q, not SHA384", d.Digest)
	}
	if d.Timestamp.Before(want.NotBefore) || d.Timestamp.After(want.NotAfter) {
		return d, refuse(CheckTimestamp, "made at %s, outside %s to %s",
			d.Timestamp.UTC().Format(time.RFC3339Nano), want.NotBefore.UTC().Format(time.RFC3339Nano), want.NotAfter.UTC().Format(time.RFC3339Nano))
	}
	if !bytes.Equal(d.Nonce, want.Nonce) {
		return d, refuse(CheckNonce, "it carries another nonce than the one sent")
	}
	if p0, ok := d.PCRs[0]; ok && allZero(p0) {
		return d, refuse(CheckDebugMode, "PCR0 is all zeros: the VM runs in debug mode")
	}
	indexes := make([]int, 0, len(want.PCRs))
	for i := range want.PCRs {
		indexes = append(indexes, i)
	}
	slices.Sort(indexes)
	for _, i := range indexes {
		got, ok := d.PCRs[i]
		if !ok {
			return d, refuse(CheckPCR, "it has no PCR%d", i)
		}
		if !bytes.Equal(got, want.PCRs[i]) {
			return d, refuse(CheckPCR, "PCR%d is %x, want %x", i, got, want.PCRs[i])
		}
	}
	return d, nil
}

// FromNSMAnswer takes the document out of answer, the NSM's raw answer to
// an Attestation request: {"Attestation": {"document": <bytes>}}
// (aws-nitro-enclaves-nsm-api). The NSM's error answer, {"Error": <code>},
// is refused as CheckNSMError; anything else as CheckMalformed.
func FromNSMAnswer(answer []byte) ([]byte, error) {
	if len(answer) == 0 || len(answer) > MaxDocumentSize+64 {
		return nil, refuse(CheckMalformed, "an NSM answer of %d bytes", len(answer))
	}
	v, err := cborDecode(answer)
	if err != nil {
		return nil, refuse(CheckMalformed, "the NSM's answer is not CBOR: %v", err)
	}
	m, ok := v.(map[any]any)
	if !ok || len(m) != 1 {
		return nil, refuse(CheckMalformed, "the NSM's answer is not one variant")
	}
	if code, ok := m["Error"]; ok {
		if s, ok := code.(string); ok && nsmCodeRE.MatchString(s) {
			return nil, refuse(CheckNSMError, "the NSM answered the error %s", s)
		}
		return nil, refuse(CheckNSMError, "the NSM answered an error")
	}
	att, ok := m["Attestation"].(map[any]any)
	if !ok {
		return nil, refuse(CheckMalformed, "the NSM did not answer an Attestation")
	}
	doc, ok := att["document"].([]byte)
	if !ok || len(doc) == 0 {
		return nil, refuse(CheckMalformed, "the NSM's Attestation has no document")
	}
	return doc, nil
}

// nsmCodeRE is an NSM error code's shape (ErrorCode's variant names), the
// only form of it put in a message.
var nsmCodeRE = regexp.MustCompile(`^[A-Za-z]{1,64}$`)

// sign1 is a COSE_Sign1's parts: [protected, unprotected, payload,
// signature].
type sign1 struct {
	protected, payload, signature []byte
}

func parseSign1(doc []byte) (sign1, error) {
	if len(doc) == 0 || len(doc) > MaxDocumentSize {
		return sign1{}, refuse(CheckMalformed, "a document of %d bytes", len(doc))
	}
	v, err := cborDecode(doc)
	if err != nil {
		return sign1{}, refuse(CheckMalformed, "not CBOR: %v", err)
	}
	// COSE_Sign1 is tag 18; the NSM sends it untagged.
	if t, ok := v.(cborTag); ok {
		if t.tag != 18 {
			return sign1{}, refuse(CheckMalformed, "tag %d, not COSE_Sign1's 18", t.tag)
		}
		v = t.val
	}
	arr, ok := v.([]any)
	if !ok || len(arr) != 4 {
		return sign1{}, refuse(CheckMalformed, "not a COSE_Sign1 of four parts")
	}
	protected, ok1 := arr[0].([]byte)
	_, ok2 := arr[1].(map[any]any)
	payload, ok3 := arr[2].([]byte)
	signature, ok4 := arr[3].([]byte)
	if !ok1 || !ok2 || !ok3 || !ok4 {
		return sign1{}, refuse(CheckMalformed, "a COSE_Sign1 part of the wrong kind")
	}
	// Only the protected header is signed: the algorithm must be there,
	// and it must be ES384. A header that marks fields critical asks for
	// handling this reader does not do.
	h, err := cborDecode(protected)
	if err != nil {
		return sign1{}, refuse(CheckMalformed, "the protected header is not CBOR: %v", err)
	}
	hm, ok := h.(map[any]any)
	if !ok {
		return sign1{}, refuse(CheckMalformed, "the protected header is not a map")
	}
	if alg, ok := hm[uint64(1)].(int64); !ok || alg != coseES384 {
		return sign1{}, refuse(CheckMalformed, "the signature algorithm is %v, not ES384 (-35)", hm[uint64(1)])
	}
	if _, crit := hm[uint64(2)]; crit {
		return sign1{}, refuse(CheckMalformed, "the protected header marks fields critical")
	}
	if len(signature) != 2*48 {
		return sign1{}, refuse(CheckMalformed, "an ES384 signature of %d bytes, not 96", len(signature))
	}
	return sign1{protected: protected, payload: payload, signature: signature}, nil
}

func parsePayload(payload []byte) (*Document, error) {
	v, err := cborDecode(payload)
	if err != nil {
		return nil, refuse(CheckMalformed, "the payload is not CBOR: %v", err)
	}
	m, ok := v.(map[any]any)
	if !ok {
		return nil, refuse(CheckMalformed, "the payload is not a map")
	}
	for k := range m {
		if _, ok := k.(string); !ok {
			return nil, refuse(CheckMalformed, "a payload key that is not text")
		}
	}
	d := &Document{}
	var bad []string
	if s, ok := m["module_id"].(string); ok && s != "" {
		d.ModuleID = s
	} else {
		bad = append(bad, "module_id")
	}
	if s, ok := m["digest"].(string); ok {
		d.Digest = s
	} else {
		bad = append(bad, "digest")
	}
	if ms, ok := m["timestamp"].(uint64); ok && ms > 0 && ms <= math.MaxInt64 {
		d.Timestamp = time.UnixMilli(int64(ms)).UTC()
	} else {
		bad = append(bad, "timestamp")
	}
	if pcrs, ok := readPCRs(m["pcrs"]); ok {
		d.PCRs = pcrs
	} else {
		bad = append(bad, "pcrs")
	}
	if c, ok := m["certificate"].([]byte); ok && len(c) > 0 {
		d.Certificate = c
	} else {
		bad = append(bad, "certificate")
	}
	if bundle, ok := readCABundle(m["cabundle"]); ok {
		d.CABundle = bundle
	} else {
		bad = append(bad, "cabundle")
	}
	for _, f := range []struct {
		key string
		max int
		dst *[]byte
	}{{"public_key", maxPublicKey, &d.PublicKey}, {"user_data", maxUserData, &d.UserData}, {"nonce", maxNonce, &d.Nonce}} {
		switch x := m[f.key].(type) {
		case nil:
		case []byte:
			if len(x) > f.max {
				bad = append(bad, f.key)
			}
			*f.dst = x
		default:
			bad = append(bad, f.key)
		}
	}
	if len(bad) > 0 {
		return nil, refuse(CheckMalformed, "the payload's %v missing or of the wrong kind", bad)
	}
	return d, nil
}

// readPCRs is the pcrs map: at most maxPCRs, each index below 32 and each
// value a SHA-256, SHA-384 or SHA-512.
func readPCRs(v any) (map[int][]byte, bool) {
	m, ok := v.(map[any]any)
	if !ok || len(m) == 0 || len(m) > maxPCRs {
		return nil, false
	}
	out := make(map[int][]byte, len(m))
	for k, val := range m {
		i, ok1 := k.(uint64)
		b, ok2 := val.([]byte)
		if !ok1 || !ok2 || i >= maxPCRs || (len(b) != 32 && len(b) != 48 && len(b) != 64) {
			return nil, false
		}
		out[int(i)] = b
	}
	return out, true
}

func readCABundle(v any) ([][]byte, bool) {
	arr, ok := v.([]any)
	if !ok || len(arr) == 0 || len(arr) > maxCABundle {
		return nil, false
	}
	out := make([][]byte, 0, len(arr))
	for _, c := range arr {
		b, ok := c.([]byte)
		if !ok || len(b) == 0 {
			return nil, false
		}
		out = append(out, b)
	}
	return out, true
}

// verifyChain checks that cabundle starts at the root, by its full
// fingerprint, and that the signing certificate chains to it, every
// certificate in date at the document's timestamp, and returns the signing
// certificate.
func verifyChain(d *Document, rootSHA256 string) (*x509.Certificate, error) {
	sum := sha256.Sum256(d.CABundle[0])
	if got := hex.EncodeToString(sum[:]); got != rootSHA256 {
		return nil, refuse(CheckRoot, "the chain starts at a certificate with SHA-256 %s, not the pinned root %s", got, rootSHA256)
	}
	root, err := x509.ParseCertificate(d.CABundle[0])
	if err != nil {
		return nil, refuse(CheckRoot, "the root does not parse: %v", err)
	}
	roots := x509.NewCertPool()
	roots.AddCert(root)
	intermediates := x509.NewCertPool()
	for i, der := range d.CABundle[1:] {
		c, err := x509.ParseCertificate(der)
		if err != nil {
			return nil, refuse(CheckChain, "cabundle certificate %d does not parse: %v", i+1, err)
		}
		intermediates.AddCert(c)
	}
	leaf, err := x509.ParseCertificate(d.Certificate)
	if err != nil {
		return nil, refuse(CheckChain, "the signing certificate does not parse: %v", err)
	}
	_, err = leaf.Verify(x509.VerifyOptions{
		Roots:         roots,
		Intermediates: intermediates,
		CurrentTime:   d.Timestamp,
		KeyUsages:     []x509.ExtKeyUsage{x509.ExtKeyUsageAny},
	})
	var invalid x509.CertificateInvalidError
	if errors.As(err, &invalid) && invalid.Reason == x509.Expired {
		return nil, refuse(CheckCertificateDates, "%v", err)
	}
	if err != nil {
		return nil, refuse(CheckChain, "%v", err)
	}
	return leaf, nil
}

// verifySignature checks the COSE_Sign1's ES384 signature (r || s, 48
// bytes each) over its Sig_structure with the signing certificate's key.
func verifySignature(msg sign1, leaf *x509.Certificate) error {
	pub, ok := leaf.PublicKey.(*ecdsa.PublicKey)
	if !ok || pub.Curve != elliptic.P384() {
		return refuse(CheckSignature, "the signing certificate's key is not ECDSA P-384")
	}
	h := sha512.Sum384(sigStructure(msg.protected, msg.payload))
	r := new(big.Int).SetBytes(msg.signature[:48])
	s := new(big.Int).SetBytes(msg.signature[48:])
	if !ecdsa.Verify(pub, h[:], r, s) {
		return refuse(CheckSignature, "the signature does not verify with the signing certificate's key")
	}
	return nil
}

// sigStructure is what a COSE_Sign1 signs (RFC 9052 §4.4):
// ["Signature1", protected, external_aad (empty), payload], in CBOR.
func sigStructure(protected, payload []byte) []byte {
	b := cborHead(nil, 4, 4)
	b = cborHead(b, 3, uint64(len("Signature1")))
	b = append(b, "Signature1"...)
	b = cborHead(b, 2, uint64(len(protected)))
	b = append(b, protected...)
	b = cborHead(b, 2, 0)
	b = cborHead(b, 2, uint64(len(payload)))
	return append(b, payload...)
}

func allZero(b []byte) bool {
	for _, c := range b {
		if c != 0 {
			return false
		}
	}
	return true
}
