// Package nsm asks a Nitro VM's Security Module for an attestation
// document: the agent's half of a confidential sandbox's token refresh
// (plans/security-gaps-m1-m4.md §5.2 point 4; eng review D7, D12). The
// measured init (cmd/aerolvm-guest-init nsm.go) writes the same request
// with the standard library only; TestRequestMatchesTheInit keeps the two
// byte for byte the same.
//
// The NSM speaks CBOR in the shape of AWS's aws-nitro-enclaves-nsm-api:
// a request is a map of one pair, the variant's name to a map of its
// fields. The answer goes back to the server whole, which checks it
// (pkg/nitroattest); nothing here reads it beyond its size.
package nsm

import "errors"

// Device is the NSM's device in the guest: the init moves /dev into the
// sandbox's root, so the agent finds it there.
const Device = "/dev/nsm"

// The NSM driver's limits on one request and one answer.
const (
	maxRequest  = 0x1000
	maxResponse = 0x3000
)

// ErrUnavailable is a host or guest with no NSM: not a Nitro VM, or
// another operating system.
var ErrUnavailable = errors.New("nsm: no Nitro Security Module here")

// AttestationRequest is the request for a document on nonce, carrying pub
// (a SubjectPublicKeyInfo, DER), which the server seals its answer to:
//
//	{"Attestation": {"user_data": null, "nonce": <nonce, or null>, "public_key": <pub, or null>}}
func AttestationRequest(nonce, pub []byte) []byte {
	r := []byte{0xA1} // a map with one pair
	r = cborText(r, "Attestation")
	r = append(r, 0xA3) // a map with three pairs
	r = cborText(r, "user_data")
	r = append(r, 0xF6) // null
	r = cborText(r, "nonce")
	if len(nonce) == 0 {
		r = append(r, 0xF6)
	} else {
		r = cborBytes(r, nonce)
	}
	r = cborText(r, "public_key")
	if len(pub) == 0 {
		return append(r, 0xF6)
	}
	return cborBytes(r, pub)
}

// Attest asks the NSM for a document on nonce with pub and returns its
// whole answer.
func Attest(nonce, pub []byte) ([]byte, error) {
	return call(AttestationRequest(nonce, pub))
}

func cborText(b []byte, s string) []byte { return append(cborHead(b, 3, len(s)), s...) }

func cborBytes(b, data []byte) []byte { return append(cborHead(b, 2, len(data)), data...) }

// cborHead appends a CBOR item head. Lengths here are below 65536 (the
// request is at most maxRequest bytes).
func cborHead(b []byte, major byte, n int) []byte {
	switch {
	case n < 24:
		return append(b, major<<5|byte(n))
	case n < 256:
		return append(b, major<<5|24, byte(n))
	default:
		return append(b, major<<5|25, byte(n>>8), byte(n))
	}
}
