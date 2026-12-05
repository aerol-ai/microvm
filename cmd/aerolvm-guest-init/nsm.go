package main

import (
	"errors"
	"fmt"
	"time"
)

// The NSM's requests and answers are CBOR, in the shape of AWS's
// aws-nitro-enclaves-nsm-api (src/api/mod.rs): an enum serialized by
// serde_cbor, so a request with fields is a map of one pair, the variant
// name to a map of its fields, and an answer with no fields is the
// variant's name as a text string. Byte fields are CBOR byte strings
// (serde_bytes). The init writes the three requests it sends by hand and
// reads the answers with the small decoder below: it imports the standard
// library only (main.go says why).

// attestationRequest is the NSM's request for an attestation document,
// the same shape the SP-B spike's nsm-attest sent:
//
//	{"Attestation": {"user_data": null, "nonce": <nonce, or null when empty>, "public_key": <pub, or null>}}
//
// pub is the guest's own key (release.go), from BOOT until DISK when the
// guest gets its disk key from KMS: KMS and the server seal their answers
// to it.
func attestationRequest(nonce, pub []byte) []byte {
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

// extendPCRRequest is {"ExtendPCR": {"index": <index>, "data": <data>}}.
// The NSM sets the PCR to SHA-384(its value || data) and answers with the
// new value.
func extendPCRRequest(index int, data []byte) []byte {
	r := []byte{0xA1}
	r = cborText(r, "ExtendPCR")
	r = append(r, 0xA2)
	r = cborText(r, "index")
	r = cborHead(r, 0, index)
	r = cborText(r, "data")
	return cborBytes(r, data)
}

// lockPCRRequest is {"LockPCR": {"index": <index>}}: no request changes
// the PCR after it, until the VM ends.
func lockPCRRequest(index int) []byte {
	r := []byte{0xA1}
	r = cborText(r, "LockPCR")
	r = append(r, 0xA1)
	r = cborText(r, "index")
	return cborHead(r, 0, index)
}

func cborText(b []byte, s string) []byte {
	return append(cborHead(b, 3, len(s)), s...)
}

func cborBytes(b, data []byte) []byte {
	return append(cborHead(b, 2, len(data)), data...)
}

// cborHead appends a CBOR item head: the major type and a length or value.
// Values here are below 65536 (a nonce is at most maxNonce bytes).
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

// docTimestamp reads an NSM document's timestamp (milliseconds since the
// epoch): the document is a COSE_Sign1, [protected, unprotected, payload,
// signature], untagged or tag 18, whose payload is a CBOR map the NSM
// writes with indefinite lengths and integer keys (its PCRs). The init
// only reads the time from it, as its clock (release.go); the host checks
// the rest.
func docTimestamp(doc []byte) (time.Time, error) {
	if len(doc) > 0 && doc[0] == 0xD2 { // tag 18
		doc = doc[1:]
	}
	v, rest, err := cborDecode(doc, 0)
	if err != nil || len(rest) != 0 {
		return time.Time{}, fmt.Errorf("not a COSE_Sign1: %v", err)
	}
	arr, ok := v.([]any)
	if !ok || len(arr) != 4 {
		return time.Time{}, errors.New("not a COSE_Sign1 of four parts")
	}
	payload, ok := arr[2].([]byte)
	if !ok {
		return time.Time{}, errors.New("the COSE_Sign1's payload is not bytes")
	}
	ms, err := cborMapUint(payload, "timestamp")
	if err != nil {
		return time.Time{}, fmt.Errorf("the document's timestamp: %w", err)
	}
	if ms == 0 || ms > 1<<53 {
		return time.Time{}, fmt.Errorf("a timestamp of %d ms", ms)
	}
	return time.UnixMilli(int64(ms)).UTC(), nil
}

// cborMapUint reads the unsigned integer at key in the CBOR map b
// (definite or indefinite), skipping every other entry.
func cborMapUint(b []byte, key string) (uint64, error) {
	if len(b) == 0 || b[0]>>5 != 5 {
		return 0, errors.New("not a map")
	}
	indefinite := b[0]&31 == 31
	n, rest, err := cborHeadOf(b)
	if err != nil {
		return 0, err
	}
	for i := uint64(0); indefinite || i < n; i++ {
		if indefinite && len(rest) > 0 && rest[0] == 0xFF {
			break
		}
		k, r, err := cborDecode(rest, 1)
		if err != nil {
			return 0, err
		}
		if k == key {
			v, _, err := cborDecode(r, 1)
			u, ok := v.(uint64)
			if err != nil || !ok {
				return 0, fmt.Errorf("%s is not an unsigned integer", key)
			}
			return u, nil
		}
		if rest, err = cborSkip(r, 1); err != nil {
			return 0, err
		}
	}
	return 0, fmt.Errorf("no %s", key)
}

// cborHeadOf reads an item's head: its count or length (0 for an
// indefinite one) and what follows.
func cborHeadOf(b []byte) (uint64, []byte, error) {
	if len(b) == 0 {
		return 0, nil, errors.New("cut short")
	}
	info := b[0] & 31
	b = b[1:]
	switch {
	case info < 24:
		return uint64(info), b, nil
	case info <= 27:
		size := 1 << (info - 24)
		if len(b) < size {
			return 0, nil, errors.New("cut short")
		}
		var n uint64
		for _, c := range b[:size] {
			n = n<<8 | uint64(c)
		}
		return n, b[size:], nil
	case info == 31:
		return 0, b, nil
	}
	return 0, nil, fmt.Errorf("length kind %d", info)
}

// cborSkip skips one item of any kind, indefinite lengths and tags
// included.
func cborSkip(b []byte, depth int) ([]byte, error) {
	if depth > cborMaxDepth {
		return nil, errors.New("nested too deep")
	}
	if len(b) == 0 {
		return nil, errors.New("cut short")
	}
	major, indefinite := b[0]>>5, b[0]&31 == 31
	n, rest, err := cborHeadOf(b)
	if err != nil {
		return nil, err
	}
	if major == 7 || major == 0 || major == 1 {
		if indefinite {
			return nil, errors.New("a break where an item belongs")
		}
		return rest, nil
	}
	if indefinite {
		for {
			if len(rest) == 0 {
				return nil, errors.New("cut short")
			}
			if rest[0] == 0xFF {
				return rest[1:], nil
			}
			if rest, err = cborSkip(rest, depth+1); err != nil {
				return nil, err
			}
		}
	}
	switch major {
	case 2, 3:
		if n > uint64(len(rest)) {
			return nil, errors.New("cut short")
		}
		return rest[n:], nil
	case 4, 5:
		items := n
		if major == 5 {
			items *= 2
		}
		if items > uint64(len(rest)) {
			return nil, errors.New("cut short")
		}
		for i := uint64(0); i < items; i++ {
			if rest, err = cborSkip(rest, depth+1); err != nil {
				return nil, err
			}
		}
		return rest, nil
	default: // 6, a tag: its item follows
		return cborSkip(rest, depth+1)
	}
}

// nsmAnswer reads an answer the NSM gave to a request for variant: the
// variant's fields (nil for an answer with none), or the NSM's error.
func nsmAnswer(raw []byte, variant string) (map[string]any, error) {
	v, rest, err := cborDecode(raw, 0)
	if err != nil {
		return nil, fmt.Errorf("the NSM's answer is not CBOR: %w", err)
	}
	if len(rest) != 0 {
		return nil, errors.New("the NSM's answer has bytes after its end")
	}
	switch a := v.(type) {
	case string:
		if a == variant {
			return nil, nil
		}
	case map[string]any:
		if len(a) == 1 {
			if code, ok := a["Error"]; ok {
				return nil, fmt.Errorf("the NSM answered error %v", code)
			}
			if fields, ok := a[variant].(map[string]any); ok {
				return fields, nil
			}
		}
	}
	return nil, fmt.Errorf("the NSM did not answer %s", variant)
}

// cborMaxDepth bounds nesting: an NSM answer nests two levels.
const cborMaxDepth = 8

// cborDecode reads one CBOR item: unsigned integers (uint64), byte strings
// ([]byte), text strings (string), arrays ([]any), maps with text keys
// (map[string]any), false, true and null. Lengths must be definite. It is
// enough for the NSM's answers, and refuses anything else.
func cborDecode(b []byte, depth int) (any, []byte, error) {
	if depth > cborMaxDepth {
		return nil, nil, errors.New("nested too deep")
	}
	if len(b) == 0 {
		return nil, nil, errors.New("cut short")
	}
	major, info := b[0]>>5, b[0]&31
	b = b[1:]
	if major == 7 {
		switch info {
		case 20:
			return false, b, nil
		case 21:
			return true, b, nil
		case 22:
			return nil, b, nil
		}
		return nil, nil, fmt.Errorf("simple value %d", info)
	}
	var n uint64
	switch {
	case info < 24:
		n = uint64(info)
	case info <= 27:
		size := 1 << (info - 24)
		if len(b) < size {
			return nil, nil, errors.New("cut short")
		}
		for _, c := range b[:size] {
			n = n<<8 | uint64(c)
		}
		b = b[size:]
	default:
		return nil, nil, fmt.Errorf("length kind %d", info)
	}
	switch major {
	case 0:
		return n, b, nil
	case 2, 3:
		if n > uint64(len(b)) {
			return nil, nil, errors.New("cut short")
		}
		if major == 3 {
			return string(b[:n]), b[n:], nil
		}
		return append([]byte(nil), b[:n]...), b[n:], nil
	case 4:
		if n > uint64(len(b)) {
			return nil, nil, errors.New("cut short")
		}
		out := make([]any, 0, n)
		for i := uint64(0); i < n; i++ {
			var v any
			var err error
			if v, b, err = cborDecode(b, depth+1); err != nil {
				return nil, nil, err
			}
			out = append(out, v)
		}
		return out, b, nil
	case 5:
		if n > uint64(len(b)) {
			return nil, nil, errors.New("cut short")
		}
		out := make(map[string]any, n)
		for i := uint64(0); i < n; i++ {
			k, rest, err := cborDecode(b, depth+1)
			if err != nil {
				return nil, nil, err
			}
			key, ok := k.(string)
			if !ok {
				return nil, nil, errors.New("a map key is not text")
			}
			var v any
			if v, b, err = cborDecode(rest, depth+1); err != nil {
				return nil, nil, err
			}
			out[key] = v
		}
		return out, b, nil
	}
	return nil, nil, fmt.Errorf("major type %d", major)
}
