package main

import (
	"errors"
	"fmt"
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
//	{"Attestation": {"user_data": null, "nonce": <nonce, or null when empty>, "public_key": null}}
func attestationRequest(nonce []byte) []byte {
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
	return append(r, 0xF6)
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
