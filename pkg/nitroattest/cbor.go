package nitroattest

import (
	"errors"
	"fmt"
	"math"
	"unicode/utf8"
)

// A small, strict CBOR reader (RFC 8949), enough for an attestation
// document and the NSM's answer around it, and nothing more. It reads
// unsigned and negative integers, byte and text strings, arrays, maps with
// integer or text keys, tags, false, true and null. Arrays and maps may
// have an indefinite length, ended by the break byte: the NSM writes the
// document's payload map that way (seen on every document from a real
// machine). It refuses what a document never holds: strings of an
// indefinite length, floats, other simple values, text that is not UTF-8,
// a map key given twice (two readers could take different values), nesting
// past cborMaxDepth, and bytes after the item. A length is checked against
// the bytes left before anything is made, so a forged length cannot make
// the reader allocate.
//
// No CBOR module is imported for this: the standard library and these
// lines cover the document, the module graph stays as it is, and the guest
// init reads the NSM's answers the same way (cmd/aerolvm-guest-init
// nsm.go).

// cborMaxDepth bounds nesting. A document nests three levels (the COSE
// array, the payload map, its pcrs map); the NSM's answer adds two.
const cborMaxDepth = 8

// cborTag is a tagged item: COSE_Sign1 may come as tag 18.
type cborTag struct {
	tag uint64
	val any
}

var errCut = errors.New("cut short")

// cborDecode reads exactly one item from b.
func cborDecode(b []byte) (any, error) {
	v, rest, err := cborItem(b, 0)
	if err != nil {
		return nil, err
	}
	if len(rest) != 0 {
		return nil, fmt.Errorf("%d bytes after the end", len(rest))
	}
	return v, nil
}

func cborItem(b []byte, depth int) (any, []byte, error) {
	if depth > cborMaxDepth {
		return nil, nil, errors.New("nested too deep")
	}
	if len(b) == 0 {
		return nil, nil, errCut
	}
	major, info := b[0]>>5, b[0]&31
	b = b[1:]
	if info == cborIndefinite && (major == 4 || major == 5) {
		return cborIndefiniteItem(major, b, depth)
	}
	if major == 7 {
		switch info {
		case 20:
			return false, b, nil
		case 21:
			return true, b, nil
		case 22:
			return nil, b, nil
		}
		return nil, nil, fmt.Errorf("simple value or float %d", info)
	}
	n, b, err := cborArgument(info, b)
	if err != nil {
		return nil, nil, err
	}
	switch major {
	case 0:
		return n, b, nil
	case 1:
		if n > math.MaxInt64 {
			return nil, nil, errors.New("a negative integer out of range")
		}
		return -1 - int64(n), b, nil
	case 2, 3:
		if n > uint64(len(b)) {
			return nil, nil, errCut
		}
		if major == 3 {
			if !utf8.Valid(b[:n]) {
				return nil, nil, errors.New("text that is not UTF-8")
			}
			return string(b[:n]), b[n:], nil
		}
		return append([]byte(nil), b[:n]...), b[n:], nil
	case 4:
		// Every item takes at least one byte.
		if n > uint64(len(b)) {
			return nil, nil, errCut
		}
		out := make([]any, 0, n)
		for i := uint64(0); i < n; i++ {
			var v any
			if v, b, err = cborItem(b, depth+1); err != nil {
				return nil, nil, err
			}
			out = append(out, v)
		}
		return out, b, nil
	case 5:
		// Every pair takes at least two bytes.
		if n > uint64(len(b))/2 {
			return nil, nil, errCut
		}
		out := make(map[any]any, n)
		for i := uint64(0); i < n; i++ {
			if b, err = cborPair(out, b, depth); err != nil {
				return nil, nil, err
			}
		}
		return out, b, nil
	default: // 6
		v, rest, err := cborItem(b, depth+1)
		if err != nil {
			return nil, nil, err
		}
		return cborTag{tag: n, val: v}, rest, nil
	}
}

// cborIndefinite is the head's length kind of an indefinite length; the
// item ends at cborBreak.
const (
	cborIndefinite = 31
	cborBreak      = 0xFF
)

// cborIndefiniteItem reads the items of an array (major 4) or the pairs of
// a map (5) up to the break byte. Each item takes at least one byte, so
// the loop ends with the input.
func cborIndefiniteItem(major byte, b []byte, depth int) (any, []byte, error) {
	var arr []any
	m := map[any]any{}
	for {
		if len(b) == 0 {
			return nil, nil, errCut
		}
		if b[0] == cborBreak {
			b = b[1:]
			break
		}
		var err error
		if major == 5 {
			if b, err = cborPair(m, b, depth); err != nil {
				return nil, nil, err
			}
			continue
		}
		var v any
		if v, b, err = cborItem(b, depth+1); err != nil {
			return nil, nil, err
		}
		arr = append(arr, v)
	}
	if major == 5 {
		return m, b, nil
	}
	if arr == nil {
		arr = []any{}
	}
	return arr, b, nil
}

// cborPair reads one key and its value into m.
func cborPair(m map[any]any, b []byte, depth int) ([]byte, error) {
	k, b, err := cborItem(b, depth+1)
	if err != nil {
		return nil, err
	}
	switch k.(type) {
	case uint64, int64, string:
	default:
		return nil, fmt.Errorf("a map key of type %T", k)
	}
	if _, dup := m[k]; dup {
		return nil, fmt.Errorf("the map key %v twice", k)
	}
	v, b, err := cborItem(b, depth+1)
	if err != nil {
		return nil, err
	}
	m[k] = v
	return b, nil
}

// cborArgument reads an item head's argument: a value, a length or a tag.
func cborArgument(info byte, b []byte) (uint64, []byte, error) {
	if info < 24 {
		return uint64(info), b, nil
	}
	if info > 27 {
		return 0, nil, fmt.Errorf("an indefinite or reserved length (%d)", info)
	}
	size := 1 << (info - 24)
	if len(b) < size {
		return 0, nil, errCut
	}
	var n uint64
	for _, c := range b[:size] {
		n = n<<8 | uint64(c)
	}
	return n, b[size:], nil
}

// cborHead appends an item head with a definite argument.
func cborHead(b []byte, major byte, n uint64) []byte {
	switch {
	case n < 24:
		return append(b, major<<5|byte(n))
	case n <= math.MaxUint8:
		return append(b, major<<5|24, byte(n))
	case n <= math.MaxUint16:
		return append(b, major<<5|25, byte(n>>8), byte(n))
	case n <= math.MaxUint32:
		return append(b, major<<5|26, byte(n>>24), byte(n>>16), byte(n>>8), byte(n))
	}
	return append(b, major<<5|27, byte(n>>56), byte(n>>48), byte(n>>40), byte(n>>32), byte(n>>24), byte(n>>16), byte(n>>8), byte(n))
}
