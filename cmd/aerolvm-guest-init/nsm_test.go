package main

import (
	"bytes"
	"reflect"
	"strings"
	"testing"
)

// The requests the init sends, byte for byte: serde_cbor's shape for the
// nsm-api's Request::ExtendPCR and Request::LockPCR.
func TestPCRRequests(t *testing.T) {
	data := bytes.Repeat([]byte{0xCD}, 48)
	want := append([]byte("\xA1\x69ExtendPCR\xA2\x65index\x10\x64data\x58\x30"), data...)
	if got := extendPCRRequest(16, data); !bytes.Equal(got, want) {
		t.Errorf("extendPCRRequest\n got % x\nwant % x", got, want)
	}
	if got, want := lockPCRRequest(18), []byte("\xA1\x67LockPCR\xA1\x65index\x12"); !bytes.Equal(got, want) {
		t.Errorf("lockPCRRequest\n got % x\nwant % x", got, want)
	}
	// Index 300 needs two bytes; no PCR is that high, but the head is right.
	if got := lockPCRRequest(300); !bytes.HasSuffix(got, []byte{0x19, 0x01, 0x2C}) {
		t.Errorf("lockPCRRequest(300) = % x", got)
	}
}

func TestNSMAnswer(t *testing.T) {
	value := bytes.Repeat([]byte{1}, 48)
	extend := cborBytes(cborText([]byte{0xA1, 0x69, 'E', 'x', 't', 'e', 'n', 'd', 'P', 'C', 'R', 0xA1}, "data"), value)
	errAnswer := cborText([]byte{0xA1, 0x65, 'E', 'r', 'r', 'o', 'r'}, "ReadOnlyIndex")
	for _, tc := range []struct {
		name    string
		raw     []byte
		variant string
		want    map[string]any
		wantErr string
	}{
		{name: "fields", raw: extend, variant: "ExtendPCR", want: map[string]any{"data": value}},
		{name: "no fields", raw: cborText(nil, "LockPCR"), variant: "LockPCR"},
		{name: "the NSM's error", raw: errAnswer, variant: "ExtendPCR", wantErr: "the NSM answered error ReadOnlyIndex"},
		{name: "another variant", raw: extend, variant: "LockPCR", wantErr: "the NSM did not answer LockPCR"},
		{name: "another name", raw: cborText(nil, "LockPCRs"), variant: "LockPCR", wantErr: "did not answer"},
		{name: "a number", raw: []byte{0x01}, variant: "LockPCR", wantErr: "did not answer"},
		{name: "two pairs", raw: []byte("\xA2\x61a\x01\x61b\x02"), variant: "a", wantErr: "did not answer"},
		{name: "not CBOR", raw: []byte{0x1C}, variant: "LockPCR", wantErr: "not CBOR"},
		{name: "bytes after the end", raw: append(cborText(nil, "LockPCR"), 0), variant: "LockPCR", wantErr: "bytes after its end"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			got, err := nsmAnswer(tc.raw, tc.variant)
			if (err != nil) != (tc.wantErr != "") || (err != nil && !strings.Contains(err.Error(), tc.wantErr)) {
				t.Fatalf("nsmAnswer = %v, want %q", err, tc.wantErr)
			}
			if !reflect.DeepEqual(got, tc.want) {
				t.Errorf("nsmAnswer = %v, want %v", got, tc.want)
			}
		})
	}
}

func TestCBORDecode(t *testing.T) {
	for _, tc := range []struct {
		name    string
		raw     []byte
		want    any
		wantErr string
	}{
		{name: "small uint", raw: []byte{0x17}, want: uint64(23)},
		{name: "uint8", raw: []byte{0x18, 0xFF}, want: uint64(255)},
		{name: "uint16", raw: []byte{0x19, 0x01, 0x00}, want: uint64(256)},
		{name: "uint32", raw: []byte{0x1A, 0, 1, 0, 0}, want: uint64(65536)},
		{name: "uint64", raw: []byte{0x1B, 0, 0, 0, 1, 0, 0, 0, 0}, want: uint64(1 << 32)},
		{name: "bytes", raw: []byte{0x42, 1, 2}, want: []byte{1, 2}},
		{name: "text", raw: []byte{0x62, 'h', 'i'}, want: "hi"},
		{name: "array", raw: []byte{0x82, 0x01, 0xF5}, want: []any{uint64(1), true}},
		{name: "map", raw: []byte{0xA1, 0x61, 'k', 0xF4}, want: map[string]any{"k": false}},
		{name: "null", raw: []byte{0xF6}, want: nil},
		{name: "empty", raw: nil, wantErr: "cut short"},
		{name: "a length cut short", raw: []byte{0x19, 0x01}, wantErr: "cut short"},
		{name: "bytes cut short", raw: []byte{0x45, 1}, wantErr: "cut short"},
		{name: "an array cut short", raw: []byte{0x85, 0x01}, wantErr: "cut short"},
		{name: "an array's item cut short", raw: []byte{0x81, 0x19}, wantErr: "cut short"},
		{name: "a map cut short", raw: []byte{0xA5}, wantErr: "cut short"},
		{name: "a map's key cut short", raw: []byte{0xA1, 0x19}, wantErr: "cut short"},
		{name: "a map's value cut short", raw: []byte{0xA1, 0x61, 'k'}, wantErr: "cut short"},
		{name: "a map key that is not text", raw: []byte{0xA1, 0x01, 0x01}, wantErr: "a map key is not text"},
		{name: "an indefinite length", raw: []byte{0x5F}, wantErr: "length kind 31"},
		{name: "a negative integer", raw: []byte{0x20}, wantErr: "major type 1"},
		{name: "a tag", raw: []byte{0xC0, 0x01}, wantErr: "major type 6"},
		{name: "a float", raw: []byte{0xF9, 0, 0}, wantErr: "simple value 25"},
		{name: "nested too deep", raw: bytes.Repeat([]byte{0x81}, cborMaxDepth+2), wantErr: "nested too deep"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			got, rest, err := cborDecode(tc.raw, 0)
			if (err != nil) != (tc.wantErr != "") || (err != nil && !strings.Contains(err.Error(), tc.wantErr)) {
				t.Fatalf("cborDecode = %v, want %q", err, tc.wantErr)
			}
			if err == nil && (len(rest) != 0 || !reflect.DeepEqual(got, tc.want)) {
				t.Errorf("cborDecode = %#v (rest % x), want %#v", got, rest, tc.want)
			}
		})
	}
}
