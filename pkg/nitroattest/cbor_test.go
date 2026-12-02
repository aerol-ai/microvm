package nitroattest

import (
	"bytes"
	"math"
	"reflect"
	"strings"
	"testing"
)

func TestCBORDecode(t *testing.T) {
	deep := bytes.Repeat([]byte{0x81}, cborMaxDepth+1)
	deep = append(deep, 0x01)
	for _, tc := range []struct {
		name    string
		in      []byte
		want    any
		wantErr string
	}{
		{name: "small uint", in: []byte{0x17}, want: uint64(23)},
		{name: "uint8", in: []byte{0x18, 0xff}, want: uint64(255)},
		{name: "uint64", in: []byte{0x1b, 0, 0, 0, 1, 0, 0, 0, 0}, want: uint64(1 << 32)},
		{name: "negative", in: []byte{0x38, 0x22}, want: int64(-35)},
		{name: "negative past int64", in: []byte{0x3b, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff}, wantErr: "out of range"},
		{name: "bytes", in: []byte{0x42, 1, 2}, want: []byte{1, 2}},
		{name: "text", in: []byte{0x62, 'h', 'i'}, want: "hi"},
		{name: "text that is not UTF-8", in: []byte{0x61, 0xff}, wantErr: "not UTF-8"},
		{name: "array", in: []byte{0x82, 0x01, 0x02}, want: []any{uint64(1), uint64(2)}},
		{name: "map", in: []byte{0xa2, 0x01, 0xf5, 0x61, 'k', 0xf6}, want: map[any]any{uint64(1): true, "k": nil}},
		{name: "a negative key", in: []byte{0xa1, 0x20, 0xf4}, want: map[any]any{int64(-1): false}},
		{name: "tag", in: []byte{0xd2, 0x80}, want: cborTag{tag: 18, val: []any{}}},
		{name: "an indefinite array", in: []byte{0x9f, 0x01, 0x02, 0xff}, want: []any{uint64(1), uint64(2)}},
		{name: "an empty indefinite array", in: []byte{0x9f, 0xff}, want: []any{}},
		{name: "an indefinite map", in: []byte{0xbf, 0x61, 'a', 0x01, 0xff}, want: map[any]any{"a": uint64(1)}},
		{name: "an indefinite map, a key twice", in: []byte{0xbf, 0x61, 'a', 0x01, 0x61, 'a', 0x02, 0xff}, wantErr: "twice"},
		{name: "an indefinite map with no break", in: []byte{0xbf, 0x61, 'a', 0x01}, wantErr: "cut short"},
		{name: "an indefinite array, a bad item", in: []byte{0x9f, 0x1c, 0xff}, wantErr: "reserved"},
		{name: "an indefinite map, a bad key", in: []byte{0xbf, 0x80, 0x01, 0xff}, wantErr: "a map key of type"},
		{name: "indefinite bytes", in: []byte{0x5f, 0x41, 0x01, 0xff}, wantErr: "indefinite or reserved length (31)"},
		{name: "indefinite text", in: []byte{0x7f, 0xff}, wantErr: "indefinite or reserved length (31)"},
		{name: "a break with nothing open", in: []byte{0xff}, wantErr: "simple value or float 31"},
		{name: "a float", in: []byte{0xf9, 0x3c, 0x00}, wantErr: "simple value or float 25"},
		{name: "undefined", in: []byte{0xf7}, wantErr: "simple value or float 23"},
		{name: "a reserved length", in: []byte{0x1c}, wantErr: "reserved length (28)"},
		{name: "nothing", in: nil, wantErr: "cut short"},
		{name: "a length cut short", in: []byte{0x19, 0x01}, wantErr: "cut short"},
		{name: "bytes cut short", in: []byte{0x45, 0x01}, wantErr: "cut short"},
		{name: "an array longer than its bytes", in: []byte{0x9a, 0xff, 0xff, 0xff, 0xff}, wantErr: "cut short"},
		{name: "an array item cut short", in: []byte{0x82, 0x01}, wantErr: "cut short"},
		{name: "a map longer than its bytes", in: []byte{0xa3, 0x01, 0x02}, wantErr: "cut short"},
		{name: "a map key that is an array", in: []byte{0xa1, 0x80, 0x01}, wantErr: "a map key of type []interface {}"},
		{name: "a map key twice", in: []byte{0xa2, 0x01, 0x01, 0x01, 0x02}, wantErr: "the map key 1 twice"},
		{name: "a map key cut short", in: []byte{0xa1, 0x63, 'a', 'b'}, wantErr: "cut short"},
		{name: "a map value cut short", in: []byte{0xa1, 0x01, 0x62, 'a'}, wantErr: "cut short"},
		{name: "a tag with nothing", in: []byte{0xd2}, wantErr: "cut short"},
		{name: "nested too deep", in: deep, wantErr: "nested too deep"},
		{name: "bytes after the end", in: []byte{0x01, 0x02}, wantErr: "1 bytes after the end"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			got, err := cborDecode(tc.in)
			if tc.wantErr != "" {
				if err == nil || !strings.Contains(err.Error(), tc.wantErr) {
					t.Fatalf("cborDecode = %v, %v; want an error saying %q", got, err, tc.wantErr)
				}
				return
			}
			if err != nil || !reflect.DeepEqual(got, tc.want) {
				t.Fatalf("cborDecode = %#v, %v; want %#v", got, err, tc.want)
			}
		})
	}
}

// cborHead writes the shortest head for each size, and the reader reads
// each back.
func TestCBORHeadRoundTrip(t *testing.T) {
	for _, n := range []uint64{0, 23, 24, math.MaxUint8, math.MaxUint8 + 1, math.MaxUint16, math.MaxUint16 + 1, math.MaxUint32, math.MaxUint32 + 1, math.MaxUint64} {
		b := cborHead(nil, 0, n)
		want := map[bool]int{true: 1}[n < 24] + map[bool]int{true: 2}[n >= 24 && n <= math.MaxUint8] +
			map[bool]int{true: 3}[n > math.MaxUint8 && n <= math.MaxUint16] + map[bool]int{true: 5}[n > math.MaxUint16 && n <= math.MaxUint32] +
			map[bool]int{true: 9}[n > math.MaxUint32]
		if len(b) != want {
			t.Errorf("cborHead(%d) is %d bytes, want %d", n, len(b), want)
		}
		got, err := cborDecode(b)
		if err != nil || got != n {
			t.Errorf("read back %v, %v; want %d", got, err, n)
		}
	}
}

// sigStructure is RFC 9052's Sig_structure for COSE_Sign1, byte for byte.
func TestSigStructure(t *testing.T) {
	got := sigStructure([]byte{0xa1, 0x01, 0x38, 0x22}, []byte{0xa0})
	want := []byte{0x84, 0x6a, 'S', 'i', 'g', 'n', 'a', 't', 'u', 'r', 'e', '1', 0x44, 0xa1, 0x01, 0x38, 0x22, 0x40, 0x41, 0xa0}
	if !bytes.Equal(got, want) {
		t.Fatalf("sigStructure = % x, want % x", got, want)
	}
}
