package toolboxwire

import (
	"net/http"
	"reflect"
	"testing"
)

func TestStripBearerSubprotocol(t *testing.T) {
	for _, tc := range []struct {
		name string
		in   []string
		want []string
	}{
		{"no header", nil, nil},
		{"marker and token", []string{"sandbox.bearer, tok"}, []string{"sandbox.bearer"}},
		{"no spaces", []string{"sandbox.bearer,tok"}, []string{"sandbox.bearer"}},
		{"across header values", []string{"sandbox.bearer", "tok"}, []string{"sandbox.bearer"}},
		{"token first", []string{"tok, sandbox.bearer"}, []string{"sandbox.bearer"}},
		{"marker alone", []string{"sandbox.bearer"}, []string{"sandbox.bearer"}},
		// No marker: an unknown convention, maybe a bare token. Dropped.
		{"no marker", []string{"tok"}, nil},
	} {
		t.Run(tc.name, func(t *testing.T) {
			h := http.Header{}
			for _, v := range tc.in {
				h.Add("Sec-WebSocket-Protocol", v)
			}
			StripBearerSubprotocol(h)
			if got := h.Values("Sec-WebSocket-Protocol"); !reflect.DeepEqual(got, tc.want) && (len(got) != 0 || len(tc.want) != 0) {
				t.Fatalf("Sec-WebSocket-Protocol = %q, want %q", got, tc.want)
			}
		})
	}
}
