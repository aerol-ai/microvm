package ringwire

import (
	"bytes"
	"encoding/json"
	"errors"
	"strings"
	"testing"
)

func check(b byte) []byte { return bytes.Repeat([]byte{b}, 16) }

func TestParse(t *testing.T) {
	ring := func(entries ...entry) []byte {
		cur := entries[len(entries)-1]
		raw, _ := json.Marshal(file{Format: formatRing, Provider: "vault", KeyRef: "transit/k", Wrapped: cur.Wrapped, Check: cur.Check, Ring: entries})
		return raw
	}
	one, _ := json.Marshal(file{Format: formatKey, Provider: "awskms", KeyRef: "alias/data", Wrapped: []byte{1, 2}, Check: check(1)})
	for _, tc := range []struct {
		name     string
		raw      []byte
		fp       []byte
		wrapping string
		err      string
	}{
		{"one key", one, check(1), "awskms alias/data", ""},
		{"ring: named by its first key, retired or not", ring(
			entry{ID: 2, State: "current", Wrapped: []byte("vault:v4:x"), Check: check(3)},
			entry{ID: 0, State: retired, Check: check(1)},
			entry{ID: 1, State: "decrypt", Wrapped: []byte("vault:v3:y"), Check: check(2)},
		), check(1), "vault transit/k [vault:v3 vault:v4]", ""},
		{"ring: a retired key's version is not listed", ring(
			entry{ID: 0, State: retired, Wrapped: []byte("vault:v1:x"), Check: check(1)},
			entry{ID: 1, State: "current", Wrapped: []byte("vault:v4:y"), Check: check(2)},
		), check(1), "vault transit/k [vault:v4]", ""},
		{"not json", []byte("nope"), nil, "", "not a wrapped"},
		{"unknown format", []byte(`{"format":3,"wrapped":"YQ==","check":"AAAAAAAAAAAAAAAAAAAAAA=="}`), nil, "", "format 3"},
		{"format 1 with a ring", []byte(`{"format":1,"wrapped":"YQ==","check":"AAAAAAAAAAAAAAAAAAAAAA==","ring":[{"id":0,"check":"AAAAAAAAAAAAAAAAAAAAAA=="}]}`), nil, "", "has no ring"},
		{"format 2, empty ring", []byte(`{"format":2,"wrapped":"YQ==","check":"AAAAAAAAAAAAAAAAAAAAAA=="}`), nil, "", "empty ring"},
		{"no check", []byte(`{"format":1,"wrapped":"YQ=="}`), nil, "", "no wrapped key or check"},
		{"ring key without a check", ring(entry{ID: 1, State: "decrypt", Wrapped: []byte("b")}, entry{ID: 0, State: "current", Wrapped: []byte("a"), Check: check(1)}), nil, "", "has no check"},
		{"an id twice", ring(entry{ID: 1, State: "decrypt", Wrapped: []byte("a"), Check: check(1)}, entry{ID: 1, State: "current", Wrapped: []byte("b"), Check: check(2)}), nil, "", "id twice"},
	} {
		id, err := Parse(tc.raw)
		if tc.err != "" {
			if !errors.Is(err, ErrNotARing) || !strings.Contains(err.Error(), tc.err) {
				t.Errorf("%s: err = %v, want %q", tc.name, err, tc.err)
			}
			continue
		}
		if err != nil || id.Fingerprint != Fingerprint(tc.fp) || id.WrappingKey() != tc.wrapping {
			t.Errorf("%s: %+v (%s), %v", tc.name, id, id.WrappingKey(), err)
		}
	}
}

// TestWrappingAndShape (Phase 4a.1): a rewrap keeps the fingerprint and
// the shape and changes the wrapping; a rotation step changes the shape; a
// retired key's leftover bytes change neither the wrapping nor anything
// else but its own presence in the shape.
func TestWrappingAndShape(t *testing.T) {
	ring := func(entries ...entry) Identity {
		t.Helper()
		cur := entries[len(entries)-1]
		raw, _ := json.Marshal(file{Format: formatRing, Provider: "vault", KeyRef: "transit/k", Wrapped: cur.Wrapped, Check: cur.Check, Ring: entries})
		id, err := Parse(raw)
		if err != nil {
			t.Fatal(err)
		}
		return id
	}
	base := ring(entry{ID: 0, State: retired, Check: check(1)}, entry{ID: 1, State: "current", Wrapped: []byte("vault:v3:a"), Check: check(2)})
	again := ring(entry{ID: 0, State: retired, Check: check(1)}, entry{ID: 1, State: "current", Wrapped: []byte("vault:v3:a"), Check: check(2)})
	rewrapped := ring(entry{ID: 0, State: retired, Check: check(1)}, entry{ID: 1, State: "current", Wrapped: []byte("vault:v4:b"), Check: check(2)})
	leftover := ring(entry{ID: 0, State: retired, Wrapped: []byte("vault:v1:old"), Check: check(1)}, entry{ID: 1, State: "current", Wrapped: []byte("vault:v3:a"), Check: check(2)})
	staged := ring(entry{ID: 0, State: retired, Check: check(1)}, entry{ID: 1, State: "current", Wrapped: []byte("vault:v3:a"), Check: check(2)}, entry{ID: 2, State: "decrypt", Wrapped: []byte("vault:v3:c"), Check: check(3)})
	promoted := ring(entry{ID: 0, State: retired, Check: check(1)}, entry{ID: 1, State: "decrypt", Wrapped: []byte("vault:v3:a"), Check: check(2)})
	switch {
	case len(base.Wrapping) != 16 || len(base.Shape) != 16:
		t.Fatalf("digest sizes: %+v", base)
	case again.Wrapping != base.Wrapping || again.Shape != base.Shape || again.Fingerprint != base.Fingerprint:
		t.Fatal("two copies of one file differ")
	case rewrapped.Fingerprint != base.Fingerprint || rewrapped.Shape != base.Shape || rewrapped.Wrapping == base.Wrapping:
		t.Fatalf("a rewrap: %+v vs %+v", rewrapped, base)
	case leftover.Wrapping != base.Wrapping || leftover.Shape != base.Shape:
		t.Fatal("a retired key's bytes count")
	case staged.Shape == base.Shape || promoted.Shape == base.Shape || staged.Fingerprint != base.Fingerprint:
		t.Fatal("a rotation step keeps the shape")
	case base.Wrapping == base.Shape:
		t.Fatal("the two digests are not apart")
	}
}

func TestFingerprint(t *testing.T) {
	key := bytes.Repeat([]byte{9}, 32)
	if PlainFingerprint(key) != Fingerprint(KeyCheck(key)) || len(PlainFingerprint(key)) != 32 {
		t.Fatal("PlainFingerprint is not the fingerprint of the key's check")
	}
	// Never the check value itself, so the two are not confused.
	if strings.Contains(PlainFingerprint(key), string(KeyCheck(key))) || Fingerprint(check(1)) == Fingerprint(check(2)) {
		t.Fatal("fingerprints are not distinct hashes")
	}
}

func TestKeyVersion(t *testing.T) {
	for in, want := range map[string]string{
		"vault:v7:abc": "vault:v7",
		"vault:":       "",
		"p11:1:\x05kek-b" + strings.Repeat("x", 30): "p11:kek-b",
		"p11:1:\x00":   "",
		"p11:1:\x09ab": "",
		"\x01opaque":   "",
	} {
		if got := KeyVersion([]byte(in)); got != want {
			t.Errorf("KeyVersion(%q) = %q, want %q", in, got, want)
		}
	}
}
