package ringwire

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"testing"
)

func check(b byte) []byte { return bytes.Repeat([]byte{b}, 16) }

func TestParse(t *testing.T) {
	// ring's top level is its current key, or its last if none is.
	ring := func(entries ...entry) []byte {
		cur := entries[len(entries)-1]
		for _, e := range entries {
			if e.State == StateCurrent {
				cur = e
			}
		}
		raw, _ := json.Marshal(file{Format: formatRing, Provider: "vault", KeyRef: "transit/k", Wrapped: cur.Wrapped, Check: cur.Check, Ring: entries})
		return raw
	}
	w := []byte("w")
	topIsNotCurrent, _ := json.Marshal(file{Format: formatRing, Wrapped: w, Check: check(9), Ring: []entry{
		{ID: 0, State: StateDecrypt, Wrapped: w, Check: check(1)}, {ID: 1, State: StateCurrent, Wrapped: w, Check: check(2)}}})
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
			entry{ID: 0, State: StateRetired, Check: check(1)},
			entry{ID: 1, State: "decrypt", Wrapped: []byte("vault:v3:y"), Check: check(2)},
		), check(1), "vault transit/k [vault:v3 vault:v4]", ""},
		{"ring: a retired key's version is gone with it", ring(
			entry{ID: 0, State: StateRetired, Check: check(1)},
			entry{ID: 1, State: "current", Wrapped: []byte("vault:v4:y"), Check: check(2)},
		), check(1), "vault transit/k [vault:v4]", ""},
		{"not json", []byte("nope"), nil, "", "not a wrapped"},
		{"unknown format", []byte(`{"format":3,"wrapped":"YQ==","check":"AAAAAAAAAAAAAAAAAAAAAA=="}`), nil, "", "format 3"},
		{"format 1 with a ring", []byte(`{"format":1,"wrapped":"YQ==","check":"AAAAAAAAAAAAAAAAAAAAAA==","ring":[{"id":0,"check":"AAAAAAAAAAAAAAAAAAAAAA=="}]}`), nil, "", "has no ring"},
		{"format 2, empty ring", []byte(`{"format":2,"wrapped":"YQ==","check":"AAAAAAAAAAAAAAAAAAAAAA=="}`), nil, "", "empty ring"},
		{"no check", []byte(`{"format":1,"wrapped":"YQ=="}`), nil, "", "missing its wrapped key or check"},
		{"ring key without a check", ring(entry{ID: 1, State: "decrypt", Wrapped: []byte("b")}, entry{ID: 0, State: "current", Wrapped: []byte("a"), Check: check(1)}), nil, "", "has no check"},
		{"an id twice", ring(entry{ID: 1, State: "decrypt", Wrapped: []byte("a"), Check: check(1)}, entry{ID: 1, State: "current", Wrapped: []byte("b"), Check: check(2)}), nil, "", "appears twice"},
		// sandboxd's ring rules (pkg/secrets validateRing), the five shapes
		// of #1955 review R2-P3-2 first.
		{"two current keys", ring(entry{ID: 0, State: StateCurrent, Wrapped: w, Check: check(1)}, entry{ID: 1, State: StateCurrent, Wrapped: w, Check: check(2)}), nil, "", "exactly one current key (has 2)"},
		{"no current key", ring(entry{ID: 0, State: StateDecrypt, Wrapped: w, Check: check(1)}, entry{ID: 1, State: StateDecrypt, Wrapped: w, Check: check(2)}), nil, "", "exactly one current key (has 0)"},
		{"unknown state", ring(entry{ID: 0, State: "bogus", Wrapped: w, Check: check(1)}, entry{ID: 1, State: StateCurrent, Wrapped: w, Check: check(2)}), nil, "", `unknown state "bogus"`},
		{"a live key with no bytes", ring(entry{ID: 0, State: StateDecrypt, Check: check(1)}, entry{ID: 1, State: StateCurrent, Wrapped: w, Check: check(2)}), nil, "", "must hold only its wrapped key"},
		{"top level is not the current key", topIsNotCurrent, nil, "", "edited by hand"},
		{"a retired key with bytes", ring(entry{ID: 0, State: StateRetired, Wrapped: w, Check: check(1)}, entry{ID: 1, State: StateCurrent, Wrapped: w, Check: check(2)}), nil, "", "still holds key bytes"},
		{"a plaintext key in a wrapped ring", ring(entry{ID: 0, State: StateDecrypt, Wrapped: w, Key: w, Check: check(1)}, entry{ID: 1, State: StateCurrent, Wrapped: w, Check: check(2)}), nil, "", "must hold only its wrapped key"},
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
	// The keys, by id, and the current one.
	id, err := Parse(ring(
		entry{ID: 2, State: StateCurrent, Wrapped: w, Check: check(3)},
		entry{ID: 0, State: StateRetired, Check: check(1)},
		entry{ID: 1, State: StateDecrypt, Wrapped: w, Check: check(2)},
	))
	want := []Key{{0, StateRetired, check(1), ""}, {1, StateDecrypt, check(2), ""}, {2, StateCurrent, check(3), ""}}
	if err != nil || id.Current != 2 || len(id.Keys) != 3 || KeySetName(id.Keys) != KeySetName(want) {
		t.Fatalf("keys = %+v current %d, %v", id.Keys, id.Current, err)
	}
	if id, _ := Parse(one); id.Current != 0 || KeySetName(id.Keys) != KeySetName([]Key{{0, StateCurrent, check(1), ""}}) {
		t.Fatalf("a format 1 file's keys = %+v", id.Keys)
	}
	// Each live key names the version it is wrapped under (#1993); a
	// retired key has none, and an untagged one says nothing.
	id, err = Parse(ring(
		entry{ID: 0, State: StateRetired, Check: check(1)},
		entry{ID: 1, State: StateDecrypt, Wrapped: []byte("vault:v3:y"), Check: check(2)},
		entry{ID: 2, State: StateCurrent, Wrapped: []byte("vault:v4:x"), Check: check(3)},
	))
	if err != nil || id.Keys[0].Version != "" || id.Keys[1].Version != "vault:v3" || id.Keys[2].Version != "vault:v4" {
		t.Fatalf("versions = %+v, %v", id.Keys, err)
	}
	if id, _ := Parse(one); id.Keys[0].Version != "" {
		t.Fatalf("an AWS key names a version: %+v", id.Keys)
	}
}

func TestKeySetName(t *testing.T) {
	a := []Key{{0, StateDecrypt, check(1), ""}, {1, StateCurrent, check(2), ""}}
	for name, other := range map[string][]Key{
		"another state": {{0, StateCurrent, check(1), ""}, {1, StateDecrypt, check(2), ""}},
		"another check": {{0, StateDecrypt, check(1), ""}, {1, StateCurrent, check(3), ""}},
		"another id":    {{0, StateDecrypt, check(1), ""}, {2, StateCurrent, check(2), ""}},
		"a key fewer":   {{0, StateCurrent, check(1), ""}},
	} {
		if KeySetName(other) == KeySetName(a) {
			t.Errorf("%s: the same name", name)
		}
	}
	// Order does not matter, and the name is short hex.
	if n := KeySetName([]Key{a[1], a[0]}); n != KeySetName(a) || len(n) != 16 {
		t.Fatalf("name %q", n)
	}
	// Nor do the versions: a rewrap keeps the keys.
	rewrapped := []Key{{0, StateDecrypt, check(1), "vault:v2"}, {1, StateCurrent, check(2), "vault:v2"}}
	if KeySetName(rewrapped) != KeySetName(a) {
		t.Fatal("a rewrap changed the key set's name")
	}
}

// TestFollow is the ring's state model (#1955 review R2-P2-1): every step
// `sandboxd key rotate` and `sandboxd key rewrap` make goes through, and
// every copy from before one of them is refused.
func TestFollow(t *testing.T) {
	k := func(id uint32, state string, c byte) Key { return Key{ID: id, State: state, Check: check(c)} }
	ids := func(v ...uint32) []uint32 { return v }
	one := []Key{k(0, StateCurrent, 1)}
	staged := []Key{k(0, StateCurrent, 1), k(1, StateDecrypt, 2)}
	promoted := []Key{k(0, StateDecrypt, 1), k(1, StateCurrent, 2)}
	retired := []Key{k(0, StateRetired, 1), k(1, StateCurrent, 2)}
	for _, tc := range []struct {
		name     string
		from, to []Key
		step     Step
		record   []Key
		err      string
	}{
		{"nothing recorded", nil, promoted, Step{}, promoted, ""},
		{"the same keys (a rewrap)", promoted, promoted, Step{}, promoted, ""},
		{"stage", one, staged, Step{Staged: ids(1)}, staged, ""},
		{"promote", staged, promoted, Step{Promoted: true}, promoted, ""},
		{"stage and promote at once", one, promoted, Step{Staged: ids(1), Promoted: true}, promoted, ""},
		{"retire", promoted, retired, Step{Retired: ids(0)}, retired, ""},
		{"retire by leaving the key out", promoted, []Key{k(1, StateCurrent, 2)}, Step{Retired: ids(0)}, retired, ""},
		{"promote and retire at once, the new key staged before", staged, []Key{k(1, StateCurrent, 2)}, Step{Promoted: true, Retired: ids(0)}, retired, ""},
		{"a staged key dropped", staged, one, Step{Retired: ids(1)}, []Key{k(0, StateCurrent, 1), k(1, StateRetired, 2)}, ""},
		{"a retired key left out stays recorded", retired, []Key{k(1, StateCurrent, 2)}, Step{}, retired, ""},
		// Copies from before a step, and rings that are not a step.
		{"revert to before the promote", promoted, one, Step{}, nil, "goes back from key 1 to key 0"},
		{"revert to the staged copy", promoted, staged, Step{}, nil, "goes back from key 1 to key 0"},
		{"revert to before the retire", retired, promoted, Step{}, nil, "key 0 was retired and is back"},
		{"a fork: key 1 another key", promoted, []Key{k(0, StateDecrypt, 1), k(1, StateCurrent, 7)}, Step{}, nil, "key 1 is not the key recorded"},
		{"another ring", one, []Key{k(0, StateCurrent, 9)}, Step{}, nil, "key 0 is not the key recorded"},
		{"a new key below the last", []Key{k(0, StateRetired, 1), k(2, StateCurrent, 3)}, []Key{k(0, StateRetired, 1), k(1, StateDecrypt, 2), k(2, StateCurrent, 3)}, Step{}, nil, "key 1 is new and below key 2"},
		{"a new current that shares no key", one, []Key{k(1, StateCurrent, 2)}, Step{}, nil, "neither keeps key 0 nor had key 1 staged"},
		{"a new current, the old one retired", one, []Key{k(0, StateRetired, 1), k(1, StateCurrent, 2)}, Step{}, nil, "neither keeps key 0"},
		{"a record with no current key", []Key{k(0, StateDecrypt, 1)}, one, Step{}, nil, "the record has no current key"},
		{"a ring with no current key", one, []Key{k(0, StateDecrypt, 1)}, Step{}, nil, "the ring has no current key"},
		{"a new key, already retired", one, []Key{k(0, StateCurrent, 1), k(1, StateRetired, 2)}, Step{}, []Key{k(0, StateCurrent, 1), k(1, StateRetired, 2)}, ""},
	} {
		step, rec, err := Follow(tc.from, tc.to)
		if tc.err != "" {
			if !errors.Is(err, ErrNotAStep) || !strings.Contains(err.Error(), tc.err) || rec != nil {
				t.Errorf("%s: err = %v, want %q", tc.name, err, tc.err)
			}
			continue
		}
		if err != nil || fmt.Sprint(step) != fmt.Sprint(tc.step) || KeySetName(rec) != KeySetName(tc.record) || len(rec) != len(tc.record) {
			t.Errorf("%s: step %+v record %+v, %v; want %+v %+v", tc.name, step, rec, err, tc.step, tc.record)
		}
	}
}

// TestWrappingAndShape (Phase 4a.1): a rewrap keeps the fingerprint and
// the shape and changes the wrapping; a rotation step changes the shape.
// (A retired key with bytes left is no longer a ring Parse takes: see
// TestParse.)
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
	gone := entry{ID: 0, State: StateRetired, Check: check(1)}
	base := ring(gone, entry{ID: 1, State: StateCurrent, Wrapped: []byte("vault:v3:a"), Check: check(2)})
	again := ring(gone, entry{ID: 1, State: StateCurrent, Wrapped: []byte("vault:v3:a"), Check: check(2)})
	rewrapped := ring(gone, entry{ID: 1, State: StateCurrent, Wrapped: []byte("vault:v4:b"), Check: check(2)})
	staged := ring(gone, entry{ID: 2, State: StateDecrypt, Wrapped: []byte("vault:v3:c"), Check: check(3)}, entry{ID: 1, State: StateCurrent, Wrapped: []byte("vault:v3:a"), Check: check(2)})
	promoted := ring(gone, entry{ID: 1, State: StateDecrypt, Wrapped: []byte("vault:v3:a"), Check: check(2)}, entry{ID: 2, State: StateCurrent, Wrapped: []byte("vault:v3:c"), Check: check(3)})
	switch {
	case len(base.Wrapping) != 16 || len(base.Shape) != 16:
		t.Fatalf("digest sizes: %+v", base)
	case again.Wrapping != base.Wrapping || again.Shape != base.Shape || again.Fingerprint != base.Fingerprint:
		t.Fatal("two copies of one file differ")
	case rewrapped.Fingerprint != base.Fingerprint || rewrapped.Shape != base.Shape || rewrapped.Wrapping == base.Wrapping:
		t.Fatalf("a rewrap: %+v vs %+v", rewrapped, base)
	case staged.Shape == base.Shape || promoted.Shape == base.Shape || promoted.Shape == staged.Shape || staged.Fingerprint != base.Fingerprint:
		t.Fatal("a rotation step keeps the shape")
	case base.Shape != KeySetName(base.Keys):
		t.Fatal("the shape is not the key set's name")
	case base.Wrapping == base.Shape:
		t.Fatal("the two digests are not apart")
	}
}

func TestFingerprint(t *testing.T) {
	key := bytes.Repeat([]byte{9}, 32)
	if PlainFingerprint(key) != Fingerprint(KeyCheck(key)) || len(PlainFingerprint(key)) != 32 {
		t.Fatal("PlainFingerprint is not the fingerprint of the key's check")
	}
	if k := PlainKeys(key); len(k) != 1 || k[0].State != StateCurrent || !bytes.Equal(k[0].Check, KeyCheck(key)) {
		t.Fatalf("PlainKeys = %+v", k)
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
