package gatewaysigner

import (
	"bytes"
	"encoding/base64"
	"errors"
	"fmt"
	"log/slog"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"

	"github.com/aerol-ai/microvm/pkg/secrets"
)

func ringOf(t *testing.T, keys ...secrets.RingKey) *secrets.Cipher {
	t.Helper()
	c, err := secrets.NewCipherRing(keys)
	if err != nil {
		t.Fatal(err)
	}
	return c
}

func key(b byte) []byte { return bytes.Repeat([]byte{b}, 32) }

// testWhere is the Secret the state tests seal for.
const testWhere = "aerolvm-system/prod-gateway-signer"

func dataRing(t *testing.T) *secrets.Cipher {
	return ringOf(t, secrets.RingKey{ID: 0, Key: key(1), Current: true})
}

func goodState() State {
	return State{
		Version:    StateVersion,
		Generation: 4,
		TokenKeys: []TokenKey{
			{ID: TokenKeyIDBit | 1, Seed: key(7), Created: 1_800_000_000, NotAfter: 1_800_090_000},
			{ID: TokenKeyIDBit | 2, Seed: key(8), Created: 1_800_080_000},
		},
	}
}

// A state comes back from its sealed bytes as it went in, with the ring key
// that sealed it.
func TestSealOpenRoundTrip(t *testing.T) {
	ring := dataRing(t)
	sealed, sealedBy, err := Seal(ring, testWhere, goodState())
	if err != nil {
		t.Fatal(err)
	}
	if bytes.Contains(sealed, key(7)) || bytes.Contains(sealed, []byte("token_keys")) {
		t.Fatal("the sealed state shows its contents")
	}
	got, keyID, err := Open(ring, testWhere, sealed)
	if err != nil || keyID != 0 || sealedBy != 0 || !reflect.DeepEqual(got, goodState()) {
		t.Fatalf("Open = %+v, %d (sealed by %d), %v", got, keyID, sealedBy, err)
	}
	cur, ok := got.Current()
	if !ok || cur.ID != TokenKeyIDBit|2 {
		t.Fatalf("Current = %+v, %v", cur, ok)
	}
	if _, ok := (State{}).Current(); ok {
		t.Fatal("an empty state has a current key")
	}
}

// Every rule a state keeps: Validate refuses the state, and Seal never
// seals it.
func TestValidateRefuses(t *testing.T) {
	with := func(f func(*State)) State { s := goodState(); f(&s); return s }
	cases := map[string]State{
		"version 0":           with(func(s *State) { s.Version = 0 }),
		"generation 0":        with(func(s *State) { s.Generation = 0 }),
		"no token keys":       with(func(s *State) { s.TokenKeys = nil }),
		"too many token keys": with(func(s *State) { s.TokenKeys = append(s.TokenKeys, s.TokenKeys[0], s.TokenKeys[0], s.TokenKeys[0]) }),
		// Five keys, every one valid alone: only the count is wrong.
		"five distinct keys": with(func(s *State) {
			for i := uint32(3); i <= 5; i++ {
				s.TokenKeys = append(s.TokenKeys, TokenKey{ID: TokenKeyIDBit | i, Seed: key(byte(i)), Created: 1_800_000_000, NotAfter: 1_800_090_000})
			}
		}),
		// A long seed would make ed25519.NewKeyFromSeed panic in the signer.
		"a long seed":           with(func(s *State) { s.TokenKeys[1].Seed = append(s.TokenKeys[1].Seed, 0) }),
		"an id without the bit": with(func(s *State) { s.TokenKeys[1].ID = 2 }),
		"a server key id":       with(func(s *State) { s.TokenKeys[1].ID = 1<<31 | TokenKeyIDBit | 2 }),
		"the bare bit":          with(func(s *State) { s.TokenKeys[1].ID = TokenKeyIDBit }),
		"an id twice":           with(func(s *State) { s.TokenKeys[0].ID = s.TokenKeys[1].ID }),
		"a short seed":          with(func(s *State) { s.TokenKeys[1].Seed = s.TokenKeys[1].Seed[:31] }),
		"no created time":       with(func(s *State) { s.TokenKeys[1].Created = 0 }),
		"a negative end":        with(func(s *State) { s.TokenKeys[0].NotAfter = -1 }),
		"no current key":        with(func(s *State) { s.TokenKeys[1].NotAfter = 1_800_090_000 }),
		"two current keys":      with(func(s *State) { s.TokenKeys[0].NotAfter = 0 }),
	}
	ring := dataRing(t)
	for name, s := range cases {
		if err := s.Validate(); !errors.Is(err, ErrInvalid) {
			t.Errorf("%s: Validate = %v, want ErrInvalid", name, err)
		}
		if _, _, err := Seal(ring, testWhere, s); !errors.Is(err, ErrInvalid) {
			t.Errorf("%s: Seal = %v, want ErrInvalid", name, err)
		}
	}
}

// Open refuses everything that is not a state this ring sealed, with
// ErrUnreadable: a caller must never read any of it as "no state".
func TestOpenRefuses(t *testing.T) {
	ring := dataRing(t)
	other := ringOf(t, secrets.RingKey{ID: 0, Key: key(2), Current: true})
	good, _, err := Seal(ring, testWhere, goodState())
	if err != nil {
		t.Fatal(err)
	}
	changed := bytes.Clone(good)
	changed[len(changed)-1] ^= 1
	sealRaw := func(plain string, aad []byte) []byte {
		b, err := ring.EncryptWithAAD([]byte(plain), aad)
		if err != nil {
			t.Fatal(err)
		}
		return b
	}
	seed := `"BwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwc="`
	keyJSON := `{"id":1073741826,"seed":` + seed + `,"created":1800000000}`
	cases := map[string]struct {
		ring   *secrets.Cipher
		sealed []byte
	}{
		"another ring":       {other, good},
		"a changed byte":     {ring, changed},
		"empty":              {ring, nil},
		"another blob's AAD": {ring, sealRaw(`{"version":1}`, []byte("aerolvm-other/v1"))},
		"the label alone":    {ring, sealRaw(`{"version":1}`, []byte(stateAADLabel))},
		// A state copied from another Secret (another cell's, or another
		// name in this one) does not open here.
		"another Secret's state": {ring, sealRaw(`{"version":1,"generation":1,"token_keys":[`+keyJSON+`]}`, stateAAD("aerolvm-system/other-gateway-signer"))},
		"another namespace's":    {ring, sealRaw(`{"version":1,"generation":1,"token_keys":[`+keyJSON+`]}`, stateAAD("other/prod-gateway-signer"))},
		"not JSON":               {ring, sealRaw(`not json`, stateAAD(testWhere))},
		"not an object":          {ring, sealRaw(`[1]`, stateAAD(testWhere))},
		"an unknown field":       {ring, sealRaw(`{"version":1,"generation":1,"token_keys":[`+keyJSON+`],"extra":1}`, stateAAD(testWhere))},
		"bytes after it":         {ring, sealRaw(`{"version":1,"generation":1,"token_keys":[`+keyJSON+`]} {}`, stateAAD(testWhere))},
		"a state that is bad":    {ring, sealRaw(`{"version":1,"generation":0,"token_keys":[`+keyJSON+`]}`, stateAAD(testWhere))},
		"a field of bad type":    {ring, sealRaw(`{"version":1,"generation":"1","token_keys":[`+keyJSON+`]}`, stateAAD(testWhere))},
		"a newer bad state":      {ring, sealRaw(`{"version":2,"generation":1,"token_keys":[]}`, stateAAD(testWhere))},
		"version of bad type":    {ring, sealRaw(`{"version":"1"}`, stateAAD(testWhere))},
	}
	for name, c := range cases {
		if s, _, err := Open(c.ring, testWhere, c.sealed); !errors.Is(err, ErrUnreadable) {
			t.Errorf("%s: Open = %+v, %v; want ErrUnreadable", name, s, err)
		}
	}

	ring.Revoke()
	if _, _, err := Open(ring, testWhere, good); !errors.Is(err, ErrUnreadable) || !errors.Is(err, secrets.ErrKeyRevoked) {
		t.Fatalf("Open after revoke = %v, want ErrUnreadable and ErrKeyRevoked", err)
	}
}

// A newer build's state, with a field this build does not know: read for
// what this build knows, so it can sign; never sealed again by this build.
func TestNewerState(t *testing.T) {
	ring := dataRing(t)
	plain := `{"version":2,"generation":3,"token_keys":[{"id":1073741826,"seed":"BwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwc=","created":1800000000}],"identity":{"keys":[]}}`
	sealed, err := ring.EncryptWithAAD([]byte(plain), stateAAD(testWhere))
	if err != nil {
		t.Fatal(err)
	}
	s, _, err := Open(ring, testWhere, sealed)
	if err != nil || s.Version != 2 || s.Generation != 3 {
		t.Fatalf("Open = %+v, %v", s, err)
	}
	if _, _, err := Seal(ring, testWhere, s); !errors.Is(err, ErrNewerState) {
		t.Fatalf("Seal of a newer state = %v, want ErrNewerState", err)
	}
}

// A ring rotation: the state opens under the key that sealed it until that
// key is retired, and sealing again puts it under the new current key.
func TestStateFollowsTheRingRotation(t *testing.T) {
	ring := dataRing(t)
	old, _, err := Seal(ring, testWhere, goodState())
	if err != nil {
		t.Fatal(err)
	}
	if err := ring.SetRing([]secrets.RingKey{{ID: 0}, {ID: 1, Key: key(3), Current: true}}); err != nil {
		t.Fatal(err)
	}
	if _, keyID, err := Open(ring, testWhere, old); err != nil || keyID != 0 {
		t.Fatalf("after promote: Open = %d, %v; want the old key", keyID, err)
	}
	resealed, sealedBy, err := Seal(ring, testWhere, goodState())
	if err != nil {
		t.Fatal(err)
	}
	if _, keyID, err := Open(ring, testWhere, resealed); err != nil || keyID != 1 || sealedBy != 1 {
		t.Fatalf("resealed: Open = %d (sealed by %d), %v; want key 1", keyID, sealedBy, err)
	}
	if err := ring.SetRing([]secrets.RingKey{{ID: 1, Current: true}}); err != nil {
		t.Fatal(err)
	}
	if _, _, err := Open(ring, testWhere, old); !errors.Is(err, ErrUnreadable) {
		t.Fatalf("after retire: the old state opened (%v)", err)
	}
	if _, _, err := Open(ring, testWhere, resealed); err != nil {
		t.Fatalf("after retire: the resealed state = %v", err)
	}
}

// A state an earlier build sealed still opens. testdata/state-v1.sealed.b64
// is goodState sealed for testWhere by dataRing's key; it pins every byte
// the AAD and the layout hold. A change to the label, its NUL, the Secret's
// name in it, or a field name would make every stored state unreadable
// after an upgrade, and fails here.
func TestOpenKnownAnswer(t *testing.T) {
	if got := string(stateAAD("ns/name")); got != "aerolvm-gateway-signer-state/v1\x00ns/name" {
		t.Fatalf("stateAAD = %q", got)
	}
	raw, err := os.ReadFile(filepath.Join("testdata", "state-v1.sealed.b64"))
	if err != nil {
		t.Fatal(err)
	}
	sealed, err := base64.StdEncoding.DecodeString(strings.TrimSpace(string(raw)))
	if err != nil {
		t.Fatal(err)
	}
	got, keyID, err := Open(dataRing(t), testWhere, sealed)
	if err != nil || keyID != 0 || !reflect.DeepEqual(got, goodState()) {
		t.Fatalf("Open(known answer) = %+v, %d, %v", got, keyID, err)
	}
}

// No print or log of a key, a state or a read shows a seed, in any form.
func TestSeedsNeverPrinted(t *testing.T) {
	st := goodState()
	l := Loaded{State: st, RingKeyID: 2}
	var logged bytes.Buffer
	slog.New(slog.NewJSONHandler(&logged, nil)).Info("x", "state", st, "loaded", l, "key", st.TokenKeys[0])
	slog.New(slog.NewTextHandler(&logged, nil)).Info("x", "state", st, "loaded", l, "key", st.TokenKeys[0])
	out := fmt.Sprintf("%v %+v %#v %s %v %+v %#v", st, st, st, st.TokenKeys, l, l, l) + logged.String()
	for _, k := range st.TokenKeys {
		for _, form := range []string{
			fmt.Sprint(k.Seed[:4])[1:8], // "7 7 7 7"
			fmt.Sprintf("%#v", k.Seed[:4])[7:],
			base64.StdEncoding.EncodeToString(k.Seed)[:8],
			fmt.Sprintf("%x", k.Seed[:4]),
		} {
			if strings.Contains(out, form) {
				t.Fatalf("a seed shows as %q in:\n%s", form, out)
			}
		}
	}
	for _, want := range []string{"1073741825", "token_key_ids", "generation"} {
		if !strings.Contains(out, want) {
			t.Fatalf("the output lost %q:\n%s", want, out)
		}
	}
}
