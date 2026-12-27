package gatewaysigner

import (
	"bytes"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"maps"
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/aerol-ai/microvm/internal/cloudidentity"
	"github.com/aerol-ai/microvm/pkg/secrets"
	"github.com/aerol-ai/microvm/pkg/signing"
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
		Root: &RootKey{Seed: key(40), Created: 1_800_000_000},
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
	// The bound is the first second a nanosecond expiry cannot reach.
	if got, want := time.Unix(MaxRevokedExpiry, 0).UTC(), time.Date(2262, 1, 1, 0, 0, 0, 0, time.UTC); !got.Equal(want) {
		t.Fatalf("MaxRevokedExpiry is %v, want %v", got, want)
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
		"a newer bad state":      {ring, sealRaw(fmt.Sprintf(`{"version":%d,"generation":1,"token_keys":[]}`, StateVersion+1), stateAAD(testWhere))},
		"version of bad type":    {ring, sealRaw(`{"version":"1"}`, stateAAD(testWhere))},
		// Version 1 builds never write the Phase 4i fields.
		"a version 1 state with a revoked list": {ring, sealRaw(`{"version":1,"generation":1,"token_keys":[`+keyJSON+`],"revoked":{"tok_0123456789ab":1900000000}}`, stateAAD(testWhere))},
		"a version 2 field unknown to it":       {ring, sealRaw(`{"version":2,"generation":1,"token_keys":[`+keyJSON+`],"revoked_ids":[]}`, stateAAD(testWhere))},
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
	plain := fmt.Sprintf(`{"version":%d,"generation":3,"root":{"seed":"KCgoKCgoKCgoKCgoKCgoKCgoKCgoKCgoKCgoKCgoKCg=","created":1800000000},"token_keys":[{"id":1073741826,"seed":"BwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwc=","created":1800000000}],"future":{"keys":[]}}`, StateVersion+1)
	sealed, err := ring.EncryptWithAAD([]byte(plain), stateAAD(testWhere))
	if err != nil {
		t.Fatal(err)
	}
	s, _, err := Open(ring, testWhere, sealed)
	if err != nil || s.Version != StateVersion+1 || s.Generation != 3 {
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
// is goodState at version 1 sealed for testWhere by dataRing's key, and it
// opens as version 1 (Store.Save writes it back as the current version); it pins every byte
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
	want := goodState()
	want.Version, want.Root = 1, nil
	if err != nil || keyID != 0 || !reflect.DeepEqual(got, want) {
		t.Fatalf("Open(known answer) = %+v, %d, %v", got, keyID, err)
	}
}

// No print or log of a key, a state or a read shows a seed, in any form.
func TestSeedsNeverPrinted(t *testing.T) {
	st := goodStateV2()
	l := Loaded{State: st, RingKeyID: 2}
	var logged bytes.Buffer
	slog.New(slog.NewJSONHandler(&logged, nil)).Info("x", "state", st, "loaded", l, "key", st.TokenKeys[0], "approval", st.ApprovalKeys[1])
	slog.New(slog.NewTextHandler(&logged, nil)).Info("x", "state", st, "loaded", l, "key", st.TokenKeys[0], "approval", st.ApprovalKeys[1])
	out := fmt.Sprintf("%v %+v %#v %s %s %v %+v %#v", st, st, st, st.TokenKeys, st.ApprovalKeys, l, l, l) + logged.String()
	for _, k := range append(slices.Clone(st.TokenKeys), st.ApprovalKeys...) {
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
	for _, want := range []string{"1073741825", "token_key_ids", "approval_key_ids", "generation"} {
		if !strings.Contains(out, want) {
			t.Fatalf("the output lost %q:\n%s", want, out)
		}
	}
}

// goodStateV2 holds every Phase 4i field.
func goodStateV2() State {
	s := goodState()
	s.ApprovalKeys = []ApprovalKey{
		{ID: TokenKeyIDBit | 1, Seed: key(9), Created: 1_800_000_000, NotAfter: 1_800_090_000},
		{ID: TokenKeyIDBit | 2, Seed: key(10), Created: 1_800_080_000},
	}
	s.Identity = &IdentityFloor{Version: 7, ContentSHA256: key(11), Approval: []byte("signed approval"), HelmSHA256: key(12)}
	s.Revoked = map[string]int64{"tok_0123456789ab": 1_810_000_000, "tok_ba9876543210": 1_820_000_000}
	return s
}

// A version 2 state comes back whole, and names its current approval key.
// Its JSON is the same bytes every time, whatever order the revoked list
// was filled in: two gateways that write the same state write the same
// Secret.
func TestApprovalStateRoundTrip(t *testing.T) {
	ring := dataRing(t)
	sealed, _, err := Seal(ring, testWhere, goodStateV2())
	if err != nil {
		t.Fatal(err)
	}
	for _, shown := range [][]byte{key(9), key(10), []byte("approval_keys"), []byte("tok_0123456789ab")} {
		if bytes.Contains(sealed, shown) {
			t.Fatalf("the sealed state shows %q", shown)
		}
	}
	got, _, err := Open(ring, testWhere, sealed)
	if err != nil || !reflect.DeepEqual(got, goodStateV2()) {
		t.Fatalf("Open = %+v, %v", got, err)
	}
	if cur, ok := got.CurrentApproval(); !ok || cur.ID != TokenKeyIDBit|2 {
		t.Fatalf("CurrentApproval = %+v, %v", cur, ok)
	}
	if _, ok := goodState().CurrentApproval(); ok {
		t.Fatal("a state with no approval key has a current one")
	}
	a, err := json.Marshal(goodStateV2())
	if err != nil {
		t.Fatal(err)
	}
	other := goodStateV2()
	other.Revoked = map[string]int64{}
	for _, id := range []string{"tok_ba9876543210", "tok_0123456789ab"} {
		other.Revoked[id] = goodStateV2().Revoked[id]
	}
	if b, err := json.Marshal(other); err != nil || !bytes.Equal(a, b) {
		t.Fatalf("the same state encodes two ways:\n%s\n%s", a, b)
	}
}

// Every rule on the Phase 4i fields: Validate refuses the state, and Seal
// never seals it.
func TestValidateRefusesVersion2(t *testing.T) {
	with := func(f func(*State)) State { s := goodStateV2(); f(&s); return s }
	tooMany := map[string]int64{}
	for i := range MaxListed + 1 {
		tooMany[fmt.Sprintf("tok_%012d", i)] = 1_900_000_000
	}
	cases := map[string]State{
		"too many approval keys": with(func(s *State) {
			s.ApprovalKeys = append(s.ApprovalKeys, ApprovalKey{ID: TokenKeyIDBit | 3, Seed: key(13), Created: 1, NotAfter: 2})
		}),
		"an approval id without the bit":                  with(func(s *State) { s.ApprovalKeys[1].ID = 2 }),
		"an approval id a server's":                       with(func(s *State) { s.ApprovalKeys[1].ID = 1<<31 | TokenKeyIDBit | 2 }),
		"an approval id twice":                            with(func(s *State) { s.ApprovalKeys[0].ID = s.ApprovalKeys[1].ID }),
		"a short approval seed":                           with(func(s *State) { s.ApprovalKeys[1].Seed = s.ApprovalKeys[1].Seed[:31] }),
		"an approval key with no time":                    with(func(s *State) { s.ApprovalKeys[1].Created = 0 }),
		"no current approval key":                         with(func(s *State) { s.ApprovalKeys[1].NotAfter = 1_800_090_000 }),
		"two current approval keys":                       with(func(s *State) { s.ApprovalKeys[0].NotAfter = 0 }),
		"an approval key with the token key's seed":       with(func(s *State) { s.ApprovalKeys[1].Seed = key(8) }),
		"an approval key with a retired token key's seed": with(func(s *State) { s.ApprovalKeys[0].Seed = key(7) }),
		// Only an approval key makes an approval.
		"a floor with no approval key":         with(func(s *State) { s.ApprovalKeys = nil }),
		"a floor at version 0":                 with(func(s *State) { s.Identity.Version = 0 }),
		"a floor with a short hash":            with(func(s *State) { s.Identity.ContentSHA256 = key(1)[:31] }),
		"a floor with no approval":             with(func(s *State) { s.Identity.Approval = nil }),
		"a floor with a long approval":         with(func(s *State) { s.Identity.Approval = make([]byte, signing.MaxSignedSize+1) }),
		"a short helm hash":                    with(func(s *State) { s.Identity.HelmSHA256 = key(1)[:31] }),
		"a revoked id that is no token":        with(func(s *State) { s.Revoked["tok_x"] = 1_900_000_000 }),
		"a revoked token with no expiry":       with(func(s *State) { s.Revoked["tok_0123456789ab"] = 0 }),
		"a revoked token expiring before 1970": with(func(s *State) { s.Revoked["tok_0123456789ab"] = -1 }),
		"a revoked token expiring in 2262":     with(func(s *State) { s.Revoked["tok_0123456789ab"] = MaxRevokedExpiry }),
		"a revoked list over the bound":        with(func(s *State) { s.Revoked = tooMany }),
		"a made id that is no token":           with(func(s *State) { s.Made = map[string]int64{"tok_x": 1_900_000_000} }),
		"a made token with no expiry":          with(func(s *State) { s.Made = map[string]int64{"tok_0000000000aa": 0} }),
		"a made token expiring in 2262":        with(func(s *State) { s.Made = map[string]int64{"tok_0000000000aa": MaxRevokedExpiry} }),
		"a token both made and revoked":        with(func(s *State) { s.Made = map[string]int64{"tok_0123456789ab": 1_900_000_000} }),
		"made and revoked over the bound": with(func(s *State) {
			s.Revoked = maps.Clone(tooMany)
			delete(s.Revoked, "tok_000000000000")
			s.Made = map[string]int64{"tok_0000000000aa": 1_900_000_000}
		}),
		// A version 3 build never writes it.
		"version 3 with made tokens":     with(func(s *State) { s.Version, s.Made = 3, map[string]int64{"tok_0000000000aa": 1_900_000_000} }),
		"version 3 with a reset pending": with(func(s *State) { s.Version, s.ResetPending = 3, 4 }),
		"version 3 with a rotation":      with(func(s *State) { s.Version, s.ApprovalRotated = 3, &ApprovalRotated{Generation: 4, At: 1} }),
		// A reset or a rotation a later write made.
		"a reset pending above the generation": with(func(s *State) { s.ResetPending = s.Generation + 1 }),
		"a rotation above the generation":      with(func(s *State) { s.ApprovalRotated = &ApprovalRotated{Generation: s.Generation + 1, At: 1} }),
		"a rotation at generation 0":           with(func(s *State) { s.ApprovalRotated = &ApprovalRotated{At: 1} }),
		"a rotation with no time":              with(func(s *State) { s.ApprovalRotated = &ApprovalRotated{Generation: s.Generation} }),
		// A version 1 build never writes these.
		"version 1 with approval keys": with(func(s *State) { s.Version, s.Identity, s.Revoked = 1, nil, nil }),
		"version 1 with a floor":       with(func(s *State) { s.Version, s.ApprovalKeys, s.Revoked = 1, nil, nil }),
		"version 1 with revoked":       with(func(s *State) { s.Version, s.ApprovalKeys, s.Identity = 1, nil, nil }),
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
	// The edges that hold: no approval key yet, a floor with no Helm file
	// yet, a revoked list at its bound, and the two lists at theirs.
	full := map[string]int64{}
	for i := range MaxListed {
		full[fmt.Sprintf("tok_%012d", i)] = 1_900_000_000
	}
	for name, s := range map[string]State{
		"no approval key":                   with(func(s *State) { s.ApprovalKeys, s.Identity = nil, nil }),
		"one approval key":                  with(func(s *State) { s.ApprovalKeys = s.ApprovalKeys[1:] }),
		"no helm file yet":                  with(func(s *State) { s.Identity.HelmSHA256 = nil }),
		"a reset pending at the generation": with(func(s *State) { s.ResetPending = s.Generation }),
		"a rotation at the generation": with(func(s *State) {
			s.ApprovalRotated = &ApprovalRotated{Generation: s.Generation, At: 1}
		}),
		"a full revoked list": with(func(s *State) { s.Revoked = full }),
		"full made and revoked lists": with(func(s *State) {
			s.Revoked, s.Made = map[string]int64{}, map[string]int64{}
			for id, exp := range full {
				if len(s.Revoked) < RevokedCreateLimit {
					s.Revoked[id] = exp
				} else {
					s.Made[id] = exp
				}
			}
		}),
	} {
		if err := s.Validate(); err != nil {
			t.Errorf("%s: Validate = %v", name, err)
		}
	}
}

// A state a version 1 build wrote opens as it is, and this build writes it
// back only as version 2: Seal refuses to label new fields with an old
// version.
func TestVersion1StateOpens(t *testing.T) {
	ring := dataRing(t)
	v1 := goodState()
	v1.Version, v1.Root = 1, nil
	plain, err := json.Marshal(v1)
	if err != nil {
		t.Fatal(err)
	}
	sealed, err := ring.EncryptWithAAD(plain, stateAAD(testWhere))
	if err != nil {
		t.Fatal(err)
	}
	got, _, err := Open(ring, testWhere, sealed)
	if err != nil || !reflect.DeepEqual(got, v1) {
		t.Fatalf("Open = %+v, %v", got, err)
	}
	if _, _, err := Seal(ring, testWhere, got); !errors.Is(err, ErrInvalid) {
		t.Fatalf("Seal of version 1 = %v, want ErrInvalid", err)
	}
	// This build's version needs a root (#2004): every write adds one
	// (State.withRoot).
	got.Version = StateVersion
	if _, _, err := Seal(ring, testWhere, got); !errors.Is(err, ErrInvalid) {
		t.Fatalf("Seal as version %d with no root = %v, want ErrInvalid", StateVersion, err)
	}
	got, added, err := got.withRoot(time.Unix(1_800_000_000, 0), bytes.NewReader(key(40)))
	if err != nil || !added {
		t.Fatalf("withRoot = %v, %v", added, err)
	}
	if _, _, err := Seal(ring, testWhere, got); err != nil {
		t.Fatalf("Seal as version %d: %v", StateVersion, err)
	}
}

// kubeMaxSecretBytes is the Kubernetes API server's limit on a Secret's
// data (api.MaxSecretSize): the sum of its values' decoded bytes.
const kubeMaxSecretBytes = 1 << 20

// The largest state the rules allow, sealed, fits the Secret with room to
// spare, so a revoke at the bound never fails on the API server's limit.
func TestLargestStateFitsTheSecret(t *testing.T) {
	s := goodStateV2()
	for len(s.TokenKeys) < MaxTokenKeys {
		s.TokenKeys = append(s.TokenKeys, TokenKey{ID: TokenKeyIDBit | uint32(len(s.TokenKeys)+1), Seed: key(13), Created: 1 << 40, NotAfter: 1 << 40})
	}
	s.Generation = ^uint64(0)
	s.Identity.Version = ^uint64(0)
	s.Identity.Approval = make([]byte, signing.MaxSignedSize)
	// The revoked and made lists together at their bound, each at the
	// latest expiry the rules allow (10 digits). An entry costs the same
	// bytes in either.
	s.Revoked, s.Made = map[string]int64{}, map[string]int64{}
	for i := range MaxListed {
		list := s.Revoked
		if i >= RevokedCreateLimit {
			list = s.Made
		}
		list[fmt.Sprintf("tok_%012d", i)] = MaxRevokedExpiry - 1
	}
	// Every identity key the servers' rules allow: one active, one next,
	// the rest retired.
	now := time.Unix(1_900_000_000, 0)
	identity := cloudidentity.KeySet{}
	for range cloudidentity.MaxKeys - 1 {
		var err error
		if identity, err = identity.Rotate(identityRecord(t, now, 0), now); err != nil {
			t.Fatal(err)
		}
	}
	identity, err := identity.WithPending(identityRecord(t, now, cloudidentity.MaxNextKeyLead), now)
	if err != nil || len(identity.Keys) != cloudidentity.MaxKeys {
		t.Fatalf("%d identity keys, %v", len(identity.Keys), err)
	}
	next, _ := identity.Pending()
	s.IdentityKeys, s.IdentityAutoPromote = &identity, next.ID
	// A full revoked log: every change it keeps, with every id it keeps,
	// at the largest numbers.
	s.RevokedLog = []RevokedChange{{RevokedMark: RevokedMark{Version: ^uint64(0) - MaxRevokedLog + 1, Tag: ^uint64(0)}}}
	for i := 1; i < MaxRevokedLog; i++ {
		c := RevokedChange{RevokedMark: RevokedMark{Version: s.RevokedLog[i-1].Version + 1, Tag: ^uint64(0)}}
		for j := range MaxRevokedLogIDs / (MaxRevokedLog - 1) {
			c.IDs = append(c.IDs, fmt.Sprintf("tok_%012d", (i-1)*(MaxRevokedLogIDs/(MaxRevokedLog-1))+j))
		}
		s.RevokedLog = append(s.RevokedLog, c)
	}
	if n := loggedIDs(s.RevokedLog); n < MaxRevokedLogIDs-MaxRevokedLog {
		t.Fatalf("the log holds %d ids", n)
	}
	s.ResetPending = s.Generation
	s.ApprovalRotated = &ApprovalRotated{Generation: s.Generation, At: MaxRevokedExpiry, Revoked: s.RevokedHead()}
	ring := dataRing(t)
	sealed, _, err := Seal(ring, testWhere, s)
	if err != nil {
		t.Fatal(err)
	}
	// Keep a quarter free: a later field must not be the one that breaks
	// a revoke at the bound.
	if limit := kubeMaxSecretBytes * 3 / 4; len(sealed) > limit {
		t.Fatalf("the largest state seals to %d bytes, over %d (a Secret holds %d)", len(sealed), limit, kubeMaxSecretBytes)
	}
	t.Logf("the largest state seals to %d bytes (a Secret holds %d)", len(sealed), kubeMaxSecretBytes)
	if got, _, err := Open(ring, testWhere, sealed); err != nil || len(got.Revoked)+len(got.Made) != MaxListed {
		t.Fatalf("Open of the largest state = %d revoked, %d made, %v", len(got.Revoked), len(got.Made), err)
	}
}

// P3-17: the state's JSON field names are a stored format. Every gateway's
// Secret holds them, so a renamed field makes each stored state unreadable
// (Open refuses a field it does not know) and every gateway stops signing.
// These literals hold every field a version 1 and a version 2 state can
// have, written out by hand: a renamed or dropped field fails here.
func TestOpenGoldenJSON(t *testing.T) {
	const tok = `"token_keys":[` +
		`{"id":1073741825,"seed":"BwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwc=","created":1800000000,"not_after":1800090000},` +
		`{"id":1073741826,"seed":"CAgICAgICAgICAgICAgICAgICAgICAgICAgICAgICAg=","created":1800080000}]`
	v1 := `{"version":1,"generation":4,` + tok + `}`
	v2 := `{"version":2,"generation":4,` + tok + `,` +
		`"approval_keys":[` +
		`{"id":1073741825,"seed":"CQkJCQkJCQkJCQkJCQkJCQkJCQkJCQkJCQkJCQkJCQk=","created":1800000000,"not_after":1800090000},` +
		`{"id":1073741826,"seed":"CgoKCgoKCgoKCgoKCgoKCgoKCgoKCgoKCgoKCgoKCgo=","created":1800080000}],` +
		`"identity":{"version":7,"content_sha256":"CwsLCwsLCwsLCwsLCwsLCwsLCwsLCwsLCwsLCwsLCws=",` +
		`"approval":"c2lnbmVkIGFwcHJvdmFs","helm_sha256":"DAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAw="},` +
		`"revoked":{"tok_0123456789ab":1810000000,"tok_ba9876543210":1820000000}}`
	wantV1 := goodState()
	wantV1.Version, wantV1.Root = 1, nil
	wantV2 := goodStateV2()
	wantV2.Version, wantV2.Root = 2, nil
	// Version 4 adds the revoked list's log, the made list, a rolled-back
	// Secret's reset and the last approval-key rotation; v3's fields have
	// their own literal (identity_test.go).
	log := `"revoked_log":[{"version":7,"tag":77},{"version":8,"tag":88,"ids":["tok_ba9876543210"]}],` +
		`"made":{"tok_00000000000a":1830000000},"reset_pending":4,` +
		`"approval_rotated":{"generation":3,"at":1800050000,"revoked":{"version":7,"tag":77}}`
	v4 := `{"version":4,` + strings.TrimSuffix(strings.TrimPrefix(v2, `{"version":2,`), `}`) + `,` + log + `}`
	wantV4 := goodStateV2()
	wantV4.Version, wantV4.Root = 4, nil
	wantV4.RevokedLog = []RevokedChange{
		{RevokedMark: RevokedMark{Version: 7, Tag: 77}},
		{RevokedMark: RevokedMark{Version: 8, Tag: 88}, IDs: []string{"tok_ba9876543210"}},
	}
	wantV4.Made = map[string]int64{"tok_00000000000a": 1_830_000_000}
	wantV4.ResetPending = 4
	wantV4.ApprovalRotated = &ApprovalRotated{Generation: 3, At: 1_800_050_000, Revoked: RevokedMark{Version: 7, Tag: 77}}
	// Version 5 adds the root (#2004).
	const root = `"root":{"seed":"KCgoKCgoKCgoKCgoKCgoKCgoKCgoKCgoKCgoKCgoKCg=","created":1800000000}`
	v5 := `{"version":5,` + strings.TrimSuffix(strings.TrimPrefix(v4, `{"version":4,`), `}`) + `,` + root + `}`
	wantV5 := wantV4.clone()
	wantV5.Version, wantV5.Root = 5, &RootKey{Seed: key(40), Created: 1_800_000_000}
	ring := dataRing(t)
	for name, tc := range map[string]struct {
		plain string
		want  State
	}{"version 1": {v1, wantV1}, "version 2": {v2, wantV2}, "version 4": {v4, wantV4}, "version 5": {v5, wantV5}} {
		sealed, err := ring.EncryptWithAAD([]byte(tc.plain), stateAAD(testWhere))
		if err != nil {
			t.Fatal(err)
		}
		got, _, err := Open(ring, testWhere, sealed)
		if err != nil || !reflect.DeepEqual(got, tc.want) {
			t.Fatalf("%s: Open = %+v, %v", name, got, err)
		}
	}
	// And this build writes those names: a state sealed here is the
	// version 2 literal and the root under this build's version, field for
	// field (version 4's fields are empty, so none is written).
	sealed, _, err := Seal(ring, testWhere, goodStateV2())
	if err != nil {
		t.Fatal(err)
	}
	want := fmt.Sprintf(`{"version":%d,`, StateVersion) + strings.TrimSuffix(strings.TrimPrefix(v2, `{"version":2,`), `}`) + `,` + root + `}`
	plain, _, err := ring.OpenWithKeyID(sealed, stateAAD(testWhere))
	if err != nil || string(plain) != want {
		t.Fatalf("Seal wrote:\n%s\nwant:\n%s\n(%v)", plain, want, err)
	}
	// The log, the made list and the root, written: the version 5 literal.
	if sealed, _, err = Seal(ring, testWhere, wantV5); err != nil {
		t.Fatal(err)
	}
	if plain, _, err = ring.OpenWithKeyID(sealed, stateAAD(testWhere)); err != nil || string(plain) != v5 {
		t.Fatalf("Seal wrote:\n%s\nwant:\n%s\n(%v)", plain, v5, err)
	}
}
