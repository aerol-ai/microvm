package gatewaysigner

import (
	"bytes"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/binary"
	"errors"
	"fmt"
	"testing"

	"github.com/aerol-ai/microvm/pkg/signing"
)

// revokedRing is a data ring's signing key and the key set that checks it.
func revokedRing(t *testing.T, b byte) (ed25519.PrivateKey, signing.KeySet) {
	t.Helper()
	root := ed25519.NewKeyFromSeed(key(b))
	ks, err := signing.NewKeySet(root.Public())
	if err != nil {
		t.Fatal(err)
	}
	return root, ks
}

func testRevoked() map[string]int64 {
	return map[string]int64{"tok_0123456789ab": 1_810_000_000, "tok_ba9876543210": 1_820_000_000}
}

// A signed list checks under the ring with its generation, whatever order
// the map was filled in, and an empty list signs too (a Secret with no
// revocations still moves a reader's generation on).
func TestRevokedListRoundTrip(t *testing.T) {
	root, ks := revokedRing(t, 1)
	a, err := SignRevoked(root, 9, testRevoked())
	if err != nil {
		t.Fatal(err)
	}
	b := map[string]int64{}
	b["tok_ba9876543210"] = 1_820_000_000
	b["tok_0123456789ab"] = 1_810_000_000
	again, err := SignRevoked(root, 9, b)
	if err != nil || !bytes.Equal(a, again) {
		t.Fatalf("the same list signed twice differs: %v", err)
	}
	if gen, err := VerifyRevoked(ks, b, a); err != nil || gen != 9 {
		t.Fatalf("VerifyRevoked = %d, %v", gen, err)
	}
	empty, err := SignRevoked(root, 3, nil)
	if err != nil {
		t.Fatal(err)
	}
	if gen, err := VerifyRevoked(ks, map[string]int64{}, empty); err != nil || gen != 3 {
		t.Fatalf("an empty list: %d, %v", gen, err)
	}
}

// The payload's layout, byte for byte, for a reader in another language.
func TestRevokedPayloadLayout(t *testing.T) {
	got, err := revokedPayload(0x0102030405060708, map[string]int64{"tok_0123456789ab": 0x5f5e1000})
	if err != nil {
		t.Fatal(err)
	}
	h := sha256.New()
	h.Write([]byte{16})
	h.Write([]byte("tok_0123456789ab"))
	h.Write([]byte{0, 0, 0, 0, 0x5f, 0x5e, 0x10, 0x00})
	want := append([]byte{1, 1, 2, 3, 4, 5, 6, 7, 8}, h.Sum(nil)...)
	if !bytes.Equal(got, want) {
		t.Fatalf("payload %x, want %x", got, want)
	}
}

// Anything but the list that was signed, by the ring, as a revoked list,
// is refused: so no one without the data ring can tell a reader that a
// generation holds fewer revocations than it does.
func TestVerifyRevokedRefuses(t *testing.T) {
	root, ks := revokedRing(t, 1)
	other, _ := revokedRing(t, 2)
	list := testRevoked()
	signed, err := SignRevoked(root, 9, list)
	if err != nil {
		t.Fatal(err)
	}
	byOther, err := SignRevoked(other, 9, list)
	if err != nil {
		t.Fatal(err)
	}
	p, err := revokedPayload(9, list)
	if err != nil {
		t.Fatal(err)
	}
	otherKind, err := signing.Sign(root, signing.KindTokenRecord, p)
	if err != nil {
		t.Fatal(err)
	}
	short, err := signing.Sign(root, signing.KindRevokedTokens, p[:len(p)-1])
	if err != nil {
		t.Fatal(err)
	}
	format := bytes.Clone(p)
	format[0] = 2
	badFormat, err := signing.Sign(root, signing.KindRevokedTokens, format)
	if err != nil {
		t.Fatal(err)
	}
	zero := bytes.Clone(p)
	binary.BigEndian.PutUint64(zero[1:9], 0)
	genZero, err := signing.Sign(root, signing.KindRevokedTokens, zero)
	if err != nil {
		t.Fatal(err)
	}
	less := testRevoked()
	delete(less, "tok_ba9876543210")
	sooner := testRevoked()
	sooner["tok_ba9876543210"]--
	more := testRevoked()
	more["tok_0000000000aa"] = 1_830_000_000
	cases := []struct {
		name   string
		list   map[string]int64
		signed []byte
		want   error
	}{
		{"one revocation left out", less, signed, ErrRevokedListMismatch},
		{"an expiry moved", sooner, signed, ErrRevokedListMismatch},
		{"one revocation added", more, signed, ErrRevokedListMismatch},
		{"signed by a key the ring does not hold", list, byOther, signing.ErrUnknownKey},
		{"another kind", list, otherKind, signing.ErrWrongKind},
		{"a short payload", list, short, ErrRevokedListMismatch},
		{"another format", list, badFormat, ErrRevokedListMismatch},
		{"generation 0", list, genZero, ErrRevokedListMismatch},
		{"no signature", list, nil, signing.ErrMalformed},
	}
	for _, c := range cases {
		if gen, err := VerifyRevoked(ks, c.list, c.signed); !errors.Is(err, c.want) || gen != 0 {
			t.Errorf("%s: VerifyRevoked = %d, %v; want %v", c.name, gen, err, c.want)
		}
	}
}

// A gateway signs no list a state could not hold.
func TestSignRevokedRefuses(t *testing.T) {
	root, _ := revokedRing(t, 1)
	big := map[string]int64{}
	for i := range MaxRevoked + 1 {
		big[fmt.Sprintf("tok_%012x", i)] = 1_810_000_000
	}
	for name, tc := range map[string]struct {
		gen  uint64
		list map[string]int64
	}{
		"generation 0":    {0, testRevoked()},
		"not a token id":  {1, map[string]int64{"nope": 1_810_000_000}},
		"no expiry":       {1, map[string]int64{"tok_0123456789ab": 0}},
		"past the bound":  {1, map[string]int64{"tok_0123456789ab": MaxRevokedExpiry}},
		"over MaxRevoked": {1, big},
	} {
		if _, err := SignRevoked(root, tc.gen, tc.list); !errors.Is(err, ErrInvalid) {
			t.Errorf("%s: %v", name, err)
		}
	}
}
