package identity

import (
	"bytes"
	"crypto"
	"crypto/ed25519"
	"encoding/binary"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/aerol-ai/microvm/pkg/controlplane"
	"github.com/aerol-ai/microvm/pkg/signing"
)

// approvalKey is a data plane's approval key, made from one byte.
func approvalKey(b byte) ed25519.PrivateKey {
	return ed25519.NewKeyFromSeed(bytes.Repeat([]byte{b}, ed25519.SeedSize))
}

func keySetOf(t *testing.T, keys ...crypto.PublicKey) signing.KeySet {
	t.Helper()
	ks, err := signing.NewKeySet(keys...)
	if err != nil {
		t.Fatal(err)
	}
	return ks
}

// testCell is a cell id in the cluster id's form.
var testCell = "sha256:" + strings.Repeat("c0", 32)

func signedRecord() TokenRecord {
	return TokenRecord{
		ID:         "tok_0123456789ab",
		Name:       "ci-deploy",
		Role:       controlplane.RoleRunner,
		OwnerRef:   OwnerRefForTeam("payments"),
		CreatedBy:  "oidc:corp:alice@example.com",
		CreatedAt:  time.Unix(1_800_000_000, 0).UTC(),
		ExpiresAt:  time.Unix(1_800_000_000+90*86400, 0).UTC(),
		SecretHash: bytes.Repeat([]byte{0xab}, 32),
	}
}

// A record a gateway signed checks under the data plane's approval key, and
// names that key. The Raft index the FSM gives it later is not signed.
func TestTokenRecordSignatureRoundTrip(t *testing.T) {
	key := approvalKey(1)
	keys := keySetOf(t, key.Public(), approvalKey(2).Public())
	for _, r := range []TokenRecord{
		signedRecord(),
		func() TokenRecord { r := signedRecord(); r.OwnerRef = ""; r.Role = controlplane.RoleAdmin; return r }(),
		func() TokenRecord { r := signedRecord(); r.CreatedBy = ""; return r }(),
		func() TokenRecord {
			r := signedRecord()
			r.CreatedBy = strings.Repeat("c", MaxCreatedByLen)
			r.ExpiresAt = r.CreatedAt.Add(MaxSignedTokenLifetime)
			return r
		}(),
	} {
		signed, err := SignTokenRecord(key, testCell, r)
		if err != nil {
			t.Fatalf("SignTokenRecord(%s): %v", r.Name, err)
		}
		if len(signed) > signing.MaxSignedSize {
			t.Fatalf("signed record of %d bytes", len(signed))
		}
		r.Version = 42
		id, err := VerifyTokenRecord(keys, testCell, r, signed)
		if err != nil {
			t.Fatalf("VerifyTokenRecord(%s): %v", r.Name, err)
		}
		if want, _ := signing.KeyID(key.Public()); id != want {
			t.Fatalf("signed by %s, want %s", id, want)
		}
		// A copy that crossed the FSM as JSON and back keeps the same
		// instants in another location: it still checks.
		r.CreatedAt, r.ExpiresAt = r.CreatedAt.In(time.FixedZone("x", 3600)), r.ExpiresAt.Local()
		if _, err := VerifyTokenRecord(keys, testCell, r, signed); err != nil {
			t.Fatalf("the same record in another zone: %v", err)
		}
	}
}

// What the orchestrator could do to a record the data plane mirrors: write
// one with no signature, change a field of a signed one, move a signature
// to another record, or sign one with a key of its own. Each is refused
// with a reason a counter can name.
func TestVerifyTokenRecordRefuses(t *testing.T) {
	key := approvalKey(1)
	keys := keySetOf(t, key.Public())
	good := signedRecord()
	signed, err := SignTokenRecord(key, testCell, good)
	if err != nil {
		t.Fatal(err)
	}
	other := signedRecord()
	other.ID, other.Name = "tok_ba9876543210", "other"
	otherSigned, err := SignTokenRecord(key, testCell, other)
	if err != nil {
		t.Fatal(err)
	}
	foreign, err := SignTokenRecord(approvalKey(9), testCell, good)
	if err != nil {
		t.Fatal(err)
	}
	payload, err := tokenRecordPayload(testCell, good)
	if err != nil {
		t.Fatal(err)
	}
	asApproval, err := signing.Sign(key, signing.KindSignInApproval, payload)
	if err != nil {
		t.Fatal(err)
	}
	asKeyEntry, err := signing.Sign(key, signing.KindSigningKey, payload)
	if err != nil {
		t.Fatal(err)
	}
	changedSig := bytes.Clone(signed)
	changedSig[len(changedSig)-1] ^= 1
	rawSigned := func(r TokenRecord) []byte {
		s, err := signing.Sign(key, signing.KindTokenRecord, rawTokenPayload(testCell, r))
		if err != nil {
			t.Fatal(err)
		}
		return s
	}
	tooLong, enrollment, subSecond := signedRecord(), signedRecord(), signedRecord()
	tooLong.ExpiresAt = tooLong.CreatedAt.Add(MaxSignedTokenLifetime + time.Second)
	enrollment.Role, enrollment.OwnerRef = controlplane.RoleEnrollment, ""
	subSecond.ExpiresAt = subSecond.ExpiresAt.Add(500 * time.Millisecond)

	with := func(f func(*TokenRecord)) TokenRecord { r := signedRecord(); f(&r); return r }
	cases := []struct {
		name   string
		r      TokenRecord
		signed []byte
		want   error
	}{
		{"no signature", good, nil, ErrTokenRecordUnsigned},
		{"an empty signature", good, []byte{}, ErrTokenRecordUnsigned},
		{"role raised", with(func(r *TokenRecord) { r.Role = controlplane.RoleAdmin; r.OwnerRef = "" }), signed, ErrTokenRecordMismatch},
		{"another team", with(func(r *TokenRecord) { r.OwnerRef = OwnerRefForTeam("ledger") }), signed, ErrTokenRecordMismatch},
		{"bound to every team", with(func(r *TokenRecord) { r.OwnerRef = "" }), signed, ErrTokenRecordMismatch},
		{"expiry pushed out", with(func(r *TokenRecord) { r.ExpiresAt = r.ExpiresAt.Add(time.Nanosecond) }), signed, ErrTokenRecordMismatch},
		{"created at moved", with(func(r *TokenRecord) { r.CreatedAt = r.CreatedAt.Add(-time.Second) }), signed, ErrTokenRecordMismatch},
		{"secret hash swapped", with(func(r *TokenRecord) { r.SecretHash = bytes.Repeat([]byte{0xcd}, 32) }), signed, ErrTokenRecordMismatch},
		{"renamed", with(func(r *TokenRecord) { r.Name = "ci-deploy2" }), signed, ErrTokenRecordMismatch},
		{"another id", with(func(r *TokenRecord) { r.ID = "tok_0123456789ac" }), signed, ErrTokenRecordMismatch},
		{"another creator", with(func(r *TokenRecord) { r.CreatedBy = "oidc:corp:mallory" }), signed, ErrTokenRecordMismatch},
		{"made invalid", with(func(r *TokenRecord) { r.Role = "root" }), signed, ErrTokenRecordMismatch},
		{"another record's signature", good, otherSigned, ErrTokenRecordMismatch},
		{"a key outside the set", good, foreign, signing.ErrUnknownKey},
		{"a sign-in approval's signature", good, asApproval, signing.ErrWrongKind},
		{"a key entry's signature", good, asKeyEntry, signing.ErrWrongKind},
		{"a changed signature byte", good, changedSig, signing.ErrBadSignature},
		{"truncated", good, signed[:len(signed)/2], signing.ErrMalformed},
		// Rules a gateway holds when it signs hold where a node checks
		// too: a good signature over a record no gateway would sign is
		// refused.
		{"a life past the cap", tooLong, rawSigned(tooLong), ErrInvalidTokenRecord},
		{"an enrollment token", enrollment, rawSigned(enrollment), ErrInvalidTokenRecord},
		{"a sub-second expiry", subSecond, rawSigned(subSecond), ErrInvalidTokenRecord},
	}
	for _, c := range cases {
		if id, err := VerifyTokenRecord(keys, testCell, c.r, c.signed); !errors.Is(err, c.want) || id != "" {
			t.Errorf("%s: VerifyTokenRecord = %q, %v; want %v", c.name, id, err, c.want)
		}
	}
	// A record signed for another cell names it, apart from a changed
	// record, and is refused there.
	id, err := VerifyTokenRecord(keys, "sha256:other", good, signed)
	if !errors.Is(err, ErrTokenRecordOtherCell) || errors.Is(err, ErrTokenRecordMismatch) || id != "" || !strings.Contains(err.Error(), testCell) {
		t.Fatalf("another cell: VerifyTokenRecord = %q, %v; want ErrTokenRecordOtherCell naming %s", id, err, testCell)
	}
	if _, err := VerifyTokenRecord(keys, "", good, signed); !errors.Is(err, ErrTokenRecordMismatch) {
		t.Fatalf("a reader with no cell: %v, want ErrTokenRecordMismatch", err)
	}
	for _, p := range [][]byte{nil, make([]byte, tokenRecordFixedLen), append(make([]byte, tokenRecordFixedLen), 5, 'a')} {
		if c, ok := tokenRecordCell(p); ok {
			t.Fatalf("a payload of %d bytes names cell %q", len(p), c)
		}
	}
}

// A gateway never signs a record a store or a reader would refuse.
func TestSignTokenRecordRefuses(t *testing.T) {
	with := func(f func(*TokenRecord)) TokenRecord { r := signedRecord(); f(&r); return r }
	cases := map[string]TokenRecord{
		"an invalid id":            with(func(r *TokenRecord) { r.ID = "tok_x" }),
		"no expiry":                with(func(r *TokenRecord) { r.ExpiresAt = time.Time{} }),
		"a short secret hash":      with(func(r *TokenRecord) { r.SecretHash = r.SecretHash[:31] }),
		"no created time":          with(func(r *TokenRecord) { r.CreatedAt = time.Time{} }),
		"created at 1970":          with(func(r *TokenRecord) { r.CreatedAt = time.Unix(0, 5) }),
		"created before 1970":      with(func(r *TokenRecord) { r.CreatedAt = time.Unix(-10, 0) }),
		"expires past nanoseconds": with(func(r *TokenRecord) { r.ExpiresAt = time.Date(2262, 1, 1, 0, 0, 0, 0, time.UTC) }),
		"expires when created":     with(func(r *TokenRecord) { r.ExpiresAt = r.CreatedAt }),
		"expires before created":   with(func(r *TokenRecord) { r.ExpiresAt = r.CreatedAt.Add(-time.Second) }),
		"a long creator":           with(func(r *TokenRecord) { r.CreatedBy = strings.Repeat("c", MaxCreatedByLen+1) }),
		"a life past the cap":      with(func(r *TokenRecord) { r.ExpiresAt = r.CreatedAt.Add(MaxSignedTokenLifetime + time.Second) }),
		// The cap is a contract (Q3: a year), not only a constant.
		"a year and a second":     with(func(r *TokenRecord) { r.ExpiresAt = r.CreatedAt.Add(365*24*time.Hour + time.Second) }),
		"an enrollment token":     with(func(r *TokenRecord) { r.Role, r.OwnerRef = controlplane.RoleEnrollment, "" }),
		"a renewal successor":     with(func(r *TokenRecord) { r.RenewedFrom = "tok_abcdefghijkl" }),
		"a sub-second created at": with(func(r *TokenRecord) { r.CreatedAt = r.CreatedAt.Add(time.Nanosecond) }),
		"a sub-second expiry":     with(func(r *TokenRecord) { r.ExpiresAt = r.ExpiresAt.Add(-time.Millisecond) }),
	}
	for name, r := range cases {
		if s, err := SignTokenRecord(approvalKey(1), testCell, r); !errors.Is(err, ErrInvalidTokenRecord) {
			t.Errorf("%s: SignTokenRecord = %x, %v; want ErrInvalidTokenRecord", name, s, err)
		}
	}
	for name, cell := range map[string]string{
		"no cell":           "",
		"a long cell":       strings.Repeat("c", MaxCellLen+1),
		"a cell with space": "sha256: x",
		"a cell with a tab": "sha256:\tx",
		"a non-ASCII cell":  "sha256:é",
		"a cell with DEL":   "sha256:\x7f",
	} {
		if s, err := SignTokenRecord(approvalKey(1), cell, signedRecord()); !errors.Is(err, ErrInvalidTokenRecord) {
			t.Errorf("%s: SignTokenRecord = %x, %v; want ErrInvalidTokenRecord", name, s, err)
		}
	}
	if _, err := SignTokenRecord(approvalKey(1), strings.Repeat("~", MaxCellLen), signedRecord()); err != nil {
		t.Fatalf("a cell at the bound: %v", err)
	}
	if _, err := SignTokenRecord(nil, testCell, signedRecord()); !errors.Is(err, signing.ErrUnsupportedKey) {
		t.Fatalf("no key: SignTokenRecord = %v, want ErrUnsupportedKey", err)
	}
}

// The signed bytes are a contract between gateways and workers that run
// different builds during an upgrade: this pins them byte for byte, built
// from the layout in token_signed.go rather than from the encoder.
func TestTokenRecordPayloadLayout(t *testing.T) {
	r := signedRecord()
	want := []byte{1}
	want = append(want, r.SecretHash...)
	want = binary.BigEndian.AppendUint64(want, 1_800_000_000_000_000_000)
	want = binary.BigEndian.AppendUint64(want, 1_807_776_000_000_000_000)
	want = append(want, 71)
	want = append(want, testCell...)
	want = append(want, 16)
	want = append(want, "tok_0123456789ab"...)
	want = append(want, 9)
	want = append(want, "ci-deploy"...)
	want = append(want, 6)
	want = append(want, "runner"...)
	want = append(want, 13)
	want = append(want, "team:payments"...)
	want = append(want, 0, 27)
	want = append(want, "oidc:corp:alice@example.com"...)
	got, err := tokenRecordPayload(testCell, r)
	if err != nil || !bytes.Equal(got, want) {
		t.Fatalf("payload = %x, %v\nwant      %x", got, err, want)
	}
}

// rawTokenPayload builds a record's signed bytes from the layout in
// token_signed.go, with none of its rules: what a gateway on a build
// without them would have signed.
func rawTokenPayload(cell string, r TokenRecord) []byte {
	b := []byte{1}
	b = append(b, r.SecretHash...)
	b = binary.BigEndian.AppendUint64(b, uint64(r.CreatedAt.UnixNano()))
	b = binary.BigEndian.AppendUint64(b, uint64(r.ExpiresAt.UnixNano()))
	for _, f := range []string{cell, r.ID, r.Name, string(r.Role), r.OwnerRef} {
		b = append(b, byte(len(f)))
		b = append(b, f...)
	}
	b = binary.BigEndian.AppendUint16(b, uint16(len(r.CreatedBy)))
	return append(b, r.CreatedBy...)
}

// The 2262 bound is a Unix second, so a time's zone does not move it: the
// same instant is taken or refused in every zone.
func TestSignedTimeBound(t *testing.T) {
	west, east := time.FixedZone("west", -3600), time.FixedZone("east", 3600)
	for _, tc := range []struct {
		name string
		t    time.Time
		ok   bool
	}{
		{"2261 in its zone, 2262 in UTC", time.Date(2261, 12, 31, 23, 30, 0, 0, west), false},
		{"2262 in its zone, 2261 in UTC", time.Date(2262, 1, 1, 0, 30, 0, 0, east), true},
		{"the last second", time.Unix(maxSignedUnix-1, 0), true},
		{"the bound", time.Unix(maxSignedUnix, 0), false},
		{"the first second", time.Unix(1, 0), true},
		{"1970", time.Unix(0, 0), false},
	} {
		for _, zone := range []*time.Location{time.UTC, west, east, time.Local} {
			_, err := signedNanos("t", tc.t.In(zone))
			if (err == nil) != tc.ok {
				t.Errorf("%s in %s: %v, want taken %v", tc.name, zone, err, tc.ok)
			}
		}
	}
}
