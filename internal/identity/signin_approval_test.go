package identity

import (
	"bytes"
	"crypto/sha256"
	"encoding/binary"
	"errors"
	"math"
	"strings"
	"testing"
	"time"

	"github.com/aerol-ai/microvm/pkg/signing"
)

func consoleApproval() SignInApproval {
	return SignInApproval{
		Source:        SignInFromConsole,
		ProposalID:    "sip_7Qx-2",
		BaseVersion:   6,
		Version:       7,
		ContentSHA256: sha256.Sum256([]byte("version: 1\n")),
		Approver:      "oidc:corp:alice@example.com",
		ApprovedAt:    time.Unix(1_800_000_000, 5),
	}
}

func helmApproval() SignInApproval {
	a := consoleApproval()
	a.Source, a.ProposalID, a.Approver = SignInFromHelm, "", "gw-0"
	a.BaseVersion, a.Version = 0, 1
	return a
}

func equalApproval(a, b SignInApproval) bool {
	return a.Source == b.Source && a.ProposalID == b.ProposalID && a.BaseVersion == b.BaseVersion &&
		a.Version == b.Version && a.ContentSHA256 == b.ContentSHA256 && a.Approver == b.Approver &&
		a.ApprovedAt.Equal(b.ApprovedAt)
}

// An approval of each source comes back from its signed bytes as it went
// in, with the key that signed it.
func TestSignInApprovalRoundTrip(t *testing.T) {
	key := approvalKey(1)
	keys := keySetOf(t, key.Public())
	longest := consoleApproval()
	longest.ProposalID = strings.Repeat("p", MaxProposalIDLen)
	longest.Approver = strings.Repeat("a", MaxApproverLen)
	longest.BaseVersion, longest.Version = math.MaxUint64-1, math.MaxUint64
	for _, a := range []SignInApproval{consoleApproval(), helmApproval(), longest} {
		signed, err := SignSignInApproval(key, a)
		if err != nil {
			t.Fatalf("SignSignInApproval(%s): %v", a.Source, err)
		}
		if len(signed) > signing.MaxSignedSize {
			t.Fatalf("signed approval of %d bytes", len(signed))
		}
		got, id, err := VerifySignInApproval(keys, signed)
		if err != nil || !equalApproval(got, a) {
			t.Fatalf("VerifySignInApproval(%s) = %+v, %v", a.Source, got, err)
		}
		if want, _ := signing.KeyID(key.Public()); id != want {
			t.Fatalf("signed by %s, want %s", id, want)
		}
	}
}

// A gateway never signs an approval a reader would refuse.
func TestSignInApprovalEncodeRefuses(t *testing.T) {
	with := func(f func(*SignInApproval)) SignInApproval { a := consoleApproval(); f(&a); return a }
	helm := func(f func(*SignInApproval)) SignInApproval { a := helmApproval(); f(&a); return a }
	cases := map[string]SignInApproval{
		"source 0":                 with(func(a *SignInApproval) { a.Source = 0 }),
		"source 3":                 with(func(a *SignInApproval) { a.Source = 3 }),
		"console with no proposal": with(func(a *SignInApproval) { a.ProposalID = "" }),
		"proposal id too long":     with(func(a *SignInApproval) { a.ProposalID = strings.Repeat("p", MaxProposalIDLen+1) }),
		"proposal id with a slash": with(func(a *SignInApproval) { a.ProposalID = "sip/1" }),
		"proposal id with a space": with(func(a *SignInApproval) { a.ProposalID = "sip 1" }),
		// A Helm change answers no proposal, so it cannot pose as the
		// approval of one.
		"helm naming a proposal":  helm(func(a *SignInApproval) { a.ProposalID = "sip_1" }),
		"version not base + 1":    with(func(a *SignInApproval) { a.Version = 9 }),
		"version equal to base":   with(func(a *SignInApproval) { a.Version = a.BaseVersion }),
		"version below base":      with(func(a *SignInApproval) { a.Version = a.BaseVersion - 1 }),
		"base at the top":         with(func(a *SignInApproval) { a.BaseVersion, a.Version = math.MaxUint64, 0 }),
		"no content hash":         with(func(a *SignInApproval) { a.ContentSHA256 = [32]byte{} }),
		"no approval time":        with(func(a *SignInApproval) { a.ApprovedAt = time.Time{} }),
		"approved at 1970":        with(func(a *SignInApproval) { a.ApprovedAt = time.Unix(0, 9) }),
		"approved before 1970":    with(func(a *SignInApproval) { a.ApprovedAt = time.Unix(-1, 0) }),
		"approved past nanos":     with(func(a *SignInApproval) { a.ApprovedAt = time.Date(2262, 1, 1, 0, 0, 0, 0, time.UTC) }),
		"no approver":             with(func(a *SignInApproval) { a.Approver = "" }),
		"approver too long":       with(func(a *SignInApproval) { a.Approver = strings.Repeat("a", MaxApproverLen+1) }),
		"approver with a newline": with(func(a *SignInApproval) { a.Approver = "alice\nroot" }),
		"approver with an escape": with(func(a *SignInApproval) { a.Approver = "alice\x1b[2J" }),
		"approver with a delete":  with(func(a *SignInApproval) { a.Approver = "alice\x7f" }),
	}
	for name, a := range cases {
		if p, err := encodeSignInApproval(a); !errors.Is(err, ErrMalformedApproval) {
			t.Errorf("%s: encode = %x, %v; want ErrMalformedApproval", name, p, err)
		}
		if _, err := SignSignInApproval(approvalKey(1), a); !errors.Is(err, ErrMalformedApproval) {
			t.Errorf("%s: SignSignInApproval = %v; want ErrMalformedApproval", name, err)
		}
	}
	if _, err := SignSignInApproval(nil, consoleApproval()); !errors.Is(err, signing.ErrUnsupportedKey) {
		t.Fatalf("no key: SignSignInApproval = %v, want ErrUnsupportedKey", err)
	}
}

// Decode refuses every payload encode would not make: each cut of a good
// one, a byte more, another format or source, lengths that do not match,
// and fields the rules refuse.
func TestSignInApprovalDecodeRefuses(t *testing.T) {
	good, err := encodeSignInApproval(consoleApproval())
	if err != nil {
		t.Fatal(err)
	}
	for n := 0; n < len(good); n++ {
		if _, err := decodeSignInApproval(good[:n]); !errors.Is(err, ErrMalformedApproval) {
			t.Fatalf("decode of the first %d bytes = %v, want ErrMalformedApproval", n, err)
		}
	}
	at := func(i int, b byte) []byte { p := bytes.Clone(good); p[i] = b; return p }
	idAt := signInApprovalFixedLen
	approverAt := idAt + 1 + len(consoleApproval().ProposalID)
	helmWithID, err := encodeSignInApproval(consoleApproval())
	if err != nil {
		t.Fatal(err)
	}
	helmWithID[1] = byte(SignInFromHelm)
	cases := map[string][]byte{
		"empty":                     nil,
		"a byte more":               append(bytes.Clone(good), 'x'),
		"format 0":                  at(0, 0),
		"format 2":                  at(0, 2),
		"source 0":                  at(1, 0),
		"source 3":                  at(1, 3),
		"version not base + 1":      at(17, 9),
		"no content hash":           append(append(bytes.Clone(good[:18]), make([]byte, 32)...), good[50:]...),
		"approved before 1970":      append(append(bytes.Clone(good[:50]), 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xf0), good[58:]...),
		"proposal id past the end":  at(idAt, 0xff),
		"proposal id with a dot":    at(idAt+1, '.'),
		"approver length too long":  at(approverAt+1, good[approverAt+1]+1),
		"approver length too short": at(approverAt+1, good[approverAt+1]-1),
		"helm with a proposal id":   helmWithID,
	}
	for name, p := range cases {
		if a, err := decodeSignInApproval(p); !errors.Is(err, ErrMalformedApproval) {
			t.Errorf("%s: decode = %+v, %v; want ErrMalformedApproval", name, a, err)
		}
	}
}

// Verify takes only an approval the data plane's approval key signed: not
// one signed by a key the orchestrator adds, not another kind's signature
// over the same bytes, not a changed byte, and not a good signature over
// bytes that are no approval.
func TestVerifySignInApprovalRefuses(t *testing.T) {
	key := approvalKey(1)
	keys := keySetOf(t, key.Public())
	signed, err := SignSignInApproval(key, consoleApproval())
	if err != nil {
		t.Fatal(err)
	}
	foreign, err := SignSignInApproval(approvalKey(9), consoleApproval())
	if err != nil {
		t.Fatal(err)
	}
	payload, err := encodeSignInApproval(consoleApproval())
	if err != nil {
		t.Fatal(err)
	}
	asRecord, err := signing.Sign(key, signing.KindTokenRecord, payload)
	if err != nil {
		t.Fatal(err)
	}
	notApproval, err := signing.Sign(key, signing.KindSignInApproval, []byte("version: 1\n"))
	if err != nil {
		t.Fatal(err)
	}
	changed := bytes.Clone(signed)
	changed[len(changed)-70] ^= 1 // a byte of the payload
	cases := []struct {
		name   string
		signed []byte
		want   error
	}{
		{"a key outside the set", foreign, signing.ErrUnknownKey},
		{"a token record's signature", asRecord, signing.ErrWrongKind},
		{"a changed byte", changed, signing.ErrBadSignature},
		{"a signed payload that is no approval", notApproval, ErrMalformedApproval},
		{"empty", nil, signing.ErrMalformed},
	}
	for _, c := range cases {
		if a, id, err := VerifySignInApproval(keys, c.signed); !errors.Is(err, c.want) || id != "" {
			t.Errorf("%s: VerifySignInApproval = %+v, %q, %v; want %v", c.name, a, id, err, c.want)
		}
	}
}

// The signed bytes are a contract between gateways and workers that run
// different builds: this pins them byte for byte, built from the layout
// in signin_approval.go rather than from the encoder.
func TestSignInApprovalLayout(t *testing.T) {
	a := consoleApproval()
	want := []byte{1, 1}
	want = binary.BigEndian.AppendUint64(want, 6)
	want = binary.BigEndian.AppendUint64(want, 7)
	want = append(want, a.ContentSHA256[:]...)
	want = binary.BigEndian.AppendUint64(want, 1_800_000_000_000_000_005)
	want = append(want, 9)
	want = append(want, "sip_7Qx-2"...)
	want = append(want, 0, 27)
	want = append(want, "oidc:corp:alice@example.com"...)
	if got, err := encodeSignInApproval(a); err != nil || !bytes.Equal(got, want) {
		t.Fatalf("payload = %x, %v\nwant      %x", got, err, want)
	}
	for s, name := range map[SignInSource]string{SignInFromConsole: "console", SignInFromHelm: "helm", 7: "source-7"} {
		if s.String() != name {
			t.Errorf("SignInSource(%d) = %q, want %q", s, s.String(), name)
		}
	}
}

// Decode never panics, and what it takes encodes back to the same bytes.
func FuzzDecodeSignInApproval(f *testing.F) {
	for _, a := range []SignInApproval{consoleApproval(), helmApproval()} {
		p, err := encodeSignInApproval(a)
		if err != nil {
			f.Fatal(err)
		}
		f.Add(p)
	}
	f.Add([]byte{})
	f.Fuzz(func(t *testing.T, p []byte) {
		a, err := decodeSignInApproval(p)
		if err != nil {
			return
		}
		again, err := encodeSignInApproval(a)
		if err != nil || !bytes.Equal(again, p) {
			t.Fatalf("decode took %x, encode gives %x, %v", p, again, err)
		}
	})
}
