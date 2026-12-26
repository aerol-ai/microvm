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
		Cell:          testCell,
		ProposalID:    "sip_7Qx-2",
		BaseVersion:   6,
		BaseSHA256:    sha256.Sum256([]byte("version: 0\n")),
		Version:       7,
		ContentSHA256: sha256.Sum256([]byte("version: 1\n")),
		Approver:      "oidc:corp:alice@example.com",
		ApprovedAt:    time.Unix(1_800_000_000, 5),
	}
}

func helmApproval() SignInApproval {
	a := consoleApproval()
	a.Source, a.ProposalID, a.Approver = SignInFromHelm, "", "gw-0"
	a.BaseVersion, a.BaseSHA256, a.Version = 0, [32]byte{}, 1
	return a
}

// rekeyApproval approves version 6's bytes again as version 7.
func rekeyApproval() SignInApproval {
	a := consoleApproval()
	a.Source, a.ProposalID, a.Approver = SignInFromRekey, "", "node:gw-0"
	a.ContentSHA256 = a.BaseSHA256
	return a
}

func equalApproval(a, b SignInApproval) bool {
	return a.Source == b.Source && a.Cell == b.Cell && a.ProposalID == b.ProposalID && a.BaseVersion == b.BaseVersion &&
		a.BaseSHA256 == b.BaseSHA256 && a.Version == b.Version && a.ContentSHA256 == b.ContentSHA256 &&
		a.Approver == b.Approver && a.ApprovedAt.Equal(b.ApprovedAt)
}

// An approval of each source comes back from its signed bytes as it went
// in, with the key that signed it.
func TestSignInApprovalRoundTrip(t *testing.T) {
	key := approvalKey(1)
	keys := keySetOf(t, key.Public())
	longest := consoleApproval()
	longest.Cell = strings.Repeat("~", MaxCellLen)
	longest.ProposalID = strings.Repeat("p", MaxProposalIDLen)
	longest.Approver = strings.Repeat("a", MaxApproverLen)
	longest.BaseVersion, longest.Version = math.MaxUint64-1, math.MaxUint64
	// A name in any script prints safely.
	named := consoleApproval()
	named.Approver = "oidc:corp:José Müller 王"
	for _, a := range []SignInApproval{consoleApproval(), helmApproval(), rekeyApproval(), longest, named} {
		signed, err := SignSignInApproval(key, a)
		if err != nil {
			t.Fatalf("SignSignInApproval(%s): %v", a.Source, err)
		}
		if len(signed) > signing.MaxSignedSize {
			t.Fatalf("signed approval of %d bytes", len(signed))
		}
		got, id, err := VerifySignInApproval(keys, a.Cell, signed)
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
	rekey := func(f func(*SignInApproval)) SignInApproval { a := rekeyApproval(); f(&a); return a }
	west := time.FixedZone("west", -3600)
	cases := map[string]SignInApproval{
		"source 0":                 with(func(a *SignInApproval) { a.Source = 0 }),
		"source 4":                 with(func(a *SignInApproval) { a.Source = 4 }),
		"no cell":                  with(func(a *SignInApproval) { a.Cell = "" }),
		"a long cell":              with(func(a *SignInApproval) { a.Cell = strings.Repeat("c", MaxCellLen+1) }),
		"a cell with a space":      with(func(a *SignInApproval) { a.Cell = "sha256: x" }),
		"console with no proposal": with(func(a *SignInApproval) { a.ProposalID = "" }),
		"proposal id too long":     with(func(a *SignInApproval) { a.ProposalID = strings.Repeat("p", MaxProposalIDLen+1) }),
		"proposal id with a slash": with(func(a *SignInApproval) { a.ProposalID = "sip/1" }),
		"proposal id with a space": with(func(a *SignInApproval) { a.ProposalID = "sip 1" }),
		// A Helm change answers no proposal, so it cannot pose as the
		// approval of one.
		"helm naming a proposal": helm(func(a *SignInApproval) { a.ProposalID = "sip_1" }),
		// A rekey changes nothing in force: no proposal, a version as its
		// base, and that version's bytes.
		"rekey naming a proposal": rekey(func(a *SignInApproval) { a.ProposalID = "sip_1" }),
		"rekey of version 0":      rekey(func(a *SignInApproval) { a.BaseVersion, a.BaseSHA256, a.Version = 0, [32]byte{}, 1 }),
		"rekey of other bytes":    rekey(func(a *SignInApproval) { a.ContentSHA256 = sha256.Sum256([]byte("version: 2\n")) }),
		"version not base + 1":    with(func(a *SignInApproval) { a.Version = 9 }),
		"version equal to base":   with(func(a *SignInApproval) { a.Version = a.BaseVersion }),
		"version below base":      with(func(a *SignInApproval) { a.Version = a.BaseVersion - 1 }),
		"base at the top":         with(func(a *SignInApproval) { a.BaseVersion, a.Version = math.MaxUint64, 0 }),
		// The chain: every base but the installed Helm file is named by
		// its hash, and that file by none.
		"a base with no hash":    with(func(a *SignInApproval) { a.BaseSHA256 = [32]byte{} }),
		"base 0 with a hash":     helm(func(a *SignInApproval) { a.BaseSHA256 = sha256.Sum256([]byte("x")) }),
		"no content hash":        with(func(a *SignInApproval) { a.ContentSHA256 = [32]byte{} }),
		"no approval time":       with(func(a *SignInApproval) { a.ApprovedAt = time.Time{} }),
		"approved at 1970":       with(func(a *SignInApproval) { a.ApprovedAt = time.Unix(0, 9) }),
		"approved before 1970":   with(func(a *SignInApproval) { a.ApprovedAt = time.Unix(-1, 0) }),
		"approved past nanos":    with(func(a *SignInApproval) { a.ApprovedAt = time.Date(2262, 1, 1, 0, 0, 0, 0, time.UTC) }),
		"2261 here, 2262 in UTC": with(func(a *SignInApproval) { a.ApprovedAt = time.Date(2261, 12, 31, 23, 30, 0, 0, west) }),
		"no approver":            with(func(a *SignInApproval) { a.Approver = "" }),
		"approver too long":      with(func(a *SignInApproval) { a.Approver = strings.Repeat("a", MaxApproverLen+1) }),
	}
	// Nothing in the approver may move the terminal, split a log line,
	// turn the text around or hide in it when the approve command prints
	// it.
	for name, approver := range map[string]string{
		"a newline":             "alice\nroot",
		"an escape":             "alice\x1b[2J",
		"a delete":              "alice\x7f",
		"a lone 0x9b (CSI)":     "alice\x9b2J",
		"invalid UTF-8":         "alice\xff",
		"C1 CSI as a rune":      "alice\u009b2J",
		"next line (NEL)":       "alice\u0085root",
		"a line separator":      "alice\u2028root",
		"a paragraph separator": "alice\u2029root",
		"a right-to-left mark":  "alice\u200f",
		"a bidi override":       "alice\u202eexe.txt",
		"a bidi isolate":        "alice\u2066x\u2069",
		"an Arabic letter mark": "alice\u061c",
		"a zero-width space":    "ali\u200bce",
		"a byte order mark":     "\ufeffalice",
		"a zero-width joiner":   "ali\u200dce",
		"a soft hyphen":         "ali\u00adce",
	} {
		cases["approver with "+name] = with(func(a *SignInApproval) { a.Approver = approver })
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
	splice := func(from, to int, with []byte) []byte {
		return append(append(bytes.Clone(good[:from]), with...), good[to:]...)
	}
	cellAt := signInApprovalFixedLen
	idAt := cellAt + 1 + len(testCell)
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
		"no base hash":              splice(10, 42, make([]byte, 32)),
		"version not base + 1":      at(49, 9),
		"no content hash":           splice(50, 82, make([]byte, 32)),
		"approved before 1970":      splice(82, 90, []byte{0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xf0}),
		"cell past the end":         at(cellAt, 0xff),
		"no cell":                   splice(cellAt, idAt, []byte{0}),
		"a cell with a space":       at(cellAt+1, ' '),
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

// Verify takes only an approval the data plane's approval key signed for
// this cell: not one signed by a key the orchestrator adds, not one made
// for another cell, not another kind's signature over the same bytes, not
// a changed byte, and not a good signature over bytes that are no
// approval.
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
		cell   string
		signed []byte
		want   error
	}{
		{"a key outside the set", testCell, foreign, signing.ErrUnknownKey},
		{"another cell", "sha256:other", signed, ErrApprovalOtherCell},
		{"a reader with no cell", "", signed, ErrApprovalOtherCell},
		{"a token record's signature", testCell, asRecord, signing.ErrWrongKind},
		{"a changed byte", testCell, changed, signing.ErrBadSignature},
		{"a signed payload that is no approval", testCell, notApproval, ErrMalformedApproval},
		{"empty", testCell, nil, signing.ErrMalformed},
	}
	for _, c := range cases {
		if a, id, err := VerifySignInApproval(keys, c.cell, c.signed); !errors.Is(err, c.want) || id != "" {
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
	want = append(want, a.BaseSHA256[:]...)
	want = binary.BigEndian.AppendUint64(want, 7)
	want = append(want, a.ContentSHA256[:]...)
	want = binary.BigEndian.AppendUint64(want, 1_800_000_000_000_000_005)
	want = append(want, 71)
	want = append(want, testCell...)
	want = append(want, 9)
	want = append(want, "sip_7Qx-2"...)
	want = append(want, 0, 27)
	want = append(want, "oidc:corp:alice@example.com"...)
	if got, err := encodeSignInApproval(a); err != nil || !bytes.Equal(got, want) {
		t.Fatalf("payload = %x, %v\nwant      %x", got, err, want)
	}
	for s, name := range map[SignInSource]string{SignInFromConsole: "console", SignInFromHelm: "helm", SignInFromRekey: "rekey", 7: "source-7"} {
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

// A file's tabs and line ends are its layout; every other control, format
// or separator rune, and bytes that are not UTF-8, are found with their
// line. The Helm file's check differs only in the two zero-width joiners:
// each row says what both find.
func TestHiddenRune(t *testing.T) {
	type found struct {
		r    rune
		line int
	}
	none := found{}
	for _, tc := range []struct {
		name         string
		content      string
		strict, helm found
	}{
		{"plain", "issuers:\n  - url: https://idp.example\n# é, 名前, emoji 🙂\n", none, none},
		{"tab", "a:\t1\n", none, none},
		{"CR LF", "a: 1\r\nb: 2\r\n", none, none},
		{"empty", "", none, none},
		{"lone CR", "a: 1\rb: 2\n", found{'\r', 1}, found{'\r', 1}},
		{"CR at the end", "a: 1\n\r", found{'\r', 2}, found{'\r', 2}},
		{"C0: ESC", "a: 1\nb: \x1b]52;c;eA==\x07\n", found{0x1b, 2}, found{0x1b, 2}},
		{"C0: NUL", "\x00", found{0, 1}, found{0, 1}},
		{"DEL", "a: 1\n\nb: \x7f\n", found{0x7f, 3}, found{0x7f, 3}},
		{"C1: CSI", "a: \u009b31m\n", found{0x9b, 1}, found{0x9b, 1}},
		{"Cf: bidi override", "a: 1\nb: 2\n# \u202eadmin\n", found{0x202e, 3}, found{0x202e, 3}},
		{"Cf: zero-width space", "group: ad\u200bmins\n", found{0x200b, 1}, found{0x200b, 1}},
		{"Cf: byte order mark", "\ufeffa: 1\n", found{0xfeff, 1}, found{0xfeff, 1}},
		{"Zl: line separator", "a: 1\u2028b: 2\n", found{0x2028, 1}, found{0x2028, 1}},
		{"Zp: paragraph separator", "a: 1\n\u2029", found{0x2029, 2}, found{0x2029, 2}},
		{"not UTF-8", "a: 1\nb: \xff\n", found{'\uFFFD', 2}, found{'\uFFFD', 2}},
		// The joiners pass in the customer's Helm file only.
		{"ZWNJ in a Persian name", "display_name: \u0645\u06cc\u200c\u062e\u0648\u0627\u0647\u0645\n", found{0x200c, 1}, none},
		{"ZWJ in a Devanagari name", "a: 1\ndisplay_name: \u0915\u094d\u200d\u0937\n", found{0x200d, 2}, none},
		{"ZWJ, then a bidi mark", "a: x\u200dy\nb: \u200e\n", found{0x200d, 1}, found{0x200e, 2}},
		// Every other format character stays refused in both.
		{"Cf: Arabic letter mark", "a: \u061c\n", found{0x061c, 1}, found{0x061c, 1}},
		{"Cf: left-to-right mark", "a: \u200e\n", found{0x200e, 1}, found{0x200e, 1}},
		{"Cf: right-to-left mark", "a: \u200f\n", found{0x200f, 1}, found{0x200f, 1}},
		{"Cf: left-to-right embedding", "a: \u202a\n", found{0x202a, 1}, found{0x202a, 1}},
		{"Cf: right-to-left isolate", "a: \u2067\n", found{0x2067, 1}, found{0x2067, 1}},
		{"Cf: pop directional isolate", "a: \u2069\n", found{0x2069, 1}, found{0x2069, 1}},
		{"Cf: word joiner", "a: x\u2060y\n", found{0x2060, 1}, found{0x2060, 1}},
		{"Cf: soft hyphen", "a: x\u00ady\n", found{0x00ad, 1}, found{0x00ad, 1}},
	} {
		for _, side := range []struct {
			name string
			fn   func([]byte) (rune, int, bool)
			want found
		}{{"strict", HiddenRune, tc.strict}, {"helm", HiddenRuneInHelmFile, tc.helm}} {
			r, line, ok := side.fn([]byte(tc.content))
			if ok != (side.want.line != 0) || r != side.want.r || line != side.want.line {
				t.Errorf("%s, %s: %U at line %d, found %v; want %U at line %d", tc.name, side.name, r, line, ok, side.want.r, side.want.line)
			}
		}
	}
}
