package identity

import (
	"bytes"
	"crypto"
	"encoding/binary"
	"errors"
	"fmt"
	"math"
	"strconv"
	"time"
	"unicode"
	"unicode/utf8"

	"github.com/aerol-ai/microvm/pkg/signing"
)

// The customer's approval of one identity-file version on a split cell
// (plans/managed-sandbox-plane.md Phase 4i, CEO-D9). There the identity
// file changes from two places: a proposal from Aerol (planned: Aerol's
// side that sends proposals is not built yet), which the
// customer's admin approves at one of their gateways, and the customer's
// own Helm ConfigMap, whose change is the customer's own approval. Either
// way a gateway signs an approval with the data plane's approval key
// (pkg/signedkey UseApproval), and the data plane uses a version only with
// one, so the orchestrator cannot add a sign-in issuer or a binding.
//
// An approval names the version it was made against (Base) and the one it
// makes (Base+1), and the base by its file's SHA-256 too. So the approved
// versions form a chain: an approval of an old proposal cannot undo a
// newer change (its base has moved on), and after the gateways' Secret is
// restored from a backup, the versions approved since then on the old line
// do not follow the new line, though their numbers may. It covers the file
// by its SHA-256, because pkg/signing signs at most 4000 bytes and a file
// may hold MaxFileBytes. It names its cell, as a token record does.
//
//	format          1 byte: 1
//	source          1 byte: 1 console, 2 helm, 3 rekey
//	base            8 bytes: the version it was made against, big-endian
//	base sha256     32 bytes: SHA-256 of the base version's file; all zero
//	                for base 0, the Helm file before any approval
//	version         8 bytes: base + 1, big-endian
//	content sha256  32 bytes: SHA-256 of the file's bytes
//	approved at     8 bytes: Unix nanoseconds, big-endian, after 1970
//	cell            1-byte length, then the cell's id
//	proposal id     1-byte length, then the console's proposal id; length 0
//	                for helm
//	approver        2-byte length, then the approver's principal id
//
// Decode refuses anything Encode would not make, so the bytes a reader
// checks are the bytes that were signed, with no second way to write them.

// signInApprovalFormat is the signed payload's first byte.
const signInApprovalFormat byte = 1

// Field limits.
const (
	// MaxProposalIDLen bounds a console proposal's id.
	MaxProposalIDLen = 64
	// MaxApproverLen bounds the approver's principal id (see
	// MaxCreatedByLen).
	MaxApproverLen = 1024
)

const signInApprovalFixedLen = 1 + 1 + 8 + 32 + 8 + 32 + 8

var (
	// ErrMalformedApproval is an approval this format does not make, or
	// one Encode refuses to make.
	ErrMalformedApproval = errors.New("identity: malformed sign-in approval")
	// ErrApprovalOtherCell is a good approval made for another cell.
	ErrApprovalOtherCell = errors.New("identity: sign-in approval was made for another cell")
)

// SignInSource is where an approved identity-file version came from.
type SignInSource byte

// The sources.
const (
	// SignInFromConsole: a proposal from Aerol that the customer's admin
	// approved at a gateway. The name is older than the design: Aerol's
	// side that sends proposals is planned, not built.
	SignInFromConsole SignInSource = 1
	// SignInFromHelm: a change to the customer's own Helm ConfigMap, which
	// a gateway signed as the next version.
	SignInFromHelm SignInSource = 2
	// SignInFromRekey: the version before it, the same bytes, approved
	// again under a new approval key. A gateway makes it when the old key
	// goes: in the same write as an approval-key rotation, or after a
	// wiped Secret lost the key, for a version that gateway had checked
	// under it. It changes nothing in force; it moves the file to a key
	// the nodes still hold.
	SignInFromRekey SignInSource = 3
)

func (s SignInSource) String() string {
	switch s {
	case SignInFromConsole:
		return "console"
	case SignInFromHelm:
		return "helm"
	case SignInFromRekey:
		return "rekey"
	}
	return "source-" + strconv.Itoa(int(s))
}

// SignInApproval is one approved identity-file version.
type SignInApproval struct {
	Source SignInSource
	// Cell is the id of the cell it was made for (ValidCell).
	Cell string
	// ProposalID is the console proposal approved; empty for helm.
	ProposalID string
	// BaseVersion is the version the change was made against; 0 is the
	// file before any approved version.
	BaseVersion uint64
	// BaseSHA256 is the SHA-256 of the base version's file, and all zero
	// for base 0.
	BaseSHA256 [32]byte
	// Version is the version this approval makes: BaseVersion + 1.
	Version uint64
	// ContentSHA256 is the SHA-256 of the approved file's bytes.
	ContentSHA256 [32]byte
	// Approver is the principal id of the admin who approved it, or for
	// helm the gateway that signed the change.
	Approver   string
	ApprovedAt time.Time
}

// SignSignInApproval signs a with key, the data plane's approval key.
func SignSignInApproval(key crypto.Signer, a SignInApproval) ([]byte, error) {
	p, err := encodeSignInApproval(a)
	if err != nil {
		return nil, err
	}
	return signing.Sign(key, signing.KindSignInApproval, p)
}

// VerifySignInApproval checks that signed is a sign-in approval by a key
// in keys, made for cell (the reader's own), and returns it with the id of
// the key that signed it. keys must hold only approval keys whose entries
// the gateways' root signed. Whether the approval follows the version a reader
// holds (base and base hash), and whether the file's bytes match
// ContentSHA256, are the reader's to check.
func VerifySignInApproval(keys signing.KeySet, cell string, signed []byte) (SignInApproval, string, error) {
	p, keyID, err := signing.Verify(keys, signing.KindSignInApproval, signed)
	if err != nil {
		return SignInApproval{}, "", fmt.Errorf("identity: sign-in approval: %w", err)
	}
	a, err := decodeSignInApproval(p)
	if err != nil {
		return SignInApproval{}, "", err
	}
	if a.Cell != cell {
		return SignInApproval{}, "", fmt.Errorf("%w: %q", ErrApprovalOtherCell, a.Cell)
	}
	return a, keyID, nil
}

func encodeSignInApproval(a SignInApproval) ([]byte, error) {
	if err := a.check(); err != nil {
		return nil, err
	}
	b := make([]byte, 0, signInApprovalFixedLen+1+len(a.Cell)+1+len(a.ProposalID)+2+len(a.Approver))
	b = append(b, signInApprovalFormat, byte(a.Source))
	b = binary.BigEndian.AppendUint64(b, a.BaseVersion)
	b = append(b, a.BaseSHA256[:]...)
	b = binary.BigEndian.AppendUint64(b, a.Version)
	b = append(b, a.ContentSHA256[:]...)
	b = binary.BigEndian.AppendUint64(b, uint64(a.ApprovedAt.UnixNano()))
	for _, f := range []string{a.Cell, a.ProposalID} {
		b = append(b, byte(len(f)))
		b = append(b, f...)
	}
	b = binary.BigEndian.AppendUint16(b, uint16(len(a.Approver)))
	return append(b, a.Approver...), nil
}

// cutShort cuts a field with a 1-byte length from the front of p.
func cutShort(p []byte) (string, []byte, bool) {
	if len(p) < 1 || len(p) < 1+int(p[0]) {
		return "", nil, false
	}
	n := int(p[0])
	return string(p[1 : 1+n]), p[1+n:], true
}

func decodeSignInApproval(p []byte) (SignInApproval, error) {
	if len(p) < signInApprovalFixedLen {
		return SignInApproval{}, ErrMalformedApproval
	}
	a := SignInApproval{
		Source:      SignInSource(p[1]),
		BaseVersion: binary.BigEndian.Uint64(p[2:10]),
		Version:     binary.BigEndian.Uint64(p[42:50]),
		ApprovedAt:  time.Unix(0, int64(binary.BigEndian.Uint64(p[82:90]))),
	}
	copy(a.BaseSHA256[:], p[10:42])
	copy(a.ContentSHA256[:], p[50:82])
	rest := p[signInApprovalFixedLen:]
	var ok bool
	if a.Cell, rest, ok = cutShort(rest); !ok {
		return SignInApproval{}, ErrMalformedApproval
	}
	if a.ProposalID, rest, ok = cutShort(rest); !ok || len(rest) < 2 {
		return SignInApproval{}, ErrMalformedApproval
	}
	a.Approver = string(rest[2:])
	// Encoding again holds every other rule in one place: another format
	// byte, a length that does not match its field, and whatever check
	// refuses to write, a read refuses too.
	if own, err := encodeSignInApproval(a); err != nil || !bytes.Equal(own, p) {
		return SignInApproval{}, ErrMalformedApproval
	}
	return a, nil
}

// check names the field that breaks the format's rules.
func (a SignInApproval) check() error {
	switch a.Source {
	case SignInFromConsole:
		if err := checkProposalID(a.ProposalID); err != nil {
			return err
		}
	case SignInFromHelm:
		// A Helm change answers no proposal: an id would claim one.
		if a.ProposalID != "" {
			return fmt.Errorf("%w: a helm approval names proposal %q", ErrMalformedApproval, a.ProposalID)
		}
	case SignInFromRekey:
		// A rekey approves the bytes already approved, so it can carry no
		// change: the same hash as its base, which must be a version.
		switch {
		case a.ProposalID != "":
			return fmt.Errorf("%w: a rekey names proposal %q", ErrMalformedApproval, a.ProposalID)
		case a.BaseVersion == 0:
			return fmt.Errorf("%w: a rekey of version 0, which no approval covers", ErrMalformedApproval)
		case a.ContentSHA256 != a.BaseSHA256:
			return fmt.Errorf("%w: a rekey whose content hash is not its base's", ErrMalformedApproval)
		}
	default:
		return fmt.Errorf("%w: unknown %s", ErrMalformedApproval, a.Source)
	}
	if !ValidCell(a.Cell) {
		return fmt.Errorf("%w: cell %q is not 1 to %d printable ASCII bytes", ErrMalformedApproval, a.Cell, MaxCellLen)
	}
	if a.BaseVersion == math.MaxUint64 || a.Version != a.BaseVersion+1 {
		return fmt.Errorf("%w: version %d after base %d, want base + 1", ErrMalformedApproval, a.Version, a.BaseVersion)
	}
	// Version 0 is the Helm file the cell was installed with, which no
	// approval covers, so it has no hash in the chain; every later base
	// does.
	if (a.BaseVersion == 0) != (a.BaseSHA256 == [32]byte{}) {
		return fmt.Errorf("%w: base %d with a base hash of %x; want a hash for every base but 0", ErrMalformedApproval, a.BaseVersion, a.BaseSHA256)
	}
	if a.ContentSHA256 == ([32]byte{}) {
		return fmt.Errorf("%w: no content hash", ErrMalformedApproval)
	}
	if a.ApprovedAt.Unix() <= 0 || a.ApprovedAt.Unix() >= maxSignedUnix {
		return fmt.Errorf("%w: approved at %v is outside 1970 to 2261", ErrMalformedApproval, a.ApprovedAt)
	}
	if a.Approver == "" || len(a.Approver) > MaxApproverLen {
		return fmt.Errorf("%w: approver of %d bytes, want 1 to %d", ErrMalformedApproval, len(a.Approver), MaxApproverLen)
	}
	// The approval command prints the approver: nothing in it may move the
	// terminal, split a log line, or turn the text around.
	if r, bad := unprintableRune(a.Approver); bad {
		return fmt.Errorf("%w: approver has %U", ErrMalformedApproval, r)
	}
	return nil
}

// unprintableRune finds the first rune of s that may not be shown to an
// admin: invalid UTF-8 (a lone 0x9B is a terminal's CSI), a C0 or C1
// control or DEL, a line or paragraph separator, or a format character
// (Cf). Cf holds the bidi controls, which reorder what a terminal shows,
// and the invisible ones (U+200B zero-width space, U+FEFF), with which
// two approvers that differ look the same.
func unprintableRune(s string) (rune, bool) {
	if !utf8.ValidString(s) {
		return utf8.RuneError, true
	}
	for _, r := range s {
		if unicode.IsControl(r) || unicode.In(r, unicode.Cf, unicode.Zl, unicode.Zp) {
			return r, true
		}
	}
	return 0, false
}

// HiddenRune finds the first rune of an identity file that an admin who
// reads it cannot see as it is: the runes unprintableRune refuses in an
// approver, but a tab and a line end (LF, or CR LF) are the file's own
// layout. It reports the rune (utf8.RuneError for bytes that are not
// UTF-8) and its line, counted from 1. A gateway refuses to approve such a
// file: Aerol's side wrote it, and a terminal escape in it could act on
// the admin's terminal, or a bidi control show a line that reads otherwise
// than its bytes.
func HiddenRune(content []byte) (rune, int, bool) { return hiddenRune(content, false) }

// HiddenRuneInHelmFile is HiddenRune for the customer's own Helm file,
// with one difference: the zero-width non-joiner and joiner (U+200C,
// U+200D) pass. Persian names need the first and Indic scripts the second,
// and the customer wrote this file, so a joiner in it is theirs. Every
// other format character stays refused: the bidi controls (U+061C,
// U+200E, U+200F, U+202A to U+202E, U+2066 to U+2069) and the invisible
// ones (U+200B, U+2060, U+FEFF). The CLI shows a joiner as \u{200C}, so an
// admin who reads the file still sees it.
func HiddenRuneInHelmFile(content []byte) (rune, int, bool) { return hiddenRune(content, true) }

const (
	zeroWidthNonJoiner = '\u200C'
	zeroWidthJoiner    = '\u200D'
)

func hiddenRune(content []byte, joiners bool) (rune, int, bool) {
	line := 1
	for i := 0; i < len(content); {
		r, size := utf8.DecodeRune(content[i:])
		switch {
		case r == utf8.RuneError && size == 1:
			return utf8.RuneError, line, true
		case r == '\n':
			line++
		case r == '\t', r == '\r' && i+1 < len(content) && content[i+1] == '\n':
		case joiners && (r == zeroWidthNonJoiner || r == zeroWidthJoiner):
		case unicode.IsControl(r) || unicode.In(r, unicode.Cf, unicode.Zl, unicode.Zp):
			return r, line, true
		}
		i += size
	}
	return 0, 0, false
}

// checkProposalID accepts 1 to MaxProposalIDLen bytes of A-Z, a-z, 0-9,
// '-' and '_': safe to print, to log and to put in a URL path.
func checkProposalID(s string) error {
	if s == "" || len(s) > MaxProposalIDLen {
		return fmt.Errorf("%w: proposal id of %d bytes, want 1 to %d", ErrMalformedApproval, len(s), MaxProposalIDLen)
	}
	for i := 0; i < len(s); i++ {
		c := s[i]
		if !(c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9' || c == '-' || c == '_') {
			return fmt.Errorf("%w: proposal id has %q", ErrMalformedApproval, c)
		}
	}
	return nil
}
