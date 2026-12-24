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

	"github.com/aerol-ai/microvm/pkg/signing"
)

// The customer's approval of one identity-file version on a split cell
// (plans/managed-sandbox-plane.md Phase 4i, CEO-D9). There the identity
// file changes from two places: a proposal from Aerol's console, which the
// customer's admin approves at one of their gateways, and the customer's
// own Helm ConfigMap, whose change is the customer's own approval. Either
// way a gateway signs an approval with the data plane's approval key
// (pkg/signedkey UseApproval), and the data plane uses a version only with
// one, so the orchestrator cannot add a sign-in issuer or a binding.
//
// An approval names the version it was made against (Base) and the one it
// makes (Base+1). So an approval of an old proposal cannot undo a newer
// change: the version it was made against has moved on. It covers the
// file by its SHA-256, because pkg/signing signs at most 4000 bytes and a
// file may hold MaxFileBytes.
//
//	format          1 byte: 1
//	source          1 byte: 1 console, 2 helm
//	base            8 bytes: the version it was made against, big-endian
//	version         8 bytes: base + 1, big-endian
//	content sha256  32 bytes: SHA-256 of the file's bytes
//	approved at     8 bytes: Unix nanoseconds, big-endian, after 1970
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

const signInApprovalFixedLen = 1 + 1 + 8 + 8 + 32 + 8

// ErrMalformedApproval is an approval this format does not make, or one
// Encode refuses to make.
var ErrMalformedApproval = errors.New("identity: malformed sign-in approval")

// SignInSource is where an approved identity-file version came from.
type SignInSource byte

// The sources.
const (
	// SignInFromConsole: a proposal from Aerol's console that the
	// customer's admin approved at a gateway.
	SignInFromConsole SignInSource = 1
	// SignInFromHelm: a change to the customer's own Helm ConfigMap, which
	// a gateway signed as the next version.
	SignInFromHelm SignInSource = 2
)

func (s SignInSource) String() string {
	switch s {
	case SignInFromConsole:
		return "console"
	case SignInFromHelm:
		return "helm"
	}
	return "source-" + strconv.Itoa(int(s))
}

// SignInApproval is one approved identity-file version.
type SignInApproval struct {
	Source SignInSource
	// ProposalID is the console proposal approved; empty for helm.
	ProposalID string
	// BaseVersion is the version the change was made against; 0 is the
	// file before any approved version.
	BaseVersion uint64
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
// in keys and returns it with the id of the key that signed it. keys must
// hold only approval keys whose entries the data ring signed. Whether the
// approval follows the version a reader holds, and whether the file's
// bytes match ContentSHA256, are the reader's to check.
func VerifySignInApproval(keys signing.KeySet, signed []byte) (SignInApproval, string, error) {
	p, keyID, err := signing.Verify(keys, signing.KindSignInApproval, signed)
	if err != nil {
		return SignInApproval{}, "", fmt.Errorf("identity: sign-in approval: %w", err)
	}
	a, err := decodeSignInApproval(p)
	if err != nil {
		return SignInApproval{}, "", err
	}
	return a, keyID, nil
}

func encodeSignInApproval(a SignInApproval) ([]byte, error) {
	if err := a.check(); err != nil {
		return nil, err
	}
	b := make([]byte, 0, signInApprovalFixedLen+1+len(a.ProposalID)+2+len(a.Approver))
	b = append(b, signInApprovalFormat, byte(a.Source))
	b = binary.BigEndian.AppendUint64(b, a.BaseVersion)
	b = binary.BigEndian.AppendUint64(b, a.Version)
	b = append(b, a.ContentSHA256[:]...)
	b = binary.BigEndian.AppendUint64(b, uint64(a.ApprovedAt.UnixNano()))
	b = append(b, byte(len(a.ProposalID)))
	b = append(b, a.ProposalID...)
	b = binary.BigEndian.AppendUint16(b, uint16(len(a.Approver)))
	return append(b, a.Approver...), nil
}

func decodeSignInApproval(p []byte) (SignInApproval, error) {
	if len(p) < signInApprovalFixedLen+1 {
		return SignInApproval{}, ErrMalformedApproval
	}
	a := SignInApproval{
		Source:      SignInSource(p[1]),
		BaseVersion: binary.BigEndian.Uint64(p[2:10]),
		Version:     binary.BigEndian.Uint64(p[10:18]),
		ApprovedAt:  time.Unix(0, int64(binary.BigEndian.Uint64(p[50:58]))),
	}
	copy(a.ContentSHA256[:], p[18:50])
	rest := p[signInApprovalFixedLen:]
	n := int(rest[0])
	if len(rest) < 1+n+2 {
		return SignInApproval{}, ErrMalformedApproval
	}
	a.ProposalID = string(rest[1 : 1+n])
	a.Approver = string(rest[1+n+2:])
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
	default:
		return fmt.Errorf("%w: unknown %s", ErrMalformedApproval, a.Source)
	}
	if a.BaseVersion == math.MaxUint64 || a.Version != a.BaseVersion+1 {
		return fmt.Errorf("%w: version %d after base %d, want base + 1", ErrMalformedApproval, a.Version, a.BaseVersion)
	}
	if a.ContentSHA256 == ([32]byte{}) {
		return fmt.Errorf("%w: no content hash", ErrMalformedApproval)
	}
	if a.ApprovedAt.Unix() <= 0 || a.ApprovedAt.Year() >= 2262 {
		return fmt.Errorf("%w: approved at %v is outside 1970 to 2261", ErrMalformedApproval, a.ApprovedAt)
	}
	if a.Approver == "" || len(a.Approver) > MaxApproverLen {
		return fmt.Errorf("%w: approver of %d bytes, want 1 to %d", ErrMalformedApproval, len(a.Approver), MaxApproverLen)
	}
	// The approval command prints the approver: no byte of it may move
	// the terminal or split a log line.
	for i := 0; i < len(a.Approver); i++ {
		if c := a.Approver[i]; c < 0x20 || c == 0x7f {
			return fmt.Errorf("%w: approver has control byte %#x", ErrMalformedApproval, c)
		}
	}
	return nil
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
