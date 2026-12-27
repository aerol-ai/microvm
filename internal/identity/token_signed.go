package identity

import (
	"bytes"
	"crypto"
	"encoding/binary"
	"errors"
	"fmt"
	"time"

	"github.com/aerol-ai/microvm/pkg/controlplane"
	"github.com/aerol-ai/microvm/pkg/identitywire"
	"github.com/aerol-ai/microvm/pkg/signing"
)

// Customer-signed API token records (plans/managed-sandbox-plane.md Phase
// 4i, CEO-D9). On a split cell the token list lives in the orchestrator's
// Raft FSM, which Aerol runs, and every gateway and worker mirrors it. So
// a record the orchestrator writes on its own must not open the data
// plane: a gateway signs each record it makes with the data plane's
// approval key (pkg/signedkey UseApproval), and the data plane honours a
// record only when that signature checks.
//
// The signature covers every field a lookup acts on, in a fixed byte
// layout. A reader checks a record by encoding the record it holds and
// comparing bytes, so a record changed after signing (a role, a team, an
// expiry, the secret hash) no longer matches. Version is left out: the
// FSM sets it after the gateway signs, and a reader uses it only to order
// a row against a delete, which the orchestrator may do anyway (a delete
// only denies).
//
//	format      1 byte: 1
//	secret hash 32 bytes: SHA-256 of the secret
//	created at  8 bytes: Unix nanoseconds, big-endian, whole seconds
//	expires at  8 bytes: Unix nanoseconds, big-endian, whole seconds, after
//	            created at and at most MaxSignedTokenLifetime after it
//	cell        1-byte length, then the cell's id
//	id          1-byte length, then the id
//	name        1-byte length, then the name
//	role        1-byte length, then the role (never enrollment)
//	owner ref   1-byte length, then the owner ref ("" for every team)
//	created by  2-byte length, then the creator's principal id
//
// A record is bound to its data plane twice. The key: each data plane has
// its own approval key, so a record signed for one does not check in
// another. And the cell: a reader checks the record names its own cell, so
// a record still does not move between two cells that came to share a key
// (a Secret restored into a second cluster).

// tokenRecordFormat is the signed payload's first byte.
const tokenRecordFormat byte = 1

// MaxCreatedByLen bounds the creator's principal id in a signed record. An
// OIDC principal id is at most 324 bytes ("oidc:", a 63-byte issuer name,
// ":", a 255-byte subject), so this leaves room and keeps every payload
// far under signing.MaxPayloadSize.
const MaxCreatedByLen = 1024

// MaxSignedTokenLifetime bounds a signed record's life (expires_at less
// created_at). A gateway-made token lives at most a year, and this is
// where every customer node holds that rule: the orchestrator's own TTL
// check (internal/cluster checkAPITokenTTL) runs on Aerol's servers. Two
// rules lean on it: a revoked id leaves the gateways' list when its token
// expires, so the list drains; and a retiring approval key has signed
// nothing that outlives it by more than this.
const MaxSignedTokenLifetime = 365 * 24 * time.Hour

// MaxCellLen bounds a cell's id in a signed record or approval. The id is
// the cluster's ("sha256:" and 64 hex digits, internal/cluster
// CACertHash), with room to spare.
const MaxCellLen = 128

// The 1-byte lengths hold every name and owner ref Validate takes (ids and
// roles are short and fixed). If a rule there widens past 255 bytes, this
// stops compiling, rather than a length byte wrapping in a signature.
var (
	_ [255 - identitywire.MaxTokenNameLen]struct{}
	_ [255 - len(controlplane.TeamOwnerPrefix) - identitywire.MaxTeamNameLen]struct{}
	_ [255 - MaxCellLen]struct{}
)

var (
	// ErrTokenRecordUnsigned is a record with no signature at all: one the
	// orchestrator wrote, or one made before signing began.
	ErrTokenRecordUnsigned = errors.New("identity: token record is not signed")
	// ErrTokenRecordMismatch is a good signature over other fields than
	// the record holds: the record was changed after it was signed, or the
	// signature was copied from another record.
	ErrTokenRecordMismatch = errors.New("identity: token record differs from what was signed")
	// ErrTokenRecordOtherCell is a good signature over a record made for
	// another cell.
	ErrTokenRecordOtherCell = errors.New("identity: token record was signed for another cell")
)

// SignTokenRecord signs r for cell with key, the data plane's approval
// key. It refuses a record no store would take, so a gateway never signs
// one a reader would refuse. r.Version is not signed.
func SignTokenRecord(key crypto.Signer, cell string, r TokenRecord) ([]byte, error) {
	p, err := tokenRecordPayload(cell, r)
	if err != nil {
		return nil, err
	}
	return signing.Sign(key, signing.KindTokenRecord, p)
}

// VerifyTokenRecord checks that signed is a token-record signature by a
// key in keys over exactly the fields of r, made for cell (the reader's
// own), and returns the id of the key that signed it (signing.KeyID's
// form). keys must hold only approval keys whose entries the gateways'
// root signed.
func VerifyTokenRecord(keys signing.KeySet, cell string, r TokenRecord, signed []byte) (string, error) {
	if len(signed) == 0 {
		return "", ErrTokenRecordUnsigned
	}
	got, keyID, err := signing.Verify(keys, signing.KindTokenRecord, signed)
	if err != nil {
		return "", fmt.Errorf("identity: token record: %w", err)
	}
	want, err := tokenRecordPayload(cell, r)
	if err != nil {
		// A record no store takes cannot be the one that was signed:
		// SignTokenRecord refuses it.
		return "", fmt.Errorf("%w: %w", ErrTokenRecordMismatch, err)
	}
	if !bytes.Equal(got, want) {
		// Name the other cell apart from a changed record: an honest
		// orchestrator changes neither, but a record copied from another
		// cell is the case a counter should tell.
		if signedCell, ok := tokenRecordCell(got); ok && signedCell != cell {
			return "", fmt.Errorf("%w: %q", ErrTokenRecordOtherCell, signedCell)
		}
		return "", ErrTokenRecordMismatch
	}
	return keyID, nil
}

// tokenRecordFixedLen is the length of the payload before the cell.
const tokenRecordFixedLen = 1 + 32 + 8 + 8

// tokenRecordCell is the cell a payload names, if it has one.
func tokenRecordCell(p []byte) (string, bool) {
	if len(p) <= tokenRecordFixedLen {
		return "", false
	}
	n := int(p[tokenRecordFixedLen])
	if len(p) < tokenRecordFixedLen+1+n {
		return "", false
	}
	return string(p[tokenRecordFixedLen+1 : tokenRecordFixedLen+1+n]), true
}

// tokenRecordPayload is r's signed bytes for cell.
func tokenRecordPayload(cell string, r TokenRecord) ([]byte, error) {
	if err := r.Validate(); err != nil {
		return nil, err
	}
	if !ValidCell(cell) {
		return nil, fmt.Errorf("%w: cell %q is not 1 to %d printable ASCII bytes", ErrInvalidTokenRecord, cell, MaxCellLen)
	}
	if r.Role == controlplane.RoleEnrollment {
		// Enrollment tokens are made and used on the cell only: no gateway
		// signs one, so no data node honours one.
		return nil, fmt.Errorf("%w: an enrollment token is never signed", ErrInvalidTokenRecord)
	}
	if r.RenewedFrom != "" {
		// Only the enrollment credential renews itself (#2300), so no
		// gateway signs a successor. A signed record that names one is
		// not a gateway's: no data node honours it.
		return nil, fmt.Errorf("%w: a renewed token is never signed", ErrInvalidTokenRecord)
	}
	created, err := signedSeconds("created_at", r.CreatedAt)
	if err != nil {
		return nil, err
	}
	expires, err := signedSeconds("expires_at", r.ExpiresAt)
	if err != nil {
		return nil, err
	}
	if expires <= created {
		return nil, fmt.Errorf("%w: expires_at is not after created_at", ErrInvalidTokenRecord)
	}
	if life := time.Duration(expires - created); life > MaxSignedTokenLifetime {
		return nil, fmt.Errorf("%w: a life of %s, at most %s", ErrInvalidTokenRecord, life, MaxSignedTokenLifetime)
	}
	if len(r.CreatedBy) > MaxCreatedByLen {
		return nil, fmt.Errorf("%w: created_by is %d bytes, at most %d", ErrInvalidTokenRecord, len(r.CreatedBy), MaxCreatedByLen)
	}
	b := make([]byte, 0, tokenRecordFixedLen+5+len(cell)+len(r.ID)+len(r.Name)+len(r.Role)+len(r.OwnerRef)+2+len(r.CreatedBy))
	b = append(b, tokenRecordFormat)
	b = append(b, r.SecretHash...)
	b = binary.BigEndian.AppendUint64(b, uint64(created))
	b = binary.BigEndian.AppendUint64(b, uint64(expires))
	for _, f := range []string{cell, r.ID, r.Name, string(r.Role), r.OwnerRef} {
		b = append(b, byte(len(f)))
		b = append(b, f...)
	}
	b = binary.BigEndian.AppendUint16(b, uint16(len(r.CreatedBy)))
	return append(b, r.CreatedBy...), nil
}

// ValidCell reports whether cell is 1 to MaxCellLen bytes of printable
// ASCII with no space: a cell's id as a signed record or approval names it.
func ValidCell(cell string) bool {
	if cell == "" || len(cell) > MaxCellLen {
		return false
	}
	for i := 0; i < len(cell); i++ {
		if c := cell[i]; c <= ' ' || c > '~' {
			return false
		}
	}
	return true
}

// maxSignedUnix is 2262-01-01 UTC in Unix seconds. UnixNano is defined
// until 2262-04-11, so every time before this encodes as one number. The
// bound is a Unix second, not a calendar year, so a time's zone does not
// move it.
var maxSignedUnix = time.Date(2262, 1, 1, 0, 0, 0, 0, time.UTC).Unix()

// signedNanos is t in Unix nanoseconds, for a time after 1970 that
// nanoseconds hold (before 2262). Outside that range UnixNano is not
// defined, so two times could encode alike.
func signedNanos(field string, t time.Time) (int64, error) {
	if t.Unix() <= 0 || t.Unix() >= maxSignedUnix {
		return 0, fmt.Errorf("%w: %s %v is outside 1970 to 2261", ErrInvalidTokenRecord, field, t)
	}
	return t.UnixNano(), nil
}

// signedSeconds is signedNanos for a whole second. A token's times are
// whole seconds (a create truncates them), and the gateways' revoked list
// keeps an expiry in seconds: a sub-second expiry could leave that list
// before its token expires.
func signedSeconds(field string, t time.Time) (int64, error) {
	if t.Nanosecond() != 0 {
		return 0, fmt.Errorf("%w: %s %v is not a whole second", ErrInvalidTokenRecord, field, t)
	}
	return signedNanos(field, t)
}
