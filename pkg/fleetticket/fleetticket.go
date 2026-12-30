// Package fleetticket is the credential Aerol's fleet manager uses on a
// BYOC cell (plans/managed-sandbox-plane.md Phase 5 item 6, threat T5,
// ER2 / D21).
//
// The fleet manager keeps no standing token for any cell. For each call it
// signs a ticket with its AWS region's Ed25519 KMS key, and the key never
// leaves KMS. A ticket lives at most five minutes and names one cell, one
// action and the exact request: its method, its path with the query, and
// the SHA-256 of its body. So a ticket that leaks is good only for the one
// call it was made for, on the one cell, before it expires, and only
// once: the cell's leader refuses a copy it took, and a new leader every
// ticket signed before it took over (pkg/api fleet_ticket.go).
//
// This package is the format: make, sign and read a ticket, and check its
// times. The cell's check (the route, the request, the replay cache) is in
// pkg/api. The fleet manager imports this package from outside the
// repository, which is why it is not internal.
//
// # Wire form
//
//	Authorization: Bearer avmft_<base64url, no padding, of the signed bytes>
//
// The signed bytes are pkg/signing's format with kind "fleet-ticket"
// (signing.KindFleetTicket). The kind is part of what is signed, so no
// other object the same key signs can pass as a ticket, and a ticket
// passes as no other object.
//
// # Payload
//
// A fixed byte layout, not JSON, so the bytes the cell checks are the bytes
// that were signed, with no second way to write the same ticket:
//
//	version     1 byte: 1
//	id          16 bytes, random: what the replay cache keys on
//	issued at   8 bytes: Unix seconds, big-endian, signed
//	expires at  8 bytes: Unix seconds, big-endian, signed
//	cell        1-byte length, 1 to 63 bytes: a-z, 0-9 and '-'
//	action      1-byte length, 1 to 64 bytes: a-z, 0-9, '.' and '-'
//	method      1-byte length, 1 to 16 bytes: A-Z
//	path        2-byte length, 1 to 2048 bytes: printable ASCII with no
//	            space, starting with '/': the path as sent (escaped), then
//	            '?' and the query when the request has one
//	body        32 bytes: SHA-256 of the body's exact bytes; a request
//	            with no body hashes the empty string
//	actor       1-byte length, 1 to 128 bytes: UTF-8 with no control
//	            characters: the person at Aerol the call is for
//	reason      2-byte length, 1 to 1024 bytes: UTF-8 with no control
//	            characters: why
//
// Decode refuses anything Encode would not make: another version, a field
// out of its range, and bytes left over. The longest payload is 3,416
// bytes, under signing.MaxPayloadSize, so a KMS key signs any ticket in one
// call.
package fleetticket

import (
	"bytes"
	"crypto"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"

	"github.com/aerol-ai/microvm/pkg/signing"
)

// Prefix starts every ticket on the wire. The API's authenticator claims
// only bearers with it, so a ticket never reaches another credential's
// check, and no other credential reaches the ticket's.
const Prefix = "avmft_"

// Version is the payload's first byte.
const Version byte = 1

// The time rules. A ticket is short so that a leaked one is soon useless,
// and the skew allows for the fleet manager's clock and the cell's to
// differ a little.
const (
	// MaxLife is the longest a ticket may live, expiry minus issue.
	MaxLife = 5 * time.Minute
	// MaxSkew is how far in the future a ticket's issue time may be, by
	// the cell's clock.
	MaxSkew = 60 * time.Second
)

// Field limits.
const (
	IDSize       = 16
	MaxCellLen   = 63
	MaxActionLen = 64
	MaxMethodLen = 16
	MaxPathLen   = 2048
	MaxActorLen  = 128
	MaxReasonLen = 1024
)

// The read actions: the few routes a ticket may read with. Every other
// action names a write, which the cell logs (internal/routetable
// ticketRead, and the list of ticket reads in pkg/api route_table_test.go).
const (
	// ActionEdgeState reads a remote cell's edge state report: GET
	// /v1/cluster/edge-state (pkg/edgedns ReportPath).
	ActionEdgeState = "cluster.edge-state"
	// ActionLinkStatus reads a remote cell's own view of its link: GET
	// /v1/cluster/link-status (pkg/linkwire StatusPath).
	ActionLinkStatus = "cluster.link-status"
	// ActionSignInProposals reads the console's sign-in proposals on a
	// remote cell, each with its status: GET /v1/cluster/signin/proposals
	// (Phase 4i, #2168).
	ActionSignInProposals = "signin.proposals"
	// ActionSignInFile reads which identity file version a remote cell
	// holds, with no content: GET /v1/cluster/signin/file.
	ActionSignInFile = "signin.file"
	// ActionNextLoginStatus reads whether the data plane's operator holds
	// a new acme-dns login and has switched to it, by fulldomain, never
	// the password: GET /v1/cluster/edge-acme-dns/next-login/status
	// (pkg/edgedns next_login.go).
	ActionNextLoginStatus = "cluster.edge-acme-dns.status"
)

// maxPayloadSize is the longest payload Encode makes.
const maxPayloadSize = 1 + IDSize + 8 + 8 + 1 + MaxCellLen + 1 + MaxActionLen + 1 + MaxMethodLen +
	2 + MaxPathLen + sha256.Size + 1 + MaxActorLen + 2 + MaxReasonLen

// The refusals. None holds a byte of the ticket, so a caller can log them.
var (
	// ErrMalformed: not a ticket this version makes.
	ErrMalformed = errors.New("fleet ticket: malformed")
	// ErrLife: expiry not after issue, or more than MaxLife after it.
	ErrLife = errors.New("fleet ticket: lives longer than five minutes, or not at all")
	// ErrNotYetValid: issued more than MaxSkew in the future.
	ErrNotYetValid = errors.New("fleet ticket: issued in the future")
	// ErrExpired: the expiry has passed.
	ErrExpired = errors.New("fleet ticket: expired")
)

// Ticket is one ticket's fields. Times are whole seconds.
type Ticket struct {
	ID        [IDSize]byte
	IssuedAt  time.Time
	ExpiresAt time.Time
	// Cell is the cell the ticket is for: the cell's SB_FLEET_CELL_ID.
	Cell string
	// Action is the route's action in internal/routetable ("node.drain").
	Action string
	// Method, Path and BodySHA256 are the one request the ticket is for.
	Method     string
	Path       string
	BodySHA256 [sha256.Size]byte
	// Actor is the person at Aerol the call is for, and Reason why. Both
	// go into the cell's audit record.
	Actor  string
	Reason string
}

// IDString is the id as the audit record and the logs show it.
func (t Ticket) IDString() string { return hex.EncodeToString(t.ID[:]) }

// CheckTime checks the ticket's times at now: it lives at most MaxLife, it
// was not issued more than MaxSkew in the future, and it has not expired.
func (t Ticket) CheckTime(now time.Time) error {
	life := t.ExpiresAt.Sub(t.IssuedAt)
	switch {
	case life <= 0 || life > MaxLife:
		return ErrLife
	case t.IssuedAt.After(now.Add(MaxSkew)):
		return ErrNotYetValid
	case !now.Before(t.ExpiresAt):
		return ErrExpired
	}
	return nil
}

// NewID returns a random ticket id.
func NewID() ([IDSize]byte, error) {
	var id [IDSize]byte
	if _, err := rand.Read(id[:]); err != nil {
		return id, fmt.Errorf("fleet ticket: id: %w", err)
	}
	return id, nil
}

// RequestPath is a request's path as a ticket names it: the escaped path,
// then '?' and the raw query when there is one. The cell reads the same
// from the request it serves.
func RequestPath(u *url.URL) string {
	p := u.EscapedPath()
	if p == "" {
		// What a client sends for a URL with no path.
		p = "/"
	}
	if u.RawQuery != "" {
		p += "?" + u.RawQuery
	}
	return p
}

// Encode returns t's payload, or an error naming the field that breaks the
// layout's rules.
func Encode(t Ticket) ([]byte, error) {
	if err := t.check(); err != nil {
		return nil, err
	}
	b := make([]byte, 0, maxPayloadSize)
	b = append(b, Version)
	b = append(b, t.ID[:]...)
	b = binary.BigEndian.AppendUint64(b, uint64(t.IssuedAt.Unix()))
	b = binary.BigEndian.AppendUint64(b, uint64(t.ExpiresAt.Unix()))
	b = appendShort(b, t.Cell)
	b = appendShort(b, t.Action)
	b = appendShort(b, t.Method)
	b = appendLong(b, t.Path)
	b = append(b, t.BodySHA256[:]...)
	b = appendShort(b, t.Actor)
	return appendLong(b, t.Reason), nil
}

// Decode reads a payload Encode made. Anything else is ErrMalformed.
func Decode(b []byte) (Ticket, error) {
	r := reader{b: b}
	var t Ticket
	if v, ok := r.byte(); !ok || v != Version {
		return Ticket{}, ErrMalformed
	}
	id, ok := r.take(IDSize)
	if !ok {
		return Ticket{}, ErrMalformed
	}
	copy(t.ID[:], id)
	issued, ok1 := r.uint64()
	expires, ok2 := r.uint64()
	cell, ok3 := r.short()
	action, ok4 := r.short()
	method, ok5 := r.short()
	path, ok6 := r.long()
	body, ok7 := r.take(sha256.Size)
	actor, ok8 := r.short()
	reason, ok9 := r.long()
	if !(ok1 && ok2 && ok3 && ok4 && ok5 && ok6 && ok7 && ok8 && ok9) || len(r.b) != 0 {
		return Ticket{}, ErrMalformed
	}
	t.Cell, t.Action, t.Method, t.Path, t.Actor, t.Reason = cell, action, method, path, actor, reason
	t.IssuedAt = time.Unix(int64(issued), 0).UTC()
	t.ExpiresAt = time.Unix(int64(expires), 0).UTC()
	copy(t.BodySHA256[:], body)
	if err := t.check(); err != nil {
		return Ticket{}, ErrMalformed
	}
	return t, nil
}

// Sign encodes t, signs it with s as kind "fleet-ticket" and returns the
// bearer token: Prefix and the base64url of the signed bytes. s is the
// region's key: a KMS adapter in the fleet manager, an
// ed25519.PrivateKey in tests and labs.
func Sign(s crypto.Signer, t Ticket) (string, error) {
	payload, err := Encode(t)
	if err != nil {
		return "", err
	}
	signed, err := signing.Sign(s, signing.KindFleetTicket, payload)
	if err != nil {
		return "", err
	}
	return Prefix + base64.RawURLEncoding.EncodeToString(signed), nil
}

// Parse checks a bearer's signature against keys and returns its ticket
// and the id of the key that signed it (signing.KeyID's form). It checks
// no time, cell, action or request: CheckTime and the cell do.
func Parse(keys signing.KeySet, bearer string) (Ticket, string, error) {
	raw, ok := strings.CutPrefix(bearer, Prefix)
	if !ok || raw == "" || base64.RawURLEncoding.DecodedLen(len(raw)) > signing.MaxSignedSize {
		return Ticket{}, "", ErrMalformed
	}
	signed, err := base64.RawURLEncoding.Strict().DecodeString(raw)
	if err != nil {
		return Ticket{}, "", ErrMalformed
	}
	payload, keyID, err := signing.Verify(keys, signing.KindFleetTicket, signed)
	if err != nil {
		return Ticket{}, "", err
	}
	t, err := Decode(payload)
	if err != nil {
		return Ticket{}, "", err
	}
	return t, keyID, nil
}

// Issue is what a ticket for one request needs besides the request.
type Issue struct {
	Cell, Action, Actor, Reason string
	// Now is the issue time; Life is how long the ticket lives, at most
	// MaxLife.
	Now  time.Time
	Life time.Duration
}

// SignRequest makes a ticket for req, signs it with s and sets req's
// Authorization header to it. It reads req's body to hash it and puts the
// same bytes back. It is the helper for tests and labs; the fleet manager
// does the same with its KMS key.
func SignRequest(s crypto.Signer, req *http.Request, in Issue) (Ticket, error) {
	var body []byte
	if req.Body != nil && req.Body != http.NoBody {
		var err error
		if body, err = io.ReadAll(req.Body); err != nil {
			return Ticket{}, fmt.Errorf("fleet ticket: read the body: %w", err)
		}
		_ = req.Body.Close()
		req.Body = io.NopCloser(bytes.NewReader(body))
	}
	id, err := NewID()
	if err != nil {
		return Ticket{}, err
	}
	now := in.Now.Truncate(time.Second)
	t := Ticket{
		ID: id, IssuedAt: now, ExpiresAt: now.Add(in.Life),
		Cell: in.Cell, Action: in.Action,
		Method: req.Method, Path: RequestPath(req.URL), BodySHA256: sha256.Sum256(body),
		Actor: in.Actor, Reason: in.Reason,
	}
	bearer, err := Sign(s, t)
	if err != nil {
		return Ticket{}, err
	}
	req.Header.Set("Authorization", "Bearer "+bearer)
	return t, nil
}

// check holds every field to the layout's rules.
func (t Ticket) check() error {
	switch {
	case !ValidCell(t.Cell):
		return fmt.Errorf("%w: cell must be 1 to %d of a-z, 0-9 and '-'", ErrMalformed, MaxCellLen)
	case !ValidAction(t.Action):
		return fmt.Errorf("%w: action must be 1 to %d of a-z, 0-9, '.' and '-', starting with a letter", ErrMalformed, MaxActionLen)
	case !validMethod(t.Method):
		return fmt.Errorf("%w: method must be 1 to %d of A-Z", ErrMalformed, MaxMethodLen)
	case !validPath(t.Path):
		return fmt.Errorf("%w: path must be 1 to %d printable ASCII bytes with no space, starting with '/'", ErrMalformed, MaxPathLen)
	case !validText(t.Actor, MaxActorLen):
		return fmt.Errorf("%w: actor must be 1 to %d bytes of UTF-8 with no control characters", ErrMalformed, MaxActorLen)
	case !validText(t.Reason, MaxReasonLen):
		return fmt.Errorf("%w: reason must be 1 to %d bytes of UTF-8 with no control characters", ErrMalformed, MaxReasonLen)
	}
	return nil
}

// ValidCell reports whether s may name a cell: 1 to MaxCellLen of a-z,
// 0-9 and '-'. The cell's SB_FLEET_CELL_ID is held to it too.
func ValidCell(s string) bool {
	return len(s) >= 1 && len(s) <= MaxCellLen && allBytes(s, func(c byte) bool {
		return c >= 'a' && c <= 'z' || c >= '0' && c <= '9' || c == '-'
	})
}

// ValidAction reports whether s may name an action: 1 to MaxActionLen of
// a-z, 0-9, '.' and '-', starting with a letter. internal/routetable's
// rows are held to it too.
func ValidAction(s string) bool {
	return len(s) >= 1 && len(s) <= MaxActionLen && s[0] >= 'a' && s[0] <= 'z' && allBytes(s, func(c byte) bool {
		return c >= 'a' && c <= 'z' || c >= '0' && c <= '9' || c == '.' || c == '-'
	})
}

func validMethod(s string) bool {
	return len(s) >= 1 && len(s) <= MaxMethodLen && allBytes(s, func(c byte) bool { return c >= 'A' && c <= 'Z' })
}

func validPath(s string) bool {
	return len(s) >= 1 && len(s) <= MaxPathLen && s[0] == '/' && allBytes(s, func(c byte) bool { return c > ' ' && c < 0x7f })
}

// validText: UTF-8 with no control character, since actor and reason end
// up in audit records and log lines.
func validText(s string, max int) bool {
	if len(s) < 1 || len(s) > max || !utf8.ValidString(s) {
		return false
	}
	return strings.IndexFunc(s, unicode.IsControl) < 0
}

func allBytes(s string, ok func(byte) bool) bool {
	for i := 0; i < len(s); i++ {
		if !ok(s[i]) {
			return false
		}
	}
	return true
}

func appendShort(b []byte, s string) []byte { return append(append(b, byte(len(s))), s...) }

func appendLong(b []byte, s string) []byte {
	return append(binary.BigEndian.AppendUint16(b, uint16(len(s))), s...)
}

// reader takes fields off the front of a payload.
type reader struct{ b []byte }

func (r *reader) take(n int) ([]byte, bool) {
	if n < 0 || len(r.b) < n {
		return nil, false
	}
	out := r.b[:n]
	r.b = r.b[n:]
	return out, true
}

func (r *reader) byte() (byte, bool) {
	b, ok := r.take(1)
	if !ok {
		return 0, false
	}
	return b[0], true
}

func (r *reader) uint64() (uint64, bool) {
	b, ok := r.take(8)
	if !ok {
		return 0, false
	}
	return binary.BigEndian.Uint64(b), true
}

func (r *reader) short() (string, bool) {
	n, ok := r.byte()
	if !ok {
		return "", false
	}
	b, ok := r.take(int(n))
	return string(b), ok
}

func (r *reader) long() (string, bool) {
	b, ok := r.take(2)
	if !ok {
		return "", false
	}
	s, ok := r.take(int(binary.BigEndian.Uint16(b)))
	return string(s), ok
}
