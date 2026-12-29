// Package enrollwire is the wire contract of a remote cell's enrollment
// (plans/managed-sandbox-plane.md Phase 5 item 3, "The enrollment service,
// written out", ER20).
//
// In BYOC the cell's orchestrator runs apart from the customer's cluster.
// The customer's operator gets a one-time enrollment token at sign-up and
// trades it at the enrollment service, the service that runs the cell's
// orchestrator:
//
//	operator ─► POST TradePath (token)     ◄─ state, the sub-CA's CSR
//	operator: the customer's root signs the CSR
//	operator ─► POST SubCAPath (token, signed sub-CA, chain, data-plane CA)
//	service: checks it (CheckSubCA), starts the cell
//	operator ─► POST TradePath (token)     ◄─ state, enrollment credential
//	a gateway links                        ◄─ state Linked; the token is spent
//
// The cell cannot start before the signed sub-CA is back: its cluster id
// is the hash of the customer's root. So the credential, which only the
// running cell can make, is in the answer from CellStarting on, and the
// operator keeps trading until it is.
//
// This package is both ends of that wire. Handler serves it over a
// Service, Client calls it, and CheckSubCA is the one check of a signed
// sub-CA, so the operator and the service cannot disagree on a shape, a
// status code or a limit. enrolltest holds an in-memory Service for tests.
//
// Every call carries the token as "Authorization: Bearer <token>". A trade
// is safe to repeat: until the cell's first link the same token gets the
// same answer for its state, so an operator that crashed between two steps
// trades again and goes on.
//
// Secrets: the token, the credential and the acme-dns password are never
// in an error, a String or a log value of this package's types.
package enrollwire

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"

	"github.com/aerol-ai/microvm/pkg/subcawire"
)

// The routes, under the enrollment URL the operator is given.
const (
	TradePath = "/v1/enrollment/trade"
	SubCAPath = "/v1/enrollment/sub-ca"
)

// MaxBodyBytes bounds a request or an answer: a sign-back carries three
// PEM fields of at most subcawire.MaxPEMBytes each.
const MaxBodyBytes = 4 * subcawire.MaxPEMBytes

// MaxTokenLen bounds the token a request may carry, and the credential
// an answer may hand out.
const MaxTokenLen = 512

// MinTokenLen is the shortest token a request may carry. Aerol mints
// enrollment tokens far longer than this, with 256 random bits. The floor
// turns away a cut-off or hand-made token before it is sent, but it cannot
// prove that a token is random. The EKS stack shows a 64-bit fingerprint
// of the token (#2565), which is safe only because the token itself cannot
// be guessed.
const MinTokenLen = 32

// MaxFailureLen bounds TradeAnswer.Failure and Error.Message.
const MaxFailureLen = 1024

// MaxRetryAfter bounds every wait the wire asks for: an answer's
// RetryAfterSeconds (Check refuses more) and a refusal's Retry-After
// (Client takes at most this). The operator waits that long before it
// asks again, so one wrong number must not park an enrollment for days,
// and a huge one must not overflow a time.Duration into a negative wait.
const MaxRetryAfter = time.Hour

// State is where an enrollment is. The states only move forward, in this
// order.
type State string

const (
	// StateReserved: the namespace, the names and the token are held; the
	// CSR is not made yet.
	StateReserved State = "Reserved"
	// StateCSRHandedOut: the answer carries the CSR for the customer's
	// root to sign.
	StateCSRHandedOut State = "CSRHandedOut"
	// StateSignedSubCABack: the signed sub-CA passed CheckSubCA; the cell
	// is about to start.
	StateSignedSubCABack State = "SignedSubCABack"
	// StateCellStarting: the cell runs; the answer carries the enrollment
	// credential.
	StateCellStarting State = "CellStarting"
	// StateLinked: a gateway linked. The token is spent: an answer in
	// this state carries nothing but the state.
	StateLinked State = "Linked"
)

var states = []State{StateReserved, StateCSRHandedOut, StateSignedSubCABack, StateCellStarting, StateLinked}

// Valid reports whether s is one of the five states.
func (s State) Valid() bool { return s.rank() >= 0 }

// AtLeast reports whether s is o or a later state.
func (s State) AtLeast(o State) bool { return s.Valid() && o.Valid() && s.rank() >= o.rank() }

func (s State) rank() int {
	for i, x := range states {
		if x == s {
			return i
		}
	}
	return -1
}

// ACMEDNSLogin is an acme-dns login that may change only the TXT record of
// the data plane's own edge name, as acme-dns's /register answers it. The
// operator keeps it only in a Secret. String and LogValue leave out the
// password.
type ACMEDNSLogin struct {
	Username   string `json:"username"`
	Password   string `json:"password"`
	Subdomain  string `json:"subdomain"`
	FullDomain string `json:"fulldomain"`
}

// String names the login without its password.
func (l ACMEDNSLogin) String() string {
	return fmt.Sprintf("acme-dns login %s for %s", l.Username, l.FullDomain)
}

// GoString is String, so %#v leaves out the password too.
func (l ACMEDNSLogin) GoString() string { return l.String() }

// LogValue keeps the password out of slog.
func (l ACMEDNSLogin) LogValue() slog.Value {
	return slog.GroupValue(slog.String("username", l.Username), slog.String("fulldomain", l.FullDomain))
}

// TradeAnswer is the answer to a trade and to a sign-back.
type TradeAnswer struct {
	State State `json:"state"`
	// Failure says what failed in State, when something did, and what to
	// do. The state stays where it was.
	Failure string `json:"failure,omitempty"`
	// CSR is the PEM request for the cell's orchestrator sub-CA: a CA with
	// path length 0, key usages SubCAKeyUsage, server and client
	// authentication only, and no name limits (CheckCSR). Always set in
	// CSRHandedOut.
	CSR string `json:"csr,omitempty"`
	// Credential is the enrollment credential: an API token of role
	// enrollment on the cell. Set in CellStarting, and only then.
	Credential string `json:"credential,omitempty"`
	// CABundle is the PEM bundle to trust the cell's API by, when its
	// certificate is not from a public CA. Only with Credential.
	CABundle string `json:"caBundle,omitempty"`
	// ACMEDNS is the login for the edge's certificate when the service
	// runs the edge name's DNS. Optional; never in Linked.
	ACMEDNS *ACMEDNSLogin `json:"acmeDNS,omitempty"`
	// Domain is the edge domain the service holds for this data plane.
	// The operator refuses one that is not its own edge domain. Optional.
	Domain string `json:"domain,omitempty"`
	// RetryAfterSeconds is how long to wait before the next trade, in
	// every state where the operator waits on the service: Reserved,
	// SignedSubCABack, and CellStarting (until a gateway links). Zero in
	// CSRHandedOut, the operator's turn, and in Linked.
	RetryAfterSeconds int `json:"retryAfterSeconds,omitempty"`
}

// Check reports what makes a an answer no service may give. Client runs it
// on every answer, and Handler on every answer it sends.
func (a TradeAnswer) Check() error {
	if !a.State.Valid() {
		return fmt.Errorf("enrollment answer: unknown state %q", a.State)
	}
	if err := checkText("failure", a.Failure); err != nil {
		return err
	}
	if a.RetryAfterSeconds < 0 || a.RetryAfterSeconds > int(MaxRetryAfter/time.Second) {
		return fmt.Errorf("enrollment answer: retryAfterSeconds %d is not 0 to %d", a.RetryAfterSeconds, int(MaxRetryAfter/time.Second))
	}
	if a.CSR != "" {
		if _, err := CheckCSR(a.CSR); err != nil {
			return fmt.Errorf("enrollment answer: the CSR: %w", err)
		}
	}
	if a.CABundle != "" {
		if _, err := subcawire.ParseChain(a.CABundle); err != nil {
			return fmt.Errorf("enrollment answer: the CA bundle: %w", err)
		}
	}
	switch {
	case a.State == StateCSRHandedOut && a.CSR == "":
		return errors.New("enrollment answer: state CSRHandedOut without a CSR")
	case a.State == StateCellStarting && a.Credential == "":
		return errors.New("enrollment answer: state CellStarting without a credential")
	case a.State != StateCellStarting && (a.Credential != "" || a.CABundle != ""):
		return fmt.Errorf("enrollment answer: a credential in state %s; it comes only in CellStarting", a.State)
	case a.State == StateLinked && (a.CSR != "" || a.ACMEDNS != nil || a.Domain != ""):
		return errors.New("enrollment answer: state Linked carries nothing but the state")
	}
	if a.Credential != "" && !credential(a.Credential) {
		return errors.New("enrollment answer: the credential is not a printable token")
	}
	if l := a.ACMEDNS; l != nil && (l.Username == "" || l.Password == "" || l.Subdomain == "" || l.FullDomain == "") {
		return errors.New("enrollment answer: an acme-dns login needs username, password, subdomain and fulldomain")
	}
	if a.Domain != "" && !dnsName(a.Domain) {
		return fmt.Errorf("enrollment answer: domain %q is not a DNS name", a.Domain)
	}
	return nil
}

// String describes a without the credential or the acme-dns password.
func (a TradeAnswer) String() string {
	var b strings.Builder
	fmt.Fprintf(&b, "enrollment %s", a.State)
	if a.Failure != "" {
		fmt.Fprintf(&b, " (failed: %s)", a.Failure)
	}
	for _, f := range []struct {
		on   bool
		name string
	}{{a.CSR != "", "csr"}, {a.Credential != "", "credential"}, {a.CABundle != "", "ca bundle"}, {a.ACMEDNS != nil, "acme-dns login"}} {
		if f.on {
			b.WriteString(", with " + f.name)
		}
	}
	if a.Domain != "" {
		b.WriteString(", domain " + a.Domain)
	}
	return b.String()
}

// GoString is String, so %#v leaves out the secrets too.
func (a TradeAnswer) GoString() string { return a.String() }

// LogValue keeps the secrets out of slog.
func (a TradeAnswer) LogValue() slog.Value {
	return slog.GroupValue(
		slog.String("state", string(a.State)),
		slog.String("failure", a.Failure),
		slog.Bool("csr", a.CSR != ""),
		slog.Bool("credential", a.Credential != ""),
		slog.Bool("acme_dns_login", a.ACMEDNS != nil),
		slog.String("domain", a.Domain),
	)
}

// SignBack is what the operator posts once the customer's root signed the
// CSR. Nothing in it is secret.
type SignBack struct {
	// Certificate is the signed sub-CA: one PEM certificate.
	Certificate string `json:"certificate"`
	// Chain is PEM: every CA above Certificate, the anchor last. The
	// anchor must be exactly the ca.crt the data plane's own node
	// certificates carry: it becomes the cell's trust anchor and so its
	// cluster id, and CheckSubCA cannot tell another root of the same
	// customer from it.
	Chain string `json:"chain"`
	// DataPlaneCA is PEM: the CA that signs the data plane's gateways and
	// workers, first, then any CA between it and the root. The cell pins
	// the gateway and worker roles to it.
	DataPlaneCA string `json:"dataPlaneCA"`
}

// Code is why a call was refused. Each one has its HTTP status.
type Code string

const (
	CodeBadRequest         Code = "bad_request"         // 400: not this wire
	CodeTokenInvalid       Code = "token_invalid"       // 401: no such token
	CodeTokenRevoked       Code = "token_revoked"       // 401: a newer token replaced it
	CodeWrongState         Code = "wrong_state"         // 409: not now; Message names the state
	CodeReservationExpired Code = "reservation_expired" // 410: unused too long, deleted
	CodeSubCARefused       Code = "sub_ca_refused"      // 422: CheckSubCA refused; Message says why
	CodeRateLimited        Code = "rate_limited"        // 429: with RetryAfter
	CodeUnavailable        Code = "unavailable"         // 503: with RetryAfter
	CodeInternal           Code = "internal"            // 500
)

var codeStatus = map[Code]int{
	CodeBadRequest:         http.StatusBadRequest,
	CodeTokenInvalid:       http.StatusUnauthorized,
	CodeTokenRevoked:       http.StatusUnauthorized,
	CodeWrongState:         http.StatusConflict,
	CodeReservationExpired: http.StatusGone,
	CodeSubCARefused:       http.StatusUnprocessableEntity,
	CodeRateLimited:        http.StatusTooManyRequests,
	CodeUnavailable:        http.StatusServiceUnavailable,
	CodeInternal:           http.StatusInternalServerError,
}

// Status is c's HTTP status; an unknown code is a 500.
func (c Code) Status() int {
	if s, ok := codeStatus[c]; ok {
		return s
	}
	return http.StatusInternalServerError
}

// Error is a refused call, on both ends of the wire: a Service returns it,
// Handler sends it as JSON, and Client returns it.
type Error struct {
	Code    Code   `json:"code"`
	Message string `json:"message"`
	// RetryAfter is when to try again, for CodeRateLimited and
	// CodeUnavailable. It travels as the Retry-After header.
	RetryAfter time.Duration `json:"-"`
}

func (e *Error) Error() string { return "enrollment: " + string(e.Code) + ": " + e.Message }

// Errorf makes an *Error with a message.
func Errorf(code Code, format string, args ...any) *Error {
	return &Error{Code: code, Message: fmt.Sprintf(format, args...)}
}

// CodeOf is err's Code, or "" when err is not an *Error.
func CodeOf(err error) Code {
	var e *Error
	if errors.As(err, &e) {
		return e.Code
	}
	return ""
}

// Service is the enrollment service's side. Handler serves one; Client
// is one over HTTP; enrolltest.Fake is one in memory. A Service runs
// CheckSubCA on every sign-back, and answers a repeated call in the same
// state with the same answer.
type Service interface {
	Trade(ctx context.Context, token string) (TradeAnswer, error)
	SendSubCA(ctx context.Context, token string, back SignBack) (TradeAnswer, error)
}

// token reports whether s may be an enrollment token: MinTokenLen to
// MaxTokenLen printable ASCII bytes, no space.
func token(s string) bool { return len(s) >= MinTokenLen && credential(s) }

// credential reports whether s may be the credential an answer hands out:
// 1 to MaxTokenLen printable ASCII bytes, no space. The cell mints it, so
// the enrollment token's floor is not its rule.
func credential(s string) bool {
	if len(s) == 0 || len(s) > MaxTokenLen {
		return false
	}
	for i := 0; i < len(s); i++ {
		if s[i] <= ' ' || s[i] >= 0x7f {
			return false
		}
	}
	return true
}

// checkText: UTF-8, no control character, at most MaxFailureLen bytes.
func checkText(field, s string) error {
	if len(s) > MaxFailureLen || !utf8.ValidString(s) || strings.IndexFunc(s, unprintable) >= 0 {
		return fmt.Errorf("enrollment answer: %s is not printable text of at most %d bytes", field, MaxFailureLen)
	}
	return nil
}

// unprintable: a control character, or a format character (Unicode Cf,
// such as U+202E, which turns the text after it around where kubectl
// shows an event). Text from the wire ends up in the operator's events
// and conditions.
func unprintable(r rune) bool { return unicode.IsControl(r) || unicode.Is(unicode.Cf, r) }

// dnsName: lower-case labels of a-z, 0-9 and '-', each 1 to 63 bytes, not
// starting or ending with '-', 253 bytes at most.
func dnsName(s string) bool {
	if len(s) == 0 || len(s) > 253 {
		return false
	}
	for _, l := range strings.Split(s, ".") {
		if len(l) == 0 || len(l) > 63 || l[0] == '-' || l[len(l)-1] == '-' {
			return false
		}
		for i := 0; i < len(l); i++ {
			c := l[i]
			if !(c >= 'a' && c <= 'z' || c >= '0' && c <= '9' || c == '-') {
				return false
			}
		}
	}
	return true
}
