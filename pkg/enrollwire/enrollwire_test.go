package enrollwire_test

import (
	"bytes"
	"errors"
	"fmt"
	"log/slog"
	"math"
	"net/http"
	"strings"
	"testing"

	"github.com/aerol-ai/microvm/pkg/enrollwire"
	"github.com/aerol-ai/microvm/pkg/enrollwire/enrolltest"
)

const (
	secretCredential = "cred-SECRET-1234"
	secretPassword   = "pw-SECRET-5678"
)

func TestStateOrder(t *testing.T) {
	order := []enrollwire.State{enrollwire.StateReserved, enrollwire.StateCSRHandedOut, enrollwire.StateSignedSubCABack, enrollwire.StateCellStarting, enrollwire.StateLinked}
	for i, s := range order {
		if !s.Valid() {
			t.Fatalf("%s: not valid", s)
		}
		for j, o := range order {
			if got := s.AtLeast(o); got != (i >= j) {
				t.Fatalf("%s.AtLeast(%s) = %v", s, o, got)
			}
		}
		if s.AtLeast("Other") || enrollwire.State("Other").AtLeast(s) {
			t.Fatalf("%s: AtLeast took an unknown state", s)
		}
	}
	if enrollwire.State("Linked ").Valid() || enrollwire.State("").Valid() {
		t.Fatal("an unknown state is valid")
	}
}

func TestTradeAnswerCheck(t *testing.T) {
	csr := enrolltest.NewPKI(t).CSR
	bundle := enrolltest.PEM(enrolltest.NewPKI(t).Root)
	login := &enrollwire.ACMEDNSLogin{Username: "u", Password: secretPassword, Subdomain: "s", FullDomain: "s.acme.example"}
	for _, tc := range []struct {
		name string
		a    enrollwire.TradeAnswer
		want string // "" = valid
	}{
		{"Reserved", enrollwire.TradeAnswer{State: enrollwire.StateReserved, RetryAfterSeconds: 5}, ""},
		{"CSRHandedOut", enrollwire.TradeAnswer{State: enrollwire.StateCSRHandedOut, CSR: csr, ACMEDNS: login, Domain: "edge.example"}, ""},
		{"SignedSubCABack", enrollwire.TradeAnswer{State: enrollwire.StateSignedSubCABack, CSR: csr}, ""},
		{"CellStarting, all fields", enrollwire.TradeAnswer{State: enrollwire.StateCellStarting, CSR: csr, Credential: secretCredential, CABundle: bundle, ACMEDNS: login, Domain: "a-1.edge.example"}, ""},
		{"Linked", enrollwire.TradeAnswer{State: enrollwire.StateLinked}, ""},
		{"a failure", enrollwire.TradeAnswer{State: enrollwire.StateCSRHandedOut, CSR: csr, Failure: "the cell's namespace is full; the service is on it"}, ""},
		{"a retry of an hour", enrollwire.TradeAnswer{State: enrollwire.StateReserved, RetryAfterSeconds: 3600}, ""},

		{"unknown state", enrollwire.TradeAnswer{State: "Done"}, `unknown state "Done"`},
		{"failure with a newline", enrollwire.TradeAnswer{State: enrollwire.StateReserved, Failure: "a\nb"}, "failure is not printable text"},
		{"failure too long", enrollwire.TradeAnswer{State: enrollwire.StateReserved, Failure: strings.Repeat("x", enrollwire.MaxFailureLen+1)}, "failure is not printable text"},
		{"failure not UTF-8", enrollwire.TradeAnswer{State: enrollwire.StateReserved, Failure: "\xff"}, "failure is not printable text"},
		{"negative retry", enrollwire.TradeAnswer{State: enrollwire.StateReserved, RetryAfterSeconds: -1}, "retryAfterSeconds -1 is not 0 to 3600"},
		{"a retry past an hour", enrollwire.TradeAnswer{State: enrollwire.StateReserved, RetryAfterSeconds: 3601}, "retryAfterSeconds 3601 is not 0 to 3600"},
		{"a retry that would overflow", enrollwire.TradeAnswer{State: enrollwire.StateReserved, RetryAfterSeconds: math.MaxInt}, "is not 0 to 3600"},
		{"failure with a right-to-left override", enrollwire.TradeAnswer{State: enrollwire.StateReserved, Failure: "ok\u202Edenied"}, "failure is not printable text"},
		{"failure with a zero-width space", enrollwire.TradeAnswer{State: enrollwire.StateReserved, Failure: "a\u200Bb"}, "failure is not printable text"},
		{"a CSR CheckCSR refuses", enrollwire.TradeAnswer{State: enrollwire.StateCSRHandedOut, CSR: "x"}, "the CSR: not a PEM"},
		{"a CA bundle that is not PEM", enrollwire.TradeAnswer{State: enrollwire.StateCellStarting, Credential: secretCredential, CABundle: "x"}, "the CA bundle: not PEM"},
		{"CSRHandedOut without a CSR", enrollwire.TradeAnswer{State: enrollwire.StateCSRHandedOut}, "without a CSR"},
		{"CellStarting without a credential", enrollwire.TradeAnswer{State: enrollwire.StateCellStarting}, "without a credential"},
		{"a credential before CellStarting", enrollwire.TradeAnswer{State: enrollwire.StateCSRHandedOut, CSR: csr, Credential: secretCredential}, "a credential in state CSRHandedOut"},
		{"a CA bundle before CellStarting", enrollwire.TradeAnswer{State: enrollwire.StateSignedSubCABack, CABundle: bundle}, "a credential in state SignedSubCABack"},
		{"a credential after Linked", enrollwire.TradeAnswer{State: enrollwire.StateLinked, Credential: secretCredential}, "a credential in state Linked"},
		{"Linked with a CSR", enrollwire.TradeAnswer{State: enrollwire.StateLinked, CSR: csr}, "nothing but the state"},
		{"Linked with a login", enrollwire.TradeAnswer{State: enrollwire.StateLinked, ACMEDNS: login}, "nothing but the state"},
		{"Linked with a domain", enrollwire.TradeAnswer{State: enrollwire.StateLinked, Domain: "edge.example"}, "nothing but the state"},
		{"a credential with a space", enrollwire.TradeAnswer{State: enrollwire.StateCellStarting, Credential: "a b"}, "not a printable token"},
		{"a credential too long", enrollwire.TradeAnswer{State: enrollwire.StateCellStarting, Credential: strings.Repeat("a", enrollwire.MaxTokenLen+1)}, "not a printable token"},
		{"a login without a password", enrollwire.TradeAnswer{State: enrollwire.StateReserved, ACMEDNS: &enrollwire.ACMEDNSLogin{Username: "u", Subdomain: "s", FullDomain: "f"}}, "needs username, password"},
		{"an upper-case domain", enrollwire.TradeAnswer{State: enrollwire.StateReserved, Domain: "Edge.example"}, "not a DNS name"},
		{"a domain with an empty label", enrollwire.TradeAnswer{State: enrollwire.StateReserved, Domain: "edge..example"}, "not a DNS name"},
		{"a label that starts with a dash", enrollwire.TradeAnswer{State: enrollwire.StateReserved, Domain: "-edge.example"}, "not a DNS name"},
		{"a label of 64 bytes", enrollwire.TradeAnswer{State: enrollwire.StateReserved, Domain: strings.Repeat("a", 64) + ".example"}, "not a DNS name"},
		{"a name of 254 bytes", enrollwire.TradeAnswer{State: enrollwire.StateReserved, Domain: strings.Repeat("a.", 126) + "ab"}, "not a DNS name"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			err := tc.a.Check()
			if tc.want == "" {
				if err != nil {
					t.Fatalf("Check: %v", err)
				}
				return
			}
			if err == nil || !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("Check = %v; want an error containing %q", err, tc.want)
			}
			for _, secret := range []string{secretCredential, secretPassword} {
				if strings.Contains(err.Error(), secret) {
					t.Fatalf("Check's error %q holds a secret", err)
				}
			}
		})
	}
}

// TestSecretsStayOut: the credential and the acme-dns password are in no
// String, GoString, fmt verb or slog line of an answer or a login.
func TestSecretsStayOut(t *testing.T) {
	login := enrollwire.ACMEDNSLogin{Username: "u-1", Password: secretPassword, Subdomain: "s", FullDomain: "s.acme.example"}
	a := enrollwire.TradeAnswer{State: enrollwire.StateCellStarting, Failure: "slow", CSR: "csr", Credential: secretCredential, CABundle: "bundle", ACMEDNS: &login, Domain: "edge.example"}
	var logs bytes.Buffer
	log := slog.New(slog.NewJSONHandler(&logs, nil))
	log.Info("trade", "answer", a, "login", login)
	log.Info("trade", "answer", &a)
	out := []string{
		a.String(), fmt.Sprint(a), fmt.Sprintf("%v %+v %#v %s", a, a, a, &a),
		login.String(), fmt.Sprintf("%v %+v %#v", login, login, login),
		fmt.Sprintf("%+v", struct{ A enrollwire.TradeAnswer }{a}),
		logs.String(),
	}
	for _, s := range out {
		if strings.Contains(s, secretCredential) || strings.Contains(s, secretPassword) {
			t.Fatalf("a secret leaked: %s", s)
		}
	}
	if want := "enrollment CellStarting (failed: slow), with csr, with credential, with ca bundle, with acme-dns login, domain edge.example"; a.String() != want {
		t.Fatalf("String = %q; want %q", a.String(), want)
	}
	if want := "acme-dns login u-1 for s.acme.example"; login.String() != want {
		t.Fatalf("login String = %q; want %q", login.String(), want)
	}
	if !strings.Contains(logs.String(), `"credential":true`) || !strings.Contains(logs.String(), `"username":"u-1"`) {
		t.Fatalf("slog lost the safe fields: %s", logs.String())
	}
}

func TestCodes(t *testing.T) {
	for code, status := range map[enrollwire.Code]int{
		enrollwire.CodeBadRequest:         http.StatusBadRequest,
		enrollwire.CodeTokenInvalid:       http.StatusUnauthorized,
		enrollwire.CodeTokenRevoked:       http.StatusUnauthorized,
		enrollwire.CodeWrongState:         http.StatusConflict,
		enrollwire.CodeReservationExpired: http.StatusGone,
		enrollwire.CodeSubCARefused:       http.StatusUnprocessableEntity,
		enrollwire.CodeRateLimited:        http.StatusTooManyRequests,
		enrollwire.CodeUnavailable:        http.StatusServiceUnavailable,
		enrollwire.CodeInternal:           http.StatusInternalServerError,
		"from_a_newer_service":            http.StatusInternalServerError,
	} {
		if got := code.Status(); got != status {
			t.Fatalf("%s.Status() = %d; want %d", code, got, status)
		}
	}
	err := fmt.Errorf("wrapped: %w", enrollwire.Errorf(enrollwire.CodeWrongState, "in state %s", enrollwire.StateReserved))
	if got := enrollwire.CodeOf(err); got != enrollwire.CodeWrongState {
		t.Fatalf("CodeOf = %q", got)
	}
	if want := "wrapped: enrollment: wrong_state: in state Reserved"; err.Error() != want {
		t.Fatalf("Error = %q; want %q", err, want)
	}
	if got := enrollwire.CodeOf(errors.New("plain")); got != "" {
		t.Fatalf("CodeOf(plain) = %q", got)
	}
}
