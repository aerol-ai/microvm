package enrollwire_test

import (
	"context"
	"crypto/x509"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"
	"unicode"
	"unicode/utf8"

	"github.com/aerol-ai/microvm/pkg/enrollwire"
	"github.com/aerol-ai/microvm/pkg/enrollwire/enrolltest"
)

var _ enrollwire.Service = (*enrollwire.Client)(nil)

// The test tokens are at least MinTokenLen long, as every real one is.
const (
	tok          = "enroll-token-1-for-tests-0123456789"
	tokNobody    = "enroll-token-nobody-has-0123456789"
	tokRevoked   = "enroll-token-revoked-00-0123456789"
	tokReserved  = "enroll-token-reserved-0-0123456789"
	tokHandedOut = "enroll-token-handed-out-0123456789"
)

// TestTradeOverHTTP walks one enrollment through every state, as an
// operator sees it: Client, Handler and the fake service.
func TestTradeOverHTTP(t *testing.T) {
	ctx := context.Background()
	p := enrolltest.NewPKI(t)
	login := &enrollwire.ACMEDNSLogin{Username: "u", Password: secretPassword, Subdomain: "s", FullDomain: "s.acme.example"}
	fake := &enrolltest.Fake{}
	fake.Add(tok, enrolltest.Enrollment{State: enrollwire.StateReserved})
	_, c := enrolltest.Serve(t, fake)

	a, err := c.Trade(ctx, tok)
	if err != nil || a.State != enrollwire.StateReserved || a.RetryAfterSeconds != 5 || a.CSR != "" {
		t.Fatalf("Reserved: %v, %v", a, err)
	}
	fake.Update(tok, func(e *enrolltest.Enrollment) {
		e.State, e.CSR, e.ACMEDNS, e.Domain = enrollwire.StateCSRHandedOut, p.CSR, login, "edge.example"
	})
	a, err = c.Trade(ctx, tok)
	if err != nil || a.State != enrollwire.StateCSRHandedOut || a.CSR != p.CSR || a.ACMEDNS == nil || *a.ACMEDNS != *login || a.Domain != "edge.example" || a.Credential != "" {
		t.Fatalf("CSRHandedOut: %v, %v", a, err)
	}

	back := p.SignBack(t, nil)
	a, err = c.SendSubCA(ctx, tok, back)
	if err != nil || a.State != enrollwire.StateSignedSubCABack {
		t.Fatalf("sign-back: %v, %v", a, err)
	}
	// The operator crashed before it saw that answer: the same sign-back
	// again gets the same answer.
	again, err := c.SendSubCA(ctx, tok, back)
	if err != nil || again.String() != a.String() {
		t.Fatalf("the same sign-back again: %v, %v; want %v", again, err, a)
	}
	if e, _ := fake.Get(tok); e.SubCA == nil || e.SubCA.DataPlanePin == "" {
		t.Fatalf("the fake kept no checked sub-CA: %+v", e.SubCA)
	}

	bundle := enrolltest.PEM(p.Root)
	fake.Start(tok, secretCredential, bundle)
	for range 2 { // a re-trade before the first link: the same credential
		a, err = c.Trade(ctx, tok)
		if err != nil || a.State != enrollwire.StateCellStarting || a.Credential != secretCredential || a.CABundle != bundle {
			t.Fatalf("CellStarting: %v, %v", a, err)
		}
	}
	fake.Link(tok)
	a, err = c.Trade(ctx, tok)
	if err != nil || a != (enrollwire.TradeAnswer{State: enrollwire.StateLinked}) {
		t.Fatalf("Linked: %#v, %v", a, err)
	}
}

func TestRefusalsOverHTTP(t *testing.T) {
	ctx := context.Background()
	p := enrolltest.NewPKI(t)
	fake := &enrolltest.Fake{}
	fake.Add(tokReserved, enrolltest.Enrollment{State: enrollwire.StateReserved})
	fake.Add(tokRevoked, enrolltest.Enrollment{State: enrollwire.StateCSRHandedOut, CSR: p.CSR, Revoked: true})
	fake.Add(tokHandedOut, enrolltest.Enrollment{State: enrollwire.StateCSRHandedOut, CSR: p.CSR})
	_, c := enrolltest.Serve(t, fake)

	for _, tc := range []struct {
		name  string
		call  func() error
		code  enrollwire.Code
		text  string
		retry time.Duration
	}{
		{"unknown token", func() error { _, err := c.Trade(ctx, tokNobody); return err }, enrollwire.CodeTokenInvalid, "no enrollment has this token", 0},
		{"revoked token", func() error { _, err := c.Trade(ctx, tokRevoked); return err }, enrollwire.CodeTokenRevoked, "a newer token replaced", 0},
		{"a sign-back too early", func() error { _, err := c.SendSubCA(ctx, tokReserved, p.SignBack(t, nil)); return err }, enrollwire.CodeWrongState, "in state Reserved", 0},
		{"a sign-back CheckSubCA refuses", func() error {
			_, err := c.SendSubCA(ctx, tokHandedOut, p.SignBack(t, func(c2 *x509.Certificate) { c2.MaxPathLen, c2.MaxPathLenZero = 1, false }))
			return err
		}, enrollwire.CodeSubCARefused, "allows a longer path", 0},
	} {
		t.Run(tc.name, func(t *testing.T) {
			err := tc.call()
			var e *enrollwire.Error
			if !errors.As(err, &e) || e.Code != tc.code || !strings.Contains(e.Message, tc.text) || e.RetryAfter != tc.retry {
				t.Fatalf("err = %#v; want code %s with %q", err, tc.code, tc.text)
			}
		})
	}

	t.Run("a service error carries Retry-After", func(t *testing.T) {
		fake := &enrolltest.Fake{Err: &enrollwire.Error{Code: enrollwire.CodeUnavailable, Message: "busy", RetryAfter: 1500 * time.Millisecond}}
		_, c := enrolltest.Serve(t, fake)
		_, err := c.Trade(ctx, tok)
		var e *enrollwire.Error
		if !errors.As(err, &e) || e.Code != enrollwire.CodeUnavailable || e.RetryAfter != 2*time.Second {
			t.Fatalf("err = %#v; want unavailable after 2s (rounded up)", err)
		}
	})
	t.Run("a service's Retry-After is at most an hour", func(t *testing.T) {
		fake := &enrolltest.Fake{Err: &enrollwire.Error{Code: enrollwire.CodeRateLimited, Message: "slow down", RetryAfter: 48 * time.Hour}}
		_, c := enrolltest.Serve(t, fake)
		_, err := c.Trade(ctx, tok)
		var e *enrollwire.Error
		if !errors.As(err, &e) || e.RetryAfter != enrollwire.MaxRetryAfter {
			t.Fatalf("err = %#v; want rate_limited after an hour", err)
		}
		// The server's own header, read directly: Client's cap would hide
		// a Handler that sends 172800.
		req := httptest.NewRequest(http.MethodPost, enrollwire.TradePath, nil)
		req.Header.Set("Authorization", "Bearer "+tok)
		rec := httptest.NewRecorder()
		enrollwire.Handler(fake).ServeHTTP(rec, req)
		if got := rec.Header().Get("Retry-After"); rec.Code != http.StatusTooManyRequests || got != "3600" {
			t.Fatalf("status %d, Retry-After %q; want 429, 3600", rec.Code, got)
		}
	})
	t.Run("any other service error is a bare 500", func(t *testing.T) {
		fake := &enrolltest.Fake{Err: errors.New("db at /var/lib/x is locked")}
		_, c := enrolltest.Serve(t, fake)
		_, err := c.Trade(ctx, tok)
		if enrollwire.CodeOf(err) != enrollwire.CodeInternal || strings.Contains(err.Error(), "/var/lib") {
			t.Fatalf("err = %v; want internal, with nothing of the service's error", err)
		}
	})
	t.Run("an answer that fails Check is a bare 500", func(t *testing.T) {
		svc := serviceFunc(func() (enrollwire.TradeAnswer, error) {
			return enrollwire.TradeAnswer{State: enrollwire.StateCSRHandedOut, Credential: secretCredential}, nil
		})
		_, c := enrolltest.Serve(t, svc)
		_, err := c.Trade(ctx, tok)
		if enrollwire.CodeOf(err) != enrollwire.CodeInternal || strings.Contains(err.Error(), secretCredential) {
			t.Fatalf("err = %v; want internal", err)
		}
	})
}

// serviceFunc answers every call with f.
type serviceFunc func() (enrollwire.TradeAnswer, error)

func (f serviceFunc) Trade(context.Context, string) (enrollwire.TradeAnswer, error) { return f() }
func (f serviceFunc) SendSubCA(context.Context, string, enrollwire.SignBack) (enrollwire.TradeAnswer, error) {
	return f()
}

// TestHandlerRefusesBeforeTheService: what Handler refuses never reaches
// the Service.
func TestHandlerRefusesBeforeTheService(t *testing.T) {
	var calls atomic.Int32
	h := enrollwire.Handler(serviceFunc(func() (enrollwire.TradeAnswer, error) {
		calls.Add(1)
		return enrollwire.TradeAnswer{State: enrollwire.StateReserved}, nil
	}))
	for _, tc := range []struct {
		name, method, path, auth, body string
		status                         int
		code                           enrollwire.Code
	}{
		// Client never sends these, so something between changed the
		// header: bad_request, which the operator retries, never
		// token_invalid, which ends the enrollment.
		{"no Authorization", http.MethodPost, enrollwire.TradePath, "", "", http.StatusBadRequest, enrollwire.CodeBadRequest},
		{"Basic", http.MethodPost, enrollwire.TradePath, "Basic " + tok, "", http.StatusBadRequest, enrollwire.CodeBadRequest},
		{"a bearer with a space", http.MethodPost, enrollwire.TradePath, "Bearer a b", "", http.StatusBadRequest, enrollwire.CodeBadRequest},
		{"a bearer shorter than MinTokenLen", http.MethodPost, enrollwire.TradePath, "Bearer " + tok[:enrollwire.MinTokenLen-1], "", http.StatusBadRequest, enrollwire.CodeBadRequest},
		{"sign-back without a token", http.MethodPost, enrollwire.SubCAPath, "", "{}", http.StatusBadRequest, enrollwire.CodeBadRequest},
		{"sign-back not JSON", http.MethodPost, enrollwire.SubCAPath, "Bearer " + tok, "certificate", http.StatusBadRequest, enrollwire.CodeBadRequest},
		{"sign-back too large", http.MethodPost, enrollwire.SubCAPath, "Bearer " + tok, `{"chain":"` + strings.Repeat("a", enrollwire.MaxBodyBytes) + `"}`, http.StatusBadRequest, enrollwire.CodeBadRequest},
		{"GET", http.MethodGet, enrollwire.TradePath, "Bearer " + tok, "", http.StatusMethodNotAllowed, ""},
		{"another path", http.MethodPost, "/v1/enrollment", "Bearer " + tok, "", http.StatusNotFound, ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			req := httptest.NewRequest(tc.method, tc.path, strings.NewReader(tc.body))
			if tc.auth != "" {
				req.Header.Set("Authorization", tc.auth)
			}
			rec := httptest.NewRecorder()
			h.ServeHTTP(rec, req)
			if rec.Code != tc.status {
				t.Fatalf("status = %d; want %d (%s)", rec.Code, tc.status, rec.Body)
			}
			if tc.code != "" {
				var e enrollwire.Error
				if err := json.Unmarshal(rec.Body.Bytes(), &e); err != nil || e.Code != tc.code {
					t.Fatalf("body = %s; want code %s", rec.Body, tc.code)
				}
				if rec.Header().Get("Cache-Control") != "no-store" {
					t.Fatal("no Cache-Control: no-store")
				}
			}
		})
	}
	if n := calls.Load(); n != 0 {
		t.Fatalf("the service was called %d times", n)
	}

	// A lower-case scheme is still a bearer token.
	req := httptest.NewRequest(http.MethodPost, enrollwire.TradePath, nil)
	req.Header.Set("Authorization", "bearer "+tok)
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK || calls.Load() != 1 || rec.Header().Get("Cache-Control") != "no-store" {
		t.Fatalf("status = %d, calls = %d", rec.Code, calls.Load())
	}
}

// TestClientReadsWhatComesBack: answers that are not the wire, from a
// server that is not a Handler.
func TestClientReadsWhatComesBack(t *testing.T) {
	ctx := context.Background()
	for _, tc := range []struct {
		name   string
		status int
		header map[string]string
		body   string
		code   enrollwire.Code // "" = a plain error
		text   string
		retry  time.Duration
		hidden string // text of the body the error must not quote
	}{
		{name: "a proxy's 502 page", status: http.StatusBadGateway, body: "<html>bad gateway</html>", code: enrollwire.CodeUnavailable, text: "HTTP 502"},
		{name: "a 504 with Retry-After", status: http.StatusGatewayTimeout, header: map[string]string{"Retry-After": "9"}, code: enrollwire.CodeUnavailable, retry: 9 * time.Second},
		{name: "a Retry-After date is ignored", status: http.StatusServiceUnavailable, header: map[string]string{"Retry-After": "Wed, 21 Oct 2026 07:28:00 GMT"}, code: enrollwire.CodeUnavailable},
		{name: "a Retry-After of a day waits an hour", status: http.StatusServiceUnavailable, header: map[string]string{"Retry-After": "86400"}, code: enrollwire.CodeUnavailable, retry: enrollwire.MaxRetryAfter},
		{name: "a Retry-After that would overflow waits an hour", status: http.StatusTooManyRequests, header: map[string]string{"Retry-After": "9300000000"}, code: enrollwire.CodeRateLimited, retry: enrollwire.MaxRetryAfter},
		// Only the service's own JSON may end an enrollment; anything
		// else is "wait and try again".
		{name: "the service's 401", status: http.StatusUnauthorized, body: `{"code":"token_invalid","message":"no such token"}`, code: enrollwire.CodeTokenInvalid, text: "no such token"},
		{name: "the service's 410", status: http.StatusGone, body: `{"code":"reservation_expired","message":"unused 7 days"}`, code: enrollwire.CodeReservationExpired},
		{name: "the service's 422", status: http.StatusUnprocessableEntity, body: `{"code":"sub_ca_refused","message":"path length"}`, code: enrollwire.CodeSubCARefused},
		{name: "a WAF's HTML 401", status: http.StatusUnauthorized, header: map[string]string{"Content-Type": "text/html"}, body: "<html>denied</html>", code: enrollwire.CodeUnavailable, text: "HTTP 401"},
		{name: "a bare 410", status: http.StatusGone, code: enrollwire.CodeUnavailable, text: "HTTP 410"},
		{name: "a bare 422", status: http.StatusUnprocessableEntity, code: enrollwire.CodeUnavailable, text: "HTTP 422"},
		{name: "a final code with the wrong status", status: http.StatusForbidden, body: `{"code":"token_invalid","message":"x"}`, code: enrollwire.CodeUnavailable, text: `HTTP 403, code "token_invalid": x`},
		{name: "a bare 429", status: http.StatusTooManyRequests, code: enrollwire.CodeRateLimited},
		{name: "a bare 400", status: http.StatusBadRequest, code: enrollwire.CodeUnavailable},
		{name: "a bare 418", status: http.StatusTeapot, code: enrollwire.CodeUnavailable},
		{name: "a redirect is not followed", status: http.StatusTemporaryRedirect, header: map[string]string{"Location": "/elsewhere"}, code: enrollwire.CodeUnavailable, text: "HTTP 307"},
		{name: "a code from a newer service", status: http.StatusConflict, body: `{"code":"paused","message":"later"}`, code: enrollwire.CodeUnavailable, text: `HTTP 409, code "paused": later`},
		// An unknown code's Status() is 500, so with a 500 only the
		// "known code" check stops it.
		{name: "a code from a newer service, with a 500", status: http.StatusInternalServerError, body: `{"code":"paused","message":"later"}`, code: enrollwire.CodeUnavailable, text: `HTTP 500, code "paused": later`},
		// The message goes into the operator's events: printable, valid,
		// cut on a character.
		{name: "a long message is cut", status: http.StatusConflict, body: `{"code":"wrong_state","message":"` + strings.Repeat("m", 2*enrollwire.MaxFailureLen) + `"}`, code: enrollwire.CodeWrongState, text: strings.Repeat("m", enrollwire.MaxFailureLen)},
		{name: "control characters go", status: http.StatusConflict, body: `{"code":"wrong_state","message":"a\nb\u001b[31mc\td"}`, code: enrollwire.CodeWrongState, text: "ab[31mcd"},
		{name: "format characters go", status: http.StatusConflict, body: `{"code":"wrong_state","message":"ok\u202Edenied\u200B!\ufeff"}`, code: enrollwire.CodeWrongState, text: "okdenied!"},
		{name: "invalid UTF-8 is replaced", status: http.StatusConflict, body: "{\"code\":\"wrong_state\",\"message\":\"a\xffb\"}", code: enrollwire.CodeWrongState, text: "a\uFFFDb"},
		{name: "a cut never splits a character", status: http.StatusConflict, body: `{"code":"wrong_state","message":"` + strings.Repeat("a", enrollwire.MaxFailureLen-1) + `é"}`, code: enrollwire.CodeWrongState, text: strings.Repeat("a", enrollwire.MaxFailureLen-1)},
		{name: "200 not JSON", status: http.StatusOK, body: `{"state":"` + secretCredential, text: "the answer is not JSON"},
		// The decoder's own error would quote the number.
		{name: "200 with a number JSON cannot hold", status: http.StatusOK, body: `{"state":"Reserved","retryAfterSeconds":1e400}`, text: "the answer is not JSON", hidden: "1e400"},
		{name: "200 that fails Check", status: http.StatusOK, body: `{"state":"Reserved","credential":"` + secretCredential + `"}`, text: "a credential in state Reserved"},
		{name: "an answer too large", status: http.StatusOK, body: `{"state":"Reserved","failure":"` + strings.Repeat("x", enrollwire.MaxBodyBytes) + `"}`, text: "larger than"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var elsewhere atomic.Int32
			srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if r.URL.Path == "/elsewhere" {
					elsewhere.Add(1)
				}
				for k, v := range tc.header {
					w.Header().Set(k, v)
				}
				w.WriteHeader(tc.status)
				_, _ = w.Write([]byte(tc.body))
			}))
			defer srv.Close()
			c, err := enrollwire.NewClient(srv.URL, srv.Client())
			if err != nil {
				t.Fatal(err)
			}
			_, err = c.Trade(ctx, tok)
			if err == nil {
				t.Fatal("no error")
			}
			if strings.Contains(err.Error(), secretCredential) || strings.Contains(err.Error(), tok) {
				t.Fatalf("the error %q holds a secret", err)
			}
			if tc.hidden != "" && strings.Contains(err.Error(), tc.hidden) {
				t.Fatalf("the error %q quotes the body", err)
			}
			if got := enrollwire.CodeOf(err); got != tc.code {
				t.Fatalf("code = %q; want %q (%v)", got, tc.code, err)
			}
			if !strings.Contains(err.Error(), tc.text) {
				t.Fatalf("err = %v; want %q in it", err, tc.text)
			}
			var e *enrollwire.Error
			if errors.As(err, &e) && (e.RetryAfter != tc.retry || len(e.Message) > enrollwire.MaxFailureLen ||
				!utf8.ValidString(e.Message) || strings.IndexFunc(e.Message, unicode.IsControl) >= 0) {
				t.Fatalf("retry = %v, message %d bytes: %q", e.RetryAfter, len(e.Message), e.Message)
			}
			if elsewhere.Load() != 0 {
				t.Fatal("the client followed the redirect")
			}
		})
	}
}

func TestNewClient(t *testing.T) {
	for _, u := range []string{"http://enroll.example", "https://", "https://u:p@enroll.example", "https://enroll.example?x=1", "https://enroll.example#f", "https:enroll.example", "::"} {
		if _, err := enrollwire.NewClient(u, nil); err == nil || strings.Contains(err.Error(), "u:p") {
			t.Fatalf("NewClient(%q) = %v; want a refusal without the URL's user", u, err)
		}
	}
	if _, err := enrollwire.NewClient("https://enroll.example:8443/base", nil); err != nil {
		t.Fatal(err)
	}

	// The routes go under the URL's path, and the token goes only in the
	// header.
	var got atomic.Value
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		got.Store(r.Method + " " + r.URL.String() + " " + r.Header.Get("Authorization") + " " + r.Header.Get("Content-Type"))
		_, _ = w.Write([]byte(`{"state":"Reserved"}`))
	}))
	defer srv.Close()
	c, err := enrollwire.NewClient(srv.URL+"/base/", srv.Client())
	if err != nil {
		t.Fatal(err)
	}
	if _, err := c.Trade(context.Background(), tok); err != nil {
		t.Fatal(err)
	}
	if want := "POST /base/v1/enrollment/trade Bearer " + tok + " "; got.Load() != want {
		t.Fatalf("request = %q; want %q", got.Load(), want)
	}
	if _, err := c.SendSubCA(context.Background(), tok, enrollwire.SignBack{}); err != nil {
		t.Fatal(err)
	}
	if want := "POST /base/v1/enrollment/sub-ca Bearer " + tok + " application/json"; got.Load() != want {
		t.Fatalf("request = %q; want %q", got.Load(), want)
	}

	// A token that is not one never leaves; a dead server is an error
	// that names neither the token nor a code.
	for _, bad := range []string{"a b", tok[:enrollwire.MinTokenLen-1]} {
		if _, err := c.Trade(context.Background(), bad); enrollwire.CodeOf(err) != enrollwire.CodeTokenInvalid || !strings.Contains(err.Error(), "the token is not 32 to 512") {
			t.Fatalf("a bad token: %v", err)
		}
	}
	if _, err := c.Trade(context.Background(), tok[:enrollwire.MinTokenLen]); err != nil {
		t.Fatalf("a token of exactly MinTokenLen: %v", err)
	}
	srv.Close()
	if _, err := c.Trade(context.Background(), tok); err == nil || strings.Contains(err.Error(), tok) || enrollwire.CodeOf(err) != "" {
		t.Fatalf("a dead server: %v", err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if _, err := c.Trade(ctx, tok); !errors.Is(err, context.Canceled) {
		t.Fatalf("a cancelled call: %v", err)
	}
	var none context.Context // a caller's mistake: no request is made
	if _, err := c.Trade(none, tok); err == nil {
		t.Fatal("a call with no context worked")
	}
}

// TestClientCutOffAnswer: an answer that stops partway is an error that
// quotes none of it.
func TestClientCutOffAnswer(t *testing.T) {
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Length", "1000")
		_, _ = w.Write([]byte(`{"state":"Reserved","credential":"` + secretCredential))
		// Hijack and close: the client sees fewer bytes than promised.
		conn, _, err := http.NewResponseController(w).Hijack()
		if err == nil {
			_ = conn.Close()
		}
	}))
	defer srv.Close()
	c, err := enrollwire.NewClient(srv.URL, srv.Client())
	if err != nil {
		t.Fatal(err)
	}
	_, err = c.Trade(context.Background(), tok)
	if err == nil || !strings.Contains(err.Error(), "read the answer") || strings.Contains(err.Error(), secretCredential) {
		t.Fatalf("a cut-off answer: %v", err)
	}
}
