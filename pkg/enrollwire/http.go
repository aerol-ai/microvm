package enrollwire

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"
)

// Handler serves svc on TradePath and SubCAPath. It reads the token from
// the Authorization header and refuses a missing or malformed one before
// svc sees it, with bad_request, not token_invalid: Client never sends
// one, so something between removed or changed the header, and the
// operator should try again rather than end the enrollment as if the
// token were dead. An *Error from svc goes out as its status and JSON body;
// any other error, and an answer that fails Check, as a bare 500, so
// nothing a Service did not mean to say reaches the operator.
func Handler(svc Service) http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("POST "+TradePath, func(w http.ResponseWriter, r *http.Request) {
		tok, ok := bearer(r)
		if !ok {
			writeError(w, errNoBearer)
			return
		}
		writeAnswer(w, r.Context(), func(ctx context.Context) (TradeAnswer, error) { return svc.Trade(ctx, tok) })
	})
	mux.HandleFunc("POST "+SubCAPath, func(w http.ResponseWriter, r *http.Request) {
		tok, ok := bearer(r)
		if !ok {
			writeError(w, errNoBearer)
			return
		}
		var back SignBack
		body, err := io.ReadAll(http.MaxBytesReader(w, r.Body, MaxBodyBytes))
		if err == nil {
			err = json.Unmarshal(body, &back)
		}
		if err != nil {
			writeError(w, Errorf(CodeBadRequest, "the body is not a sign-back of at most %d bytes", MaxBodyBytes))
			return
		}
		writeAnswer(w, r.Context(), func(ctx context.Context) (TradeAnswer, error) { return svc.SendSubCA(ctx, tok, back) })
	})
	return mux
}

var errNoBearer = Errorf(CodeBadRequest, "no enrollment token as \"Authorization: Bearer <token>\" reached the service; if one was sent, something between removed or changed it")

func bearer(r *http.Request) (string, bool) {
	scheme, tok, ok := strings.Cut(r.Header.Get("Authorization"), " ")
	if !ok || !strings.EqualFold(scheme, "Bearer") || !token(tok) {
		return "", false
	}
	return tok, true
}

func writeAnswer(w http.ResponseWriter, ctx context.Context, call func(context.Context) (TradeAnswer, error)) {
	a, err := call(ctx)
	if err == nil {
		err = a.Check()
	}
	var e *Error
	switch {
	case errors.As(err, &e):
		writeError(w, e)
	case err != nil:
		writeError(w, Errorf(CodeInternal, "the enrollment service failed; try again later"))
	default:
		writeJSON(w, http.StatusOK, a)
	}
}

func writeError(w http.ResponseWriter, e *Error) {
	if e.RetryAfter > 0 {
		w.Header().Set("Retry-After", strconv.Itoa(int(math.Ceil(min(e.RetryAfter, MaxRetryAfter).Seconds()))))
	}
	writeJSON(w, e.Code.Status(), e)
}

func writeJSON(w http.ResponseWriter, status int, v any) {
	// An answer can carry a credential: no cache, shared or private, may
	// keep it.
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(v)
}

// Client calls an enrollment service over HTTPS. It is a Service.
type Client struct {
	base *url.URL
	hc   http.Client
}

// DefaultTimeout bounds one call when the given http.Client sets none.
const DefaultTimeout = 30 * time.Second

// NewClient makes a Client for the enrollment URL the operator is given:
// https, a host, and an optional path the routes go under. hc may be nil
// (http.DefaultClient's transport). The Client never follows a redirect:
// the token must reach the URL it was given and no other.
func NewClient(enrollURL string, hc *http.Client) (*Client, error) {
	u, err := url.Parse(enrollURL)
	if err != nil || u.Scheme != "https" || u.Host == "" || u.User != nil || u.RawQuery != "" || u.Fragment != "" || u.Opaque != "" {
		return nil, errors.New("enrollment URL: want https://host[:port][/path], with no user, query or fragment")
	}
	c := &Client{base: u}
	if hc != nil {
		c.hc = *hc
	}
	if c.hc.Timeout == 0 {
		c.hc.Timeout = DefaultTimeout
	}
	c.hc.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
	return c, nil
}

// Trade sends the token and returns the answer, checked (TradeAnswer.Check).
func (c *Client) Trade(ctx context.Context, token string) (TradeAnswer, error) {
	return c.call(ctx, TradePath, token, nil)
}

// SendSubCA posts the signed sub-CA and returns the answer, checked.
func (c *Client) SendSubCA(ctx context.Context, token string, back SignBack) (TradeAnswer, error) {
	body, err := json.Marshal(back)
	if err != nil {
		return TradeAnswer{}, err
	}
	return c.call(ctx, SubCAPath, token, body)
}

func (c *Client) call(ctx context.Context, path, tok string, body []byte) (TradeAnswer, error) {
	// token_invalid, as the service would answer: a cut-off or mistyped
	// token is never sent, and the operator says to get a new one rather
	// than calling the service unreachable.
	if !token(tok) {
		return TradeAnswer{}, Errorf(CodeTokenInvalid, "the token is not %d to %d printable characters with no space", MinTokenLen, MaxTokenLen)
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, c.base.JoinPath(path).String(), bytes.NewReader(body))
	if err != nil {
		return TradeAnswer{}, err
	}
	req.Header.Set("Authorization", "Bearer "+tok)
	req.Header.Set("Accept", "application/json")
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	resp, err := c.hc.Do(req)
	if err != nil {
		// url.Error names the URL, never the header: the token stays out.
		return TradeAnswer{}, fmt.Errorf("enrollment: %w", err)
	}
	defer resp.Body.Close()
	raw, err := io.ReadAll(io.LimitReader(resp.Body, MaxBodyBytes+1))
	if err != nil {
		return TradeAnswer{}, fmt.Errorf("enrollment: read the answer: %w", err)
	}
	if len(raw) > MaxBodyBytes {
		return TradeAnswer{}, fmt.Errorf("enrollment: the answer is larger than %d bytes", MaxBodyBytes)
	}
	if resp.StatusCode != http.StatusOK {
		return TradeAnswer{}, readError(resp, raw)
	}
	var a TradeAnswer
	if err := json.Unmarshal(raw, &a); err != nil {
		// Not the decoder's text: it can quote the body, and the body
		// can hold a credential.
		return TradeAnswer{}, errors.New("enrollment: the answer is not JSON")
	}
	if err := a.Check(); err != nil {
		return TradeAnswer{}, err
	}
	return a, nil
}

// readError turns a refusal into an *Error. Some codes end an enrollment
// for the operator (token_invalid, reservation_expired, sub_ca_refused),
// so only the service's own answer may carry one: a JSON *Error whose
// code this package knows, with that code's status. Anything else, such
// as a load balancer's page, a WAF's 401 or a newer service's code, is
// rate_limited on a 429 and unavailable on any other status: the
// operator waits and tries again, and the message names what came back.
func readError(resp *http.Response, raw []byte) error {
	var got Error
	known := json.Unmarshal(raw, &got) == nil && got.Code.Status() == resp.StatusCode && codeStatus[got.Code] != 0
	e := &Error{Code: got.Code, Message: cleanText(got.Message)}
	if !known {
		e.Code = CodeUnavailable
		if resp.StatusCode == http.StatusTooManyRequests {
			e.Code = CodeRateLimited
		}
		e.Message = fmt.Sprintf("HTTP %d, with no enrollment error this client knows in the body", resp.StatusCode)
		if got.Code != "" {
			e.Message = cleanText(fmt.Sprintf("HTTP %d, code %q: %s", resp.StatusCode, got.Code, got.Message))
		}
	}
	if s, err := strconv.Atoi(resp.Header.Get("Retry-After")); err == nil && s > 0 {
		// Compared in seconds first: time.Duration(s) * time.Second
		// overflows to a negative wait past about 292 years.
		e.RetryAfter = MaxRetryAfter
		if s < int(MaxRetryAfter/time.Second) {
			e.RetryAfter = time.Duration(s) * time.Second
		}
	}
	return e
}

// cleanText makes network text safe for an operator's events and
// conditions: valid UTF-8, no control characters, at most MaxFailureLen
// bytes, cut on a character boundary.
func cleanText(s string) string {
	s = strings.Map(func(r rune) rune {
		if unprintable(r) {
			return -1
		}
		return r
	}, strings.ToValidUTF8(s, "\uFFFD"))
	if len(s) > MaxFailureLen {
		cut := MaxFailureLen
		for cut > 0 && !utf8.RuneStart(s[cut]) {
			cut--
		}
		s = s[:cut]
	}
	return s
}
