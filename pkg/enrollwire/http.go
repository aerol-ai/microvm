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
)

// Handler serves svc on TradePath and SubCAPath. It reads the token from
// the Authorization header and refuses a missing or malformed one before
// svc sees it. An *Error from svc goes out as its status and JSON body;
// any other error, and an answer that fails Check, as a bare 500, so
// nothing a Service did not mean to say reaches the operator.
func Handler(svc Service) http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("POST "+TradePath, func(w http.ResponseWriter, r *http.Request) {
		tok, ok := bearer(r)
		if !ok {
			writeError(w, Errorf(CodeTokenInvalid, "send the enrollment token as \"Authorization: Bearer <token>\""))
			return
		}
		writeAnswer(w, r.Context(), func(ctx context.Context) (TradeAnswer, error) { return svc.Trade(ctx, tok) })
	})
	mux.HandleFunc("POST "+SubCAPath, func(w http.ResponseWriter, r *http.Request) {
		tok, ok := bearer(r)
		if !ok {
			writeError(w, Errorf(CodeTokenInvalid, "send the enrollment token as \"Authorization: Bearer <token>\""))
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
		w.Header().Set("Retry-After", strconv.Itoa(int(math.Ceil(e.RetryAfter.Seconds()))))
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
	if !token(tok) {
		return TradeAnswer{}, fmt.Errorf("enrollment: the token is not 1 to %d printable characters with no space", MaxTokenLen)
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

// readError turns a refusal into an *Error. A body that is not one, such
// as a proxy's error page, gets the code its status implies, so the
// caller still knows whether to wait and try again.
func readError(resp *http.Response, raw []byte) error {
	e := &Error{}
	if json.Unmarshal(raw, e) != nil || e.Code == "" {
		e = &Error{Code: codeFor(resp.StatusCode), Message: fmt.Sprintf("HTTP %d, with no enrollment error in the body", resp.StatusCode)}
	}
	if len(e.Message) > MaxFailureLen {
		e.Message = e.Message[:MaxFailureLen]
	}
	if s, err := strconv.Atoi(resp.Header.Get("Retry-After")); err == nil && s > 0 {
		e.RetryAfter = time.Duration(s) * time.Second
	}
	return e
}

func codeFor(status int) Code {
	switch status {
	case http.StatusBadRequest:
		return CodeBadRequest
	case http.StatusUnauthorized:
		return CodeTokenInvalid
	case http.StatusConflict:
		return CodeWrongState
	case http.StatusGone:
		return CodeReservationExpired
	case http.StatusUnprocessableEntity:
		return CodeSubCARefused
	case http.StatusTooManyRequests:
		return CodeRateLimited
	case http.StatusBadGateway, http.StatusServiceUnavailable, http.StatusGatewayTimeout:
		return CodeUnavailable
	}
	return CodeInternal
}
