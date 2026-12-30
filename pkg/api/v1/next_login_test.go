package v1

import (
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/aerol-ai/microvm/internal/cluster"
	"github.com/aerol-ai/microvm/pkg/controlplane"
	"github.com/aerol-ai/microvm/pkg/edgedns"
	"github.com/aerol-ai/microvm/pkg/enrollwire"
)

// The handlers' own tests. Who may call each route, through the whole
// server, is in pkg/api next_login_callers_test.go.

// nextLoginStub is a cell server that keeps a new acme-dns login: the
// cluster's rules are internal/cluster next_login_test.go's, so this one
// only records what it was given and answers err when set.
type nextLoginStub struct {
	edgeStub
	login *enrollwire.ACMEDNSLogin
	ack   string
	err   error
}

func (s *nextLoginStub) status() edgedns.NextLoginStatus {
	if s.login == nil {
		return edgedns.NextLoginStatus{}
	}
	return edgedns.NextLoginStatus{FullDomain: s.login.FullDomain, Ack: s.ack, Serving: true}
}

func (s *nextLoginStub) OfferNextLogin(l enrollwire.ACMEDNSLogin) (edgedns.NextLoginStatus, bool, error) {
	if s.err != nil {
		return edgedns.NextLoginStatus{}, false, s.err
	}
	changed := s.login == nil
	s.login = &l
	return s.status(), changed, nil
}

func (s *nextLoginStub) NextLogin() (edgedns.NextLogin, error) {
	if s.err != nil || s.login == nil {
		return edgedns.NextLogin{}, s.err
	}
	l := *s.login
	return edgedns.NextLogin{Login: &l, Ack: s.ack}, nil
}

func (s *nextLoginStub) AckNextLogin(a edgedns.NextLoginAck) (edgedns.NextLoginStatus, bool, error) {
	if s.err != nil {
		return edgedns.NextLoginStatus{}, false, s.err
	}
	changed := s.ack != a.State
	s.ack = a.State
	return s.status(), changed, nil
}

func (s *nextLoginStub) NextLoginStatus() (edgedns.NextLoginStatus, error) {
	return s.status(), s.err
}

func (s *nextLoginStub) WithdrawNextLogin(string) (edgedns.NextLoginStatus, bool, error) {
	if s.err != nil {
		return edgedns.NextLoginStatus{}, false, s.err
	}
	changed := s.login != nil
	s.login, s.ack = nil, ""
	return edgedns.NextLoginStatus{}, changed, nil
}

var _ cluster.NextLogins = (*nextLoginStub)(nil)

var nlTestLogin = enrollwire.ACMEDNSLogin{Username: "u-1", Password: "pw-secret-1", Subdomain: "sd-one-9", FullDomain: "sub-1.acme.aerol.net"}

const nlTestOffer = `{"login":{"username":"u-1","password":"pw-secret-1","subdomain":"sd-one-9","fulldomain":"sub-1.acme.aerol.net"}}`

func nlReq(method, target, body string, access *controlplane.Access) *http.Request {
	var rd io.Reader
	if body != "" {
		rd = strings.NewReader(body)
	}
	r := httptest.NewRequest(method, target, rd)
	if access != nil {
		r = r.WithContext(controlplane.ContextWithAccess(r.Context(), *access))
	}
	return r
}

func newNextLoginStub(self string) *nextLoginStub {
	return &nextLoginStub{edgeStub: edgeStub{Noop: cluster.NewNoop(self, "http://"+self, ""), leader: "srv-1"}}
}

// A whole rotation through the handlers: each answers the status, a
// change is logged by fulldomain alone, and the password is only in the
// operator's read.
func TestNextLoginHandlers(t *testing.T) {
	stub := newNextLoginStub("srv-1")
	h, logs := edgeHandlers(t, "acme.aerol.cloud", stub)
	serve := func(f http.HandlerFunc, r *http.Request) *httptest.ResponseRecorder {
		rr := httptest.NewRecorder()
		f(rr, r)
		return rr
	}

	rr := serve(h.putNextLogin, nlReq(http.MethodPut, edgedns.NextLoginPath, nlTestOffer, edgeAdmin()))
	if rr.Code != http.StatusOK || !strings.Contains(rr.Body.String(), `"fulldomain":"sub-1.acme.aerol.net"`) || strings.Contains(rr.Body.String(), "pw-secret-1") {
		t.Fatalf("offer = %d %s", rr.Code, rr.Body.String())
	}
	rr = serve(h.getNextLogin, nlReq(http.MethodGet, edgedns.NextLoginPath, "", edgeEnrollment()))
	if rr.Code != http.StatusOK || !strings.Contains(rr.Body.String(), "pw-secret-1") || rr.Header().Get("Cache-Control") != "no-store" {
		t.Fatalf("the operator's read = %d %s %v", rr.Code, rr.Body.String(), rr.Header())
	}
	rr = serve(h.postNextLoginAck, nlReq(http.MethodPost, edgedns.NextLoginAckPath, `{"fulldomain":"sub-1.acme.aerol.net","state":"stored"}`, edgeEnrollment()))
	if rr.Code != http.StatusOK || !strings.Contains(rr.Body.String(), `"ack":"stored"`) {
		t.Fatalf("ack = %d %s", rr.Code, rr.Body.String())
	}
	// The same ack again changes nothing and logs nothing.
	before := logs.Len()
	if rr = serve(h.postNextLoginAck, nlReq(http.MethodPost, edgedns.NextLoginAckPath, `{"fulldomain":"sub-1.acme.aerol.net","state":"stored"}`, edgeEnrollment())); rr.Code != http.StatusOK || logs.Len() != before {
		t.Fatalf("ack again = %d, logged %q", rr.Code, logs.String()[before:])
	}
	rr = serve(h.getNextLoginStatus, nlReq(http.MethodGet, edgedns.NextLoginStatusPath, "", edgeAdmin()))
	if rr.Code != http.StatusOK || !strings.Contains(rr.Body.String(), `"ack":"stored"`) || strings.Contains(rr.Body.String(), "pw-secret-1") {
		t.Fatalf("status = %d %s", rr.Code, rr.Body.String())
	}
	rr = serve(h.deleteNextLogin, nlReq(http.MethodDelete, edgedns.NextLoginPath+"?fulldomain=sub-1.acme.aerol.net", "", edgeAdmin()))
	if rr.Code != http.StatusOK || stub.login != nil {
		t.Fatalf("withdraw = %d %s", rr.Code, rr.Body.String())
	}
	for _, want := range []string{"new acme-dns login offered", "new acme-dns login acked", "new acme-dns login withdrawn", "sub-1.acme.aerol.net"} {
		if !strings.Contains(logs.String(), want) {
			t.Errorf("the log has no %q:\n%s", want, logs.String())
		}
	}
	for _, secret := range []string{nlTestLogin.Password, nlTestLogin.Username, nlTestLogin.Subdomain} {
		if strings.Contains(logs.String(), secret) {
			t.Fatalf("the log holds %q:\n%s", secret, logs.String())
		}
	}

	// With no logger, a change is still taken.
	h.deps.Logger = nil
	if rr = serve(h.putNextLogin, nlReq(http.MethodPut, edgedns.NextLoginPath, nlTestOffer, edgeAdmin())); rr.Code != http.StatusOK || stub.login == nil {
		t.Fatalf("offer with no logger = %d %s", rr.Code, rr.Body.String())
	}
}

// Every refusal: a body that does not parse or does not pass the checks,
// a caller that is not the enrollment credential, and each of the
// leader's errors, on each route.
func TestNextLoginHandlerRefusals(t *testing.T) {
	stub := newNextLoginStub("srv-1")
	h, logs := edgeHandlers(t, "acme.aerol.cloud", stub)
	type call struct {
		name string
		f    func(http.ResponseWriter, *http.Request)
		r    func() *http.Request
	}
	put := call{"put", h.putNextLogin, func() *http.Request {
		return nlReq(http.MethodPut, edgedns.NextLoginPath, nlTestOffer, edgeAdmin())
	}}
	del := call{"delete", h.deleteNextLogin, func() *http.Request {
		return nlReq(http.MethodDelete, edgedns.NextLoginPath+"?fulldomain=sub-1.acme.aerol.net", "", edgeAdmin())
	}}
	status := call{"status", h.getNextLoginStatus, func() *http.Request {
		return nlReq(http.MethodGet, edgedns.NextLoginStatusPath, "", edgeAdmin())
	}}
	get := call{"get", h.getNextLogin, func() *http.Request {
		return nlReq(http.MethodGet, edgedns.NextLoginPath, "", edgeEnrollment())
	}}
	ack := call{"ack", h.postNextLoginAck, func() *http.Request {
		return nlReq(http.MethodPost, edgedns.NextLoginAckPath, `{"fulldomain":"sub-1.acme.aerol.net","state":"switched"}`, edgeEnrollment())
	}}
	serve := func(c call, r *http.Request) *httptest.ResponseRecorder {
		rr := httptest.NewRecorder()
		c.f(rr, r)
		return rr
	}

	for _, tc := range []struct {
		name string
		c    call
		r    *http.Request
		code int
		want string
	}{
		{"an offer that is not JSON", put, nlReq(http.MethodPut, edgedns.NextLoginPath, "{", edgeAdmin()), http.StatusBadRequest, edgedns.ErrCodeInvalidLogin},
		{"an offer with no password", put, nlReq(http.MethodPut, edgedns.NextLoginPath, `{"login":{"username":"u","subdomain":"s","fulldomain":"s.acme.aerol.net"}}`, edgeAdmin()), http.StatusBadRequest, "password is empty"},
		{"an offer over 4 KiB", put, nlReq(http.MethodPut, edgedns.NextLoginPath, `{"login":{"username":"`+strings.Repeat("u", 5000)+`"}}`, edgeAdmin()), http.StatusBadRequest, edgedns.ErrCodeInvalidLogin},
		{"a withdrawal with no fulldomain", del, nlReq(http.MethodDelete, edgedns.NextLoginPath, "", edgeAdmin()), http.StatusBadRequest, "give ?fulldomain="},
		{"a read by the customer's admin", get, nlReq(http.MethodGet, edgedns.NextLoginPath, "", edgeAdmin()), http.StatusForbidden, edgedns.ErrCodeNotEnrollment},
		{"a read with no caller", get, nlReq(http.MethodGet, edgedns.NextLoginPath, "", nil), http.StatusForbidden, edgedns.ErrCodeNotEnrollment},
		{"an ack by the customer's admin", ack, nlReq(http.MethodPost, edgedns.NextLoginAckPath, `{"fulldomain":"sub-1.acme.aerol.net","state":"stored"}`, edgeAdmin()), http.StatusForbidden, edgedns.ErrCodeNotEnrollment},
		{"an ack that is not JSON", ack, nlReq(http.MethodPost, edgedns.NextLoginAckPath, "{", edgeEnrollment()), http.StatusBadRequest, edgedns.ErrCodeInvalidLogin},
		{"an ack of an unknown state", ack, nlReq(http.MethodPost, edgedns.NextLoginAckPath, `{"fulldomain":"sub-1.acme.aerol.net","state":"renewed"}`, edgeEnrollment()), http.StatusBadRequest, edgedns.ErrCodeInvalidLogin},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if rr := serve(tc.c, tc.r); rr.Code != tc.code || !strings.Contains(rr.Body.String(), tc.want) {
				t.Fatalf("= %d %s, want %d %q", rr.Code, rr.Body.String(), tc.code, tc.want)
			}
			if stub.login != nil || stub.ack != "" {
				t.Fatalf("a refusal changed the login: %v %q", stub.login, stub.ack)
			}
		})
	}

	for _, e := range []struct {
		name  string
		err   error
		code  int
		want  string
		retry string
	}{
		{"none held", cluster.ErrNoNextLogin, http.StatusConflict, edgedns.ErrCodeNoNextLogin, ""},
		{"another held", cluster.ErrOtherNextLogin, http.StatusConflict, edgedns.ErrCodeOtherLogin, ""},
		{"in the grace", cluster.ErrNextLoginInGrace, http.StatusConflict, edgedns.ErrCodeInGrace, ""},
		{"the lead lost", cluster.ErrNotLeader, http.StatusServiceUnavailable, edgedns.ErrCodeNotLeader, "1"},
		{"anything else", errors.New("boom"), http.StatusInternalServerError, "boom", ""},
	} {
		for _, c := range []call{put, del, status, get, ack} {
			t.Run(e.name+": "+c.name, func(t *testing.T) {
				stub.err = e.err
				defer func() { stub.err = nil }()
				rr := serve(c, c.r())
				if rr.Code != e.code || !strings.Contains(rr.Body.String(), e.want) || rr.Header().Get("Retry-After") != e.retry {
					t.Fatalf("= %d %s Retry-After %q, want %d %q %q", rr.Code, rr.Body.String(), rr.Header().Get("Retry-After"), e.code, e.want, e.retry)
				}
			})
		}
	}
	if logs.Len() != 0 {
		t.Fatalf("a refusal logged %q", logs.String())
	}
}

// Where the call runs: a cell with no recorded domain, and a node that
// keeps no new login, refuse it; a follower forwards it once, and a
// forwarded call that finds no leader here is a 503. A caller that is not
// the enrollment credential is refused before any forward.
func TestNextLoginWhere(t *testing.T) {
	for _, tc := range []struct {
		name   string
		domain string
		c      func() cluster.Client
		access *controlplane.Access
		header bool
		code   int
		want   string
		fwd    int
	}{
		{name: "no recorded domain", c: func() cluster.Client { return newNextLoginStub("srv-1") }, access: edgeEnrollment(),
			code: http.StatusConflict, want: edgedns.ErrCodeNoRecordedDomain},
		{name: "a node that keeps no login", domain: "acme.aerol.cloud", c: func() cluster.Client {
			return &edgeStub{Noop: cluster.NewNoop("srv-1", "", ""), leader: "srv-1"}
		}, access: edgeEnrollment(), code: http.StatusConflict, want: "holds no acme-dns login"},
		{name: "a follower", domain: "acme.aerol.cloud", c: func() cluster.Client { return newNextLoginStub("srv-2") }, access: edgeEnrollment(),
			code: http.StatusTeapot, fwd: 1},
		{name: "a follower, already forwarded", domain: "acme.aerol.cloud", header: true, c: func() cluster.Client { return newNextLoginStub("srv-2") },
			access: edgeEnrollment(), code: http.StatusServiceUnavailable, want: edgedns.ErrCodeNotLeader},
		{name: "a follower, not the enrollment credential", domain: "acme.aerol.cloud", c: func() cluster.Client { return newNextLoginStub("srv-2") },
			access: edgeAdmin(), code: http.StatusForbidden, want: edgedns.ErrCodeNotEnrollment},
	} {
		t.Run(tc.name, func(t *testing.T) {
			c := tc.c()
			h, _ := edgeHandlers(t, tc.domain, c)
			r := nlReq(http.MethodGet, edgedns.NextLoginPath, "", tc.access)
			if tc.header {
				r.Header.Set(nextLoginLeaderHeader, "1")
			}
			rr := httptest.NewRecorder()
			h.getNextLogin(rr, r)
			if rr.Code != tc.code || !strings.Contains(rr.Body.String(), tc.want) {
				t.Fatalf("= %d %s, want %d %q", rr.Code, rr.Body.String(), tc.code, tc.want)
			}
			if stub, ok := c.(*nextLoginStub); ok && stub.forwarded != tc.fwd {
				t.Fatalf("forwarded %d, want %d", stub.forwarded, tc.fwd)
			}
		})
	}
}

// Every route stops at a cell with no recorded domain, before it reads a
// body or calls the cluster.
func TestNextLoginNoRecordedDomain(t *testing.T) {
	stub := newNextLoginStub("srv-1")
	h, _ := edgeHandlers(t, "", stub)
	for _, c := range []struct {
		name string
		f    func(http.ResponseWriter, *http.Request)
		r    *http.Request
	}{
		{"put", h.putNextLogin, nlReq(http.MethodPut, edgedns.NextLoginPath, nlTestOffer, edgeAdmin())},
		{"delete", h.deleteNextLogin, nlReq(http.MethodDelete, edgedns.NextLoginPath+"?fulldomain=sub-1.acme.aerol.net", "", edgeAdmin())},
		{"status", h.getNextLoginStatus, nlReq(http.MethodGet, edgedns.NextLoginStatusPath, "", edgeAdmin())},
		{"get", h.getNextLogin, nlReq(http.MethodGet, edgedns.NextLoginPath, "", edgeEnrollment())},
		{"ack", h.postNextLoginAck, nlReq(http.MethodPost, edgedns.NextLoginAckPath, `{"fulldomain":"sub-1.acme.aerol.net","state":"stored"}`, edgeEnrollment())},
	} {
		rr := httptest.NewRecorder()
		c.f(rr, c.r)
		if rr.Code != http.StatusConflict || !strings.Contains(rr.Body.String(), edgedns.ErrCodeNoRecordedDomain) || stub.login != nil {
			t.Fatalf("%s = %d %s", c.name, rr.Code, rr.Body.String())
		}
	}
}

// The enrollment role counts only on a token: an Access with the role but
// another kind of principal, such as the admin token's own, is refused.
// The server never builds one today; this keeps the check from trusting
// the role alone if one ever does.
func TestEnrollmentOnlyNeedsAToken(t *testing.T) {
	a := controlplane.Access{Fleet: true, Role: controlplane.RoleEnrollment,
		Principal: controlplane.Principal{Kind: controlplane.PrincipalOperator, ID: "operator"}}
	rr := httptest.NewRecorder()
	if enrollmentOnly(rr, nlReq(http.MethodGet, edgedns.NextLoginPath, "", &a)) {
		t.Fatal("an operator principal with the enrollment role passed")
	}
	if rr.Code != http.StatusForbidden || !strings.Contains(rr.Body.String(), edgedns.ErrCodeNotEnrollment) {
		t.Fatalf("got %d %s, want 403 %s", rr.Code, rr.Body.String(), edgedns.ErrCodeNotEnrollment)
	}
	if !enrollmentOnly(httptest.NewRecorder(), nlReq(http.MethodGet, edgedns.NextLoginPath, "", edgeEnrollment())) {
		t.Fatal("the enrollment credential itself was refused")
	}
}
