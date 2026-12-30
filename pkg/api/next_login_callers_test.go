package api

import (
	"bytes"
	"encoding/json"
	"errors"
	"log/slog"
	"net/http"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/aerol-ai/microvm/internal/cluster"
	"github.com/aerol-ai/microvm/internal/config"
	"github.com/aerol-ai/microvm/internal/identity"
	"github.com/aerol-ai/microvm/internal/service"
	"github.com/aerol-ai/microvm/internal/store"
	"github.com/aerol-ai/microvm/pkg/controlplane"
	"github.com/aerol-ai/microvm/pkg/edgedns"
	"github.com/aerol-ai/microvm/pkg/enrollwire"
	"github.com/aerol-ai/microvm/pkg/fleetticket"
)

// The callers of a new acme-dns login (pkg/api/v1 next_login.go). The GET
// answers the password, so it and the ack take the data plane's
// enrollment credential and nothing else; the offer, the withdrawal and
// the status are Aerol's, with a fleet ticket.

const (
	nlPassword   = "Zr8sT5xQ0vN2kWb7pL4mY9cJ1hF6gD3eA0uI8oK5"
	nlFullDomain = "5d1f0e2a-7b3c-4c9d-8e6f-1a2b3c4d5e6f.acme.aerol.net"
)

var nlLogin = enrollwire.ACMEDNSLogin{
	Username: "c6b2f3a1-0d4e-4f5a-9b8c-7d6e5f4a3b2c", Password: nlPassword,
	Subdomain: "5d1f0e2a-7b3c-4c9d-8e6f-1a2b3c4d5e6f", FullDomain: nlFullDomain,
}

func nlOfferBody(l enrollwire.ACMEDNSLogin) string {
	b, _ := json.Marshal(edgedns.NextLoginOffer{Login: l})
	return string(b)
}

func nlAckBody(full, state string) string {
	b, _ := json.Marshal(edgedns.NextLoginAck{FullDomain: full, State: state})
	return string(b)
}

// nextLoginCell is a cell server that keeps a new login as the leader
// would, in short.
type nextLoginCell struct {
	cellCluster
	st *nextLoginState
}

type nextLoginState struct {
	mu    sync.Mutex
	login *enrollwire.ACMEDNSLogin
	ack   string
	// err, when set, is every call's answer.
	err     error
	forward func(self string, target cluster.Endpoint, w http.ResponseWriter, r *http.Request)
}

func (c nextLoginCell) status() edgedns.NextLoginStatus {
	if c.st.login == nil {
		return edgedns.NextLoginStatus{}
	}
	return edgedns.NextLoginStatus{FullDomain: c.st.login.FullDomain, Ack: c.st.ack}
}

func (c nextLoginCell) OfferNextLogin(l enrollwire.ACMEDNSLogin) (edgedns.NextLoginStatus, bool, error) {
	c.st.mu.Lock()
	defer c.st.mu.Unlock()
	if c.st.err != nil {
		return edgedns.NextLoginStatus{}, false, c.st.err
	}
	if c.st.login != nil {
		if *c.st.login != l {
			return c.status(), false, cluster.ErrOtherNextLogin
		}
		return c.status(), false, nil
	}
	c.st.login, c.st.ack = &l, ""
	return c.status(), true, nil
}

func (c nextLoginCell) NextLogin() (edgedns.NextLogin, error) {
	c.st.mu.Lock()
	defer c.st.mu.Unlock()
	if c.st.err != nil {
		return edgedns.NextLogin{}, c.st.err
	}
	if c.st.login == nil {
		return edgedns.NextLogin{}, nil
	}
	l := *c.st.login
	return edgedns.NextLogin{Login: &l, Ack: c.st.ack}, nil
}

func (c nextLoginCell) AckNextLogin(a edgedns.NextLoginAck) (edgedns.NextLoginStatus, bool, error) {
	c.st.mu.Lock()
	defer c.st.mu.Unlock()
	switch {
	case c.st.err != nil:
		return edgedns.NextLoginStatus{}, false, c.st.err
	case c.st.login == nil:
		return edgedns.NextLoginStatus{}, false, cluster.ErrNoNextLogin
	case !edgedns.SameFullDomain(c.st.login.FullDomain, a.FullDomain):
		return c.status(), false, cluster.ErrOtherNextLogin
	case edgedns.AckRank(a.State) <= edgedns.AckRank(c.st.ack):
		return c.status(), false, nil
	}
	c.st.ack = a.State
	return c.status(), true, nil
}

func (c nextLoginCell) NextLoginStatus() (edgedns.NextLoginStatus, error) {
	c.st.mu.Lock()
	defer c.st.mu.Unlock()
	if c.st.err != nil {
		return edgedns.NextLoginStatus{}, c.st.err
	}
	return c.status(), nil
}

func (c nextLoginCell) WithdrawNextLogin(full string) (edgedns.NextLoginStatus, bool, error) {
	c.st.mu.Lock()
	defer c.st.mu.Unlock()
	switch {
	case c.st.err != nil:
		return edgedns.NextLoginStatus{}, false, c.st.err
	case c.st.login == nil:
		return edgedns.NextLoginStatus{}, false, nil
	case !edgedns.SameFullDomain(c.st.login.FullDomain, full):
		return c.status(), false, cluster.ErrOtherNextLogin
	}
	c.st.login, c.st.ack = nil, ""
	return edgedns.NextLoginStatus{}, true, nil
}

func (c nextLoginCell) held() (*enrollwire.ACMEDNSLogin, string) {
	c.st.mu.Lock()
	defer c.st.mu.Unlock()
	return c.st.login, c.st.ack
}

// nextLoginServer is the API of self, one server of a cell that s-1
// leads, over the server's whole stack, with domain recorded and its log
// in logs.
func nextLoginServer(t *testing.T, cfg config.Config, self, domain string, logs *bytes.Buffer, opts ...ServerOption) (http.Handler, nextLoginCell) {
	t.Helper()
	st, err := store.Open(filepath.Join(t.TempDir(), "state.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = st.Close() })
	cfg.IdentityEnabled = true
	cfg.ClusterEdgeDomain = domain
	leader := "s-1"
	cell := nextLoginCell{
		cellCluster: cellCluster{
			Noop:   cluster.NewNoop(self, "", ""),
			leader: &leader,
			members: map[string]cluster.Member{
				"s-1":   {NodeID: "s-1", Alive: true, InternalURL: "https://s-1:7001"},
				"gw-1":  {NodeID: "gw-1", Alive: true},
				"wkr-1": {NodeID: "wkr-1", Alive: true},
			},
			servers: map[string]bool{"s-1": true, "s-2": true},
			since:   map[string]time.Time{leader: time.Now().Add(-time.Hour)},
		},
		st: &nextLoginState{},
	}
	cell.forward = func(self string, target cluster.Endpoint, w http.ResponseWriter, r *http.Request) {
		if cell.st.forward == nil {
			t.Fatalf("%s forwarded %s %s to %s", self, r.Method, r.URL, target.NodeID)
		}
		cell.st.forward(self, target, w, r)
	}
	logger := discardLogger()
	if logs != nil {
		logger = slog.New(slog.NewTextHandler(logs, &slog.HandlerOptions{Level: slog.LevelDebug}))
	}
	svc := service.New(cfg, logger, st, nil, nil, nil, nil, nil, nil)
	svc.AttachCluster(cell)
	return NewServer(logger, svc, nil, nil, cfg, "pat-token", nil, opts...).Handler(), cell
}

// Only the data plane's operator, with its enrollment credential, reads
// the login and acks it. The customer's admin and the cell's PAT pass the
// route and are refused by the handler (403 not_enrollment), with no
// password and no forward; nodes, tickets and another cell's credential
// are refused by the route. On a follower the operator's call goes to the
// leader, once; a refused one goes nowhere.
func TestNextLoginReadAndAckByTheOperatorOnly(t *testing.T) {
	key := ticketKey(1)
	set, enrollment, admin, otherCells := edgeTokens(t)
	tokens := WithCredentialAuthenticator(controlplane.PrincipalToken, identity.NewTokenAuthenticator(set, discardLogger()))
	for _, self := range []string{"s-1", "s-2"} {
		h, cell := nextLoginServer(t, remoteCellConfig(key), self, edgeTestDomain, nil, tokens)
		cell.st.login = &nlLogin
		var forwarded []string
		cell.st.forward = func(self string, target cluster.Endpoint, w http.ResponseWriter, r *http.Request) {
			forwarded = append(forwarded, self+">"+target.NodeID+" "+r.Method+" "+r.Header.Get("X-Next-Login-Leader"))
			w.WriteHeader(http.StatusOK)
		}
		for _, call := range []struct {
			method, path, body string
		}{
			{http.MethodGet, edgedns.NextLoginPath, ""},
			{http.MethodPost, edgedns.NextLoginAckPath, nlAckBody(nlFullDomain, edgedns.AckStored)},
		} {
			ticket := func(action string) edgeAs {
				return func(r *http.Request) *http.Request {
					r.Header.Set("Authorization", "Bearer "+bearerOf(t, key, ticketFor(t, r, call.body, action)))
					return r
				}
			}
			for _, tc := range []struct {
				name   string
				as     edgeAs
				status int
				code   string
			}{
				{"the customer's admin", edgeBearer(admin), http.StatusForbidden, edgedns.ErrCodeNotEnrollment},
				{"the customer's admin over the link", edgeOverLink(edgeBearer(admin)), http.StatusForbidden, edgedns.ErrCodeNotEnrollment},
				{"the cell's PAT", edgeBearer("pat-token"), http.StatusForbidden, edgedns.ErrCodeNotEnrollment},
				{"a gateway's certificate", edgeNode("gw-1", controlplane.NodeRoleIngress), http.StatusForbidden, ""},
				{"a gateway's certificate over the link", edgeOverLink(edgeNode("gw-1", controlplane.NodeRoleIngress)), http.StatusUnauthorized, ""},
				{"a worker's certificate", edgeNode("wkr-1", controlplane.NodeRoleWorker), http.StatusForbidden, ""},
				{"a fleet ticket for the status", ticket(fleetticket.ActionNextLoginStatus), http.StatusForbidden, ""},
				{"a fleet ticket for the offer", ticket(edgedns.ActionNextLoginOffer), http.StatusForbidden, ""},
				{"another cell's enrollment credential", edgeBearer(otherCells), http.StatusUnauthorized, ""},
				{"no credential", func(r *http.Request) *http.Request { return r }, http.StatusUnauthorized, ""},
			} {
				t.Run(self+" "+call.method+" "+tc.name, func(t *testing.T) {
					rec := serveReq(h, tc.as(newTicketRequest(call.method, call.path, call.body)))
					if rec.Code != tc.status || strings.Contains(rec.Body.String(), nlPassword) || len(forwarded) != 0 {
						t.Fatalf("= %d %s, %d forwards; want %d, no password and no forward", rec.Code, rec.Body.String(), len(forwarded), tc.status)
					}
					if tc.code != "" && !strings.Contains(rec.Body.String(), `"error":"`+tc.code+`"`) {
						t.Fatalf("body %s, want code %q", rec.Body.String(), tc.code)
					}
					if _, ack := cell.held(); ack != "" {
						t.Fatalf("a refused call acked: %q", ack)
					}
				})
			}
			t.Run(self+" "+call.method+" the operator", func(t *testing.T) {
				forwarded = nil
				rec := serveReq(h, edgeBearer(enrollment)(newTicketRequest(call.method, call.path, call.body)))
				if rec.Code != http.StatusOK {
					t.Fatalf("= %d %s, want 200", rec.Code, rec.Body.String())
				}
				if self == "s-2" {
					if want := "s-2>s-1 " + call.method + " 1"; len(forwarded) != 1 || forwarded[0] != want {
						t.Fatalf("forwards %q, want [%s]", forwarded, want)
					}
					forwarded = nil
					return
				}
				switch call.method {
				case http.MethodGet:
					var got edgedns.NextLogin
					if err := json.Unmarshal(rec.Body.Bytes(), &got); err != nil || got.Login == nil || *got.Login != nlLogin {
						t.Fatalf("read %s, want the login", rec.Body.String())
					}
					if rec.Header().Get("Cache-Control") != "no-store" {
						t.Fatalf("Cache-Control %q, want no-store", rec.Header().Get("Cache-Control"))
					}
				default:
					var st edgedns.NextLoginStatus
					if err := json.Unmarshal(rec.Body.Bytes(), &st); err != nil || st.Ack != edgedns.AckStored || strings.Contains(rec.Body.String(), nlPassword) {
						t.Fatalf("ack = %s, want stored and no password", rec.Body.String())
					}
				}
			})
		}
	}
}

// Aerol offers, withdraws and reads the status, with a ticket for each
// action, or the cell's PAT. The operator, the customer's admin, nodes and
// a ticket for another action are refused, and nothing changes. No answer
// holds the password.
func TestNextLoginFleetCalls(t *testing.T) {
	key := ticketKey(1)
	set, enrollment, admin, _ := edgeTokens(t)
	h, cell := nextLoginServer(t, remoteCellConfig(key), "s-1", edgeTestDomain, nil,
		WithCredentialAuthenticator(controlplane.PrincipalToken, identity.NewTokenAuthenticator(set, discardLogger())))
	offer := nlOfferBody(nlLogin)
	withdraw := edgedns.NextLoginPath + "?fulldomain=" + nlFullDomain
	for _, call := range []struct {
		method, target, body, action string
	}{
		{http.MethodPut, edgedns.NextLoginPath, offer, edgedns.ActionNextLoginOffer},
		{http.MethodGet, edgedns.NextLoginStatusPath, "", fleetticket.ActionNextLoginStatus},
		{http.MethodDelete, withdraw, "", edgedns.ActionNextLoginWithdraw},
	} {
		ticket := func(action string) edgeAs {
			return func(r *http.Request) *http.Request {
				r.Header.Set("Authorization", "Bearer "+bearerOf(t, key, ticketFor(t, r, call.body, action)))
				return r
			}
		}
		other := edgedns.ActionNextLoginWithdraw
		if call.action == other {
			other = edgedns.ActionNextLoginOffer
		}
		for _, tc := range []struct {
			name string
			as   edgeAs
		}{
			{"the operator's enrollment credential", edgeBearer(enrollment)},
			{"the customer's admin", edgeBearer(admin)},
			{"a gateway's certificate", edgeNode("gw-1", controlplane.NodeRoleIngress)},
			{"a fleet ticket for another action", ticket(other)},
		} {
			t.Run(call.method+" "+tc.name, func(t *testing.T) {
				cell.st.login, cell.st.ack = &nlLogin, edgedns.AckStored
				if call.method == http.MethodPut {
					cell.st.login = nil
				}
				before, ack := cell.held()
				rec := serveReq(h, tc.as(newTicketRequest(call.method, call.target, call.body)))
				if rec.Code != http.StatusForbidden || strings.Contains(rec.Body.String(), nlPassword) {
					t.Fatalf("= %d %s, want 403", rec.Code, rec.Body.String())
				}
				if after, ackAfter := cell.held(); after != before || ackAfter != ack {
					t.Fatal("a refused call changed the login")
				}
			})
		}
		for _, tc := range []struct {
			name string
			as   edgeAs
		}{
			{"a fleet ticket for " + call.action, ticket(call.action)},
			{"the cell's PAT", edgeBearer("pat-token")},
		} {
			t.Run(call.method+" "+tc.name, func(t *testing.T) {
				cell.st.login, cell.st.ack = &nlLogin, edgedns.AckStored
				if call.method == http.MethodPut {
					cell.st.login, cell.st.ack = nil, ""
				}
				rec := serveReq(h, tc.as(newTicketRequest(call.method, call.target, call.body)))
				if rec.Code != http.StatusOK || strings.Contains(rec.Body.String(), nlPassword) {
					t.Fatalf("= %d %s, want 200 and no password", rec.Code, rec.Body.String())
				}
				var st edgedns.NextLoginStatus
				if err := json.Unmarshal(rec.Body.Bytes(), &st); err != nil {
					t.Fatal(err)
				}
				l, _ := cell.held()
				switch call.method {
				case http.MethodPut:
					if l == nil || *l != nlLogin || st.FullDomain != nlFullDomain || st.Ack != "" {
						t.Fatalf("offer = %s, held %v", rec.Body.String(), l)
					}
				case http.MethodGet:
					if st.FullDomain != nlFullDomain || st.Ack != edgedns.AckStored {
						t.Fatalf("status = %s", rec.Body.String())
					}
				case http.MethodDelete:
					if l != nil || st.FullDomain != "" {
						t.Fatalf("withdraw = %s, held %v", rec.Body.String(), l)
					}
				}
			})
		}
	}
}

// What the handlers answer besides the callers: a cell with no recorded
// domain refuses all five with 409; a bad body is a 400 that never echoes
// the password; the leader's refusals map to their codes.
func TestNextLoginAnswers(t *testing.T) {
	set, enrollment, _, _ := edgeTokens(t)
	tokens := WithCredentialAuthenticator(controlplane.PrincipalToken, identity.NewTokenAuthenticator(set, discardLogger()))
	operator, pat := edgeBearer(enrollment), edgeBearer("pat-token")
	ack := nlAckBody(nlFullDomain, edgedns.AckStored)
	withdraw := edgedns.NextLoginPath + "?fulldomain=" + nlFullDomain
	type call struct {
		name               string
		as                 edgeAs
		method, target, by string
	}
	all := []call{
		{"offer", pat, http.MethodPut, edgedns.NextLoginPath, nlOfferBody(nlLogin)},
		{"withdraw", pat, http.MethodDelete, withdraw, ""},
		{"status", pat, http.MethodGet, edgedns.NextLoginStatusPath, ""},
		{"read", operator, http.MethodGet, edgedns.NextLoginPath, ""},
		{"ack", operator, http.MethodPost, edgedns.NextLoginAckPath, ack},
	}

	t.Run("no recorded domain", func(t *testing.T) {
		h, cell := nextLoginServer(t, remoteCellConfig(), "s-1", "", nil, tokens)
		for _, c := range all {
			rec := serveReq(h, c.as(newTicketRequest(c.method, c.target, c.by)))
			if rec.Code != http.StatusConflict || !strings.Contains(rec.Body.String(), edgedns.ErrCodeNoRecordedDomain) {
				t.Fatalf("%s = %d %s, want 409 %s", c.name, rec.Code, rec.Body.String(), edgedns.ErrCodeNoRecordedDomain)
			}
		}
		if l, _ := cell.held(); l != nil {
			t.Fatal("a cell with no domain took a login")
		}
	})

	t.Run("a node that holds no login", func(t *testing.T) {
		// A cluster client that keeps no login: a Noop.
		cfg := remoteCellConfig()
		cfg.IdentityEnabled, cfg.ClusterEdgeDomain = true, edgeTestDomain
		st, err := store.Open(filepath.Join(t.TempDir(), "state.db"))
		if err != nil {
			t.Fatal(err)
		}
		defer func() { _ = st.Close() }()
		svc := service.New(cfg, discardLogger(), st, nil, nil, nil, nil, nil, nil)
		svc.AttachCluster(cluster.NewNoop("s-1", "", ""))
		noop := NewServer(discardLogger(), svc, nil, nil, cfg, "pat-token", nil, tokens).Handler()
		rec := serveReq(noop, pat(newTicketRequest(http.MethodGet, edgedns.NextLoginStatusPath, "")))
		if rec.Code != http.StatusConflict || !strings.Contains(rec.Body.String(), edgedns.ErrCodeNoRecordedDomain) {
			t.Fatalf("= %d %s, want 409", rec.Code, rec.Body.String())
		}
	})

	h, cell := nextLoginServer(t, remoteCellConfig(), "s-1", edgeTestDomain, nil, tokens)
	bad := func(mut func(*enrollwire.ACMEDNSLogin)) string {
		l := nlLogin
		mut(&l)
		return nlOfferBody(l)
	}
	for _, tc := range []struct {
		name string
		c    call
	}{
		{"an offer that is not JSON", call{"", pat, http.MethodPut, edgedns.NextLoginPath, "{"}},
		{"an offer with no password", call{"", pat, http.MethodPut, edgedns.NextLoginPath, bad(func(l *enrollwire.ACMEDNSLogin) { l.Password = "" })}},
		{"an offer whose password has a space", call{"", pat, http.MethodPut, edgedns.NextLoginPath, bad(func(l *enrollwire.ACMEDNSLogin) { l.Password = nlPassword + " x" })}},
		{"an offer whose fulldomain is no DNS name", call{"", pat, http.MethodPut, edgedns.NextLoginPath, bad(func(l *enrollwire.ACMEDNSLogin) { l.FullDomain = "not a name" })}},
		{"an offer over the size cap", call{"", pat, http.MethodPut, edgedns.NextLoginPath, bad(func(l *enrollwire.ACMEDNSLogin) { l.Password = strings.Repeat("a", 5000) })}},
		{"a withdrawal with no fulldomain", call{"", pat, http.MethodDelete, edgedns.NextLoginPath, ""}},
		{"an ack that is not JSON", call{"", operator, http.MethodPost, edgedns.NextLoginAckPath, "{"}},
		{"an ack of another state", call{"", operator, http.MethodPost, edgedns.NextLoginAckPath, nlAckBody(nlFullDomain, "done")}},
		{"an ack with no fulldomain", call{"", operator, http.MethodPost, edgedns.NextLoginAckPath, nlAckBody("", edgedns.AckStored)}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			cell.st.login, cell.st.ack = nil, ""
			rec := serveReq(h, tc.c.as(newTicketRequest(tc.c.method, tc.c.target, tc.c.by)))
			if rec.Code != http.StatusBadRequest || !strings.Contains(rec.Body.String(), edgedns.ErrCodeInvalidLogin) || strings.Contains(rec.Body.String(), nlPassword) {
				t.Fatalf("= %d %s, want 400 %s and no password", rec.Code, rec.Body.String(), edgedns.ErrCodeInvalidLogin)
			}
			if l, _ := cell.held(); l != nil {
				t.Fatal("a refused offer was kept")
			}
		})
	}

	for _, tc := range []struct {
		name       string
		err        error
		status     int
		code       string
		retryAfter string
	}{
		{"none held", cluster.ErrNoNextLogin, http.StatusConflict, edgedns.ErrCodeNoNextLogin, ""},
		{"another held", cluster.ErrOtherNextLogin, http.StatusConflict, edgedns.ErrCodeOtherLogin, ""},
		{"in the grace", cluster.ErrNextLoginInGrace, http.StatusConflict, edgedns.ErrCodeInGrace, ""},
		{"the leader changed", cluster.ErrNotLeader, http.StatusServiceUnavailable, edgedns.ErrCodeNotLeader, "1"},
		{"anything else", errors.New("disk on fire"), http.StatusInternalServerError, "internal", ""},
	} {
		for _, c := range all {
			t.Run(c.name+": "+tc.name, func(t *testing.T) {
				cell.st.err = tc.err
				defer func() { cell.st.err = nil }()
				rec := serveReq(h, c.as(newTicketRequest(c.method, c.target, c.by)))
				if rec.Code != tc.status || !strings.Contains(rec.Body.String(), `"error":"`+tc.code+`"`) || rec.Header().Get("Retry-After") != tc.retryAfter {
					t.Fatalf("= %d %s Retry-After %q, want %d %s %q", rec.Code, rec.Body.String(), rec.Header().Get("Retry-After"), tc.status, tc.code, tc.retryAfter)
				}
			})
		}
	}

	// A follower forwards every call once; a call already forwarded that
	// reaches a server no longer leading is a 503.
	t.Run("a follower", func(t *testing.T) {
		h, cell := nextLoginServer(t, remoteCellConfig(), "s-2", edgeTestDomain, nil, tokens)
		var forwarded []string
		cell.st.forward = func(self string, target cluster.Endpoint, w http.ResponseWriter, r *http.Request) {
			forwarded = append(forwarded, r.Method)
			w.WriteHeader(http.StatusOK)
		}
		for _, c := range all {
			if rec := serveReq(h, c.as(newTicketRequest(c.method, c.target, c.by))); rec.Code != http.StatusOK {
				t.Fatalf("%s on a follower = %d %s", c.name, rec.Code, rec.Body.String())
			}
			req := c.as(newTicketRequest(c.method, c.target, c.by))
			req.Header.Set("X-Next-Login-Leader", "1")
			if rec := serveReq(h, req); rec.Code != http.StatusServiceUnavailable || rec.Header().Get("Retry-After") != "1" {
				t.Fatalf("%s forwarded to a follower = %d %s, want 503", c.name, rec.Code, rec.Body.String())
			}
		}
		if len(forwarded) != len(all) {
			t.Fatalf("forwards %q, want one per call", forwarded)
		}
	})
}

// Through a whole rotation (offer, read, both acks, a stale ack, the
// withdrawal) the log names the fulldomain and never the password, and
// only a change is logged.
func TestNextLoginNeverLogsThePassword(t *testing.T) {
	set, enrollment, _, _ := edgeTokens(t)
	var logs bytes.Buffer
	h, cell := nextLoginServer(t, remoteCellConfig(), "s-1", edgeTestDomain, &logs,
		WithCredentialAuthenticator(controlplane.PrincipalToken, identity.NewTokenAuthenticator(set, discardLogger())))
	operator, pat := edgeBearer(enrollment), edgeBearer("pat-token")
	other := "0f0e0d0c-0b0a-4909-8807-060504030201.acme.aerol.net"
	for _, c := range []struct {
		as                   edgeAs
		method, target, body string
		status               int
	}{
		{pat, http.MethodPut, edgedns.NextLoginPath, nlOfferBody(nlLogin), http.StatusOK},
		{pat, http.MethodPut, edgedns.NextLoginPath, nlOfferBody(nlLogin), http.StatusOK},
		{operator, http.MethodGet, edgedns.NextLoginPath, "", http.StatusOK},
		{operator, http.MethodPost, edgedns.NextLoginAckPath, nlAckBody(nlFullDomain, edgedns.AckStored), http.StatusOK},
		{operator, http.MethodPost, edgedns.NextLoginAckPath, nlAckBody(other, edgedns.AckSwitched), http.StatusConflict},
		{operator, http.MethodPost, edgedns.NextLoginAckPath, nlAckBody(nlFullDomain, edgedns.AckSwitched), http.StatusOK},
		{pat, http.MethodGet, edgedns.NextLoginStatusPath, "", http.StatusOK},
		{pat, http.MethodDelete, edgedns.NextLoginPath + "?fulldomain=" + other, "", http.StatusConflict},
		{pat, http.MethodDelete, edgedns.NextLoginPath + "?fulldomain=" + nlFullDomain, "", http.StatusOK},
		{pat, http.MethodPut, edgedns.NextLoginPath, nlOfferBody(func() enrollwire.ACMEDNSLogin { l := nlLogin; l.Password = "short pass"; return l }()), http.StatusBadRequest},
	} {
		if rec := serveReq(h, c.as(newTicketRequest(c.method, c.target, c.body))); rec.Code != c.status {
			t.Fatalf("%s %s = %d %s, want %d", c.method, c.target, rec.Code, rec.Body.String(), c.status)
		}
	}
	if l, _ := cell.held(); l != nil {
		t.Fatal("the login is still held after the withdrawal")
	}
	out := logs.String()
	if strings.Contains(out, nlPassword) || strings.Contains(out, "short pass") || strings.Contains(out, nlLogin.Username) {
		t.Fatalf("the log holds the login:\n%s", out)
	}
	for _, msg := range []string{"new acme-dns login offered", "new acme-dns login acked", "new acme-dns login withdrawn"} {
		if !strings.Contains(out, msg) || !strings.Contains(out, "fulldomain="+nlFullDomain) {
			t.Fatalf("the log has no %q for the fulldomain:\n%s", msg, out)
		}
	}
	if n := strings.Count(out, "new acme-dns login offered"); n != 1 {
		t.Fatalf("%d offer lines, want 1: a repeat changes nothing", n)
	}
	if n := strings.Count(out, "new acme-dns login acked"); n != 2 {
		t.Fatalf("%d ack lines, want 2 (stored, switched)", n)
	}
}
