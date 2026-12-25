package v1

import (
	"bytes"
	"errors"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/aerol-ai/microvm/internal/cluster"
	"github.com/aerol-ai/microvm/internal/config"
	"github.com/aerol-ai/microvm/internal/service"
	"github.com/aerol-ai/microvm/pkg/controlplane"
	"github.com/aerol-ai/microvm/pkg/edgedns"
)

// edgeStub is a cell server that keeps edge state reports.
type edgeStub struct {
	*cluster.Noop
	leader         string
	kept           *edgedns.Report
	changed        bool
	putErr, getErr error
	forwarded      int
}

func (s *edgeStub) Leader() string { return s.leader }
func (s *edgeStub) LookupMember(id string) (cluster.Member, bool) {
	return cluster.Member{NodeID: id, Alive: true, InternalURL: "https://" + id}, true
}
func (s *edgeStub) ForwardHTTP(_ cluster.Endpoint, w http.ResponseWriter, _ *http.Request) {
	s.forwarded++
	w.WriteHeader(http.StatusTeapot)
}
func (s *edgeStub) PutEdgeState(r edgedns.Report) (bool, error) {
	if s.putErr != nil {
		return false, s.putErr
	}
	s.kept = &r
	return s.changed, nil
}
func (s *edgeStub) EdgeState() (edgedns.ReportState, error) {
	if s.getErr != nil {
		return edgedns.ReportState{}, s.getErr
	}
	if s.kept == nil {
		return edgedns.ReportState{}, nil
	}
	r, at := *s.kept, time.Unix(1_800_000_000, 0).UTC()
	return edgedns.ReportState{Report: &r, ReceivedAt: &at}, nil
}

const edgeTestBody = `{"domain":"Acme.Aerol.Cloud.","addresses":["lb.example.net","34.120.7.10"],"dns":{"status":"True","reason":"Pointed"},"cert_not_after_unix":1798761600}`

// edgeHandlers is v1 on a cell server with domain recorded, with c as its
// cluster (nil: a Noop that keeps nothing), and a log to read.
func edgeHandlers(t *testing.T, domain string, c cluster.Client) (*handlers, *bytes.Buffer) {
	t.Helper()
	cfg := config.Config{EnableCluster: true, NodeRole: config.NodeRoleServer, ClusterLinkListenAddr: "0.0.0.0:7443", ClusterEdgeDomain: domain, ClusterEdgeHostZones: []string{"example.net"}}
	var err error
	if cfg.ClusterEdgeDenied, err = edgedns.ParseDenied("SB_CLUSTER_EDGE_DENY", "44.200.0.0/16"); err != nil {
		t.Fatal(err)
	}
	svc := service.New(cfg, slog.New(slog.NewTextHandler(io.Discard, nil)), nil, nil, nil, nil, nil, nil, nil)
	if c != nil {
		svc.AttachCluster(c)
	}
	var logs bytes.Buffer
	return &handlers{deps: Deps{Service: svc, Logger: slog.New(slog.NewTextHandler(&logs, nil))}}, &logs
}

func edgeReq(method, body string, access *controlplane.Access) *http.Request {
	var rd io.Reader
	if body != "" {
		rd = strings.NewReader(body)
	}
	r := httptest.NewRequest(method, edgedns.ReportPath, rd)
	if access != nil {
		r = r.WithContext(controlplane.ContextWithAccess(r.Context(), *access))
	}
	return r
}

func edgeEnrollment() *controlplane.Access {
	a := enrollmentCaller()
	return &a
}

func edgeAdmin() *controlplane.Access {
	a := controlplane.TokenAccess("tok_adm", "ci-admin", controlplane.RoleAdmin, controlplane.FleetTeam, time.Now().Add(time.Hour))
	return &a
}

// The post: the operator's report is checked, kept in its canonical form
// and logged when it changes; the leader's refusals map to their answers.
func TestPostEdgeState(t *testing.T) {
	stub := &edgeStub{Noop: cluster.NewNoop("srv-1", "http://srv-1", ""), leader: "srv-1"}
	h, logs := edgeHandlers(t, "acme.aerol.cloud", stub)
	post := func(body string, access *controlplane.Access) *httptest.ResponseRecorder {
		rr := httptest.NewRecorder()
		h.postEdgeState(rr, edgeReq(http.MethodPost, body, access))
		return rr
	}
	for _, tc := range []struct {
		name       string
		body       string
		access     *controlplane.Access
		changed    bool
		putErr     error
		getErr     error
		code       int
		want       string
		retryAfter string
		logged     bool
	}{
		{name: "a new report", body: edgeTestBody, access: edgeEnrollment(), changed: true, code: http.StatusOK, want: `"addresses":["34.120.7.10","lb.example.net"]`, logged: true},
		{name: "the same report again", body: edgeTestBody, access: edgeEnrollment(), code: http.StatusOK, want: `"domain":"acme.aerol.cloud"`},
		{name: "the customer's admin", body: edgeTestBody, access: edgeAdmin(), code: http.StatusForbidden, want: edgedns.ErrCodeNotOperator},
		{name: "no caller", body: edgeTestBody, code: http.StatusForbidden, want: edgedns.ErrCodeNotOperator},
		{name: "a broken body", body: "{", access: edgeEnrollment(), code: http.StatusBadRequest, want: "invalid JSON body"},
		{name: "an Aerol range", body: strings.Replace(edgeTestBody, "34.120.7.10", "44.200.0.9", 1), access: edgeEnrollment(), code: http.StatusBadRequest, want: "in a range no edge may use"},
		{name: "a host name under no listed zone", body: strings.Replace(edgeTestBody, "lb.example.net", "lb.example.org", 1), access: edgeEnrollment(), code: http.StatusBadRequest, want: "is not under a load balancer zone this cell takes"},
		{name: "rate limited", body: edgeTestBody, access: edgeEnrollment(), putErr: cluster.ErrEdgeStateRateLimited, code: http.StatusTooManyRequests, want: edgedns.ErrCodeRateLimited, retryAfter: "10"},
		{name: "the leader changed", body: edgeTestBody, access: edgeEnrollment(), putErr: cluster.ErrNotLeader, code: http.StatusServiceUnavailable, want: edgedns.ErrCodeNotLeader, retryAfter: "1"},
		{name: "a store error", body: edgeTestBody, access: edgeEnrollment(), putErr: errors.New("boom"), code: http.StatusInternalServerError, want: "boom"},
		{name: "the lead lost after the put", body: edgeTestBody, access: edgeEnrollment(), getErr: cluster.ErrNotLeader, code: http.StatusServiceUnavailable, want: edgedns.ErrCodeNotLeader, retryAfter: "1"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			logs.Reset()
			stub.changed, stub.putErr, stub.getErr = tc.changed, tc.putErr, tc.getErr
			rr := post(tc.body, tc.access)
			if rr.Code != tc.code || !strings.Contains(rr.Body.String(), tc.want) || rr.Header().Get("Retry-After") != tc.retryAfter {
				t.Fatalf("= %d %s Retry-After %q", rr.Code, rr.Body.String(), rr.Header().Get("Retry-After"))
			}
			if got := strings.Contains(logs.String(), "reported the edge state"); got != tc.logged {
				t.Fatalf("logged = %v, want %v: %s", got, tc.logged, logs.String())
			}
		})
	}
	if stub.forwarded != 0 {
		t.Fatalf("the leader forwarded %d calls", stub.forwarded)
	}
}

// The read: the leader's report, none, or its refusal.
func TestGetEdgeState(t *testing.T) {
	stub := &edgeStub{Noop: cluster.NewNoop("srv-1", "http://srv-1", ""), leader: "srv-1"}
	h, _ := edgeHandlers(t, "acme.aerol.cloud", stub)
	get := func() *httptest.ResponseRecorder {
		rr := httptest.NewRecorder()
		h.getEdgeState(rr, edgeReq(http.MethodGet, "", edgeAdmin()))
		return rr
	}
	if rr := get(); rr.Code != http.StatusOK || strings.TrimSpace(rr.Body.String()) != "{}" {
		t.Fatalf("none yet = %d %s, want 200 {}", rr.Code, rr.Body.String())
	}
	stub.kept = &edgedns.Report{Domain: "acme.aerol.cloud", Addresses: []string{"34.120.7.10"}, DNS: edgedns.DNSState{Status: edgedns.DNSStatusTrue}}
	if rr := get(); rr.Code != http.StatusOK || !strings.Contains(rr.Body.String(), `"received_at":"2027-01-15T08:00:00Z"`) {
		t.Fatalf("kept = %d %s", rr.Code, rr.Body.String())
	}
	stub.getErr = cluster.ErrEdgeStateRateLimited
	if rr := get(); rr.Code != http.StatusTooManyRequests {
		t.Fatalf("refused = %d %s", rr.Code, rr.Body.String())
	}
}

// A cell with no recorded domain, and a node that keeps no edge state,
// refuse both calls; a follower forwards once, and a forwarded call that
// finds no leader here is a 503.
func TestEdgeStateWhere(t *testing.T) {
	for _, tc := range []struct {
		name   string
		domain string
		c      func() cluster.Client
		header bool
		code   int
		want   string
		fwd    int
	}{
		{name: "no recorded domain", c: func() cluster.Client { return &edgeStub{Noop: cluster.NewNoop("srv-1", "", ""), leader: "srv-1"} },
			code: http.StatusConflict, want: edgedns.ErrCodeNoRecordedDomain},
		{name: "a node that keeps no edge state", domain: "acme.aerol.cloud", c: func() cluster.Client { return nil },
			code: http.StatusConflict, want: "keeps no edge state"},
		{name: "a follower", domain: "acme.aerol.cloud", c: func() cluster.Client { return &edgeStub{Noop: cluster.NewNoop("srv-2", "", ""), leader: "srv-1"} },
			code: http.StatusTeapot, fwd: 1},
		{name: "a follower, already forwarded", domain: "acme.aerol.cloud", header: true,
			c:    func() cluster.Client { return &edgeStub{Noop: cluster.NewNoop("srv-2", "", ""), leader: "srv-1"} },
			code: http.StatusServiceUnavailable, want: edgedns.ErrCodeNotLeader},
	} {
		for _, method := range []string{http.MethodPost, http.MethodGet} {
			t.Run(tc.name+" "+method, func(t *testing.T) {
				c := tc.c()
				h, _ := edgeHandlers(t, tc.domain, c)
				r := edgeReq(method, edgeTestBody, edgeEnrollment())
				if tc.header {
					r.Header.Set(edgeStateLeaderHeader, "1")
				}
				rr := httptest.NewRecorder()
				if method == http.MethodPost {
					h.postEdgeState(rr, r)
				} else {
					h.getEdgeState(rr, r)
				}
				if rr.Code != tc.code || !strings.Contains(rr.Body.String(), tc.want) {
					t.Fatalf("= %d %s, want %d %q", rr.Code, rr.Body.String(), tc.code, tc.want)
				}
				if stub, ok := c.(*edgeStub); ok && (stub.forwarded != tc.fwd || stub.kept != nil) {
					t.Fatalf("forwarded %d (want %d), kept %v", stub.forwarded, tc.fwd, stub.kept)
				}
			})
		}
	}
}
