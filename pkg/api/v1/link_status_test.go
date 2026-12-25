package v1

import (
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
	"github.com/aerol-ai/microvm/pkg/linkwire"
)

// linkStub is a cell server that answers the link status.
type linkStub struct {
	*cluster.Noop
	leader    string
	st        linkwire.Status
	err       error
	forwarded []string
}

func (s *linkStub) Leader() string { return s.leader }
func (s *linkStub) LookupMember(id string) (cluster.Member, bool) {
	return cluster.Member{NodeID: id, Alive: true, InternalURL: "https://" + id}, true
}
func (s *linkStub) ForwardHTTP(target cluster.Endpoint, w http.ResponseWriter, r *http.Request) {
	s.forwarded = append(s.forwarded, target.NodeID+" "+r.Header.Get(linkStatusLeaderHeader))
	w.WriteHeader(http.StatusTeapot)
}
func (s *linkStub) LinkStatus() (linkwire.Status, error) { return s.st, s.err }

// The read answers the leader's count, forwards from a follower once, and
// maps the leader's refusals; a node that takes no link answers 409.
func TestGetLinkStatus(t *testing.T) {
	since := time.Unix(1_800_000_000, 0).UTC()
	for _, tc := range []struct {
		name      string
		c         *linkStub // nil: the node's own Noop, which takes no link
		forwarded bool
		code      int
		want      string
		retry     string
		fwd       []string
	}{
		{name: "a node that takes no link", code: http.StatusConflict, want: `"code":"no_link"`},
		{name: "linked", c: &linkStub{leader: "srv-1", st: linkwire.Status{LinkedGateways: 2, LinkedSince: &since}},
			code: http.StatusOK, want: `{"linked_gateways":2,"linked_since":"2027-01-15T08:00:00Z"}`},
		{name: "not linked yet", c: &linkStub{leader: "srv-1"}, code: http.StatusOK, want: `{"linked_gateways":0}`},
		{name: "the lead lost", c: &linkStub{leader: "srv-1", err: cluster.ErrNotLeader}, code: http.StatusServiceUnavailable, want: `"code":"not_leader"`, retry: "1"},
		{name: "a leader with no link", c: &linkStub{leader: "srv-1", err: cluster.ErrNoLink}, code: http.StatusConflict, want: `"code":"no_link"`},
		{name: "anything else", c: &linkStub{leader: "srv-1", err: errors.New("boom")}, code: http.StatusInternalServerError, want: "boom"},
		{name: "a follower", c: &linkStub{leader: "srv-2"}, code: http.StatusTeapot, fwd: []string{"srv-2 1"}},
		{name: "a follower, already forwarded", c: &linkStub{leader: "srv-2"}, forwarded: true,
			code: http.StatusServiceUnavailable, want: `"code":"not_leader"`, retry: "1"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			svc := service.New(config.Config{EnableCluster: true}, slog.New(slog.NewTextHandler(io.Discard, nil)), nil, nil, nil, nil, nil, nil, nil)
			if tc.c != nil {
				tc.c.Noop = cluster.NewNoop("srv-1", "http://srv-1", "")
				svc.AttachCluster(tc.c)
			}
			h := &handlers{deps: Deps{Service: svc}}
			r := httptest.NewRequest(http.MethodGet, linkwire.StatusPath, nil)
			if tc.forwarded {
				r.Header.Set(linkStatusLeaderHeader, "1")
			}
			rr := httptest.NewRecorder()
			h.getLinkStatus(rr, r)
			if rr.Code != tc.code || !strings.Contains(rr.Body.String(), tc.want) || rr.Header().Get("Retry-After") != tc.retry {
				t.Fatalf("= %d %s Retry-After %q", rr.Code, rr.Body.String(), rr.Header().Get("Retry-After"))
			}
			if tc.c != nil && strings.Join(tc.c.forwarded, ",") != strings.Join(tc.fwd, ",") {
				t.Fatalf("forwarded %q, want %q", tc.c.forwarded, tc.fwd)
			}
		})
	}
}
