package v1

import (
	"context"
	"encoding/base64"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"testing"

	"github.com/aerol-ai/microvm/internal/cluster"
	"github.com/aerol-ai/microvm/internal/config"
	"github.com/aerol-ai/microvm/internal/service"
)

// F7: a router that was told "not here" asks for the leader's copy of a
// placement (cluster.LeaderReadQuery). Only the leader answers it; a
// follower, or a server that knows of no leader, answers 503 so the agent
// asks the next server. A read without the query is answered by any server,
// as before.
func TestClusterInternalPlacementLeaderRead(t *testing.T) {
	encodedName := base64.RawURLEncoding.EncodeToString([]byte("my-box"))
	reads := []struct {
		name string
		call func(h *handlers, query string) *httptest.ResponseRecorder
	}{
		{name: "by id", call: func(h *handlers, query string) *httptest.ResponseRecorder {
			r := httptest.NewRequest(http.MethodGet, cluster.PublicInternalPlacementPath+"sb-x"+query, nil)
			r.SetPathValue("id", "sb-x")
			rr := httptest.NewRecorder()
			h.clusterInternalPlacement(rr, r)
			return rr
		}},
		{name: "by name", call: func(h *handlers, query string) *httptest.ResponseRecorder {
			r := httptest.NewRequest(http.MethodGet, cluster.PublicInternalPlacementByNamePath+encodedName+query, nil)
			r.SetPathValue("name", encodedName)
			rr := httptest.NewRecorder()
			h.clusterInternalPlacementByName(rr, r)
			return rr
		}},
		{name: "by ids", call: func(h *handlers, query string) *httptest.ResponseRecorder {
			rr := httptest.NewRecorder()
			h.clusterInternalPlacementsByIDs(rr, httptest.NewRequest(http.MethodPost, cluster.PublicInternalPlacementsByIDsPath+query, strings.NewReader(`{"ids":["sb-x"]}`)))
			return rr
		}},
	}
	servers := []struct {
		name       string
		leader     string // this server is node-a
		notReady   bool   // its term's barrier has not returned (cluster.LeaderReadReady)
		wantLeader bool   // a leader read is answered
	}{
		{name: "leader", leader: "node-a", wantLeader: true},
		{name: "follower", leader: "node-b"},
		{name: "no leader", leader: ""},
		// Right after an election the leader's copy can still name the
		// owner from before a failover: its leader reads wait for the
		// term's barrier, and answer 503 with Retry-After until it returns.
		{name: "leader not ready", leader: "node-a", notReady: true},
	}
	logger := slog.New(slog.NewTextHandler(io.Discard, nil))
	for _, read := range reads {
		for _, srv := range servers {
			t.Run(read.name+"/"+srv.name, func(t *testing.T) {
				svc := service.New(config.Config{}, logger, nil, nil, nil, nil, nil, nil, nil)
				stub := &gatedLeaderStubCluster{leaderStubCluster: leaderStubCluster{Noop: cluster.NewNoop("node-a", "http://node-a", ""), leader: srv.leader}}
				if srv.notReady {
					stub.readyErr = cluster.ErrLeaderReadNotReady
				}
				svc.AttachCluster(stub)
				h := &handlers{deps: Deps{Service: svc, Logger: logger}}

				if rr := read.call(h, ""); rr.Code == http.StatusServiceUnavailable {
					t.Fatalf("plain read: status 503 (%s); any server answers it", rr.Body.String())
				}
				rr := read.call(h, "?"+cluster.LeaderReadQuery)
				refused := rr.Code == http.StatusServiceUnavailable
				if refused == srv.wantLeader {
					t.Fatalf("leader read: status %d (%s); want refused=%v", rr.Code, rr.Body.String(), !srv.wantLeader)
				}
				if srv.notReady && rr.Header().Get("Retry-After") != strconv.Itoa(cluster.LeaderChangeRetryAfterSeconds) {
					t.Fatalf("an unready leader's 503 has Retry-After %q, want %d", rr.Header().Get("Retry-After"), cluster.LeaderChangeRetryAfterSeconds)
				}
				if srv.wantLeader && stub.asked == 0 {
					t.Fatal("the leader answered without asking LeaderReadReady")
				}
			})
		}
	}
}

// gatedLeaderStubCluster is a leaderStubCluster with a leader read gate
// (cluster.LeaderReadGate) that answers readyErr and counts its calls.
type gatedLeaderStubCluster struct {
	leaderStubCluster
	readyErr error
	asked    int
}

func (c *gatedLeaderStubCluster) LeaderReadReady(context.Context) error {
	c.asked++
	return c.readyErr
}

// limitedLeaderStubCluster is a gatedLeaderStubCluster with the release read
// bound (cluster.Cluster.BeginRestoreReleaseRead): free slots, and how many
// were taken and given back.
type limitedLeaderStubCluster struct {
	gatedLeaderStubCluster
	free, taken, done int
}

func (c *limitedLeaderStubCluster) BeginRestoreReleaseRead() (func(), bool) {
	if c.free == 0 {
		return func() {}, false
	}
	c.free--
	c.taken++
	return func() { c.free++; c.done++ }, true
}

// A restore release pass's read (cluster.RestoreReleaseQuery) takes one of
// the leader's walk slots; past them the leader answers 503 with
// Retry-After, and the slot goes back when the read ends. A read without
// the mark takes no slot.
func TestClusterInternalPlacementsByIDsRestoreReleaseBound(t *testing.T) {
	logger := slog.New(slog.NewTextHandler(io.Discard, nil))
	svc := service.New(config.Config{}, logger, nil, nil, nil, nil, nil, nil, nil)
	stub := &limitedLeaderStubCluster{free: 1}
	stub.leaderStubCluster = leaderStubCluster{Noop: cluster.NewNoop("node-a", "http://node-a", ""), leader: "node-a"}
	svc.AttachCluster(stub)
	h := &handlers{deps: Deps{Service: svc, Logger: logger}}
	read := func(query string) *httptest.ResponseRecorder {
		rr := httptest.NewRecorder()
		h.clusterInternalPlacementsByIDs(rr, httptest.NewRequest(http.MethodPost, cluster.PublicInternalPlacementsByIDsPath+query, strings.NewReader(`{"ids":["sb-x"]}`)))
		return rr
	}
	release := "?" + cluster.LeaderReadQuery + "&" + cluster.RestoreReleaseQuery
	if rr := read(release); rr.Code != http.StatusOK || stub.taken != 1 || stub.done != 1 {
		t.Fatalf("a release read: %d (%s), taken %d, done %d", rr.Code, rr.Body.String(), stub.taken, stub.done)
	}
	if rr := read("?" + cluster.LeaderReadQuery); rr.Code != http.StatusOK || stub.taken != 1 {
		t.Fatalf("a leader read took a release slot: %d, taken %d", rr.Code, stub.taken)
	}
	stub.free = 0
	rr := read(release)
	if rr.Code != http.StatusServiceUnavailable || rr.Header().Get("Retry-After") == "" {
		t.Fatalf("a release read past the bound: %d, Retry-After %q", rr.Code, rr.Header().Get("Retry-After"))
	}
}

// The release pass's delete-record read (cluster.Agent.RestoreReleaseAuditACL)
// takes a slot the same way; a plain ACL read takes none (C1 review, P3-2).
func TestClusterInternalAuditACLRestoreReleaseBound(t *testing.T) {
	logger := slog.New(slog.NewTextHandler(io.Discard, nil))
	svc := service.New(config.Config{}, logger, nil, nil, nil, nil, nil, nil, nil)
	stub := &limitedLeaderStubCluster{free: 1}
	stub.leaderStubCluster = leaderStubCluster{Noop: cluster.NewNoop("node-a", "http://node-a", ""), leader: "node-a"}
	svc.AttachCluster(stub)
	h := &handlers{deps: Deps{Service: svc, Logger: logger}}
	read := func(query string) *httptest.ResponseRecorder {
		rr := httptest.NewRecorder()
		r := httptest.NewRequest(http.MethodGet, cluster.PublicInternalAuditACLPath+"sb-x"+query, nil)
		r.SetPathValue("id", "sb-x")
		h.clusterInternalAuditACL(rr, r)
		return rr
	}
	release := "?incarnation_id=inc-1&" + cluster.RestoreReleaseQuery
	if rr := read(release); rr.Code != http.StatusOK || stub.taken != 1 || stub.done != 1 {
		t.Fatalf("a release read: %d (%s), taken %d, done %d", rr.Code, rr.Body.String(), stub.taken, stub.done)
	}
	if rr := read("?incarnation_id=inc-1"); rr.Code != http.StatusOK || stub.taken != 1 {
		t.Fatalf("a plain read took a release slot: %d, taken %d", rr.Code, stub.taken)
	}
	stub.free = 0
	if rr := read(release); rr.Code != http.StatusServiceUnavailable || rr.Header().Get("Retry-After") == "" {
		t.Fatalf("a release read past the bound: %d, Retry-After %q", rr.Code, rr.Header().Get("Retry-After"))
	}
}
