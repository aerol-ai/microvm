package v1

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/aerol-ai/microvm/internal/cluster"
)

// leaderView is the leader-read half of a test cluster: what this server's
// own copy (local) and the leader's copy (view, err) say about a node, and
// what was asked of the leader.
type leaderView struct {
	local      cluster.NodeDetail
	localErr   error
	localLimit int
	view       cluster.NodeDetail
	err        error
	// readyErr is the leader read gate's answer (cluster.LeaderReadGate).
	readyErr error
	asked    []string
}

func (v *leaderView) LocalNodeDetail(_ context.Context, _ string, limit int) (cluster.NodeDetail, error) {
	v.localLimit = limit
	return v.local, v.localErr
}

func (v *leaderView) LeaderNodeDetail(_ context.Context, id string, _ int) (cluster.NodeDetail, error) {
	v.asked = append(v.asked, id)
	return v.view, v.err
}

func (v *leaderView) LeaderReadReady(context.Context) error { return v.readyErr }

// leaderNodeStub is a server that can read its own copy and ask the
// leader's; leader names the raft leader, self this server.
type leaderNodeStub struct {
	*nodeStubCluster
	*leaderView
	leader, self string
}

func (c *leaderNodeStub) Leader() string     { return c.leader }
func (c *leaderNodeStub) SelfNodeID() string { return c.self }

// The leader's half of a follower's node read (#1990) answers from its own
// copy, only while it is the leader and only to a server, and never with a
// 404: the asker takes a 404 for a leader from before the read.
func TestInternalNodeDetailAnswersOnlyOnTheLeader(t *testing.T) {
	read := func(c cluster.Client, req *http.Request) *httptest.ResponseRecorder {
		rr := httptest.NewRecorder()
		drainTestHandler(t, c).clusterInternalNodeDetail(rr, req)
		return rr
	}
	at := func(id, query, peer, role string) *http.Request {
		req := peerRequest(peer, role)
		req.URL.RawQuery = query
		req.SetPathValue("id", id)
		return req
	}
	onLeader := func(local cluster.NodeDetail, err error) *leaderNodeStub {
		return &leaderNodeStub{nodeStubCluster: newNodeStub(), leaderView: &leaderView{local: local, localErr: err}, leader: "srv-1", self: "srv-1"}
	}
	known := cluster.NodeDetail{Member: cluster.Member{NodeID: "wkr-1", Alive: true}, SandboxesOwned: 3, SandboxIDs: []string{"sb-a"}}
	for _, tc := range []struct {
		name string
		c    *leaderNodeStub
		want cluster.LeaderNodeDetailAnswer
	}{
		{"known", onLeader(known, nil), cluster.LeaderNodeDetailAnswer{Known: true, Detail: known}},
		{"unknown", onLeader(cluster.NodeDetail{}, cluster.ErrUnknownNode), cluster.LeaderNodeDetailAnswer{}},
		{"deleted", onLeader(cluster.NodeDetail{}, cluster.ErrNodeDeleted), cluster.LeaderNodeDetailAnswer{Deleted: true}},
	} {
		rr := read(tc.c, at(" wkr-1 ", "sandboxes=3", "srv-2", "server"))
		var got cluster.LeaderNodeDetailAnswer
		if err := json.Unmarshal(rr.Body.Bytes(), &got); rr.Code != http.StatusOK || err != nil || fmt.Sprint(got) != fmt.Sprint(tc.want) {
			t.Errorf("%s: %d %s, want %+v", tc.name, rr.Code, rr.Body.String(), tc.want)
		}
		if tc.c.localLimit != 3 {
			t.Errorf("%s: read with limit %d, want the asker's 3", tc.name, tc.c.localLimit)
		}
	}
	follower := &leaderNodeStub{nodeStubCluster: newNodeStub(), leaderView: &leaderView{local: known}, leader: "srv-1", self: "srv-2"}
	noLeader := &leaderNodeStub{nodeStubCluster: newNodeStub(), leaderView: &leaderView{local: known}, self: "srv-2"}
	notReady := onLeader(cluster.NodeDetail{}, cluster.ErrUnknownNode)
	notReady.readyErr = cluster.ErrLeaderReadNotReady
	for _, tc := range []struct {
		name string
		c    cluster.Client
		req  *http.Request
		code int
		text string
	}{
		{"a follower", follower, at("wkr-1", "", "srv-3", "server"), http.StatusServiceUnavailable, "not leader"},
		{"no leader", noLeader, at("wkr-1", "", "srv-3", "server"), http.StatusServiceUnavailable, "not leader"},
		{"a worker asks", onLeader(known, nil), at("wkr-1", "", "wkr-2", "worker"), http.StatusForbidden, "only a server"},
		{"a gateway asks", onLeader(known, nil), at("wkr-1", "", "gw-2", cluster.JoinRoleIngress), http.StatusForbidden, "only a server"},
		{"a peer with no role", onLeader(known, nil), at("wkr-1", "", "wkr-2", ""), http.StatusForbidden, "only a server"},
		{"a node with no copy to read", newNodeStub(), at("wkr-1", "", "srv-2", "server"), http.StatusServiceUnavailable, "not a cluster server"},
		{"an empty id", onLeader(known, nil), at(" ", "", "srv-2", "server"), http.StatusBadRequest, "invalid node id"},
		{"an id longer than any node", onLeader(known, nil), at(strings.Repeat("a", enrollNodeIDMaxBytes+1), "", "srv-2", "server"), http.StatusBadRequest, "invalid node id"},
		{"the leader not caught up", onLeader(cluster.NodeDetail{}, cluster.ErrNotCaughtUp), at("wkr-1", "", "srv-2", "server"), http.StatusServiceUnavailable, "catching up"},
		// Right after an election, before its term's barrier returned: its
		// copy may not hold a node an earlier leader admitted.
		{"the leader not ready", notReady, at("wkr-1", "", "srv-2", "server"), http.StatusServiceUnavailable, "election"},
		{"the read failed", onLeader(cluster.NodeDetail{}, errors.New("boom")), at("wkr-1", "", "srv-2", "server"), http.StatusInternalServerError, "node read failed"},
	} {
		if rr := read(tc.c, tc.req); rr.Code != tc.code || !strings.Contains(rr.Body.String(), tc.text) {
			t.Errorf("%s: %d %s", tc.name, rr.Code, rr.Body.String())
		}
	}
	rr := httptest.NewRecorder()
	(&handlers{}).clusterInternalNodeDetail(rr, at("wkr-1", "", "srv-2", "server"))
	if rr.Code != http.StatusServiceUnavailable {
		t.Fatalf("no service: %d", rr.Code)
	}
}

// A node read whose server does not know the node and could not ask the
// leader answers 503 with Retry-After, never the 404 the operator takes as
// "owns nothing" (#1990).
func TestNodeReadThatCouldNotAskTheLeaderIs503(t *testing.T) {
	for _, tc := range []struct {
		name  string
		err   error
		code  int
		retry bool
		text  string
	}{
		{"could not ask", fmt.Errorf("%w: %v", cluster.ErrNodeLeaderUnasked, cluster.ErrNotLeader), http.StatusServiceUnavailable, true, "could not check it with the cluster leader"},
		{"unknown to the leader too", cluster.ErrUnknownNode, http.StatusNotFound, false, "unknown node"},
		{"deleted", cluster.ErrNodeDeleted, http.StatusNotFound, false, "deleted"},
	} {
		stub := newNodeStub()
		stub.detailErr = tc.err
		rr := serve(nodeRoutesMux(t, stub), http.MethodGet, "/v1/cluster/nodes/wkr-9")
		if rr.Code != tc.code || (rr.Header().Get("Retry-After") != "") != tc.retry || !strings.Contains(rr.Body.String(), tc.text) {
			t.Errorf("%s: %d %q %s", tc.name, rr.Code, rr.Header().Get("Retry-After"), rr.Body.String())
		}
	}
}

// auditLeaderStub and prepareLeaderStub are servers whose gossip does not
// see the node alive (ErrUnknownMember) and that can ask the leader's copy.
type auditLeaderStub struct {
	*auditExportStubCluster
	*leaderView
}

type prepareLeaderStub struct {
	*prepareStubCluster
	*leaderView
}

// The audit-export and upgrade-prepare reads ask the node itself, at the
// address this server's gossip has for it. A server whose gossip does not
// see the node alive asks the leader before it answers 404 (#1990): alive
// to the leader, or a leader that cannot be asked, is a 503 with
// Retry-After; anything else keeps the 404, as before.
func TestNodeReadsBesideItAskTheLeader(t *testing.T) {
	alive := cluster.NodeDetail{Member: cluster.Member{NodeID: "wkr-1", Alive: true}}
	for _, tc := range []struct {
		name string
		view cluster.NodeDetail
		err  error
		want int
	}{
		{"alive to the leader", alive, nil, http.StatusServiceUnavailable},
		{"dead to the leader too", cluster.NodeDetail{Member: cluster.Member{NodeID: "wkr-1"}, SandboxesOwned: 2}, nil, http.StatusNotFound},
		{"unknown to the leader too", cluster.NodeDetail{}, cluster.ErrUnknownNode, http.StatusNotFound},
		{"deleted", cluster.NodeDetail{}, cluster.ErrNodeDeleted, http.StatusNotFound},
		{"an older leader", alive, cluster.ErrLeaderLacksNodeDetailRead, http.StatusNotFound},
		{"no leader to ask", cluster.NodeDetail{}, cluster.ErrNotLeader, http.StatusServiceUnavailable},
		{"the leader call failed", cluster.NodeDetail{}, errors.New("cluster: leader node detail read: status 500"), http.StatusServiceUnavailable},
	} {
		t.Run(tc.name, func(t *testing.T) {
			audit := &auditLeaderStub{
				auditExportStubCluster: &auditExportStubCluster{nodeStubCluster: newNodeStub(), err: cluster.ErrUnknownMember},
				leaderView:             &leaderView{view: tc.view, err: tc.err},
			}
			prepare := &prepareLeaderStub{
				prepareStubCluster: &prepareStubCluster{nodeStubCluster: newNodeStub(), err: cluster.ErrUnknownMember},
				leaderView:         &leaderView{view: tc.view, err: tc.err},
			}
			for _, call := range []struct {
				c            cluster.Client
				method, path string
				body         string
				asked        *leaderView
			}{
				{audit, http.MethodGet, "/v1/cluster/nodes/wkr-1/audit-export", "", audit.leaderView},
				{prepare, http.MethodGet, "/v1/cluster/nodes/wkr-1/upgrade-prepare", "", prepare.leaderView},
				{prepare, http.MethodPost, "/v1/cluster/nodes/wkr-1/upgrade-prepare", `{"op":"op-1"}`, prepare.leaderView},
			} {
				call.asked.asked = nil
				rr := serveBody(nodeRoutesMux(t, call.c), call.method, call.path, call.body)
				retry := rr.Header().Get("Retry-After") != ""
				if rr.Code != tc.want || retry != (tc.want == http.StatusServiceUnavailable) {
					t.Errorf("%s %s: %d %q %s", call.method, call.path, rr.Code, rr.Header().Get("Retry-After"), rr.Body.String())
				}
				if tc.want == http.StatusServiceUnavailable && !strings.Contains(rr.Body.String(), nodeReadRetryText) {
					t.Errorf("%s %s: %s", call.method, call.path, rr.Body.String())
				}
				if len(call.asked.asked) != 1 || call.asked.asked[0] != "wkr-1" {
					t.Errorf("%s %s: the leader was asked about %v", call.method, call.path, call.asked.asked)
				}
			}
		})
	}
	// A node this server can reach is not asked of the leader.
	audit := &auditLeaderStub{auditExportStubCluster: &auditExportStubCluster{nodeStubCluster: newNodeStub()}, leaderView: &leaderView{view: alive}}
	if rr := serve(nodeRoutesMux(t, audit), http.MethodGet, "/v1/cluster/nodes/wkr-1/audit-export"); rr.Code != http.StatusOK || len(audit.leaderView.asked) != 0 {
		t.Fatalf("a reachable node: %d, leader asked %v", rr.Code, audit.leaderView.asked)
	}
	prepare := &prepareLeaderStub{prepareStubCluster: &prepareStubCluster{nodeStubCluster: newNodeStub(), err: cluster.ErrUpgradePrepareUnsupported}, leaderView: &leaderView{view: alive}}
	if rr := serve(nodeRoutesMux(t, prepare), http.MethodGet, "/v1/cluster/nodes/wkr-1/upgrade-prepare"); rr.Code != http.StatusNotFound || len(prepare.leaderView.asked) != 0 {
		t.Fatalf("an older node build: %d, leader asked %v", rr.Code, prepare.leaderView.asked)
	}
}
