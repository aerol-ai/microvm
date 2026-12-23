package cluster

import (
	"errors"
	"expvar"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/aerol-ai/microvm/internal/config"
)

// remoteRefusals is aerolvm_cluster_remote_forward_refusals_total{reason}.
func remoteRefusals(reason string) int64 {
	if v, ok := remoteForwardRefusals.Get(reason).(*expvar.Int); ok {
		return v.Value()
	}
	return 0
}

// remoteTestGossip is a gateway's data-plane gossip: one good worker at
// workerURL and the nodes a lying cell could name instead.
func remoteTestGossip(workerURL string) *gossipNode {
	g := &gossipNode{memberIndex: newGossipMemberIndex()}
	for _, m := range []Member{
		{NodeID: "w-1", Role: config.NodeRoleWorker, Alive: true, InternalURL: workerURL, APIURL: "http://10.0.0.7:21212"},
		{NodeID: "w-dead", Role: config.NodeRoleWorker, Alive: false, InternalURL: "https://10.0.0.8:7002"},
		{NodeID: "w-link", Role: config.NodeRoleWorker, Alive: true, InternalURL: linkInternalURL("w-link")},
		{NodeID: "w-none", Role: config.NodeRoleWorker, Alive: true},
		{NodeID: "gw-2", Role: config.NodeRoleIngress, Alive: true, InternalURL: "https://10.0.0.2:7002"},
	} {
		g.memberIndex.upsert(m)
	}
	return g
}

// The rule in one table: the cell may name a worker, never an address.
func TestRemoteDataPlaneTarget(t *testing.T) {
	const own = "https://10.0.0.7:7002"
	lookup := remoteTestGossip(own).lookupMember
	for _, tc := range []struct {
		id, url, reason string
	}{
		{"w-1", linkInternalURL("w-1"), ""},
		{"w-1", own, ""},
		{" w-1 ", " " + own + " ", ""},
		{"orch-1", linkInternalURL("orch-1"), linkRelayUnknown},
		{"w-9", linkInternalURL("w-9"), linkRelayUnknown},
		{"", "", linkRelayUnknown},
		{"w-dead", linkInternalURL("w-dead"), linkRelayDead},
		{"gw-2", "https://10.0.0.2:7002", linkRelayRole},
		{"w-1", linkInternalURL("orch-1"), linkRelayAddress},
		{"w-1", "https://10.9.9.9:7002", linkRelayAddress},
		{"w-1", "", linkRelayAddress},
		{"w-link", linkInternalURL("w-link"), linkRelayAddress},
		{"w-none", linkInternalURL("w-none"), linkRelayAddress},
	} {
		m, err := remoteDataPlaneTarget(lookup, tc.id, tc.url)
		if tc.reason == "" {
			if err != nil || m.NodeID != "w-1" || m.InternalURL != own {
				t.Errorf("(%q, %q) = %+v, %v; want w-1 at its gossiped address", tc.id, tc.url, m, err)
			}
			continue
		}
		var re *linkRelayError
		if !errors.As(err, &re) || re.reason != tc.reason || remoteRefusalReason(err) != tc.reason {
			t.Errorf("(%q, %q) = %+v, %v; want refusal %q", tc.id, tc.url, m, err, tc.reason)
		}
	}
	if remoteRefusalReason(errors.New("other")) != linkRelayUnknown {
		t.Fatal("an error with no reason is not counted as unknown")
	}
}

// Route-wall review P0-2: a remote-mode gateway forwarded a user's call
// (its body and its bearer) to whatever owner or create target the cell
// named. It now forwards only to a live worker in its own gossip, at the
// address that gossip has; every refusal is counted and sends nothing.
// With remote mode off nothing changes.
func TestAgentForwardHTTPInRemoteMode(t *testing.T) {
	var hits atomic.Int32
	worker, client := newNodeBoundForwardServer(t, "gw-1", "w-1", http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits.Add(1)
		_, _ = io.WriteString(w, "w-1 here")
	}))
	agent := func(remote bool, g *gossipNode) *Agent {
		return &Agent{
			nodeID: "gw-1", gossip: g, internalClient: client, mtlsProxies: newProxyCache(nil),
			logger: slog.New(slog.NewTextHandler(io.Discard, nil)),
			cfg:    config.Config{EnableCluster: true, NodeRole: config.NodeRoleIngress, ClusterOrchestratorRemote: remote},
		}
	}
	a := agent(true, remoteTestGossip(worker.URL))
	const exec = "/v1/sandboxes/sb-1/toolbox/process/execute"
	for _, tc := range []struct {
		name, method, path string
		to                 Endpoint
		code               int
		reason             string
	}{
		{"exec to an owner that is a cell node", http.MethodPost, exec, Endpoint{NodeID: "orch-1", InternalURL: linkInternalURL("orch-1")}, http.StatusServiceUnavailable, linkRelayUnknown},
		{"a create whose target is a cell node", http.MethodPost, "/v1/sandboxes", Endpoint{NodeID: "orch-1", InternalURL: linkInternalURL("orch-1")}, http.StatusServiceUnavailable, linkRelayUnknown},
		{"an owner this gateway does not know", http.MethodPost, exec, Endpoint{NodeID: "w-9", InternalURL: linkInternalURL("w-9")}, http.StatusServiceUnavailable, linkRelayUnknown},
		{"a dead worker", http.MethodPost, exec, Endpoint{NodeID: "w-dead", InternalURL: linkInternalURL("w-dead")}, http.StatusServiceUnavailable, linkRelayDead},
		{"another gateway", http.MethodPost, exec, Endpoint{NodeID: "gw-2", InternalURL: "https://10.0.0.2:7002"}, http.StatusBadGateway, linkRelayRole},
		{"the worker at a cell node's link address", http.MethodPost, exec, Endpoint{NodeID: "w-1", InternalURL: linkInternalURL("orch-1")}, http.StatusBadGateway, linkRelayAddress},
		{"the worker at an address it does not gossip", http.MethodPost, exec, Endpoint{NodeID: "w-1", InternalURL: "https://10.9.9.9:22"}, http.StatusBadGateway, linkRelayAddress},
		{"a create to the worker at an address it does not gossip", http.MethodPost, "/v1/sandboxes", Endpoint{NodeID: "w-1", InternalURL: "https://10.9.9.9:22"}, http.StatusBadGateway, linkRelayAddress},
		{"the worker at its link address", http.MethodPost, exec, Endpoint{NodeID: "w-1", InternalURL: linkInternalURL("w-1")}, http.StatusOK, ""},
		{"a create to the worker at its link address", http.MethodPost, "/v1/sandboxes", Endpoint{NodeID: "w-1", InternalURL: linkInternalURL("w-1")}, http.StatusOK, ""},
		{"the worker at its own address", http.MethodGet, "/v1/sandboxes/sb-1", Endpoint{NodeID: "w-1", InternalURL: worker.URL}, http.StatusOK, ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			sent, refused := hits.Load(), remoteRefusals(tc.reason)
			req := httptest.NewRequest(tc.method, tc.path, strings.NewReader(`{"command":"cat /secrets/db"}`))
			req.Header.Set("Authorization", "Bearer avm_customer_user_token")
			rec := httptest.NewRecorder()
			a.ForwardHTTP(tc.to, rec, req)
			if rec.Code != tc.code {
				t.Fatalf("= %d %q, want %d", rec.Code, rec.Body.String(), tc.code)
			}
			if tc.reason == "" {
				if rec.Body.String() != "w-1 here" || hits.Load() != sent+1 {
					t.Fatalf("the worker did not answer: %q", rec.Body.String())
				}
				return
			}
			if hits.Load() != sent {
				t.Fatal("a refused call reached the worker")
			}
			if got := remoteRefusals(tc.reason) - refused; got != 1 {
				t.Fatalf("refusal %q counted %d times, want 1", tc.reason, got)
			}
			// The answer names no node and no address: tenants see neither.
			if body := rec.Body.String(); strings.Contains(body, tc.to.NodeID) || strings.Contains(body, "10.") {
				t.Fatalf("the refusal names a node or an address: %q", body)
			}
			if retry := rec.Header().Get("Retry-After"); (tc.code == http.StatusServiceUnavailable) != (retry != "") {
				t.Fatalf("Retry-After %q on a %d", retry, tc.code)
			}
		})
	}

	// Remote mode off: an agent forwards where it is told, as before, even
	// to a node its gossip does not hold.
	flat := agent(false, &gossipNode{memberIndex: newGossipMemberIndex()})
	sent := hits.Load()
	rec := httptest.NewRecorder()
	flat.ForwardHTTP(Endpoint{NodeID: "w-1", InternalURL: worker.URL}, rec, httptest.NewRequest(http.MethodPost, exec, nil))
	if rec.Code != http.StatusOK || hits.Load() != sent+1 {
		t.Fatalf("flat forward = %d %q", rec.Code, rec.Body.String())
	}
}

// A remote-mode agent's peer reads (list sweeps, a move's push, audit
// pages) dial only its own workers too; the members the cell lists are
// names, not addresses. Remote mode off dials as before.
func TestAgentPeerDialMemberInRemoteMode(t *testing.T) {
	const own = "https://10.0.0.7:7002"
	a := &Agent{
		nodeID: "gw-1", gossip: remoteTestGossip(own), internalClient: http.DefaultClient,
		logger: slog.New(slog.NewTextHandler(io.Discard, nil)),
		cfg:    config.Config{EnableCluster: true, NodeRole: config.NodeRoleIngress, ClusterOrchestratorRemote: true},
	}
	for _, tc := range []struct {
		m      Member
		reason string
	}{
		{Member{NodeID: "orch-1", Role: config.NodeRoleWorker, Alive: true, InternalURL: linkInternalURL("orch-1")}, linkRelayUnknown},
		{Member{NodeID: "w-1", Role: config.NodeRoleWorker, Alive: true, InternalURL: "https://10.9.9.9:7002"}, linkRelayAddress},
		{Member{NodeID: "gw-2", Role: config.NodeRoleWorker, Alive: true, InternalURL: "https://10.0.0.2:7002"}, linkRelayRole},
	} {
		before := remoteRefusals(tc.reason)
		if _, _, err := a.PeerDialMember(tc.m); remoteRefusalReason(err) != tc.reason || err == nil {
			t.Errorf("dial %+v = %v, want refusal %q", tc.m, err, tc.reason)
		}
		if remoteRefusals(tc.reason)-before != 1 {
			t.Errorf("dial %+v: refusal not counted", tc.m)
		}
	}
	if _, base, err := a.PeerDialMember(Member{NodeID: "w-1", InternalURL: linkInternalURL("w-1")}); err != nil || base != own {
		t.Fatalf("dial w-1 at its link address = %q, %v; want its gossiped address", base, err)
	}
	a.cfg.ClusterOrchestratorRemote = false
	if _, base, err := a.PeerDialMember(Member{NodeID: "w-9", InternalURL: "https://10.9.9.9:7002"}); err != nil || base != "https://10.9.9.9:7002" {
		t.Fatalf("flat dial = %q, %v", base, err)
	}
}
