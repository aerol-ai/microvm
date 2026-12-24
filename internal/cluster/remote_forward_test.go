package cluster

import (
	"encoding/json"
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
	"github.com/aerol-ai/microvm/pkg/models"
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

// remoteTestLink is a gateway's link view: the cell's two nodes.
func remoteTestLink() *agentLink {
	l := &agentLink{}
	l.info.Store(&LinkInfo{NodeID: "orch-1", LeaderID: "orch-2", Servers: []LinkMember{
		{NodeID: "orch-1", Role: JoinRoleServer},
		// A hostile cell may write any role for its own nodes.
		{NodeID: "orch-2", Role: ""},
	}})
	return l
}

// assertRemoteRefusalBody checks a refusal's JSON envelope: the
// remote_mode_unsupported code exactly when cell is true.
func assertRemoteRefusalBody(t *testing.T, rec *httptest.ResponseRecorder, cell bool) {
	t.Helper()
	var body models.ErrorResponse
	if err := json.Unmarshal(rec.Body.Bytes(), &body); err != nil || body.Error == "" {
		t.Fatalf("refusal body %q is not the API's error envelope: %v", rec.Body.String(), err)
	}
	if ct := rec.Header().Get("Content-Type"); ct != "application/json" {
		t.Fatalf("Content-Type %q", ct)
	}
	if (body.Code == models.ErrorCodeRemoteModeUnsupported) != cell || (cell && rec.Code != http.StatusNotImplemented) {
		t.Fatalf("= %d %+v; want code %q only for a call that needs the cell", rec.Code, body, models.ErrorCodeRemoteModeUnsupported)
	}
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
	a.link = remoteTestLink()
	const exec = "/v1/sandboxes/sb-1/toolbox/process/execute"
	for _, tc := range []struct {
		name, method, path string
		to                 Endpoint
		code               int
		reason             string
	}{
		{"exec to an owner that is a cell node", http.MethodPost, exec, Endpoint{NodeID: "orch-1", InternalURL: linkInternalURL("orch-1")}, http.StatusNotImplemented, remoteForwardCellTarget},
		{"a create whose target is a cell node", http.MethodPost, "/v1/sandboxes", Endpoint{NodeID: "orch-1", InternalURL: linkInternalURL("orch-1")}, http.StatusNotImplemented, remoteForwardCellTarget},
		{"a template call aimed at a cell node, at an address of its own", http.MethodPost, "/v1/templates", Endpoint{NodeID: "orch-2", InternalURL: "https://10.0.0.9:7002"}, http.StatusNotImplemented, remoteForwardCellTarget},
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
			sent, refused, asCell := hits.Load(), remoteRefusals(tc.reason), remoteRefusals(remoteForwardCell)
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
			// Round 3 N3: a cell node named as an owner or a target pages;
			// cell, which a user's own call can raise, does not.
			if remoteRefusals(remoteForwardCell) != asCell {
				t.Fatal("a target the cell chose was counted as cell, which pages no one")
			}
			// The answer names no node and no address: tenants see neither.
			if body := rec.Body.String(); strings.Contains(body, tc.to.NodeID) || strings.Contains(body, "10.") {
				t.Fatalf("the refusal names a node or an address: %q", body)
			}
			if retry := rec.Header().Get("Retry-After"); (tc.code == http.StatusServiceUnavailable) != (retry != "") {
				t.Fatalf("Retry-After %q on a %d", retry, tc.code)
			}
			// Round 2 P2: a call that needs the cell gets one fixed,
			// machine-readable answer no SDK retries.
			assertRemoteRefusalBody(t, rec, tc.reason == remoteForwardCellTarget)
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

// Round 2 P0-B: in remote mode the servers ForwardToServer sends to are
// the cell. A create with env and platform volumes reached the cell with
// the user's bearer. Now no call, body or credential goes there, on either
// forward: the caller gets one fixed 501 with remote_mode_unsupported and
// no Retry-After, counted as cell. Remote mode off sends as before.
func TestAgentForwardToServerInRemoteMode(t *testing.T) {
	ca, base := tokenForwardCA(t)
	var hits atomic.Int32
	srv := tokenForwardServer(t, ca, "orch-1", JoinRoleServer, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits.Add(1)
		w.WriteHeader(http.StatusCreated)
	}))
	index := newGossipMemberIndex()
	index.upsert(Member{NodeID: "orch-1", Role: config.NodeRoleServer, Alive: true, InternalURL: srv.URL})
	a := &Agent{
		nodeID: "gw-1", internalClient: base, gossip: &gossipNode{memberIndex: index},
		logger: slog.New(slog.NewTextHandler(io.Discard, nil)),
		cfg:    config.Config{EnableCluster: true, NodeRole: config.NodeRoleIngress, ClusterOrchestratorRemote: true},
	}
	const create = `{"image":"app","env":{"DB_PASSWORD":"hunter2"},"platform_volumes":[{"name":"data","mount_path":"/data"}]}`
	for name, forward := range map[string]func(http.ResponseWriter, *http.Request){
		"ForwardToServer": a.ForwardToServer, "ForwardToServerOnce": a.ForwardToServerOnce,
	} {
		before := remoteRefusals(remoteForwardCell)
		body := &readCounter{r: strings.NewReader(create)}
		req := httptest.NewRequest(http.MethodPost, "/v1/sandboxes", body)
		req.Header.Set("Authorization", "Bearer avm_customer_user_token")
		rec := httptest.NewRecorder()
		forward(rec, req)
		if rec.Code != http.StatusNotImplemented || rec.Header().Get("Retry-After") != "" {
			t.Fatalf("%s = %d (Retry-After %q), want 501 and no Retry-After", name, rec.Code, rec.Header().Get("Retry-After"))
		}
		assertRemoteRefusalBody(t, rec, true)
		if hits.Load() != 0 || body.n.Load() != 0 {
			t.Fatalf("%s: the server got %d calls; %d body bytes were read", name, hits.Load(), body.n.Load())
		}
		if got := remoteRefusals(remoteForwardCell) - before; got != 1 {
			t.Fatalf("%s: counted %d, want 1", name, got)
		}
		if strings.Contains(rec.Body.String(), "hunter2") || strings.Contains(rec.Body.String(), "orch-1") {
			t.Fatalf("%s: the answer echoes the call: %q", name, rec.Body.String())
		}
	}
	a.cfg.ClusterOrchestratorRemote = false
	rec := httptest.NewRecorder()
	a.ForwardToServer(rec, httptest.NewRequest(http.MethodPost, "/v1/tokens", strings.NewReader(`{"name":"ci"}`)))
	if rec.Code != http.StatusCreated || hits.Load() != 1 {
		t.Fatalf("remote mode off: %d after %d calls, want the server's 201", rec.Code, hits.Load())
	}
}

// Round 3 N3: a call the API routes to the Raft leader (evacuate,
// node-gone, rollouts) is refused up front in remote mode, counted as
// cell, so a user's ordinary call never raises cell_target, which pages.
// It reads nothing. Remote mode off, and a nil agent, refuse nothing.
func TestAgentRefuseServerCall(t *testing.T) {
	a := &Agent{
		nodeID: "gw-1", logger: slog.New(slog.NewTextHandler(io.Discard, nil)),
		cfg: config.Config{EnableCluster: true, NodeRole: config.NodeRoleIngress, ClusterOrchestratorRemote: true},
	}
	cell, target := remoteRefusals(remoteForwardCell), remoteRefusals(remoteForwardCellTarget)
	body := &readCounter{r: strings.NewReader(`{"reason":"maintenance"}`)}
	rec := httptest.NewRecorder()
	if !a.RefuseServerCall(rec, httptest.NewRequest(http.MethodPost, "/v1/cluster/nodes/w-1/evacuate", body)) {
		t.Fatal("remote mode: the leader call was not refused")
	}
	assertRemoteRefusalBody(t, rec, true)
	if body.n.Load() != 0 || remoteRefusals(remoteForwardCell)-cell != 1 || remoteRefusals(remoteForwardCellTarget) != target {
		t.Fatalf("read %d bytes; cell +%d, cell_target +%d; want 0, +1, +0", body.n.Load(),
			remoteRefusals(remoteForwardCell)-cell, remoteRefusals(remoteForwardCellTarget)-target)
	}
	a.cfg.ClusterOrchestratorRemote = false
	if a.RefuseServerCall(httptest.NewRecorder(), httptest.NewRequest(http.MethodPost, "/", nil)) {
		t.Fatal("remote mode off: refused")
	}
	if (*Agent)(nil).RefuseServerCall(httptest.NewRecorder(), httptest.NewRequest(http.MethodPost, "/", nil)) {
		t.Fatal("a nil agent refused")
	}
}

// Round 2 P0-A: the workers a remote-mode sweep may ask are the live
// workers this node's own gossip holds at a usable address; a dead one,
// one gossiping a link address, one with none, another gateway, this node
// and anything only the cell names are not.
func TestAgentDataPlaneWorkers(t *testing.T) {
	const own = "https://10.0.0.7:7002"
	g := remoteTestGossip(own)
	g.memberIndex.upsert(Member{NodeID: "w-self", Role: config.NodeRoleWorker, Alive: true, InternalURL: "https://10.0.0.3:7002"})
	a := &Agent{nodeID: "w-self", gossip: g, link: remoteTestLink(),
		cfg: config.Config{EnableCluster: true, NodeRole: config.NodeRoleWorker, ClusterOrchestratorRemote: true}}
	if !a.OrchestratorRemote() {
		t.Fatal("remote mode not reported")
	}
	ws := a.DataPlaneWorkers()
	if len(ws) != 1 || ws[0].NodeID != "w-1" || ws[0].InternalURL != own {
		t.Fatalf("DataPlaneWorkers = %+v, want only w-1", ws)
	}
	for id, want := range map[string]bool{"w-1": true, " w-1 ": true, "w-dead": false, "w-link": false, "w-none": false, "gw-2": false, "orch-1": false, "orch-2": false, "": false} {
		if _, ok := a.DataPlaneWorker(id); ok != want {
			t.Errorf("DataPlaneWorker(%q) = %v, want %v", id, ok, want)
		}
	}
	var none *Agent
	if none.OrchestratorRemote() || none.DataPlaneWorkers() != nil {
		t.Fatal("a nil agent has a data plane")
	}
	if _, ok := (&Agent{}).DataPlaneWorker("w-1"); ok {
		t.Fatal("an agent with no gossip found a worker")
	}
	if (&Agent{}).DataPlaneWorkers() != nil {
		t.Fatal("an agent with no gossip listed workers")
	}
}

// readCounter counts the bytes read from a request body.
type readCounter struct {
	r io.Reader
	n atomic.Int64
}

func (c *readCounter) Read(p []byte) (int, error) {
	n, err := c.r.Read(p)
	c.n.Add(int64(n))
	return n, err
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
		link:   remoteTestLink(),
	}
	for _, tc := range []struct {
		m      Member
		reason string
	}{
		{Member{NodeID: "orch-1", Role: config.NodeRoleWorker, Alive: true, InternalURL: linkInternalURL("orch-1")}, remoteForwardCellTarget},
		// Round 2 P0-A: a cell node listed with role "" (which
		// CanOwnSandboxRole lets pass) is still the cell's.
		{Member{NodeID: "orch-2", Role: "", Alive: true, InternalURL: linkInternalURL("orch-2")}, remoteForwardCellTarget},
		{Member{NodeID: "w-9", Role: config.NodeRoleWorker, Alive: true, InternalURL: linkInternalURL("w-9")}, linkRelayUnknown},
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
