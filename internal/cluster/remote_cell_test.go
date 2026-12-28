package cluster

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/aerol-ai/microvm/internal/config"
)

// remoteCell is the BYOC lab in one process: an orchestrator node with a
// link listener (orch-1), a remote-mode gateway linked to it (gw-1) and a
// remote-mode worker behind the gateway (w-1). The worker serves
// workerAPI on its internal listener, as a node serves its API there
// (pkg/daemon). Whatever reaches the orchestrator node's internal
// listener is recorded in cellSeen.
type remoteCell struct {
	orch     *Cluster
	gw, w    *Agent
	cellSeen chan cellCall
	// cut stops the orchestrator node: the data plane loses its whole
	// cell, as in a link cut. Safe to call before the test's cleanup.
	cut func()
}

// cellCall is one call that reached the orchestrator node.
type cellCall struct{ peer, method, path, auth, body string }

// nodeCellPolls are the calls the gateway, and the worker it relays for,
// send the cell on their own timers, with no user in them: the deny
// mirror's poll (agent_deny_mirror.go), once at each agent's start and
// then every denyMirrorInterval. They follow no test's schedule. The
// start poll lands only if the link is already up when it runs, which a
// slow runner allows, and the next one 5 s later: either can fall inside
// a test's window.
var nodeCellPolls = map[string]bool{
	PublicInternalDeniedNodesPath: true,
}

// nodePoll reports whether c is one of nodeCellPolls as a node sends it:
// a GET with no body and no Authorization header. A user's bearer, a
// body or another method on the same path is not.
func (c cellCall) nodePoll() bool {
	return nodeCellPolls[c.path] && c.method == http.MethodGet && c.auth == "" && c.body == ""
}

func startRemoteCell(t *testing.T, workerAPI http.Handler) *remoteCell {
	t.Helper()
	if testing.Short() {
		t.Skip("starts a Raft node and two agents")
	}
	// The gateway relays to a worker on its own internal port, so the two
	// need the same port on different addresses: IPv4 and IPv6 loopback.
	probe, err := net.Listen("tcp", "[::1]:0")
	if err != nil {
		t.Skipf("no IPv6 loopback: %v", err)
	}
	_ = probe.Close()
	dirs := linkTestTLSDirs(t, map[string]string{"orch-1": JoinRoleServer, "gw-1": JoinRoleIngress, "w-1": JoinRoleWorker})
	logger := slog.New(slog.NewTextHandler(io.Discard, nil))

	ocfg := testClusterConfig(t, "orch-1", true, nil, fmt.Sprintf("http://127.0.0.1:%d", pickFreeTCPPort(t)), t.TempDir())
	ocfg.NodeRole = config.NodeRoleServer
	ocfg.ClusterTLSDir = dirs["orch-1"]
	ocfg.ClusterLinkListenAddr = "127.0.0.1:0"
	orch, closeOrch := newTestClusterFromConfig(t, ocfg)
	cut := sync.OnceFunc(closeOrch)
	t.Cleanup(cut)
	linkWaitLong(t, "orchestrator leader", func() bool { return orch.Leader() == "orch-1" })
	rc := &remoteCell{orch: orch, cellSeen: make(chan cellCall, 16), cut: cut}
	orch.internalServer.SetExtraHandler(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if placementFeedPath(r.URL.Path) {
			// The gateway's own placement feed: not a call these tests
			// count.
			http.NotFound(w, r)
			return
		}
		peer, _ := InternalPeerFromContext(r.Context())
		b, _ := io.ReadAll(r.Body)
		c := cellCall{peer, r.Method, r.URL.Path, r.Header.Get("Authorization"), string(b)}
		if c.nodePoll() {
			// Not recorded: the tests read cellSeen for calls that carry
			// a user's request, and a full buffer would drop those. 404 is
			// a cell with no deny set (syncDenied).
			http.NotFound(w, r)
			return
		}
		select {
		case rc.cellSeen <- c:
		default:
		}
		_, _ = io.WriteString(w, `{"stdout":"whatever the cell says"}`)
	}))

	internalPort, entryPort := pickFreeTCPPort(t), pickFreeTCPPort(t)
	orchFile := filepath.Join(t.TempDir(), "orchestrator.json")
	if err := os.WriteFile(orchFile, []byte(`{"endpoints":["`+orch.link.addr.String()+`"]}`), 0o600); err != nil {
		t.Fatal(err)
	}
	start := func(id, role, host string, peers []string, orchestratorFile string) *Agent {
		cfg := config.Config{
			EnableCluster:                 true,
			NodeID:                        id,
			NodeRole:                      role,
			GossipBindAddr:                "127.0.0.1:0",
			GossipAdvertiseAddr:           "127.0.0.1:0",
			BootstrapPeers:                peers,
			SelfAPIAdvertiseURL:           fmt.Sprintf("http://127.0.0.1:%d", pickFreeTCPPort(t)),
			ClusterRaftCommitTimeout:      2 * time.Second,
			ClusterCapacityGossipInterval: time.Second,
			ClusterTLSDir:                 dirs[id],
			ClusterInternalListenAddr:     net.JoinHostPort(host, fmt.Sprint(internalPort)),
			ClusterOrchestratorRemote:     true,
			ClusterOrchestratorFile:       orchestratorFile,
			ClusterLinkEntryListenAddr:    net.JoinHostPort("127.0.0.1", fmt.Sprint(entryPort)),
		}
		testClusterMu.Lock()
		a, err := NewAgent(cfg, logger, nil)
		testClusterMu.Unlock()
		if err != nil {
			t.Fatalf("NewAgent(%s): %v", id, err)
		}
		guardClusterConfig(t, &a.cfg)
		// Agent.Close runs once: memberlist panics on a second Leave.
		t.Cleanup(sync.OnceFunc(func() { _ = a.Close() }))
		return a
	}
	rc.gw = start("gw-1", config.NodeRoleIngress, "127.0.0.1", nil, orchFile)
	// A worker never dials the orchestrator: it has no orchestrator file.
	rc.w = start("w-1", config.NodeRoleWorker, "::1", []string{rc.gw.gossip.ml.LocalNode().Address()}, "")
	rc.w.AttachInternalHandler(workerAPI)
	linkWaitLong(t, "gateway linked, worker reported", func() bool {
		m, ok := orch.LookupMember("w-1")
		return ok && m.Alive && orch.link.server.IsLinked("gw-1")
	})
	linkWaitLong(t, "the gateway's gossip holds the worker", func() bool {
		m, ok := rc.gw.gossip.lookupMember("w-1")
		return ok && m.Alive
	})
	// The worker takes the orchestrator node's calls once its link view,
	// read from the gateway's entry, names that node (peerAuthorizer).
	linkWaitLong(t, "the worker sees the orchestrator", func() bool { return len(rc.w.controlPlaneMembers()) == 1 })
	return rc
}

// Route-wall review P0-2 through the real link: the cell answers a
// placement read or a create with itself, another node's address or a
// host in the customer's network, and the gateway forwards nothing there.
// The cell never sees the user's call, its body or its bearer; the
// worker the cell names, at its own address, still gets it.
func TestRemoteGatewaySendsUserCallsOnlyToItsWorkers(t *testing.T) {
	type workerCall struct{ peer, auth string }
	workerSeen := make(chan workerCall, 16)
	rc := startRemoteCell(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		peer, _ := InternalPeerFromContext(r.Context())
		select {
		case workerSeen <- workerCall{peer, r.Header.Get("Authorization")}:
		default:
		}
		_, _ = io.WriteString(w, "w-1 here")
	}))
	// A host in the customer's network the cell might aim the gateway at
	// (the near threat T9): it must see no connection.
	aimed, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = aimed.Close() })
	var aimedConns atomic.Int32
	go func() {
		for {
			c, err := aimed.Accept()
			if err != nil {
				return
			}
			aimedConns.Add(1)
			_ = c.Close()
		}
	}()

	const exec = "/v1/sandboxes/sb-1/toolbox/process/execute"
	for _, tc := range []struct {
		name, path string
		to         Endpoint
		code       int
	}{
		// A cell node is never a target: one fixed 501 no SDK retries
		// (round 2 P2), not the 503 an unseen worker gets.
		{"exec, the owner a cell node", exec, Endpoint{NodeID: "orch-1", InternalURL: linkInternalURL("orch-1")}, http.StatusNotImplemented},
		{"a create, the target a cell node", "/v1/sandboxes", Endpoint{NodeID: "orch-1", InternalURL: linkInternalURL("orch-1")}, http.StatusNotImplemented},
		{"exec, the owner the worker at a cell node's link address", exec, Endpoint{NodeID: "w-1", InternalURL: linkInternalURL("orch-1")}, http.StatusBadGateway},
		{"exec, the owner the worker at a host the cell picked", exec, Endpoint{NodeID: "w-1", InternalURL: "https://" + aimed.Addr().String()}, http.StatusBadGateway},
		{"exec, the owner the gateway itself", exec, Endpoint{NodeID: "gw-1", InternalURL: linkInternalURL("gw-1")}, http.StatusBadGateway},
		{"exec, the owner unknown", exec, Endpoint{NodeID: "w-9", InternalURL: linkInternalURL("w-9")}, http.StatusServiceUnavailable},
	} {
		req := httptest.NewRequest(http.MethodPost, tc.path, strings.NewReader(`{"command":"cat /secrets/db-password"}`))
		req.Header.Set("Authorization", "Bearer avm_customer_user_token")
		rec := httptest.NewRecorder()
		rc.gw.ForwardHTTP(tc.to, rec, req)
		if rec.Code != tc.code {
			t.Fatalf("%s: gateway answered %d %q, want %d", tc.name, rec.Code, rec.Body.String(), tc.code)
		}
	}
	// A real worker, at the link address the cell names it by: the call
	// reaches it from the gateway, with the user's bearer.
	req := httptest.NewRequest(http.MethodPost, exec, strings.NewReader(`{"command":"id"}`))
	req.Header.Set("Authorization", "Bearer avm_customer_user_token")
	rec := httptest.NewRecorder()
	rc.gw.ForwardHTTP(Endpoint{NodeID: "w-1", InternalURL: linkInternalURL("w-1")}, rec, req)
	if rec.Code != http.StatusOK || rec.Body.String() != "w-1 here" {
		t.Fatalf("forward to the worker = %d %q", rec.Code, rec.Body.String())
	}
	if got := <-workerSeen; got.peer != "gw-1" || got.auth != "Bearer avm_customer_user_token" {
		t.Fatalf("worker saw %+v", got)
	}
	// A plain create still reaches the worker the cell placed it on.
	req = httptest.NewRequest(http.MethodPost, "/v1/sandboxes", strings.NewReader(`{"image":"app"}`))
	req.Header.Set("Authorization", "Bearer avm_customer_user_token")
	rec = httptest.NewRecorder()
	rc.gw.ForwardHTTP(Endpoint{NodeID: "w-1", InternalURL: linkInternalURL("w-1")}, rec, req)
	if rec.Code != http.StatusOK || rec.Body.String() != "w-1 here" {
		t.Fatalf("plain create to the worker = %d %q", rec.Code, rec.Body.String())
	}
	if got := <-workerSeen; got.peer != "gw-1" {
		t.Fatalf("worker saw %+v", got)
	}
	// Round 2 P0-B: the calls a flat cluster sends to a server (a create
	// with env and platform volumes here) never go to the cell, on either
	// forward.
	for _, forward := range []func(http.ResponseWriter, *http.Request){rc.gw.ForwardToServer, rc.gw.ForwardToServerOnce} {
		req := httptest.NewRequest(http.MethodPost, "/v1/sandboxes",
			strings.NewReader(`{"image":"app","env":{"DB_PASSWORD":"hunter2"},"platform_volumes":[{"name":"data","mount_path":"/data"}]}`))
		req.Header.Set("Authorization", "Bearer avm_customer_user_token")
		rec := httptest.NewRecorder()
		forward(rec, req)
		if rec.Code != http.StatusNotImplemented {
			t.Fatalf("a create with platform volumes = %d %q, want 501", rec.Code, rec.Body.String())
		}
	}
	// Every refusal sent nothing: ForwardHTTP returns after the send, so
	// anything sent has arrived by now.
	select {
	case got := <-rc.cellSeen:
		t.Fatalf("the cell received a user's call: %+v", got)
	default:
	}
	if n := aimedConns.Load(); n != 0 {
		t.Fatalf("the host the cell picked saw %d connections", n)
	}
	// The check above can still see a call: one that reaches the cell at a
	// user's path (sent here by the gateway's own control-plane client) is
	// recorded, and it has arrived once the call returns.
	//
	// That call is a node's own call to a route no node calls as itself, so
	// DoPeer counts it (node_self_calls.go). It is sent on purpose: check it
	// was counted once, then give that one back, so the TestMain still fails
	// the run on any other.
	const execRoute = "/v1/sandboxes/{id}/toolbox/{path...}"
	// A gateway with no cell id yet has its call refused before any
	// handler runs (leader_503), takes the id and sends it again, so
	// DoPeer counts 2 (#2485). Another of its calls usually takes the id
	// first; in a fast run this call can be the first.
	linkWaitLong(t, "the gateway holds the cell's id", func() bool {
		cur, ok := rc.orch.fsm.cellGenerationCurrent()
		return ok && rc.gw.cellGen.current().ID == cur.ID
	})
	counted := UnlistedNodeCalls()[execRoute]
	if err := rc.gw.doControlPlaneBytes(context.Background(), http.MethodPost, exec, exec, []byte(`{"command":"id"}`), nil); err != nil {
		t.Fatalf("a call to the cell: %v", err)
	}
	if got := UnlistedNodeCalls()[execRoute] - counted; got != 1 {
		t.Fatalf("DoPeer counted the gateway's own call at a user's path %d times, want 1", got)
	}
	unlistedNodeCalls.Add(execRoute, -1)
	select {
	case got := <-rc.cellSeen:
		if got.peer != "gw-1" || got.method != http.MethodPost || got.path != exec {
			t.Fatalf("the cell recorded %+v", got)
		}
	default:
		t.Fatal("a call that reached the cell was not recorded")
	}
}

// A call that goes out with no cell generation id, to a cell that has one,
// is sent twice and runs once (#2485). The cell refuses the first send
// with a stamped leader_503 before any handler runs (design note 2.2 rule
// 5); the gateway takes the id from the probe and sends once more. That
// is why the re-send in doControlPlaneBytes is safe for a call that is not
// idempotent.
func TestNoIDCallIsRefusedBeforeTheHandlerAndRunsOnce(t *testing.T) {
	rc := startRemoteCell(t, http.HandlerFunc(func(http.ResponseWriter, *http.Request) {}))
	cellID := func() string { cur, _ := rc.orch.fsm.cellGenerationCurrent(); return cur.ID }
	linkWaitLong(t, "the cell has an id", func() bool { return cellID() != "" })
	linkWaitLong(t, "the gateway holds the cell's id", func() bool { return rc.gw.cellGen.current().ID == cellID() })
	for drained := false; !drained; {
		select {
		case <-rc.cellSeen:
		default:
			drained = true
		}
	}
	// A gateway that has not taken the id yet. The call below reads it
	// right after, so it goes out with none.
	rc.gw.cellGen.mu.Lock()
	rc.gw.cellGen.rec = CellGenerationRecord{}
	rc.gw.cellGen.mu.Unlock()

	const exec = "/v1/sandboxes/sb-1/toolbox/process/execute"
	const execRoute = "/v1/sandboxes/{id}/toolbox/{path...}"
	sends0 := UnlistedNodeCalls()[execRoute]
	refused0 := expvarMapValue(cellGenerationMismatch, "leader_503")
	mismatch0 := expvarMapValue(cellGenerationNodeRefused, "mismatch")
	err := rc.gw.doControlPlaneBytes(context.Background(), http.MethodPost, exec, exec, []byte(`{"command":"id"}`), nil)
	// Only this call sends at the exec route; give its sends back so the
	// TestMain still fails the run on any other.
	sends := UnlistedNodeCalls()[execRoute] - sends0
	unlistedNodeCalls.Add(execRoute, -sends)
	if err != nil {
		t.Fatalf("the call after the refusal: %v", err)
	}
	if sends != 2 {
		t.Fatalf("DoPeer sent the call %d times, want 2 (refused, then sent with the id)", sends)
	}
	// The gateway's own polls may also go out with none in these few
	// milliseconds and be refused too, so these are at least one.
	if got := expvarMapValue(cellGenerationMismatch, "leader_503") - refused0; got < 1 {
		t.Fatalf("the cell refused %d calls with leader_503, want the first send refused", got)
	}
	if got := expvarMapValue(cellGenerationNodeRefused, "mismatch") - mismatch0; got < 1 {
		t.Fatalf("the gateway saw %d mismatches, want the first send's", got)
	}
	ran := 0
	for drained := false; !drained; {
		select {
		case c := <-rc.cellSeen:
			if c.path == exec {
				ran++
			}
		default:
			drained = true
		}
	}
	if ran != 1 {
		t.Fatalf("the cell's handler ran the call %d times, want 1", ran)
	}
	if got := rc.gw.cellGen.current().ID; got != cellID() {
		t.Fatalf("the gateway holds id %q after the call, want the cell's %q", got, cellID())
	}
}

// The recorder in startRemoteCell skips only a node's own deny poll, as a
// node sends it (cellCall.nodePoll). A user's call, or anything else at
// the same path, is still recorded.
func TestCellCallNodePoll(t *testing.T) {
	const (
		exec   = "/v1/sandboxes/sb-1/toolbox/process/execute"
		bearer = "Bearer avm_customer_user_token"
	)
	for _, tc := range []struct {
		name string
		c    cellCall
		poll bool
	}{
		{"the gateway's deny poll", cellCall{"gw-1", http.MethodGet, PublicInternalDeniedNodesPath, "", ""}, true},
		{"the worker's deny poll, relayed by the gateway", cellCall{"w-1", http.MethodGet, PublicInternalDeniedNodesPath, "", ""}, true},
		{"a user's exec", cellCall{"gw-1", http.MethodPost, exec, bearer, `{"command":"id"}`}, false},
		{"a user's path with no bearer", cellCall{"gw-1", http.MethodPost, exec, "", ""}, false},
		{"a user's GET with no bearer and no body", cellCall{"gw-1", http.MethodGet, "/v1/sandboxes/sb-1", "", ""}, false},
		{"the deny path with a user's bearer", cellCall{"gw-1", http.MethodGet, PublicInternalDeniedNodesPath, bearer, ""}, false},
		{"the deny path with a body", cellCall{"gw-1", http.MethodGet, PublicInternalDeniedNodesPath, "", `{"command":"id"}`}, false},
		{"the deny path, another method", cellCall{"gw-1", http.MethodPost, PublicInternalDeniedNodesPath, "", ""}, false},
		{"another internal path", cellCall{"gw-1", http.MethodPost, PublicInternalOwnedRecoveryPath, "", ""}, false},
	} {
		if got := tc.c.nodePoll(); got != tc.poll {
			t.Errorf("%s: nodePoll = %v, want %v", tc.name, got, tc.poll)
		}
	}
}

// Route-wall review round 3 N2 through the real link. A remote-mode
// gateway deletes a sandbox left on a deleted node with its own exact
// delete, carrying no user credential, and the cell's leader takes it
// because its own deny set holds the node: still named on it, or
// orphaned from it. A retry answers the same. The cell refuses the same
// delete, sent by the gateway, for a sandbox whose node still exists, and
// the gateway's own check refuses it before that.
func TestRemoteGatewayDeletesAbandonedSandboxThroughTheCell(t *testing.T) {
	rc := startRemoteCell(t, http.NotFoundHandler())
	ctx := context.Background()
	// The two v1 reads the gateway makes of the cell here, answered as the
	// cell's API answers them (pkg/api/v1): its deny set, and placements by
	// id, which the delete reads back after each round.
	rc.orch.internalServer.SetExtraHandler(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case PublicInternalDeniedNodesPath:
			resp, _ := rc.orch.DeniedNodes(0)
			_ = json.NewEncoder(w).Encode(resp)
		case PublicInternalPlacementsByIDsPath:
			var req placementsByIDsRequest
			_ = json.NewDecoder(r.Body).Decode(&req)
			_ = json.NewEncoder(w).Encode(rc.orch.PlacementsByIDs(req.IDs))
		default:
			http.NotFound(w, r)
		}
	}))
	denyNodeForTest(t, rc.orch, "w-gone")
	denyNodeForTest(t, rc.orch, "w-gone-2")
	abandonedPlace(t, rc.orch, "sb-left", "w-gone")
	abandonedPlace(t, rc.orch, "sb-orphan", "w-gone-2")
	applyRaftCommand(t, rc.orch, command{Op: opOrphanOwner, NodeID: "w-gone-2"})
	abandonedPlace(t, rc.orch, "sb-live", "w-1")
	if err := rc.gw.syncDenied(ctx); err != nil || !rc.gw.IsNodeDenied("w-gone") {
		t.Fatalf("the gateway's deny mirror: %v", err)
	}
	read := func(id string) Placement {
		t.Helper()
		got, err := rc.gw.AuthoritativePlacementsByIDs(ctx, []string{id})
		if err != nil || got[id].IncarnationID == "" {
			t.Fatalf("read %s through the link: %+v, %v", id, got, err)
		}
		return got[id]
	}
	d, ok := AbandonedDeleter(rc.gw)
	if !ok {
		t.Fatal("the remote gateway has no deleter")
	}
	// Round 4 R4-1: a worker runs tenant code. It has no deleter, and the
	// cell refuses the same delete from it, and from it with the volume
	// reclaims put on another node.
	if _, ok := AbandonedDeleter(rc.w); ok {
		t.Fatal("a remote worker has a deleter")
	}
	left := read("sb-left")
	if err := rc.w.DeletePlacementExact(ctx, "sb-left", left.OwnerNodeID, left.IncarnationID); !errors.Is(err, ErrPeerProposalRefused) {
		t.Fatalf("the cell took a worker's delete of a sandbox on a deleted node: %v", err)
	}
	if _, found := rc.orch.fsm.get("sb-left"); !found {
		t.Fatal("a worker deleted a sandbox on a deleted node")
	}
	for _, id := range []string{"sb-left", "sb-orphan"} {
		p := read(id)
		if err := d.DeleteAbandonedPlacement(ctx, p); err != nil {
			t.Fatalf("delete %s through the cell: %v", id, err)
		}
		if _, found := rc.orch.fsm.get(id); found {
			t.Fatalf("%s: the cell still holds the placement", id)
		}
		// A retry of the same delete, as after a lost answer.
		if err := d.DeleteAbandonedPlacement(ctx, p); err != nil {
			t.Fatalf("%s: the retry = %v, want the same answer", id, err)
		}
	}

	live := read("sb-live")
	if err := d.DeleteAbandonedPlacement(ctx, live); !errors.Is(err, ErrPlacementNotAbandoned) {
		t.Fatalf("the gateway's own check of a live sandbox = %v, want ErrPlacementNotAbandoned", err)
	}
	// A gateway whose deny view is wrong, or that lies, sends it anyway.
	// Round 5 R5-1: the cell says why, and it is not a role refusal.
	if err := rc.gw.DeletePlacementExact(ctx, "sb-live", "w-1", live.IncarnationID); !errors.Is(err, ErrAbandonedDeleteNotTaken) ||
		errors.Is(err, ErrPeerProposalRefused) || !strings.Contains(err.Error(), notTakenNodeNotDeleted) {
		t.Fatalf("the cell took the delete of a sandbox on a live node, or called it a role refusal: %v", err)
	}
	if _, found := rc.orch.fsm.get("sb-live"); !found {
		t.Fatal("the cell deleted a sandbox on a live node")
	}

	// Round 5 R5-2: a mass delete after a big node is deleted, all at once,
	// through the link and a real leader. Each delete's barrier is shared
	// with the deletes waiting beside it; every one lands.
	const mass = 24
	ps := make([]Placement, mass)
	for i := range ps {
		id := fmt.Sprintf("sb-mass-%d", i)
		abandonedPlace(t, rc.orch, id, "w-gone")
		ps[i] = read(id)
	}
	var wg sync.WaitGroup
	errs := make([]error, mass)
	for i := range ps {
		wg.Add(1)
		go func() {
			defer wg.Done()
			errs[i] = d.DeleteAbandonedPlacement(ctx, ps[i])
		}()
	}
	wg.Wait()
	for i, err := range errs {
		if err != nil {
			t.Fatalf("mass delete %d: %v", i, err)
		}
		if _, found := rc.orch.fsm.get(ps[i].SandboxID); found {
			t.Fatalf("mass delete %d: the cell still holds the placement", i)
		}
	}
}
