package cluster

import (
	"context"
	"expvar"
	"io"
	"net/http"
	"slices"
	"strings"
	"sync"
	"testing"

	"github.com/aerol-ai/microvm/internal/routetable"
)

// wallRefusals is every wall refusal so far, of either kind.
func wallRefusals() int64 {
	var n int64
	orchestratorCallsRefused.Do(func(kv expvar.KeyValue) {
		if inner, ok := kv.Value.(*expvar.Map); ok {
			inner.Do(func(kv expvar.KeyValue) {
				if v, ok := kv.Value.(*expvar.Int); ok {
					n += v.Value()
				}
			})
		}
	})
	return n
}

// wallRefusalsOf is the wall's count for one kind and route pattern.
func wallRefusalsOf(kind, pattern string) int64 {
	if inner, ok := orchestratorCallsRefused.Get(kind).(*expvar.Map); ok {
		if v, ok := inner.Get(pattern).(*expvar.Int); ok {
			return v.Value()
		}
	}
	return 0
}

// The refusal counter's labels are the kind and the route's pattern, and
// two first refusals of one kind at once lose neither count.
func TestRefuseOrchestratorCall(t *testing.T) {
	const pattern = "POST /test/refuse-orchestrator-call"
	noRole := wallRefusalsOf(wallRefusedNoRole, pattern)
	if RefuseOrchestratorCall(JoinRoleServer, pattern) != OrchestratorCallRefusedMessage ||
		RefuseOrchestratorCall("", pattern) != NoRoleCallRefusedMessage {
		t.Fatal("refusal texts")
	}
	// The first refusals of a kind race to make its map: drop the kind,
	// as on a fresh process (tests read the counter as deltas).
	orchestratorCallsRefused.Delete(wallRefusedOrchestrator)
	var wg sync.WaitGroup
	for range 8 {
		wg.Go(func() { RefuseOrchestratorCall("mixed", pattern) })
	}
	wg.Wait()
	if got := wallRefusalsOf(wallRefusedOrchestrator, pattern); got != 8 {
		t.Fatalf("counted %d of 8", got)
	}
	if wallRefusalsOf(wallRefusedNoRole, pattern)-noRole != 1 {
		t.Fatal("the no-role refusal was not counted apart")
	}
}

func TestOrchestratorPeerRole(t *testing.T) {
	for role, want := range map[string]bool{
		JoinRoleWorker:  false,
		JoinRoleIngress: false,
		JoinRoleServer:  true,
		"":              true, // a certificate that names no role, or two
		"mixed":         true,
	} {
		if got := OrchestratorPeerRole(role); got != want {
			t.Errorf("OrchestratorPeerRole(%q) = %v, want %v", role, got, want)
		}
	}
}

// The listing the route-table test walks is the listeners' own
// registration, and every pattern in it has a row.
func TestListenerRoutesHaveRows(t *testing.T) {
	for _, tc := range []struct {
		listener routetable.Listener
		got      []string
		want     []string
	}{
		{routetable.Internal, InternalListenerRoutes(), []string{
			"GET " + InternalCellGenerationPath, "POST " + InternalAPIPath, "GET " + InternalReadIndexPath, "POST " + InternalCapacityPushPath, "POST " + InternalEdgeStatePath, "/",
		}},
		{routetable.Join, JoinListenerRoutes(), []string{
			"GET " + JoinClusterInfoPath, "POST " + JoinPath, "POST " + JoinPreflightPath, "POST " + JoinByCertPath, "/",
		}},
	} {
		if !slices.Equal(tc.got, tc.want) {
			t.Errorf("%s routes = %v, want %v", tc.listener, tc.got, tc.want)
		}
		for _, p := range tc.got {
			if _, ok := routetable.Lookup(tc.listener, p); !ok {
				t.Errorf("%s %q has no routetable row", tc.listener, p)
			}
		}
	}
}

// The wall on the internal listener's own routes: with it on, an
// orchestrator node (a server, or a certificate whose role is unclear) is
// refused on every route but the catch-all, which hands the call to the
// API handler and its own wall. The customer's gateways and workers are
// served as before, and with the wall off nothing changes for anyone.
func TestInternalListenerWall(t *testing.T) {
	peers := map[string]string{
		"node-1": JoinRoleWorker, // the listener
		"orch-1": JoinRoleServer,
		"old-1":  "",
		"gw-1":   JoinRoleIngress,
		"w-2":    JoinRoleWorker,
	}
	certs := linkTestTLS(t, peers)
	applied := 0
	is, err := startInternalServer("127.0.0.1:0", certs["node-1"], func(context.Context, []byte) error { applied++; return nil }, nil)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = is.Close() })
	is.SetPeerAuthorizer(func(string) bool { return true })
	is.SetReadIndexHandler(func(context.Context) (uint64, error) { return 7, nil })
	is.SetExtraHandler(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { _, _ = io.WriteString(w, "api handler") }))

	routes := []struct {
		method, path string
		served       int // the status when the wall lets the call through
	}{
		{http.MethodPost, InternalAPIPath, http.StatusNoContent},
		{http.MethodGet, InternalReadIndexPath, http.StatusOK},
		// No push handler on this node: the route answers 404 itself.
		{http.MethodPost, InternalCapacityPushPath, http.StatusNotFound},
		{http.MethodGet, "/v1/sandboxes/sb-1", http.StatusOK},
	}
	for _, wall := range []bool{false, true} {
		is.SetOrchestratorWall(wall)
		for peer, role := range peers {
			if peer == "node-1" {
				continue
			}
			client := &http.Client{Transport: newInternalTransport(certs[peer].clientConfig())}
			for _, rt := range routes {
				walled := wall && OrchestratorPeerRole(role) && rt.path != "/v1/sandboxes/sb-1"
				// A certificate with no role gets its own text and count.
				kind, text := wallRefusedOrchestrator, OrchestratorCallRefusedMessage
				if role == "" {
					kind, text = wallRefusedNoRole, NoRoleCallRefusedMessage
				}
				pattern := rt.method + " " + rt.path
				before, labelled := wallRefusals(), wallRefusalsOf(kind, pattern)
				req, _ := http.NewRequest(rt.method, "https://"+is.Addr()+rt.path, strings.NewReader("{}"))
				resp, err := client.Do(req)
				if err != nil {
					t.Fatalf("wall %v, %s %s %s: %v", wall, peer, rt.method, rt.path, err)
				}
				body, _ := io.ReadAll(resp.Body)
				resp.Body.Close()
				want, moved := rt.served, int64(0)
				if walled {
					want, moved = http.StatusMisdirectedRequest, 1
				}
				if resp.StatusCode != want {
					t.Errorf("wall %v, %s (%q) %s %s = %d %q, want %d", wall, peer, role, rt.method, rt.path, resp.StatusCode, body, want)
				}
				if walled && !strings.Contains(string(body), text) {
					t.Errorf("wall %v, %s %s: body %q, want %q", wall, peer, rt.path, body, text)
				}
				if got := wallRefusals() - before; got != moved {
					t.Errorf("wall %v, %s %s: refusal counter moved by %d, want %d", wall, peer, rt.path, got, moved)
				}
				if got := wallRefusalsOf(kind, pattern) - labelled; got != moved {
					t.Errorf("wall %v, %s %s: counted %d under (%s, %s), want %d", wall, peer, rt.path, got, kind, pattern, moved)
				}
			}
		}
	}
	// Every peer with the wall off, and the two data-plane peers with it on.
	if applied != 4+2 {
		t.Fatalf("apply handler ran %d times, want 6", applied)
	}

	// The peer checks still come first: an unauthorized orchestrator node
	// is told 403, not that the route is walled.
	is.SetPeerAuthorizer(func(id string) bool { return id != "orch-1" })
	client := &http.Client{Transport: newInternalTransport(certs["orch-1"].clientConfig())}
	resp, err := client.Post("https://"+is.Addr()+InternalAPIPath, "application/json", strings.NewReader("{}"))
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusForbidden {
		t.Fatalf("an orchestrator node out of membership = %d, want 403", resp.StatusCode)
	}

	// A nil listener ignores the setting.
	var none *internalServer
	none.SetOrchestratorWall(true)
}
