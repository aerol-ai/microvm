package cluster_test

import (
	"io"
	"log/slog"
	"net/http"
	"path/filepath"
	"strings"
	"testing"

	"github.com/aerol-ai/microvm/internal/cluster"
	"github.com/aerol-ai/microvm/internal/config"
	"github.com/aerol-ai/microvm/internal/service"
	"github.com/aerol-ai/microvm/internal/store"
	"github.com/aerol-ai/microvm/pkg/api"
)

// The data-route wall end to end (route-wall review P3). The pkg/api tests
// set r.TLS by hand; here the orchestrator node's own certificate crosses
// the gateway's relay to the worker's internal listener, which hands the
// call to the worker's real API handler, as pkg/daemon wires it. The wall
// must read the cell's role from that certificate and refuse exec, let an
// allow-listed command through, and leave the customer's gateway alone.
func TestRouteWallThroughTheLink(t *testing.T) {
	logger := slog.New(slog.NewTextHandler(io.Discard, nil))
	cfg := config.Config{EnableCluster: true, NodeRole: config.NodeRoleWorker, ClusterOrchestratorRemote: true}
	st, err := store.Open(filepath.Join(t.TempDir(), "w-1.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = st.Close() })
	svc := service.New(cfg, logger, st, nil, nil, nil, nil, nil, nil)
	srv := api.NewServer(logger, svc, nil, nil, cfg, "", nil)
	fromCell, fromGateway, worker, agent := cluster.RemoteCellForTest(t, srv.Handler())
	svc.AttachCluster(agent)

	call := func(c *http.Client, method, path, bearer string) (int, string) {
		t.Helper()
		req, err := http.NewRequest(method, worker+path, strings.NewReader(`{"command":"id"}`))
		if err != nil {
			t.Fatal(err)
		}
		if bearer != "" {
			req.Header.Set("Authorization", "Bearer "+bearer)
		}
		resp, err := c.Do(req)
		if err != nil {
			t.Fatalf("%s %s: %v", method, path, err)
		}
		defer resp.Body.Close()
		body, _ := io.ReadAll(resp.Body)
		return resp.StatusCode, string(body)
	}
	const exec = "/v1/sandboxes/sb-1/toolbox/process/execute"
	// The refusal is counted under the route's pattern, not its path.
	const execRoute = "/v1/sandboxes/{id}/toolbox/{path...}"
	before, labelled := cluster.WallRefusalsForTest(), cluster.WallRefusalsOfForTest("orchestrator", execRoute)
	// Exec from the cell stops at the wall, with a token or with the
	// cell's certificate alone.
	for _, bearer := range []string{"some-token-the-cell-holds", ""} {
		if code, body := call(fromCell, http.MethodPost, exec, bearer); code != http.StatusMisdirectedRequest || !strings.Contains(body, "call a gateway") {
			t.Fatalf("exec from the cell (bearer %q) = %d %s, want the wall's 421", bearer, code, body)
		}
	}
	// A command on the allow-list passes, on the certificate alone.
	if code, body := call(fromCell, http.MethodGet, cluster.PublicInternalAuditExportPath, ""); code != http.StatusOK {
		t.Fatalf("an allow-listed command from the cell = %d %s, want 200", code, body)
	}
	if code, body := call(fromGateway, http.MethodPost, exec, ""); code == http.StatusMisdirectedRequest {
		t.Fatalf("exec from the customer's gateway was walled: %s", body)
	}
	if got := cluster.WallRefusalsForTest() - before; got != 2 {
		t.Fatalf("the wall counted %d refusals, want 2", got)
	}
	if got := cluster.WallRefusalsOfForTest("orchestrator", execRoute) - labelled; got != 2 {
		t.Fatalf("counted %d under %q, want 2", got, execRoute)
	}
}
