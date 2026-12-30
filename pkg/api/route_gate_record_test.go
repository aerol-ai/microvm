package api

import (
	"context"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"testing"
	"time"

	"github.com/aerol-ai/microvm/internal/config"
	"github.com/aerol-ai/microvm/internal/service"
	"github.com/aerol-ai/microvm/internal/store"
)

// The wall records each command the cell sends on a row that admits it,
// before the handler runs (R2b, internal/actionlogmatch): not a read, not
// a call from anyone else, and not a call it refuses. Its call counts only
// from a server's certificate. The certificate is read only for a refused
// row or a command it records, so a read and every route with no recorder
// cost nothing more.
func TestWallRecordsTheCellsCommands(t *testing.T) {
	type call struct {
		method, route string
		fromServer    bool
	}
	var recorded []call
	checks := 0
	cell := true
	role := config.NodeRoleServer
	ran := 0
	g := routeGate{
		next:    http.HandlerFunc(func(http.ResponseWriter, *http.Request) { ran++ }),
		pattern: "POST /v1/cluster/nodes/{id}/move",
		fromOrchestrator: func(*http.Request) (string, bool) {
			checks++
			return role, cell
		},
		orchestratorOK: true,
		recordCommand: func(r *http.Request, route string, fromServer bool) {
			recorded = append(recorded, call{r.Method, route, fromServer})
		},
	}
	serve := func(g routeGate, method string) int {
		rec := httptest.NewRecorder()
		g.ServeHTTP(rec, httptest.NewRequest(method, "/v1/cluster/nodes/w-1/move", nil))
		return rec.Code
	}

	if serve(g, http.MethodPost) != http.StatusOK || len(recorded) != 1 || recorded[0] != (call{http.MethodPost, g.pattern, true}) || ran != 1 {
		t.Fatalf("the cell's command: recorded %v, ran %d", recorded, ran)
	}
	// A walled caller whose role the wall cannot tell is recorded, but its
	// call is not taken.
	role = ""
	if serve(g, http.MethodPost) != http.StatusOK || len(recorded) != 2 || recorded[1] != (call{http.MethodPost, g.pattern, false}) {
		t.Fatalf("a caller of no known role: recorded %v", recorded)
	}
	recorded, checks, role = recorded[:1], 1, config.NodeRoleServer
	for _, m := range []string{http.MethodGet, http.MethodHead} {
		if serve(g, m) != http.StatusOK || len(recorded) != 1 || checks != 1 {
			t.Fatalf("a read was recorded or checked: %v, %d checks", recorded, checks)
		}
	}
	cell = false
	if serve(g, http.MethodPost) != http.StatusOK || len(recorded) != 1 || checks != 2 {
		t.Fatalf("another node's call was recorded: %v", recorded)
	}
	cell = true
	refused := g
	refused.orchestratorOK = false
	if code := serve(refused, http.MethodPost); code != http.StatusMisdirectedRequest || len(recorded) != 1 {
		t.Fatalf("a refused call: %d, recorded %v", code, recorded)
	}
	quiet := g
	quiet.recordCommand = nil
	checks = 0
	if serve(quiet, http.MethodPost) != http.StatusOK || checks != 0 {
		t.Fatalf("with no recorder the certificate was read %d times", checks)
	}
}

// On a remote node with a service, every route behind the wall records
// into that service; with none, nothing does.
func TestWallRecordsIntoTheService(t *testing.T) {
	st, err := store.Open(filepath.Join(t.TempDir(), "state.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = st.Close() })
	cfg := remoteNode(config.NodeRoleWorker)
	svc := service.New(cfg, discardLogger(), st, nil, nil, nil, nil, nil, nil)
	routes := registeredRoutes(t, NewServer(discardLogger(), svc, nil, nil, cfg, "pat-token", nil))
	gate, ok := routes["POST /v1/cluster/nodes/{id}/move"].(routeGate)
	if !ok || gate.recordCommand == nil || !gate.orchestratorOK {
		t.Fatalf("the move route's gate = %+v", gate)
	}
	gate.recordCommand(httptest.NewRequest(http.MethodPost, "/v1/cluster/nodes/w-1/move", nil), "POST /v1/cluster/nodes/{id}/move", true)
	if recs, err := st.PendingCellCommands(context.Background(), time.Now().Add(time.Hour), 0, 10); err != nil || len(recs) != 1 {
		t.Fatalf("records = %+v, %v", recs, err)
	}
	for pattern, h := range registeredRoutes(t, NewServer(discardLogger(), nil, nil, nil, cfg, "pat-token", nil)) {
		if g, ok := h.(routeGate); ok && g.recordCommand != nil {
			t.Fatalf("%q records with no service", pattern)
		}
	}
	// A single node and a flat cluster have no wall, so nothing records.
	for name, cfg := range map[string]config.Config{
		"single node":  {},
		"flat cluster": {EnableCluster: true, NodeRole: config.NodeRoleWorker},
	} {
		svc := service.New(cfg, discardLogger(), st, nil, nil, nil, nil, nil, nil)
		for pattern, h := range registeredRoutes(t, NewServer(discardLogger(), svc, nil, nil, cfg, "pat-token", nil)) {
			if g, ok := h.(routeGate); ok && g.recordCommand != nil {
				t.Fatalf("%s: %q records", name, pattern)
			}
		}
	}
}
