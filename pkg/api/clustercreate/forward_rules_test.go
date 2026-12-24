package clustercreate

import (
	"context"
	"expvar"
	"net/http"
	"net/http/httptest"
	"strconv"
	"testing"

	"github.com/aerol-ai/microvm/internal/cluster"
	"github.com/aerol-ai/microvm/pkg/controlplane"
	"github.com/aerol-ai/microvm/pkg/models"
)

// unforwardedRefusals reads one reason of unforwardedCreateRefused.
func unforwardedRefusals(reason string) int64 {
	m, _ := expvar.Get("aerolvm_cluster_create_unforwarded_refused_total").(*expvar.Map)
	if v, ok := m.Get(reason).(*expvar.Int); ok {
		return v.Value()
	}
	return 0
}

// A create is checked against the caller the edge authenticated before
// anything is reserved or forwarded: a caller who is not host-capable gets
// the target node's answer here, and the target never sees the create.
func TestPrepareChecksHostPowersAtTheEdge(t *testing.T) {
	runner := controlplane.Access{Role: controlplane.RoleRunner,
		Principal: controlplane.Principal{Kind: controlplane.PrincipalToken, ID: "tok_7Hq2"},
		Identity:  controlplane.Identity{OwnerRef: controlplane.TeamOwnerRef("payments")}}
	mount := []models.MountSpec{{Type: models.MountTypeNFS, Source: "10.0.0.5:/exports", Target: "/mnt/x"}}
	for _, tc := range []struct {
		name    string
		access  controlplane.Access
		req     models.CreateSandboxRequest
		refused int
	}{
		{"a team runner's raw mount", runner, models.CreateSandboxRequest{Image: "alpine:3.20", Mounts: mount}, http.StatusForbidden},
		{"a team runner's file:// bundle", runner, models.CreateSandboxRequest{Runtime: models.RuntimeIsolate, ModuleRef: "file:///etc/passwd"}, http.StatusBadRequest},
		{"the operator's raw mount", controlplane.OperatorAccess(), models.CreateSandboxRequest{Image: "alpine:3.20", Mounts: mount}, 0},
		{"a team runner with no raw mount", runner, models.CreateSandboxRequest{Image: "alpine:3.20"}, 0},
	} {
		stub := &clusterStub{
			Noop:         cluster.NewNoop("node-a", "http://node-a", ""),
			selectTarget: cluster.PlacementTarget{NodeID: "node-b", APIURL: "http://node-b", InternalURL: "https://node-b"},
		}
		svc := testServiceWithCluster(stub)
		r := httptest.NewRequest(http.MethodPost, "/v1/sandboxes", nil)
		r = r.WithContext(controlplane.ContextWithAccess(context.Background(), tc.access))
		w := httptest.NewRecorder()
		status := 0
		Prepare(w, r, svc, tc.req, func(_ http.ResponseWriter, code int, _, _ string) { status = code }, PrepareOptions{})
		if tc.refused != 0 {
			if status != tc.refused || len(stub.reserveCalls) != 0 || stub.forwards != 0 {
				t.Errorf("%s: status %d after %d reserves and %d forwards, want %d before either", tc.name, status, len(stub.reserveCalls), stub.forwards, tc.refused)
			}
			continue
		}
		if status != 0 || len(stub.reserveCalls)+stub.forwards == 0 {
			t.Errorf("%s: status %d, %d reserves, %d forwards; want it placed", tc.name, status, len(stub.reserveCalls), stub.forwards)
		}
	}
}

// Who runs a create is decided on the forward: a node principal with no
// forward marker never creates, and a create target pair counts only on a
// forward. A local tool's call the edge forwarded for it (marker and node
// caller) goes on.
func TestPrepareTakesNodeCreatesOnlyFromAForward(t *testing.T) {
	node := controlplane.NodeAccess("node-z", controlplane.NodeRoleServer)
	runner := controlplane.Access{Role: controlplane.RoleRunner,
		Principal: controlplane.Principal{Kind: controlplane.PrincipalToken, ID: "tok_7Hq2"},
		Identity:  controlplane.Identity{OwnerRef: controlplane.TeamOwnerRef("payments")}}
	for _, tc := range []struct {
		name    string
		access  controlplane.Access
		header  map[string]string
		status  int
		reason  string
		allowed bool
	}{
		{name: "a node as itself", access: node, status: http.StatusForbidden, reason: "node_create"},
		{name: "a node as itself, naming a create target", access: node,
			header: map[string]string{HeaderTarget: "node-a", HeaderID: "sb-x"}, status: http.StatusForbidden, reason: "node_create"},
		// The marker counts only as auth reads it ("1"), so a node that is
		// itself by auth's rule is itself here too.
		{name: "a node with a marker auth does not take", access: node,
			header: map[string]string{cluster.HeaderForwarded: "true"}, status: http.StatusForbidden, reason: "node_create"},
		{name: "a user naming a create target with no forward", access: runner,
			header: map[string]string{HeaderTarget: "node-a", HeaderID: "sb-x"}, status: http.StatusBadRequest, reason: "create_target"},
		{name: "a user naming only a create id with no forward", access: runner,
			header: map[string]string{HeaderID: "sb-x"}, status: http.StatusBadRequest, reason: "create_target"},
		{name: "a forward the edge speaks for", access: node,
			header: map[string]string{cluster.HeaderForwarded: "1", HeaderTarget: "node-a", HeaderID: "sb-x"}, allowed: true},
		{name: "a user's forward", access: runner,
			header: map[string]string{cluster.HeaderForwarded: "1", HeaderTarget: "node-a", HeaderID: "sb-x"}, allowed: true},
	} {
		stub := &clusterStub{Noop: cluster.NewNoop("node-a", "http://node-a", "")}
		svc := testServiceWithCluster(stub)
		r := httptest.NewRequest(http.MethodPost, "/v1/sandboxes", nil)
		for k, v := range tc.header {
			r.Header.Set(k, v)
		}
		r = r.WithContext(controlplane.ContextWithAccess(context.Background(), tc.access))
		before := unforwardedRefusals(tc.reason)
		status := 0
		decision, ok := Prepare(httptest.NewRecorder(), r, svc, models.CreateSandboxRequest{Image: "alpine:3.20"},
			func(_ http.ResponseWriter, code int, _, _ string) { status = code }, PrepareOptions{})
		if tc.allowed {
			if !ok || decision.ReservationID != "sb-x" {
				t.Errorf("%s: ok=%v reservation %q status %d, want the forward's create", tc.name, ok, decision.ReservationID, status)
			}
			continue
		}
		if ok || status != tc.status {
			t.Errorf("%s: ok=%v status %d, want %d", tc.name, ok, status, tc.status)
		}
		if got := unforwardedRefusals(tc.reason) - before; got != 1 {
			t.Errorf("%s: %s refusals counted %s, want 1", tc.name, tc.reason, strconv.FormatInt(got, 10))
		}
	}
}
