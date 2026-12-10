package runloop

import (
	"bytes"
	"log/slog"
	"net/http"
	"strings"
	"testing"

	"github.com/aerol-ai/microvm/internal/cluster"
	"github.com/aerol-ai/microvm/pkg/api/clusterlist"
)

// A devbox page that needs an owner this node cannot ask answers a
// retryable 503 with X-Cluster-List-Partial: true, and names the owner in
// neither the headers nor the body (tenants never see node names). The
// owner is in this node's log.
func TestListDevboxesLogsOwnersItCouldNotAsk(t *testing.T) {
	clusterlist.ResetLogLimits()
	t.Cleanup(clusterlist.ResetLogLimits)
	env := newTestEnv(t)
	var logs bytes.Buffer
	env.h.deps.Logger = slog.New(slog.NewTextHandler(&logs, nil))
	env.svc.AttachCluster(&mockCluster{page: cluster.PlacementPageResponse{
		Authoritative: true,
		Placements:    []cluster.Placement{{SandboxID: "sb-ghost", OwnerNodeID: "worker-gone-7f3"}},
	}})
	rr := env.do(t, http.MethodGet, "", nil, nil)
	expectStatus(t, rr, http.StatusServiceUnavailable)
	if rr.Header().Get(clusterlist.HeaderPartial) != "true" {
		t.Fatalf("partial = %q, want true", rr.Header().Get(clusterlist.HeaderPartial))
	}
	for name, values := range rr.Header() {
		if strings.Contains(strings.Join(values, ","), "worker-gone-7f3") {
			t.Fatalf("header %s names the owner: %v", name, values)
		}
	}
	if strings.Contains(rr.Body.String(), "worker-gone-7f3") {
		t.Fatalf("body names the owner: %s", rr.Body.String())
	}
	if !strings.Contains(logs.String(), "owners this page needs could not be asked") || !strings.Contains(logs.String(), "worker-gone-7f3") {
		t.Fatalf("log = %q, want a line naming worker-gone-7f3", logs.String())
	}
}
