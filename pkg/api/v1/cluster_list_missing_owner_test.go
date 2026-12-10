package v1

import (
	"bytes"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/aerol-ai/microvm/internal/cluster"
	"github.com/aerol-ai/microvm/pkg/api/clusterlist"
)

// A list page whose sandboxes sit on an owner this node cannot ask (here a
// node gossip does not know) answers 200 with X-Cluster-List-Partial: true
// and no node name anywhere in the answer, because tenants never see node
// names. The owner goes to this node's log instead, so an operator can still
// find it.
func TestClusterListLogsOwnersItCouldNotAsk(t *testing.T) {
	clusterlist.ResetLogLimits()
	t.Cleanup(clusterlist.ResetLogLimits)
	stub := &placementPageStubCluster{
		Noop: cluster.NewNoop("node-a", "http://node-a", ""),
		pageResp: cluster.PlacementPageResponse{
			Authoritative: true,
			Placements:    []cluster.Placement{{SandboxID: "sb-far", OwnerNodeID: "worker-gone-7f3"}},
		},
	}
	h, _ := newClusterCreateHarness(t, &apiRecordingRuntime{}, stub)
	var logs bytes.Buffer
	h.deps.Logger = slog.New(slog.NewTextHandler(&logs, nil))

	rr := httptest.NewRecorder()
	h.clusterListWrap(rr, httptest.NewRequest(http.MethodGet, "/v1/sandboxes", nil))
	if rr.Code != http.StatusOK || rr.Header().Get(clusterlist.HeaderPartial) != "true" {
		t.Fatalf("answer = %d, partial %q; want 200 and a partial page", rr.Code, rr.Header().Get(clusterlist.HeaderPartial))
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
