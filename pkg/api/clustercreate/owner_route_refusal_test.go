package clustercreate

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/aerol-ai/microvm/internal/cluster"
	"github.com/aerol-ai/microvm/pkg/api/clusterroute"
	"github.com/aerol-ai/microvm/pkg/models"
)

// A keyed retry whose id another create already reserved goes to that
// reservation's node. When that node has no address yet, the create answers
// the fixed owner-address words through Prepare, with the same 503 as
// before, and the node goes to the log: tenants never see node names.
func TestPrepareKeyedRetryOwnerWithoutAddressNamesNoNode(t *testing.T) {
	prevWait := ownerCatchUpWait
	ownerCatchUpWait = 50 * time.Millisecond
	t.Cleanup(func() { ownerCatchUpWait = prevWait })
	stub := &clusterStub{
		Noop:         cluster.NewNoop("node-a", "http://node-a", ""),
		selectTarget: cluster.PlacementTarget{NodeID: "node-a", APIURL: "http://node-a", IsSelf: true},
		reserveErr:   cluster.ErrReservationConflict,
		owner:        cluster.OwnerInfo{NodeID: "worker-7f3"},
	}
	svc := testServiceWithCluster(stub)
	w := httptest.NewRecorder()
	var status int
	var message string
	_, ok := Prepare(w, httptest.NewRequest(http.MethodPost, "/v1/sandboxes", nil), svc, models.CreateSandboxRequest{Image: "alpine:3.20"},
		func(_ http.ResponseWriter, code int, _, msg string) { status, message = code, msg },
		PrepareOptions{PreferredSandboxID: "sb-fixed"})
	if ok || status != http.StatusServiceUnavailable || stub.forwards != 0 {
		t.Fatalf("Prepare = ok %v, status %d, forwards %d; want a 503 and no forward", ok, status, stub.forwards)
	}
	if message != clusterroute.OwnerAddressUnknownMessage || strings.Contains(message, "worker-7f3") {
		t.Fatalf("answer = %q, want %q", message, clusterroute.OwnerAddressUnknownMessage)
	}
}
