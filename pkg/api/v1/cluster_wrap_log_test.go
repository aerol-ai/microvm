package v1

import (
	"bytes"
	"errors"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/aerol-ai/microvm/internal/cluster"
	"github.com/aerol-ai/microvm/internal/config"
	"github.com/aerol-ai/microvm/internal/service"
	"github.com/aerol-ai/microvm/pkg/api/clusterroute"
)

// Each v1 wrap hands this package's logger to clusterroute: a refusal that
// names no node to the caller names it in the node log. Without the
// logger the operator would lose the node, and the lookup error with it.
func TestClusterWrapsLogWhatTheAnswerHides(t *testing.T) {
	t.Cleanup(clusterroute.ResetLogLimits)
	wraps := func(h *handlers) map[string]func(http.Handler) http.Handler {
		return map[string]func(http.Handler) http.Handler{"forward": h.clusterForwardWrap, "destroy": h.clusterDestroyForwardWrap}
	}
	for _, tc := range []struct {
		name string
		stub *ownerOfStubCluster
		hide string
	}{
		{"owner has no address", &ownerOfStubCluster{owner: cluster.OwnerInfo{NodeID: "worker-7f3"}}, "worker-7f3"},
		{"owner lookup failed", &ownerOfStubCluster{err: errors.New(`Post "https://10.0.3.17:7443/internal/owner": EOF`)}, "10.0.3.17"},
	} {
		var logs bytes.Buffer
		logger := slog.New(slog.NewTextHandler(&logs, nil))
		svc := service.New(config.Config{}, logger, nil, nil, nil, nil, nil, nil, nil)
		tc.stub.Noop = cluster.NewNoop("node-a", "http://node-a", "")
		svc.AttachCluster(tc.stub)
		h := &handlers{deps: Deps{Service: svc, Logger: logger}}
		for wrapName, wrap := range wraps(h) {
			clusterroute.ResetLogLimits()
			logs.Reset()
			req := httptest.NewRequest(http.MethodGet, "/v1/sandboxes/sb-1", nil)
			req.SetPathValue("id", "sb-1")
			rr := httptest.NewRecorder()
			wrap(http.HandlerFunc(func(http.ResponseWriter, *http.Request) { t.Fatal("local handler ran") })).ServeHTTP(rr, req)
			if rr.Code != http.StatusServiceUnavailable || strings.Contains(rr.Body.String(), tc.hide) {
				t.Errorf("%s, %s: answer %d %s, want 503 without %q", tc.name, wrapName, rr.Code, rr.Body.String(), tc.hide)
			}
			if !strings.Contains(logs.String(), tc.hide) {
				t.Errorf("%s, %s: log %q lacks %q", tc.name, wrapName, logs.String(), tc.hide)
			}
		}
	}
	t.Run("snapshot wrap", snapshotWrapLogsWhatTheAnswerHides)
}

// The v1 snapshot wrap hands this package's logger to clusterroute too: a
// snapshot whose node is down answers with no node, and the log names the
// node and the snapshot.
func snapshotWrapLogsWhatTheAnswerHides(t *testing.T) {
	clusterroute.ResetLogLimits()
	t.Cleanup(clusterroute.ResetLogLimits)
	h, _ := newClusterCreateHarness(t, &apiRecordingRuntime{}, cluster.NewNoop("self", "", ""))
	var logs bytes.Buffer
	h.deps.Logger = slog.New(slog.NewTextHandler(&logs, nil))
	h.deps.Service.AttachCluster(&v1SnapRouteStub{
		Noop:    cluster.NewNoop("self", "", ""),
		home:    "worker-7f3",
		members: []cluster.Member{{NodeID: "worker-7f3", Alive: false}},
	})
	req := httptest.NewRequest(http.MethodGet, "/v1/snapshots/snap-a", nil)
	req.SetPathValue("id", "snap-a")
	rr := httptest.NewRecorder()
	h.snapshotForwardWrap(http.HandlerFunc(func(http.ResponseWriter, *http.Request) { t.Fatal("local handler ran") })).ServeHTTP(rr, req)
	if rr.Code != http.StatusServiceUnavailable || strings.Contains(rr.Body.String(), "worker-7f3") {
		t.Fatalf("answer %d %s, want 503 without the node", rr.Code, rr.Body.String())
	}
	if !strings.Contains(logs.String(), "snapshot=snap-a node=worker-7f3") {
		t.Fatalf("log %q lacks the snapshot and the node", logs.String())
	}
}
