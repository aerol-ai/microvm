package e2b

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
	"github.com/aerol-ai/microvm/pkg/controlplane"
)

// Each E2B route that forwards (by path id, the kill, and /runtime by its
// header) hands this package's logger to clusterroute: a refusal that
// names no node to the caller names it in the node log.
func TestClusterWrapsLogWhatTheAnswerHides(t *testing.T) {
	t.Cleanup(clusterroute.ResetLogLimits)
	for _, tc := range []struct {
		name string
		stub *e2bOwnerForwardCluster
		hide string
	}{
		{"owner has no address", &e2bOwnerForwardCluster{owner: cluster.OwnerInfo{NodeID: "worker-7f3"}}, "worker-7f3"},
		{"owner lookup failed", &e2bOwnerForwardCluster{ownerErr: errors.New(`Post "https://10.0.3.17:7443/internal/owner": EOF`)}, "10.0.3.17"},
	} {
		var logs bytes.Buffer
		logger := slog.New(slog.NewTextHandler(&logs, nil))
		svc := service.New(config.Config{}, logger, nil, nil, nil, nil, nil, nil, nil)
		tc.stub.Noop = cluster.NewNoop("router", "http://router", "")
		svc.AttachCluster(tc.stub)
		mux := http.NewServeMux()
		RegisterRoutes(mux, Deps{Service: svc, Logger: logger, Auth: func(next http.Handler) http.Handler {
			return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				next.ServeHTTP(w, r.WithContext(controlplane.ContextWithAccess(r.Context(), controlplane.Access{Fleet: true})))
			})
		}})
		runtime := httptest.NewRequest(http.MethodGet, RuntimePath+"/process", nil)
		runtime.Header.Set("E2b-Sandbox-Id", "sb-1")
		for route, req := range map[string]*http.Request{
			"get":     httptest.NewRequest(http.MethodGet, PathPrefix+"/sandboxes/sb-1", nil),
			"kill":    httptest.NewRequest(http.MethodDelete, PathPrefix+"/sandboxes/sb-1", nil),
			"runtime": runtime,
		} {
			clusterroute.ResetLogLimits()
			logs.Reset()
			rr := httptest.NewRecorder()
			mux.ServeHTTP(rr, req)
			if rr.Code != http.StatusServiceUnavailable || strings.Contains(rr.Body.String(), tc.hide) {
				t.Errorf("%s, %s: answer %d %s, want 503 without %q", tc.name, route, rr.Code, rr.Body.String(), tc.hide)
			}
			if !strings.Contains(logs.String(), tc.hide) {
				t.Errorf("%s, %s: log %q lacks %q", tc.name, route, logs.String(), tc.hide)
			}
		}
	}
	t.Run("snapshot wrap", snapshotWrapLogsWhatTheAnswerHides)
}

// The E2B template (snapshot) wrap hands this package's logger to
// clusterroute too: a template whose node is down answers with no node,
// and the log names the node and the snapshot.
func snapshotWrapLogsWhatTheAnswerHides(t *testing.T) {
	clusterroute.ResetLogLimits()
	t.Cleanup(clusterroute.ResetLogLimits)
	var logs bytes.Buffer
	logger := slog.New(slog.NewTextHandler(&logs, nil))
	svc := service.New(config.Config{}, logger, nil, nil, nil, nil, nil, nil, nil)
	svc.AttachCluster(&snapRouteStub{
		Noop:    cluster.NewNoop("self", "", ""),
		home:    "worker-7f3",
		members: []cluster.Member{{NodeID: "worker-7f3", Alive: false}},
	})
	h := &handlers{deps: Deps{Service: svc, Logger: logger}}
	id := snapshotIDFromName("team/my-snap:default")
	req := httptest.NewRequest(http.MethodDelete, "/e2b/templates/"+id, nil)
	req.SetPathValue("id", id)
	rr := httptest.NewRecorder()
	h.snapshotForwardWrap(http.HandlerFunc(func(http.ResponseWriter, *http.Request) { t.Fatal("local handler ran") })).ServeHTTP(rr, req)
	if rr.Code != http.StatusServiceUnavailable || strings.Contains(rr.Body.String(), "worker-7f3") {
		t.Fatalf("answer %d %s, want 503 without the node", rr.Code, rr.Body.String())
	}
	if !strings.Contains(logs.String(), "snapshot=team/my-snap:default node=worker-7f3") {
		t.Fatalf("log %q lacks the snapshot and the node", logs.String())
	}
}
