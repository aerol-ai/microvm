package daytona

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

// Each Daytona wrap hands this package's logger to clusterroute: a refusal
// that names no node to the caller names it in the node log.
func TestClusterWrapsLogWhatTheAnswerHides(t *testing.T) {
	t.Cleanup(clusterroute.ResetLogLimits)
	for _, tc := range []struct {
		name string
		stub *daytonaOwnerForwardCluster
		hide string
	}{
		{"owner has no address", &daytonaOwnerForwardCluster{owner: cluster.OwnerInfo{NodeID: "worker-7f3"}}, "worker-7f3"},
		{"owner lookup failed", &daytonaOwnerForwardCluster{ownerErr: errors.New(`Post "https://10.0.3.17:7443/internal/owner": EOF`)}, "10.0.3.17"},
	} {
		var logs bytes.Buffer
		logger := slog.New(slog.NewTextHandler(&logs, nil))
		svc := service.New(config.Config{}, logger, nil, nil, nil, nil, nil, nil, nil)
		tc.stub.Noop = cluster.NewNoop("router", "http://router", "")
		svc.AttachCluster(tc.stub)
		h := newHandlers(Deps{Service: svc, Logger: logger})
		for wrapName, wrap := range map[string]http.Handler{
			"forward": h.clusterForwardWrap("id", http.HandlerFunc(func(http.ResponseWriter, *http.Request) { t.Fatal("local handler ran") })),
			"destroy": h.clusterDestroyForwardWrap(http.HandlerFunc(func(http.ResponseWriter, *http.Request) { t.Fatal("local handler ran") })),
		} {
			clusterroute.ResetLogLimits()
			logs.Reset()
			req := httptest.NewRequest(http.MethodGet, "/sandbox/sb-1", nil)
			req.SetPathValue("id", "sb-1")
			req.SetPathValue("idOrName", "sb-1")
			rr := httptest.NewRecorder()
			wrap.ServeHTTP(rr, req)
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

// The Daytona snapshot wrap hands this package's logger to clusterroute
// too: a snapshot whose node is down answers with no node, and the log
// names the node and the snapshot.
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
	h := newHandlers(Deps{Service: svc, Logger: logger})
	req := httptest.NewRequest(http.MethodGet, "/daytona/snapshots/snap-a", nil)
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
