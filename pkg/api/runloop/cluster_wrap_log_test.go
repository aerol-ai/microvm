package runloop

import (
	"bytes"
	"errors"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/aerol-ai/microvm/internal/cluster"
	"github.com/aerol-ai/microvm/internal/service"
	"github.com/aerol-ai/microvm/pkg/api/clusterroute"
)

// Each Runloop wrap hands this package's logger to clusterroute: a refusal
// that names no node to the caller names it in the node log.
func TestClusterWrapsLogWhatTheAnswerHides(t *testing.T) {
	t.Cleanup(clusterroute.ResetLogLimits)
	for _, tc := range []struct {
		name string
		mc   *mockCluster
		hide string
	}{
		{"owner has no address", &mockCluster{owner: cluster.OwnerInfo{NodeID: "worker-7f3"}}, "worker-7f3"},
		{"owner lookup failed", &mockCluster{ownerErr: errors.New(`Post "https://10.0.3.17:7443/internal/owner": EOF`)}, "10.0.3.17"},
	} {
		var logs bytes.Buffer
		svc := &service.Service{}
		svc.AttachCluster(tc.mc)
		h := &handlers{deps: Deps{Service: svc, Logger: slog.New(slog.NewTextHandler(&logs, nil))}}
		local := http.HandlerFunc(func(http.ResponseWriter, *http.Request) { t.Fatal("local handler ran") })
		for wrapName, wrap := range map[string]http.Handler{"forward": h.clusterForwardWrap(local), "shutdown": h.clusterShutdownForwardWrap(local)} {
			clusterroute.ResetLogLimits()
			logs.Reset()
			req := httptest.NewRequest(http.MethodGet, "/", nil)
			req.SetPathValue("id", "sb-1")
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
}
