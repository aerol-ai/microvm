package v1

import (
	"bytes"
	"errors"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"testing"

	"github.com/aerol-ai/microvm/internal/cluster"
	"github.com/aerol-ai/microvm/internal/config"
	"github.com/aerol-ai/microvm/internal/service"
	"github.com/aerol-ai/microvm/pkg/secrets"
	"github.com/aerol-ai/microvm/pkg/upgradewire"
)

// The customer's operator reports its release on the leader. A report that
// moves the record is audited; a repeat (the leader writes nothing) is
// not, so the action log holds changes, not every pass.
func TestReportOperatorVersionRoute(t *testing.T) {
	ciph, err := secrets.NewCipher("", filepath.Join(t.TempDir(), "key"))
	if err != nil {
		t.Fatal(err)
	}
	svc := service.New(config.Config{EnableCluster: true}, slog.New(slog.NewTextHandler(io.Discard, nil)), nil, nil, nil, nil, ciph, nil, nil)
	stub := newUpgradeStub()
	svc.AttachCluster(stub)
	var logs bytes.Buffer
	h := &handlers{deps: Deps{Service: svc, Logger: slog.New(slog.NewTextHandler(&logs, nil))}}
	call := func(body string) *httptest.ResponseRecorder {
		rr := httptest.NewRecorder()
		h.clusterReportOperatorVersion(rr, httptest.NewRequest(http.MethodPost, upgradewire.ClusterUpgradeOperatorPath, strings.NewReader(body)))
		return rr
	}
	for _, tc := range []struct {
		name, body string
		changed    bool
		err        error
		code       int
		want       string
		audited    bool
	}{
		{name: "a new version", body: `{"version":"v0.8.0"}`, changed: true, code: http.StatusOK, want: `"changed":true`, audited: true},
		{name: "the same version again", body: `{"version":"v0.8.0"}`, code: http.StatusOK, want: `"version":"v0.8.0"`},
		{name: "a broken body", body: `{`, code: http.StatusBadRequest, want: "bad_request"},
		{name: "below the cluster version", body: `{"version":"v0.8.0"}`, err: cluster.ErrClusterVersion, code: http.StatusConflict, want: "cluster_version", audited: true},
		{name: "a leader change", body: `{"version":"v0.8.0"}`, err: cluster.ErrNotLeader, code: http.StatusServiceUnavailable, want: "not_leader", audited: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			logs.Reset()
			stub.opVersion, stub.opChanged, stub.err = "", tc.changed, tc.err
			rr := call(tc.body)
			if rr.Code != tc.code || !strings.Contains(rr.Body.String(), tc.want) {
				t.Fatalf("= %d %s", rr.Code, rr.Body.String())
			}
			if tc.code != http.StatusBadRequest && stub.opVersion != "v0.8.0" {
				t.Fatalf("leader got %q", stub.opVersion)
			}
			if got := strings.Contains(logs.String(), "route=operator-version"); got != tc.audited {
				t.Fatalf("audited = %v, want %v: %s", got, tc.audited, logs.String())
			}
		})
	}
}

// The route is on the mux, behind fleet.admin, and a follower sends it to
// the leader.
func TestReportOperatorVersionRouteForwards(t *testing.T) {
	stub := newUpgradeStub()
	mux := joinRoutesMux(t, stub, joinOperator())
	if rr := serveBody(mux, http.MethodPost, upgradewire.ClusterUpgradeOperatorPath, `{"version":"v0.8.0"}`); rr.Code != http.StatusOK || stub.opVersion != "v0.8.0" || stub.caller != "operator:operator:alice" {
		t.Fatalf("leader = %d %s caller %q", rr.Code, rr.Body.String(), stub.caller)
	}
	stub.leader = "srv-2"
	stub.opVersion = ""
	if rr := serveBody(mux, http.MethodPost, upgradewire.ClusterUpgradeOperatorPath, `{"version":"v0.8.0"}`); rr.Code != http.StatusTeapot || stub.forwarded != 1 || stub.opVersion != "" {
		t.Fatalf("follower = %d forwarded %d", rr.Code, stub.forwarded)
	}
	stub.err = errors.New("x")
	stub.leader = "srv-1"
	if rr := serveBody(mux, http.MethodPost, upgradewire.ClusterUpgradeOperatorPath, `{"version":"v0.8.0"}`); rr.Code != http.StatusInternalServerError {
		t.Fatalf("error = %d", rr.Code)
	}
}
