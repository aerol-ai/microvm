package cluster_test

import (
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"regexp"
	"strings"
	"testing"

	"github.com/aerol-ai/microvm/internal/cluster"
	"github.com/aerol-ai/microvm/internal/config"
	"github.com/aerol-ai/microvm/internal/observability"
	"github.com/aerol-ai/microvm/pkg/api"
)

// gateSeries is one aerolvm_agent_version_gate line in /v1/metrics.
var gateSeries = regexp.MustCompile(`(?m)^aerolvm_agent_version_gate\{key="([^"]+)"\} (\S+)$`)

// Both exporters emit aerolvm_agent_version_gate, one series per gate
// with the gate as its label, so an alert can fire on a gate stuck off.
// With no agent they emit none: no gate reads as off where there is none.
func TestAgentVersionGateReachesBothExporters(t *testing.T) {
	for _, withAgent := range []bool{true, false} {
		names := cluster.AgentVersionGatesForTest(t, withAgent)
		want := map[string]string{}
		if withAgent {
			for _, n := range names {
				want[n] = "1"
			}
		}

		otel := map[string]string{}
		for _, s := range observability.CollectAerolVMExpvars() {
			if s.Name != "aerolvm_agent_version_gate" {
				continue
			}
			if len(s.Labels) != 1 || s.Labels[0].Name != "key" || s.Int64 == nil {
				t.Fatalf("OTEL sample %+v, want one key label and an integer", s)
			}
			otel[s.Labels[0].Value] = map[int64]string{0: "0", 1: "1"}[*s.Int64]
		}
		if !sameSeries(otel, want) {
			t.Errorf("agent %v: OTEL series %v, want %v", withAgent, otel, want)
		}

		srv := api.NewServer(slog.New(slog.NewTextHandler(io.Discard, nil)), nil, nil, nil, config.Config{}, "pat-token", nil)
		req := httptest.NewRequest(http.MethodGet, "/v1/metrics", nil)
		req.Header.Set("Authorization", "Bearer pat-token")
		rec := httptest.NewRecorder()
		srv.Handler().ServeHTTP(rec, req)
		if rec.Code != http.StatusOK {
			t.Fatalf("GET /v1/metrics = %d: %s", rec.Code, rec.Body.String())
		}
		prom := map[string]string{}
		for _, m := range gateSeries.FindAllStringSubmatch(rec.Body.String(), -1) {
			prom[m[1]] = m[2]
		}
		if !sameSeries(prom, want) {
			t.Errorf("agent %v: Prometheus series %v, want %v", withAgent, prom, want)
		}
		if withAgent && !strings.Contains(rec.Body.String(), "# TYPE aerolvm_agent_version_gate gauge\n") {
			t.Error("/v1/metrics does not declare aerolvm_agent_version_gate a gauge")
		}
	}
}

func sameSeries(got, want map[string]string) bool {
	if len(got) != len(want) {
		return false
	}
	for k, v := range want {
		if got[k] != v {
			return false
		}
	}
	return true
}
