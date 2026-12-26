package cluster_test

import (
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"regexp"
	"strconv"
	"strings"
	"testing"

	"github.com/aerol-ai/microvm/internal/cluster"
	"github.com/aerol-ai/microvm/internal/config"
	"github.com/aerol-ai/microvm/internal/observability"
	"github.com/aerol-ai/microvm/pkg/api"
)

// gateSeries is one line of a gate map in /v1/metrics: name, key, value.
var gateSeries = regexp.MustCompile(`(?m)^(aerolvm_agent_version_gate(?:_needs)?)\{key="([^"]+)"\} (\S+)$`)

// linkFloorSeries is the link floor's line in /v1/metrics.
var linkFloorSeries = regexp.MustCompile(`(?m)^aerolvm_agent_link_servers_fsm_ops_version (\S+)$`)

// Both exporters emit what SandboxdAgentVersionGateStuckOff reads:
// aerolvm_agent_version_gate and aerolvm_agent_version_gate_needs, one
// series per gate with the gate as its label, and the agent's
// aerolvm_agent_link_servers_fsm_ops_version. With no agent they emit none
// of them: no gate reads as off where there is none.
func TestAgentVersionGateReachesBothExporters(t *testing.T) {
	for _, withAgent := range []bool{true, false} {
		needs, serversAt := cluster.AgentVersionGatesForTest(t, withAgent)
		want := map[string]map[string]string{"aerolvm_agent_version_gate": {}, "aerolvm_agent_version_gate_needs": {}}
		wantFloor := ""
		if withAgent {
			for n, v := range needs {
				want["aerolvm_agent_version_gate"][n] = "1"
				want["aerolvm_agent_version_gate_needs"][n] = strconv.Itoa(v)
			}
			wantFloor = strconv.Itoa(serversAt)
		}

		otel := map[string]map[string]string{"aerolvm_agent_version_gate": {}, "aerolvm_agent_version_gate_needs": {}}
		otelFloor := ""
		for _, s := range observability.CollectAerolVMExpvars() {
			if s.Name == "aerolvm_agent_link_servers_fsm_ops_version" {
				if len(s.Labels) != 0 || s.Int64 == nil {
					t.Fatalf("OTEL sample %+v, want no label and an integer", s)
				}
				otelFloor = strconv.FormatInt(*s.Int64, 10)
				continue
			}
			series, ok := otel[s.Name]
			if !ok {
				continue
			}
			if len(s.Labels) != 1 || s.Labels[0].Name != "key" || s.Int64 == nil {
				t.Fatalf("OTEL sample %+v, want one key label and an integer", s)
			}
			series[s.Labels[0].Value] = strconv.FormatInt(*s.Int64, 10)
		}
		for name, w := range want {
			if !sameSeries(otel[name], w) {
				t.Errorf("agent %v: OTEL %s series %v, want %v", withAgent, name, otel[name], w)
			}
		}
		if otelFloor != wantFloor {
			t.Errorf("agent %v: OTEL link floor %q, want %q", withAgent, otelFloor, wantFloor)
		}

		srv := api.NewServer(slog.New(slog.NewTextHandler(io.Discard, nil)), nil, nil, nil, config.Config{}, "pat-token", nil)
		req := httptest.NewRequest(http.MethodGet, "/v1/metrics", nil)
		req.Header.Set("Authorization", "Bearer pat-token")
		rec := httptest.NewRecorder()
		srv.Handler().ServeHTTP(rec, req)
		if rec.Code != http.StatusOK {
			t.Fatalf("GET /v1/metrics = %d: %s", rec.Code, rec.Body.String())
		}
		body := rec.Body.String()
		prom := map[string]map[string]string{"aerolvm_agent_version_gate": {}, "aerolvm_agent_version_gate_needs": {}}
		for _, m := range gateSeries.FindAllStringSubmatch(body, -1) {
			prom[m[1]][m[2]] = m[3]
		}
		for name, w := range want {
			if !sameSeries(prom[name], w) {
				t.Errorf("agent %v: Prometheus %s series %v, want %v", withAgent, name, prom[name], w)
			}
		}
		promFloor := ""
		if m := linkFloorSeries.FindAllStringSubmatch(body, -1); len(m) == 1 {
			promFloor = m[0][1]
		} else if len(m) > 1 {
			t.Errorf("agent %v: %d link floor lines, want one", withAgent, len(m))
		}
		if promFloor != wantFloor {
			t.Errorf("agent %v: Prometheus link floor %q, want %q", withAgent, promFloor, wantFloor)
		}
		if withAgent {
			for _, name := range []string{"aerolvm_agent_version_gate", "aerolvm_agent_version_gate_needs", "aerolvm_agent_link_servers_fsm_ops_version"} {
				if !strings.Contains(body, "# TYPE "+name+" gauge\n") {
					t.Errorf("/v1/metrics does not declare %s a gauge", name)
				}
			}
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
