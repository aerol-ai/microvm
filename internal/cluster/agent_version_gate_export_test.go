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
var gateSeries = regexp.MustCompile(`(?m)^(aerolvm_agent_version_gate(?:_needs|_cell_needs)?)\{key="([^"]+)"\} (\S+)$`)

// floorSeries is a floor's line in /v1/metrics: name, value.
var floorSeries = regexp.MustCompile(`(?m)^(aerolvm_agent_(?:link_servers|cell)_fsm_ops_version) (\S+)$`)

// gateMaps are the gate expvar maps, one series per gate with the gate as
// its key label.
var gateMaps = []string{"aerolvm_agent_version_gate", "aerolvm_agent_version_gate_needs", "aerolvm_agent_version_gate_cell_needs"}

// gateFloors are the floor expvars, one unlabelled series each.
var gateFloors = []string{"aerolvm_agent_link_servers_fsm_ops_version", "aerolvm_agent_cell_fsm_ops_version"}

func emptyGateMaps() map[string]map[string]string {
	out := map[string]map[string]string{}
	for _, name := range gateMaps {
		out[name] = map[string]string{}
	}
	return out
}

// Both exporters emit what the two gate alerts read:
// aerolvm_agent_version_gate, aerolvm_agent_version_gate_needs and
// aerolvm_agent_version_gate_cell_needs, one series per gate with the gate
// as its label, and the agent's two floors,
// aerolvm_agent_link_servers_fsm_ops_version and
// aerolvm_agent_cell_fsm_ops_version. With no agent they emit none of
// them: no gate reads as off where there is none.
func TestAgentVersionGateReachesBothExporters(t *testing.T) {
	for _, withAgent := range []bool{true, false} {
		gates := cluster.AgentVersionGatesForTest(t, withAgent)
		want := emptyGateMaps()
		wantFloors := map[string]string{}
		if withAgent {
			for n, v := range gates.Needs {
				want["aerolvm_agent_version_gate"][n] = "1"
				want["aerolvm_agent_version_gate_needs"][n] = strconv.Itoa(v)
				want["aerolvm_agent_version_gate_cell_needs"][n] = strconv.Itoa(gates.CellNeeds[n])
			}
			wantFloors["aerolvm_agent_link_servers_fsm_ops_version"] = strconv.Itoa(gates.ServersAt)
			wantFloors["aerolvm_agent_cell_fsm_ops_version"] = strconv.Itoa(gates.CellAt)
		}

		otel := emptyGateMaps()
		otelFloors := map[string]string{}
		for _, s := range observability.CollectAerolVMExpvars() {
			if s.Name == gateFloors[0] || s.Name == gateFloors[1] {
				if len(s.Labels) != 0 || s.Int64 == nil {
					t.Fatalf("OTEL sample %+v, want no label and an integer", s)
				}
				otelFloors[s.Name] = strconv.FormatInt(*s.Int64, 10)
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
		if !sameSeries(otelFloors, wantFloors) {
			t.Errorf("agent %v: OTEL floors %v, want %v", withAgent, otelFloors, wantFloors)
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
		prom := emptyGateMaps()
		for _, m := range gateSeries.FindAllStringSubmatch(body, -1) {
			prom[m[1]][m[2]] = m[3]
		}
		for name, w := range want {
			if !sameSeries(prom[name], w) {
				t.Errorf("agent %v: Prometheus %s series %v, want %v", withAgent, name, prom[name], w)
			}
		}
		promFloors := map[string]string{}
		for _, m := range floorSeries.FindAllStringSubmatch(body, -1) {
			if _, dup := promFloors[m[1]]; dup {
				t.Errorf("agent %v: %s twice, want one line", withAgent, m[1])
			}
			promFloors[m[1]] = m[2]
		}
		if !sameSeries(promFloors, wantFloors) {
			t.Errorf("agent %v: Prometheus floors %v, want %v", withAgent, promFloors, wantFloors)
		}
		if withAgent {
			for _, name := range append(append([]string{}, gateMaps...), gateFloors...) {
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
