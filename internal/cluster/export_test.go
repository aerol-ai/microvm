package cluster

import (
	"net/http"
	"testing"
)

// WallRefusalsForTest is wallRefusals, and WallRefusalsOfForTest is
// wallRefusalsOf, for route_wall_e2e_test.go.
var (
	WallRefusalsForTest    = wallRefusals
	WallRefusalsOfForTest  = wallRefusalsOf
	LinkInternalURLForTest = linkInternalURL
)

// RemoteCellForTest starts the BYOC lab (startRemoteCell) for a test
// outside this package: route_wall_e2e_test.go needs pkg/api, which
// imports this package. It returns HTTP clients pinned to the worker,
// the orchestrator node's (through the gateway's relay) and the
// gateway's (direct), the worker's address as the orchestrator names it,
// and the worker's agent, for the service behind workerAPI.
func RemoteCellForTest(t *testing.T, workerAPI http.Handler) (fromCell, fromGateway *http.Client, workerURL string, worker Client) {
	rc := startRemoteCell(t, workerAPI)
	return rc.orch.ClientForPeer("w-1"), rc.gw.ClientForPeer("w-1"), linkInternalURL("w-1"), rc.w
}

// RemoteGatewayForTest starts the BYOC lab for remote_list_e2e_test.go
// (clusterlist imports this package). It returns the gateway's agent and
// a read of the calls that reached the cell so far.
func RemoteGatewayForTest(t *testing.T, workerAPI http.Handler) (gateway *Agent, cellCalls func() []string) {
	rc := startRemoteCell(t, workerAPI)
	return rc.gw, func() []string {
		var out []string
		for {
			select {
			case c := <-rc.cellSeen:
				out = append(out, c.peer+" "+c.path+" "+c.auth)
			default:
				return out
			}
		}
	}
}
