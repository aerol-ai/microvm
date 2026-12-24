package service

import (
	"strings"

	"github.com/aerol-ai/microvm/internal/cluster"
)

// Where a remote-mode gateway sends a sandbox's public traffic (BYOC
// route-wall review round 2 P0-C).
//
// A gateway builds its preview, port and TCP routes, and the route
// responder's answers, from the placement view. In remote mode the cell
// writes that view, the owner's data-plane host included, and nothing
// checked the host against the gateway's own gossip: the reviewer's probe
// got a Caddy route to 203.0.113.66:80 and a TCP route to the same host,
// so the cell could send a real sandbox's users to a host it runs. In
// remote mode the host now comes from the gateway's own gossip: the
// owner's gossiped data-plane host (or API host), when the owner is a live
// worker there. Otherwise, or when the cell's own row says the owner is in
// flux, the sandbox gets the in-flux routes (503 + Retry-After), exactly
// as for an owner the gateway cannot confirm. The cell still says which
// worker owns a sandbox; it never says where that worker is.
//
// With remote mode off nothing here runs.

// dataPlaneWorkerLookup is a remote-mode agent's own gossip
// (cluster.Agent.DataPlaneWorker).
type dataPlaneWorkerLookup interface {
	DataPlaneWorker(nodeID string) (cluster.Member, bool)
}

// remoteOwnerHost is the owner's data-plane host as this node's own gossip
// has it, or "" when the route must be in flux.
func (s *Service) remoteOwnerHost(p cluster.Placement) string {
	if p.OwnerNodeID == "" || dataPlaneHostForPlacement(p) == "" {
		return "" // the cell's row says in flux: keep it so
	}
	host, _ := s.localWorkerHost(p.OwnerNodeID)
	return host
}

// localWorkerHost is nodeID's data-plane host in this node's own gossip,
// when nodeID is a live worker there.
func (s *Service) localWorkerHost(nodeID string) (string, bool) {
	lookup, ok := s.Cluster().(dataPlaneWorkerLookup)
	if !ok {
		return "", false
	}
	m, ok := lookup.DataPlaneWorker(nodeID)
	if !ok {
		return "", false
	}
	host := hostFromURL(m.DataPlaneHost)
	if strings.TrimSpace(m.DataPlaneHost) == "" {
		host = hostFromURL(m.APIURL)
	}
	return host, host != ""
}

// withLocalOwnerHosts is placements with, in remote mode, each owner's
// addresses replaced by what this node's own gossip says (remoteOwnerHost):
// the data-plane host, or none, and never the cell's API URL. It is what
// every ingress reader on a remote-mode node takes, so the route intents,
// the view hash and the GC keep-set agree. Applying it twice changes
// nothing.
func (s *Service) withLocalOwnerHosts(placements []cluster.Placement) []cluster.Placement {
	if !s.cfg.OrchestratorRemote() {
		return placements
	}
	out := make([]cluster.Placement, len(placements))
	for i, p := range placements {
		p.OwnerDataPlaneHost, p.OwnerAPIURL = s.remoteOwnerHost(p), ""
		out[i] = p
	}
	return out
}
