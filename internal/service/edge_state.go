package service

import "github.com/aerol-ai/microvm/pkg/edgedns"

// EdgeStateRules are what this cell checks an edge state report against
// (pkg/api/v1 edge_state.go): the recorded domain, empty when the cell has
// none, what no report may name, and the zones a host name must be under
// (internal/config edge_state.go).
func (s *Service) EdgeStateRules() edgedns.Rules {
	if s == nil {
		return edgedns.Rules{}
	}
	return edgedns.Rules{Domain: s.cfg.ClusterEdgeDomain, Denied: s.cfg.ClusterEdgeDenied, HostZones: s.cfg.ClusterEdgeHostZones}
}
