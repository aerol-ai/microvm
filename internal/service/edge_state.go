package service

import "github.com/aerol-ai/microvm/pkg/edgedns"

// EdgeStateSettings are what this cell checks an edge state report
// against (pkg/api/v1 edge_state.go): the recorded domain, empty when the
// cell has none, and what no report may name (internal/config
// edge_state.go).
func (s *Service) EdgeStateSettings() (domain string, denied edgedns.Denied) {
	if s == nil {
		return "", edgedns.Denied{}
	}
	return s.cfg.ClusterEdgeDomain, s.cfg.ClusterEdgeDenied
}
