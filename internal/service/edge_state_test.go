package service

import (
	"io"
	"log/slog"
	"net/netip"
	"slices"
	"testing"

	"github.com/aerol-ai/microvm/internal/config"
	"github.com/aerol-ai/microvm/pkg/edgedns"
)

// The API reads the cell's edge rules through the service: what config
// loaded, and nothing on a nil service.
func TestEdgeStateRules(t *testing.T) {
	denied := edgedns.Denied{Prefixes: []netip.Prefix{netip.MustParsePrefix("44.200.0.0/16")}, Zones: []string{"aerol.cloud"}}
	s := New(config.Config{ClusterEdgeDomain: "acme.aerol.cloud", ClusterEdgeDenied: denied, ClusterEdgeHostZones: []string{"elb.amazonaws.com"}},
		slog.New(slog.NewTextHandler(io.Discard, nil)), nil, nil, nil, nil, nil, nil, nil)
	got := s.EdgeStateRules()
	if got.Domain != "acme.aerol.cloud" || len(got.Denied.Prefixes) != 1 || got.Denied.Zones[0] != "aerol.cloud" || !slices.Equal(got.HostZones, []string{"elb.amazonaws.com"}) {
		t.Fatalf("EdgeStateRules = %+v", got)
	}
	var none *Service
	if got := none.EdgeStateRules(); got.Domain != "" || got.Denied.Prefixes != nil || got.Denied.Zones != nil || got.HostZones != nil {
		t.Fatalf("nil service = %+v, want nothing", got)
	}
}
