package service

import (
	"io"
	"log/slog"
	"net/netip"
	"testing"

	"github.com/aerol-ai/microvm/internal/config"
	"github.com/aerol-ai/microvm/pkg/edgedns"
)

// The API reads the cell's edge settings through the service: what config
// loaded, and nothing on a nil service.
func TestEdgeStateSettings(t *testing.T) {
	denied := edgedns.Denied{Prefixes: []netip.Prefix{netip.MustParsePrefix("44.200.0.0/16")}, Zones: []string{"aerol.cloud"}}
	s := New(config.Config{ClusterEdgeDomain: "acme.aerol.cloud", ClusterEdgeDenied: denied}, slog.New(slog.NewTextHandler(io.Discard, nil)), nil, nil, nil, nil, nil, nil, nil)
	if d, got := s.EdgeStateSettings(); d != "acme.aerol.cloud" || len(got.Prefixes) != 1 || got.Zones[0] != "aerol.cloud" {
		t.Fatalf("EdgeStateSettings = %q %+v", d, got)
	}
	var none *Service
	if d, got := none.EdgeStateSettings(); d != "" || got.Prefixes != nil || got.Zones != nil {
		t.Fatalf("nil service = %q %+v, want nothing", d, got)
	}
}
