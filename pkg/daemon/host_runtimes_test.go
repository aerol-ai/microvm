package daemon

import (
	"slices"
	"testing"

	"github.com/aerol-ai/microvm/internal/config"
	"github.com/aerol-ai/microvm/pkg/capacity"
	"github.com/aerol-ai/microvm/pkg/models"
)

// TestAdvertiseHostReportsTheDefault: the heartbeat carries this node's
// SB_CONTAINER_RUNTIME next to what it offers, the value the operator or the
// chart stamped on the worker, so cluster placement judges a create that
// names no runtime by the default this node fills in. It is reported as
// set, even when it is not among the runtimes offered: placement refuses
// such a node, which a worker's own admitter would refuse too.
func TestAdvertiseHostReportsTheDefault(t *testing.T) {
	for _, tc := range []struct {
		name        string
		cfg         config.Config
		wantDefault string
		wantOffered []string
	}{
		{"gvisor pool", config.Config{Runtime: models.RuntimeGvisor, HostSupportedRuntimes: []string{models.RuntimeGvisor}},
			models.RuntimeGvisor, []string{models.RuntimeGvisor}},
		{"runc pool", config.Config{Runtime: models.RuntimeDocker, HostSupportedRuntimes: []string{models.RuntimeDocker}},
			models.RuntimeDocker, []string{models.RuntimeDocker}},
		{"default left out of the list", config.Config{Runtime: models.RuntimeDocker, HostSupportedRuntimes: []string{models.RuntimeGvisor}},
			models.RuntimeDocker, []string{models.RuntimeGvisor}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var host capacity.HostInfo
			advertiseHost(tc.cfg, &host)
			if host.DefaultRuntime != tc.wantDefault {
				t.Fatalf("DefaultRuntime = %q, want %q", host.DefaultRuntime, tc.wantDefault)
			}
			if !slices.Equal(host.SupportedRuntimes, tc.wantOffered) {
				t.Fatalf("SupportedRuntimes = %v, want %v", host.SupportedRuntimes, tc.wantOffered)
			}
			if got := capacity.New(host, capacity.Limits{}, nil).Snapshot().DefaultRuntime; got != tc.wantDefault {
				t.Fatalf("Snapshot().DefaultRuntime = %q, want %q", got, tc.wantDefault)
			}
		})
	}
}
