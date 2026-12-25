package config

import (
	"strings"
	"testing"
)

// Off by default, and Load leaves all three at their zero values, so a
// self-hosted cluster runs as before.
func TestCellLimitsOffByDefault(t *testing.T) {
	t.Setenv("SB_ENTERPRISE_MODE", "false")
	t.Setenv("SB_PAT_TOKEN", "pat-token")
	cfg, err := Load()
	if err != nil {
		t.Fatal(err)
	}
	if cfg.ClusterMaxSandboxes != 0 || cfg.ClusterMaxWorkers != 0 || cfg.ClusterTrial {
		t.Fatalf("cell limits on by default: sandboxes %d, workers %d, trial %v",
			cfg.ClusterMaxSandboxes, cfg.ClusterMaxWorkers, cfg.ClusterTrial)
	}

	// Set on a single node, the node refuses to boot, naming the settings.
	t.Setenv("SB_CLUSTER_MAX_SANDBOXES", "10")
	if _, err := Load(); err == nil || !strings.Contains(err.Error(), "are for cluster servers") {
		t.Fatalf("a cap on a single node = %v", err)
	}
}

func TestLoadCellLimits(t *testing.T) {
	server := Config{EnableCluster: true, NodeRole: NodeRoleServer}
	mixed := Config{EnableCluster: true, NodeRole: NodeRoleMixed}
	worker := Config{EnableCluster: true, NodeRole: NodeRoleWorker}
	single := Config{}
	cases := []struct {
		name                       string
		base                       Config
		sandboxes, workers         string
		trial                      string
		wantErr                    string
		wantSandboxes, wantWorkers int
		wantTrial                  bool
	}{
		{name: "nothing set on a single node", base: single},
		{name: "nothing set on a worker", base: worker},
		{name: "explicit zeros and false are off anywhere", base: single, sandboxes: "0", workers: "0", trial: "false"},
		{name: "server takes all three", base: server, sandboxes: "100", workers: "3", trial: "true",
			wantSandboxes: 100, wantWorkers: 3, wantTrial: true},
		{name: "mixed node is a server", base: mixed, sandboxes: " 7 ", wantSandboxes: 7},
		{name: "trial alone", base: server, trial: "1", wantTrial: true},
		{name: "worker refuses a cap", base: worker, workers: "2", wantErr: "are for cluster servers"},
		{name: "single node refuses trial", base: single, trial: "true", wantErr: "are for cluster servers"},
		{name: "a typo never falls back to no cap", base: server, sandboxes: "ten", wantErr: `SB_CLUSTER_MAX_SANDBOXES must be a whole number of 0 (no cap) or more, got "ten"`},
		{name: "negative is refused", base: server, workers: "-1", wantErr: `SB_CLUSTER_MAX_WORKERS must be a whole number`},
		{name: "a bad trial flag is refused", base: server, trial: "yes please", wantErr: "SB_CLUSTER_TRIAL must be true or false"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Setenv("SB_CLUSTER_MAX_SANDBOXES", tc.sandboxes)
			t.Setenv("SB_CLUSTER_MAX_WORKERS", tc.workers)
			t.Setenv("SB_CLUSTER_TRIAL", tc.trial)
			cfg := tc.base
			err := cfg.loadCellLimits()
			if tc.wantErr != "" {
				if err == nil || !strings.Contains(err.Error(), tc.wantErr) {
					t.Fatalf("err = %v, want %q", err, tc.wantErr)
				}
				return
			}
			if err != nil {
				t.Fatal(err)
			}
			if cfg.ClusterMaxSandboxes != tc.wantSandboxes || cfg.ClusterMaxWorkers != tc.wantWorkers || cfg.ClusterTrial != tc.wantTrial {
				t.Fatalf("got sandboxes %d workers %d trial %v, want %d %d %v",
					cfg.ClusterMaxSandboxes, cfg.ClusterMaxWorkers, cfg.ClusterTrial,
					tc.wantSandboxes, tc.wantWorkers, tc.wantTrial)
			}
		})
	}
}
