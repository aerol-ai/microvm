package config

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"strings"
)

// Cell limits (plans/managed-sandbox-plane.md Phase 6 items 6 and 7): caps
// on a whole cluster that the leader enforces, so a trial cell (and any
// self-hoster who wants one) stays inside what it was sold.
//
//	SB_CLUSTER_MAX_SANDBOXES  the most sandboxes the cell holds: every
//	                          sandbox that exists, stopped ones included.
//	                          A create past it is refused (429,
//	                          cell_sandbox_limit). 0: no cap.
//	SB_CLUSTER_MAX_WORKERS    the most worker nodes the cell admits. A join
//	                          past it is refused (worker_limit). 0: no cap.
//	SB_CLUSTER_TRIAL          a one-server trial cell: a
//	                          failover.policy=recreate create on a pod-mode
//	                          worker is refused, because a restart of the
//	                          one server can outlast its lease.
//	SB_CLUSTER_LIMITS_FILE    an absolute path to a JSON file with both caps
//	                          (internal/cluster/cell_limits_file.go). While
//	                          it reads, its caps take the place of the two
//	                          above, and a change takes effect with no
//	                          restart. The operator mounts it from a
//	                          ConfigMap, and keeps the two settings as the
//	                          caps a server starts with.
//
// The leader reads its own settings, so they go on every server. Each value
// must parse: these settings are off by default, so a typo that fell back
// to the default would quietly lift the cap an operator set. A node that is
// not a cluster server refuses them, since no cap could work there.

// loadCellLimits reads the cell limit settings.
func (cfg *Config) loadCellLimits() error {
	var err error
	if cfg.ClusterMaxSandboxes, err = envCount("SB_CLUSTER_MAX_SANDBOXES"); err != nil {
		return err
	}
	if cfg.ClusterMaxWorkers, err = envCount("SB_CLUSTER_MAX_WORKERS"); err != nil {
		return err
	}
	if cfg.ClusterTrial, _, err = envBoolStrict("SB_CLUSTER_TRIAL"); err != nil {
		return err
	}
	cfg.ClusterLimitsFile = strings.TrimSpace(os.Getenv("SB_CLUSTER_LIMITS_FILE"))
	if cfg.ClusterLimitsFile != "" && !filepath.IsAbs(cfg.ClusterLimitsFile) {
		return fmt.Errorf("SB_CLUSTER_LIMITS_FILE must be an absolute path, got %q", cfg.ClusterLimitsFile)
	}
	if cfg.ClusterMaxSandboxes == 0 && cfg.ClusterMaxWorkers == 0 && !cfg.ClusterTrial && cfg.ClusterLimitsFile == "" {
		return nil
	}
	if !cfg.EnableCluster || !cfg.IsServer() {
		return errors.New("SB_CLUSTER_MAX_SANDBOXES, SB_CLUSTER_MAX_WORKERS, SB_CLUSTER_TRIAL and SB_CLUSTER_LIMITS_FILE are for cluster servers: they need SB_ENABLE_CLUSTER=true and a role with server")
	}
	return nil
}

// envCount reads a whole number of 0 or more that must parse when set.
func envCount(key string) (int, error) {
	raw := strings.TrimSpace(os.Getenv(key))
	if raw == "" {
		return 0, nil
	}
	n, err := strconv.Atoi(raw)
	if err != nil || n < 0 {
		return 0, fmt.Errorf("%s must be a whole number of 0 (no cap) or more, got %q", key, raw)
	}
	return n, nil
}
