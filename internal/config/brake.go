package config

import (
	"fmt"
	"os"
	"strconv"
	"strings"
	"time"
)

// Partition safety for remote cells (plans/managed-sandbox-plane.md
// Phase 3 items 1 and 3).
//
// The mass-death brake (internal/cluster/brake.go) stops the leader from
// moving or orphaning sandboxes when more than a share of the cell's
// workers die inside one window: over a WAN that is far more often a cut
// link than a dead fleet (D8). It is on by default on an orchestrator node
// that serves the link (SB_CLUSTER_LINK_LISTEN) and off everywhere else,
// so a flat cluster keeps today's failover unless an operator turns it on
// (D11).
//
// A remote cell also gets a slower clock: SB_DEAD_OWNER_GRACE defaults to
// 120 s there, not 30 s, and the ownership lease (half the grace) to 60 s.
// Both ends of the link take it, so a worker never trusts a lease longer
// than the cell waits before it moves the worker's sandboxes.

const (
	// RemoteDeadOwnerGrace is SB_DEAD_OWNER_GRACE's default on a remote cell:
	// an orchestrator node with SB_CLUSTER_LINK_LISTEN, and a gateway or
	// worker with SB_CLUSTER_ORCHESTRATOR=remote.
	RemoteDeadOwnerGrace = 120 * time.Second
	// DefaultBrakeShare is SB_CLUSTER_BRAKE_SHARE's default: the brake holds
	// once more than half the cell's workers died inside one window.
	DefaultBrakeShare = 0.5
	// DefaultBrakeWindow is SB_CLUSTER_BRAKE_WINDOW's least default. The
	// default is the larger of this and twice the dead-owner grace, so a
	// manual release lasts long enough for the held moves to come due.
	DefaultBrakeWindow = 5 * time.Minute
)

// remoteCell reports whether this node is either end of the BYOC link.
func (c *Config) remoteCell() bool {
	return c.ClusterLinkListenAddr != "" || c.ClusterOrchestratorRemote
}

// loadBrakeConfig reads the brake settings and sets the remote-cell grace.
// It runs after loadLinkConfig, which says whether this is a remote cell.
func (c *Config) loadBrakeConfig() error {
	if c.remoteCell() && strings.TrimSpace(os.Getenv("SB_DEAD_OWNER_GRACE")) == "" {
		c.ClusterDeadOwnerGrace = RemoteDeadOwnerGrace
	}
	on, set, err := envBoolStrict("SB_CLUSTER_BRAKE")
	if err != nil {
		return err
	}
	c.ClusterBrake = c.ClusterLinkListenAddr != ""
	if set {
		c.ClusterBrake = on
	}
	c.ClusterBrakeShare = DefaultBrakeShare
	if raw := strings.TrimSpace(os.Getenv("SB_CLUSTER_BRAKE_SHARE")); raw != "" {
		share, err := strconv.ParseFloat(raw, 64)
		if err != nil || share <= 0 || share >= 1 {
			return fmt.Errorf("SB_CLUSTER_BRAKE_SHARE must be a number above 0 and below 1, got %q", raw)
		}
		c.ClusterBrakeShare = share
	}
	c.ClusterBrakeWindow = max(DefaultBrakeWindow, 2*c.ClusterDeadOwnerGrace)
	if raw := strings.TrimSpace(os.Getenv("SB_CLUSTER_BRAKE_WINDOW")); raw != "" {
		window, err := time.ParseDuration(raw)
		if err != nil || window <= 0 {
			return fmt.Errorf("SB_CLUSTER_BRAKE_WINDOW must be a duration above zero, got %q", raw)
		}
		// A manual release lasts one window. One shorter than the grace
		// would end before any held move comes due, so it would move nothing.
		if c.ClusterDeadOwnerGrace > 0 && window < c.ClusterDeadOwnerGrace {
			return fmt.Errorf("SB_CLUSTER_BRAKE_WINDOW %s is shorter than SB_DEAD_OWNER_GRACE %s; a manual release would end before any sandbox could move", window, c.ClusterDeadOwnerGrace)
		}
		c.ClusterBrakeWindow = window
	}
	return nil
}
