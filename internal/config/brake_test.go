package config

import (
	"strings"
	"testing"
	"time"
)

// The brake is on only on an orchestrator node that serves the link, and
// a remote cell gets the slower clock on both ends of the link (Phase 3
// items 1 and 3). A flat cluster keeps the 30 s grace and no brake (D11).
func TestBrakeDefaults(t *testing.T) {
	cases := []struct {
		name      string
		env       func(t *testing.T)
		brake     bool
		grace     time.Duration
		window    time.Duration
		shareWant float64
	}{
		{name: "single node", env: func(t *testing.T) {
			t.Setenv("SB_ENTERPRISE_MODE", "false")
			t.Setenv("SB_PAT_TOKEN", "pat-token")
		}, grace: 30 * time.Second, window: 5 * time.Minute, shareWant: 0.5},
		{name: "flat server", env: func(t *testing.T) {
			setJoinClusterEnv(t, NodeRoleServer)
		}, grace: 30 * time.Second, window: 5 * time.Minute, shareWant: 0.5},
		{name: "flat server, brake turned on", env: func(t *testing.T) {
			setJoinClusterEnv(t, NodeRoleServer)
			t.Setenv("SB_CLUSTER_BRAKE", "true")
		}, brake: true, grace: 30 * time.Second, window: 5 * time.Minute, shareWant: 0.5},
		{name: "remote cell server", env: func(t *testing.T) {
			setJoinClusterEnv(t, NodeRoleServer)
			t.Setenv("SB_CLUSTER_LINK_LISTEN", "0.0.0.0:7443")
			t.Setenv("SB_CLUSTER_SERVE_SANDBOX_ROUTES", "false") // a link server runs no sandboxes (D5)
		}, brake: true, grace: 120 * time.Second, window: 5 * time.Minute, shareWant: 0.5},
		{name: "remote cell server, brake turned off", env: func(t *testing.T) {
			setJoinClusterEnv(t, NodeRoleServer)
			t.Setenv("SB_CLUSTER_LINK_LISTEN", "0.0.0.0:7443")
			t.Setenv("SB_CLUSTER_SERVE_SANDBOX_ROUTES", "false") // a link server runs no sandboxes (D5)
			t.Setenv("SB_CLUSTER_BRAKE", "false")
		}, grace: 120 * time.Second, window: 5 * time.Minute, shareWant: 0.5},
		{name: "remote cell server, grace set", env: func(t *testing.T) {
			setJoinClusterEnv(t, NodeRoleServer)
			t.Setenv("SB_CLUSTER_LINK_LISTEN", "0.0.0.0:7443")
			t.Setenv("SB_CLUSTER_SERVE_SANDBOX_ROUTES", "false") // a link server runs no sandboxes (D5)
			t.Setenv("SB_DEAD_OWNER_GRACE", "45s")
		}, brake: true, grace: 45 * time.Second, window: 5 * time.Minute, shareWant: 0.5},
		{name: "remote worker", env: func(t *testing.T) {
			setJoinClusterEnv(t, NodeRoleWorker)
			t.Setenv("SB_CLUSTER_ORCHESTRATOR", "remote")
			// The grace is what this case checks, not the data ring (key_rings.go).
			t.Setenv("SB_CLUSTER_INSECURE_CREDENTIALS", "true")
			t.Setenv("SB_CLUSTER_INSECURE_NO_ROLE_PINS", "true") // nor the role pins (ca_pins.go)
		}, grace: 120 * time.Second, window: 5 * time.Minute, shareWant: 0.5},
		{name: "long grace stretches the window", env: func(t *testing.T) {
			setJoinClusterEnv(t, NodeRoleServer)
			t.Setenv("SB_DEAD_OWNER_GRACE", "10m")
		}, grace: 10 * time.Minute, window: 20 * time.Minute, shareWant: 0.5},
		{name: "share and window set", env: func(t *testing.T) {
			setJoinClusterEnv(t, NodeRoleServer)
			t.Setenv("SB_CLUSTER_BRAKE_SHARE", "0.3")
			t.Setenv("SB_CLUSTER_BRAKE_WINDOW", "90s")
		}, grace: 30 * time.Second, window: 90 * time.Second, shareWant: 0.3},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			tc.env(t)
			cfg, err := Load()
			if err != nil {
				t.Fatal(err)
			}
			if cfg.ClusterBrake != tc.brake || cfg.ClusterDeadOwnerGrace != tc.grace || cfg.ClusterBrakeWindow != tc.window || cfg.ClusterBrakeShare != tc.shareWant {
				t.Fatalf("brake=%v grace=%v window=%v share=%v, want %v %v %v %v", cfg.ClusterBrake, cfg.ClusterDeadOwnerGrace,
					cfg.ClusterBrakeWindow, cfg.ClusterBrakeShare, tc.brake, tc.grace, tc.window, tc.shareWant)
			}
		})
	}
}

// A typo in a brake setting stops the boot rather than fall back to a
// default that holds less (or more) than the operator asked for.
func TestBrakeSettingsRefused(t *testing.T) {
	cases := []struct{ key, value, want string }{
		{"SB_CLUSTER_BRAKE", "maybe", "SB_CLUSTER_BRAKE must be true or false"},
		{"SB_CLUSTER_BRAKE_SHARE", "half", "SB_CLUSTER_BRAKE_SHARE must be a number"},
		{"SB_CLUSTER_BRAKE_SHARE", "0", "SB_CLUSTER_BRAKE_SHARE must be a number"},
		{"SB_CLUSTER_BRAKE_SHARE", "1", "SB_CLUSTER_BRAKE_SHARE must be a number"},
		{"SB_CLUSTER_BRAKE_WINDOW", "soon", "SB_CLUSTER_BRAKE_WINDOW must be a duration"},
		{"SB_CLUSTER_BRAKE_WINDOW", "-1m", "SB_CLUSTER_BRAKE_WINDOW must be a duration"},
		{"SB_CLUSTER_BRAKE_WINDOW", "10s", "is shorter than SB_DEAD_OWNER_GRACE"},
	}
	for _, tc := range cases {
		t.Run(tc.key+"="+tc.value, func(t *testing.T) {
			setJoinClusterEnv(t, NodeRoleServer)
			t.Setenv(tc.key, tc.value)
			if _, err := Load(); err == nil || !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("Load = %v, want %q", err, tc.want)
			}
		})
	}
}
