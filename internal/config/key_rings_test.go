package config

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// TestKeyRingRole pins which ring each node holds (Phase 4a, D6): one
// shared ring everywhere but a split cell's two sides.
func TestKeyRingRole(t *testing.T) {
	cases := []struct {
		name string
		cfg  Config
		want KeyRing
	}{
		{"single node", Config{NodeRole: NodeRoleMixed}, KeyRingShared},
		{"single node with link settings left over", Config{ClusterOrchestratorRemote: true, ClusterLinkListenAddr: ":7443", ClusterNoSandboxRoutes: true}, KeyRingShared},
		{"flat server", Config{EnableCluster: true, NodeRole: NodeRoleServer}, KeyRingShared},
		{"flat worker", Config{EnableCluster: true, NodeRole: NodeRoleWorker}, KeyRingShared},
		{"flat server serving no sandbox route", Config{EnableCluster: true, NodeRole: NodeRoleServer, ClusterNoSandboxRoutes: true}, KeyRingShared},
		{"link listener still serving sandbox routes (lab)", Config{EnableCluster: true, NodeRole: NodeRoleMixed, ClusterLinkListenAddr: ":7443"}, KeyRingShared},
		{"split orchestrator", Config{EnableCluster: true, NodeRole: NodeRoleServer, ClusterLinkListenAddr: ":7443", ClusterNoSandboxRoutes: true}, KeyRingControl},
		{"remote gateway", Config{EnableCluster: true, NodeRole: NodeRoleIngress, ClusterOrchestratorRemote: true}, KeyRingData},
		{"remote worker", Config{EnableCluster: true, NodeRole: NodeRoleWorker, ClusterOrchestratorRemote: true}, KeyRingData},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if got := tc.cfg.KeyRing(); got != tc.want {
				t.Fatalf("KeyRing() = %s, want %s", got, tc.want)
			}
		})
	}
	for ring, want := range map[KeyRing]string{KeyRingShared: "shared", KeyRingControl: "control", KeyRingData: "data"} {
		if ring.String() != want {
			t.Fatalf("%d.String() = %q", ring, ring.String())
		}
	}
}

// TestCheckDataRing: a remote gateway or worker is asked only for its own
// data ring, and only wrapped. A plaintext key, the one every other cluster
// node may use, does not count for it.
func TestCheckDataRing(t *testing.T) {
	dir := t.TempDir()
	wrapped := filepath.Join(dir, "cred.key.wrapped")
	plain := filepath.Join(dir, "cred.key")
	if err := os.WriteFile(plain, []byte("AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA="), 0o600); err != nil {
		t.Fatal(err)
	}
	remote := Config{EnableCluster: true, NodeRole: NodeRoleWorker, ClusterOrchestratorRemote: true,
		CredentialEncryptionKey: "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=", CredentialEncryptionKeyPath: plain,
		CredentialKeyCustody: "file", CredentialKeyWrappedPath: wrapped}
	if err := checkClusterCredentialKey(remote); err == nil || !strings.Contains(err.Error(), "needs SB_CREDENTIAL_KEY_CUSTODY=wrapped") {
		t.Fatalf("remote node with a plaintext key = %v", err)
	}
	// The same node, not remote: today's check takes the plaintext key.
	flat := remote
	flat.ClusterOrchestratorRemote = false
	if err := checkClusterCredentialKey(flat); err != nil {
		t.Fatalf("flat node with a plaintext key = %v", err)
	}
	remote.CredentialKeyCustody = "wrapped"
	if err := checkClusterCredentialKey(remote); err == nil || !strings.Contains(err.Error(), "wrapped data ring at "+wrapped) {
		t.Fatalf("remote node with no wrapped file = %v", err)
	}
	if err := os.WriteFile(wrapped, []byte("{}"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := checkClusterCredentialKey(remote); err != nil {
		t.Fatalf("remote node with its wrapped data ring = %v", err)
	}
	remote.CredentialKeyWrappedPath = filepath.Join(wrapped, "nested")
	if err := checkClusterCredentialKey(remote); err == nil || !strings.Contains(err.Error(), "stat ") {
		t.Fatalf("unreadable wrapped path = %v", err)
	}
	// Before loadLinkConfig sets the field, Load's check reads the env.
	t.Setenv("SB_CLUSTER_ORCHESTRATOR", "remote")
	if err := checkClusterCredentialKey(flat); err == nil || !strings.Contains(err.Error(), "needs SB_CREDENTIAL_KEY_CUSTODY=wrapped") {
		t.Fatalf("remote by env with a plaintext key = %v", err)
	}
}

// setDataRingEnv gives a remote node a wrapped data ring: an awskms key
// store and a wrapped file (Load only checks that it is there).
func setDataRingEnv(t *testing.T) string {
	t.Helper()
	wrapped := filepath.Join(t.TempDir(), "cred.key.wrapped")
	if err := os.WriteFile(wrapped, []byte("{}"), 0o600); err != nil {
		t.Fatal(err)
	}
	t.Setenv("SB_CREDENTIAL_ENCRYPTION_KEY", "")
	t.Setenv("SB_CREDENTIAL_KEY_CUSTODY", "wrapped")
	t.Setenv("SB_CREDENTIAL_ENCRYPTION_KEY_WRAPPED_PATH", wrapped)
	t.Setenv("SB_SECRET_PROVIDER", "awskms")
	t.Setenv("SB_SECRET_AWS_KMS_KEY_ID", "alias/customer-data-ring")
	return wrapped
}

// TestLoadRemoteDataRing runs the rule through Load: a remote node boots
// with its wrapped data ring, not with a plaintext key, and the lab opt-out
// still lets a plaintext one through.
func TestLoadRemoteDataRing(t *testing.T) {
	for _, role := range []string{NodeRoleWorker, NodeRoleIngress} {
		t.Run(role, func(t *testing.T) {
			setJoinClusterEnv(t, role)
			t.Setenv("SB_CLUSTER_ORCHESTRATOR", "remote")
			if role == NodeRoleIngress {
				t.Setenv("SB_CLUSTER_ORCHESTRATOR_FILE", writeOrchestratorFile(t, `{"endpoints":["link.cell-1.example:443"]}`))
			}
			if _, err := Load(); err == nil || !strings.Contains(err.Error(), "needs SB_CREDENTIAL_KEY_CUSTODY=wrapped") {
				t.Fatalf("remote %s with the plaintext key = %v", role, err)
			}
			t.Setenv("SB_CLUSTER_INSECURE_CREDENTIALS", "true")
			if _, err := Load(); err != nil {
				t.Fatalf("remote %s, lab opt-out = %v", role, err)
			}
			t.Setenv("SB_CLUSTER_INSECURE_CREDENTIALS", "")
			setDataRingEnv(t)
			cfg, err := Load()
			if err != nil {
				t.Fatalf("remote %s with its wrapped data ring = %v", role, err)
			}
			if cfg.KeyRing() != KeyRingData {
				t.Fatalf("remote %s holds the %s ring", role, cfg.KeyRing())
			}
		})
	}
}
