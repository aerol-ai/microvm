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
		// The link listener alone decides: serving routes is never read as
		// leave to hold the data ring (checkControlRing refuses that node).
		{"link listener still serving sandbox routes", Config{EnableCluster: true, NodeRole: NodeRoleMixed, ClusterLinkListenAddr: ":7443"}, KeyRingControl},
		{"split orchestrator", Config{EnableCluster: true, NodeRole: NodeRoleServer, ClusterLinkListenAddr: ":7443", ClusterNoSandboxRoutes: true}, KeyRingControl},
		{"link listener on the lab opt-out", Config{EnableCluster: true, NodeRole: NodeRoleMixed, ClusterLinkListenAddr: ":7443", ClusterInsecureSharedRing: true}, KeyRingShared},
		{"remote gateway", Config{EnableCluster: true, NodeRole: NodeRoleIngress, ClusterOrchestratorRemote: true}, KeyRingData},
		{"remote worker", Config{EnableCluster: true, NodeRole: NodeRoleWorker, ClusterOrchestratorRemote: true}, KeyRingData},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if got := tc.cfg.KeyRing(); got != tc.want {
				t.Fatalf("KeyRing() = %s, want %s", got, tc.want)
			}
			// Only a link-listener node on the opt-out is the lab case.
			lab := tc.cfg.EnableCluster && tc.cfg.ClusterLinkListenAddr != "" && tc.want == KeyRingShared
			if tc.cfg.SharedRingLab() != lab {
				t.Fatalf("SharedRingLab() = %v, want %v", tc.cfg.SharedRingLab(), lab)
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
	if err := os.WriteFile(wrapped, []byte(testWrappedRing), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := checkClusterCredentialKey(remote); err != nil {
		t.Fatalf("remote node with its wrapped data ring = %v", err)
	}
	remote.CredentialKeyWrappedPath = filepath.Join(wrapped, "nested")
	if err := checkClusterCredentialKey(remote); err == nil || !strings.Contains(err.Error(), "stat ") {
		t.Fatalf("unreadable wrapped path = %v", err)
	}
	// What sandboxd would refuse at boot is refused here, by the same
	// check (Phase 4a review P3-1): not only a missing file.
	for name, tc := range map[string]struct {
		body string
		mode os.FileMode
		want string
	}{
		"not a ring":   {`{"format":1}`, 0o600, "missing its wrapped key"},
		"empty json":   {"{}", 0o600, "format 0 (this build reads formats 1 and 2)"},
		"garbage":      {"not a wrapped ring", 0o600, "not valid JSON"},
		"others read":  {testWrappedRing, 0o644, "mode 0644"},
		"owner only r": {testWrappedRing, 0o400, ""},
	} {
		p := filepath.Join(dir, strings.ReplaceAll(name, " ", "-"))
		if err := os.WriteFile(p, []byte(tc.body), 0o600); err != nil {
			t.Fatal(err)
		}
		if err := os.Chmod(p, tc.mode); err != nil {
			t.Fatal(err)
		}
		remote.CredentialKeyWrappedPath = p
		err := checkClusterCredentialKey(remote)
		if (tc.want == "") != (err == nil) || (err != nil && !strings.Contains(err.Error(), tc.want)) {
			t.Errorf("%s: %v, want %q", name, err, tc.want)
		}
	}
	remote.CredentialKeyWrappedPath = dir
	if err := checkClusterCredentialKey(remote); err == nil || !strings.Contains(err.Error(), "not a regular file") {
		t.Fatalf("a directory as the data ring = %v", err)
	}
	// Before loadLinkConfig sets the field, Load's check reads the env.
	t.Setenv("SB_CLUSTER_ORCHESTRATOR", "remote")
	if err := checkClusterCredentialKey(flat); err == nil || !strings.Contains(err.Error(), "needs SB_CREDENTIAL_KEY_CUSTODY=wrapped") {
		t.Fatalf("remote by env with a plaintext key = %v", err)
	}
}

// testWrappedRing is a wrapped data ring's shape: Load checks the file,
// and only openServerKey unwraps it.
const testWrappedRing = `{"format":1,"provider":"awskms","wrapped":"YQ==","check":"AAAAAAAAAAAAAAAAAAAAAA=="}`

// setDataRingEnv gives a remote node a wrapped data ring: an awskms key
// store and a wrapped file.
func setDataRingEnv(t *testing.T) string {
	t.Helper()
	wrapped := filepath.Join(t.TempDir(), "cred.key.wrapped")
	if err := os.WriteFile(wrapped, []byte(testWrappedRing), 0o600); err != nil {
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
			t.Setenv("SB_CLUSTER_INSECURE_NO_ROLE_PINS", "true") // the data ring is what this checks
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

// setControlNodeEnv is an orchestrator server with a link listener and
// its ring as init or a server join leaves it in sandboxd.env (the key
// file and the same key in SB_CREDENTIAL_ENCRYPTION_KEY), sandbox routes
// on (the default) until the test turns them off.
func setControlNodeEnv(t *testing.T, role string) {
	t.Helper()
	setJoinClusterEnv(t, role)
	const key = "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA="
	keyFile := filepath.Join(t.TempDir(), "credential_encryption.key")
	if err := os.WriteFile(keyFile, []byte(key+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	t.Setenv("SB_CREDENTIAL_ENCRYPTION_KEY", key)
	t.Setenv("SB_CREDENTIAL_ENCRYPTION_KEY_PATH", keyFile)
	t.Setenv("SB_CREDENTIAL_KEY_CUSTODY", "")
	t.Setenv("SB_CLUSTER_INSECURE_CREDENTIALS", "")
	t.Setenv("SB_CLUSTER_LINK_LISTEN", "0.0.0.0:7443")
	t.Setenv("SB_CLUSTER_SERVE_SANDBOX_ROUTES", "")
	t.Setenv("SB_CLUSTER_INSECURE_SHARED_RING", "")
}

// TestLoadControlRing: a server with a link listener is a control node
// whatever else it sets (fail closed: nothing is inferred from routes or
// roles). It refuses to start when it would hold the data plane's data
// or a plain key handed in past the key checks. Sandbox routes are
// refused by one check only, validateLinkConfig's, with no opt-out; the
// lab opt-out keeps one shared ring, and that is loud.
func TestLoadControlRing(t *testing.T) {
	routesOff := "SB_CLUSTER_SERVE_SANDBOX_ROUTES"
	for _, tc := range []struct {
		name, role string
		env        map[string]string
		want       string // "" loads
		ring       KeyRing
	}{
		{name: "server-only, routes off, ring from its own cell", role: NodeRoleServer,
			env: map[string]string{routesOff: "false"}, ring: KeyRingControl},
		{name: "ring only in the key file", role: NodeRoleServer,
			env: map[string]string{routesOff: "false", "SB_CREDENTIAL_ENCRYPTION_KEY": ""}, ring: KeyRingControl},
		{name: "routes on", role: NodeRoleServer,
			want: "SB_CLUSTER_LINK_LISTEN needs SB_CLUSTER_SERVE_SANDBOX_ROUTES=false"},
		{name: "routes on, a mixed node", role: NodeRoleMixed,
			want: "SB_CLUSTER_LINK_LISTEN needs SB_CLUSTER_SERVE_SANDBOX_ROUTES=false"},
		{name: "routes on: the lab opt-out does not lift it", role: NodeRoleServer,
			env:  map[string]string{"SB_CLUSTER_INSECURE_SHARED_RING": "true"},
			want: "SB_CLUSTER_LINK_LISTEN needs SB_CLUSTER_SERVE_SANDBOX_ROUTES=false"},
		{name: "a plain key handed in past the key checks", role: NodeRoleServer,
			env:  map[string]string{routesOff: "false", "SB_CLUSTER_INSECURE_CREDENTIALS": "true"},
			want: "refuses SB_CLUSTER_INSECURE_CREDENTIALS=true"},
		{name: "lab opt-out: a plain key past the checks", role: NodeRoleServer,
			env:  map[string]string{routesOff: "false", "SB_CLUSTER_INSECURE_SHARED_RING": "true", "SB_CLUSTER_INSECURE_CREDENTIALS": "true"},
			ring: KeyRingShared},
		{name: "opt-out typo", role: NodeRoleServer,
			env: map[string]string{routesOff: "false", "SB_CLUSTER_INSECURE_SHARED_RING": "yes"}, want: "must be true or false"},
		{name: "opt-out with no link listener", role: NodeRoleServer,
			env: map[string]string{"SB_CLUSTER_LINK_LISTEN": "", "SB_CLUSTER_INSECURE_SHARED_RING": "true"}, want: "needs SB_CLUSTER_LINK_LISTEN"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			setControlNodeEnv(t, tc.role)
			for k, v := range tc.env {
				t.Setenv(k, v)
			}
			cfg, err := Load()
			if tc.want != "" {
				if err == nil || !strings.Contains(err.Error(), tc.want) {
					t.Fatalf("Load = %v, want %q", err, tc.want)
				}
				return
			}
			if err != nil {
				t.Fatal(err)
			}
			if cfg.KeyRing() != tc.ring || cfg.SharedRingLab() != (tc.ring == KeyRingShared) {
				t.Fatalf("ring %s, lab %v", cfg.KeyRing(), cfg.SharedRingLab())
			}
		})
	}
	// A data ring by its other name: remote mode, even with a properly
	// wrapped data ring, is refused on a link-listener server, because the
	// listener needs the server role and remote mode refuses it.
	setControlNodeEnv(t, NodeRoleServer)
	t.Setenv("SB_CLUSTER_SERVE_SANDBOX_ROUTES", "false")
	t.Setenv("SB_CLUSTER_ORCHESTRATOR", "remote")
	setDataRingEnv(t)
	if _, err := Load(); err == nil || !strings.Contains(err.Error(), "SB_CLUSTER_ORCHESTRATOR=remote refuses SB_NODE_ROLE") {
		t.Fatalf("a link-listener server with a wrapped data ring = %v", err)
	}
	// `sandboxd key` still loads on a control node whose ring check fails:
	// it is how the key is put right.
	setControlNodeEnv(t, NodeRoleServer)
	t.Setenv("SB_CLUSTER_ORCHESTRATOR", "")
	t.Setenv(routesOff, "false")
	t.Setenv("SB_CLUSTER_INSECURE_CREDENTIALS", "true")
	if _, err := Load(); err == nil || !strings.Contains(err.Error(), "refuses SB_CLUSTER_INSECURE_CREDENTIALS=true") {
		t.Fatalf("a control node with a plain key past the checks = %v", err)
	}
	if _, err := LoadForKeyTool(); err != nil {
		t.Fatalf("key tool on a control node = %v", err)
	}
}

// TestSharedRingLabNotInEnterprise: enterprise mode refuses the lab
// opt-out with the other cluster escape hatches.
func TestSharedRingLabNotInEnterprise(t *testing.T) {
	for k, v := range map[string]string{
		"SB_PAT_TOKEN":                        strings.Repeat("x", minEnterpriseCredentialBytes),
		"SB_ENTERPRISE_MODE":                  "true",
		"SB_ENABLE_CLUSTER":                   "true",
		"SB_CLUSTER_BOOTSTRAP":                "true",
		"SB_CLUSTER_TLS_DIR":                  t.TempDir(),
		"SB_SECRET_AUDIT_EXPORT_URL":          "https://audit.example/export",
		"SB_SECRET_AUDIT_EXPORT_BEARER_TOKEN": strings.Repeat("e", minEnterpriseCredentialBytes),
		"SB_GOSSIP_SECRET_KEY":                strings.Repeat("g", 32),
		"SB_CREDENTIAL_ENCRYPTION_KEY":        strings.Repeat("k", 32),
		"SB_MCP_RATE_LIMIT":                   "20",
		"SB_SECRET_RECIPIENT_BACKUP_COUNT":    "2",
		"SB_CLUSTER_LINK_LISTEN":              "0.0.0.0:7443",
		"SB_CLUSTER_SERVE_SANDBOX_ROUTES":     "false",
		"SB_NODE_ROLE":                        NodeRoleServer,
		"SB_CLUSTER_INSECURE_SHARED_RING":     "true",
	} {
		t.Setenv(k, v)
	}
	if _, err := Load(); err == nil || !strings.Contains(err.Error(), "insecure escape hatches") {
		t.Fatalf("enterprise lab ring = %v", err)
	}
}

// TestCheckManagedRing: the operator's copy of the data ring (Phase 4a.1)
// is a wrapped ring apart from the key file sandboxd writes.
func TestCheckManagedRing(t *testing.T) {
	for _, tc := range []struct {
		name string
		cfg  Config
		want string
	}{
		{"not set", Config{}, ""},
		{"wrapped", Config{CredentialKeyWrappedSource: "/etc/aerolvm/data-ring-live/wrapped", CredentialKeyCustody: "wrapped", CredentialKeyWrappedPath: "/etc/sandboxd/data-ring.wrapped"}, ""},
		{"file custody", Config{CredentialKeyWrappedSource: "/etc/aerolvm/data-ring-live/wrapped", CredentialKeyCustody: "file"}, "needs SB_CREDENTIAL_KEY_CUSTODY=wrapped"},
		{"the key file itself", Config{CredentialKeyWrappedSource: "/etc/sandboxd/./data-ring.wrapped", CredentialKeyCustody: "wrapped", CredentialKeyWrappedPath: "/etc/sandboxd/data-ring.wrapped"}, "is the key file itself"},
	} {
		err := checkManagedRing(tc.cfg)
		if (tc.want == "") != (err == nil) || (err != nil && !strings.Contains(err.Error(), tc.want)) {
			t.Errorf("%s: %v, want %q", tc.name, err, tc.want)
		}
	}
	// The operator's rewrap Job runs `sandboxd key` with the key store's
	// settings alone: no PAT. The daemon still needs one.
	t.Setenv("SB_PAT_TOKEN", "")
	t.Setenv("SB_CREDENTIAL_KEY_CUSTODY", "wrapped")
	t.Setenv("SB_SECRET_PROVIDER", "awskms")
	t.Setenv("SB_SECRET_AWS_KMS_KEY_ID", "alias/data-ring")
	if _, err := LoadForKeyTool(); err != nil {
		t.Fatalf("key tool with no PAT = %v", err)
	}
	if _, err := Load(); err == nil || !strings.Contains(err.Error(), "SB_PAT_TOKEN") {
		t.Fatalf("daemon with no PAT = %v", err)
	}
	// Load runs it.
	t.Setenv("SB_PAT_TOKEN", "pat")
	t.Setenv("SB_CREDENTIAL_KEY_WRAPPED_SOURCE", "/etc/aerolvm/data-ring-live/wrapped")
	t.Setenv("SB_CREDENTIAL_KEY_CUSTODY", "file")
	if _, err := Load(); err == nil || !strings.Contains(err.Error(), "SB_CREDENTIAL_KEY_WRAPPED_SOURCE") {
		t.Fatalf("Load = %v", err)
	}
}
