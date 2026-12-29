package config

import (
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
)

const (
	pinA = "sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
	pinB = "sha256:bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"
	pinC = "sha256:cccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccc"
)

func writeCAPinsFile(t *testing.T, body string) string {
	t.Helper()
	p := filepath.Join(t.TempDir(), "ca-pins.json")
	if err := os.WriteFile(p, []byte(body), 0o600); err != nil {
		t.Fatal(err)
	}
	return p
}

// TestParseCAPinsFile: a pins file names at least one CA for each side,
// each as sha256:<64 hex>, never one CA on both sides; anything else is
// refused, so a file can never trust more than it says.
func TestParseCAPinsFile(t *testing.T) {
	f, err := ParseCAPinsFile([]byte(`{"orchestrator":[" ` + strings.ToUpper(pinA[7:]) + `"],"data_plane":["` + pinB + `","` + pinC + `"]}`))
	if err == nil {
		t.Fatalf("a pin with no sha256: prefix was taken: %+v", f)
	}
	f, err = ParseCAPinsFile([]byte(`{"orchestrator":[" SHA256:` + strings.ToUpper(pinA[7:]) + ` "],"data_plane":["` + pinB + `","` + pinC + `"]}`))
	if err != nil {
		t.Fatal(err)
	}
	if !slices.Equal(f.Orchestrator, []string{pinA}) || !slices.Equal(f.DataPlane, []string{pinB, pinC}) {
		t.Fatalf("pins = %+v, want lower-cased and trimmed", f)
	}
	for _, bad := range []struct{ name, body, want string }{
		{"not json", `not json`, "ca pins file"},
		{"two values", `{"orchestrator":["` + pinA + `"],"data_plane":["` + pinB + `"]} {}`, "more than one JSON value"},
		{"unknown field", `{"orchestrator":["` + pinA + `"],"data_plane":["` + pinB + `"],"gateway":["` + pinC + `"]}`, "unknown field"},
		{"no orchestrator", `{"data_plane":["` + pinB + `"]}`, "orchestrator is empty"},
		{"empty data plane", `{"orchestrator":["` + pinA + `"],"data_plane":[]}`, "data_plane is empty"},
		{"short hash", `{"orchestrator":["sha256:abcd"],"data_plane":["` + pinB + `"]}`, "not sha256:<64 hex digits>"},
		{"not hex", `{"orchestrator":["sha256:` + strings.Repeat("z", 64) + `"],"data_plane":["` + pinB + `"]}`, "not sha256:<64 hex digits>"},
		{"other hash", `{"orchestrator":["sha1:` + pinA[7:] + `"],"data_plane":["` + pinB + `"]}`, "not sha256:<64 hex digits>"},
		{"twice", `{"orchestrator":["` + pinA + `","` + strings.ToUpper(pinA) + `"],"data_plane":["` + pinB + `"]}`, "lists " + pinA + " twice"},
		{"both sides", `{"orchestrator":["` + pinA + `"],"data_plane":["` + pinB + `","` + pinA + `"]}`, "in both orchestrator and data_plane"},
	} {
		t.Run(bad.name, func(t *testing.T) {
			if f, err := ParseCAPinsFile([]byte(bad.body)); err == nil || !strings.Contains(err.Error(), bad.want) {
				t.Fatalf("parse = %+v, %v; want %q", f, err, bad.want)
			}
		})
	}
	if _, err := ReadCAPinsFile(filepath.Join(t.TempDir(), "missing.json")); err == nil {
		t.Fatal("a missing file was read")
	}
	good := writeCAPinsFile(t, `{"orchestrator":["`+pinA+`"],"data_plane":["`+pinB+`"]}`)
	if f, err := ReadCAPinsFile(good); err != nil || len(f.Orchestrator) != 1 {
		t.Fatalf("read = %+v, %v", f, err)
	}
}

// TestCAPinsConfig: SB_CLUSTER_CA_PINS_FILE is off by default; set, it
// needs cluster mode, external-CA mode and the TLS dir, and a bad file
// stops the start with its reason.
func TestCAPinsConfig(t *testing.T) {
	good := writeCAPinsFile(t, `{"orchestrator":["`+pinA+`"],"data_plane":["`+pinB+`"]}`)
	bad := writeCAPinsFile(t, `{"orchestrator":["`+pinA+`"]}`)
	on := Config{EnableCluster: true, ClusterExternalCA: true, ClusterTLSDir: t.TempDir()}
	for _, tc := range []struct {
		name string
		cfg  Config
		file string
		want string
	}{
		{"off", Config{}, "", ""},
		{"cluster off", Config{ClusterExternalCA: true, ClusterTLSDir: "x"}, good, "needs SB_ENABLE_CLUSTER=true"},
		{"own CA", Config{EnableCluster: true, ClusterTLSDir: "x"}, good, "needs SB_CLUSTER_EXTERNAL_CA=true"},
		{"no tls dir", Config{EnableCluster: true, ClusterExternalCA: true}, good, "needs SB_CLUSTER_TLS_DIR"},
		{"bad file", on, bad, "SB_CLUSTER_CA_PINS_FILE: ca pins file: data_plane is empty"},
		{"missing file", on, filepath.Join(t.TempDir(), "nope.json"), "SB_CLUSTER_CA_PINS_FILE: ca pins file"},
		{"good", on, " " + good + " ", ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Setenv("SB_CLUSTER_CA_PINS_FILE", tc.file)
			cfg := tc.cfg
			err := cfg.loadCAPinsConfig()
			if tc.want == "" {
				if err != nil {
					t.Fatal(err)
				}
				if want := strings.TrimSpace(tc.file); cfg.ClusterCAPinsFile != want {
					t.Fatalf("pins file = %q, want %q", cfg.ClusterCAPinsFile, want)
				}
				return
			}
			if err == nil || !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("load = %v, want %q", err, tc.want)
			}
		})
	}
	// Load reads it: off by default, and a set file on a single node stops
	// the start.
	t.Setenv("SB_ENTERPRISE_MODE", "false")
	t.Setenv("SB_PAT_TOKEN", "pat-token")
	t.Setenv("SB_CLUSTER_CA_PINS_FILE", "")
	if cfg, err := Load(); err != nil || cfg.ClusterCAPinsFile != "" {
		t.Fatalf("default = %q, %v", cfg.ClusterCAPinsFile, err)
	}
	t.Setenv("SB_CLUSTER_CA_PINS_FILE", good)
	if _, err := Load(); err == nil || !strings.Contains(err.Error(), "SB_CLUSTER_CA_PINS_FILE needs SB_ENABLE_CLUSTER=true") {
		t.Fatalf("pins on a single node = %v", err)
	}
	// The key tool never reads it: init runs the tool in a pod's setup
	// container, which has no pins file.
	t.Setenv("SB_CLUSTER_CA_PINS_FILE", filepath.Join(t.TempDir(), "not-mounted.json"))
	if cfg, err := LoadForKeyTool(); err != nil || cfg.ClusterCAPinsFile != "" {
		t.Fatalf("key tool = %q, %v", cfg.ClusterCAPinsFile, err)
	}
}

// TestRemoteNeedsRolePins: a remote gateway or worker starts only with role
// pins (an external CA and a pins file) or with the lab switch (Phase 4h).
// Without pins, the orchestrator's CA could sign a worker of its own that
// this data plane would trust. Nothing else changes: a local node and an
// orchestrator server start as before.
func TestRemoteNeedsRolePins(t *testing.T) {
	remote := Config{EnableCluster: true, NodeRole: NodeRoleWorker, ClusterOrchestratorRemote: true}
	pinned := remote
	pinned.ClusterExternalCA, pinned.ClusterCAPinsFile = true, "/etc/sandboxd/ca-pins.json"
	externalNoPins := remote
	externalNoPins.ClusterExternalCA = true
	ownCAWithFile := remote
	ownCAWithFile.ClusterCAPinsFile = "/etc/sandboxd/ca-pins.json"
	const lab = "SB_CLUSTER_INSECURE_NO_ROLE_PINS"
	for _, tc := range []struct {
		name   string
		cfg    Config
		env    map[string]string
		want   string // empty: the node starts
		labOut bool
	}{
		{name: "a single node", cfg: Config{}},
		{name: "a flat worker", cfg: Config{EnableCluster: true, NodeRole: NodeRoleWorker}},
		{name: "an orchestrator server that takes links", cfg: Config{EnableCluster: true, NodeRole: NodeRoleServer, ClusterLinkListenAddr: "0.0.0.0:7443"}},
		{name: "remote, no pins", cfg: remote, want: RemoteNeedsRolePinsMessage},
		{name: "remote by its env only", cfg: Config{EnableCluster: true, NodeRole: NodeRoleIngress}, env: map[string]string{"SB_CLUSTER_ORCHESTRATOR": "remote"}, want: RemoteNeedsRolePinsMessage},
		{name: "remote, an external CA and no pins file", cfg: externalNoPins, want: RemoteNeedsRolePinsMessage},
		{name: "remote, a pins file and its own CA", cfg: ownCAWithFile, want: RemoteNeedsRolePinsMessage},
		{name: "remote, pinned", cfg: pinned},
		{name: "remote, the lab switch", cfg: remote, env: map[string]string{lab: "true"}, labOut: true},
		{name: "remote, the lab switch as 1", cfg: remote, env: map[string]string{lab: "1"}, labOut: true},
		{name: "remote, the lab switch off", cfg: remote, env: map[string]string{lab: "false"}, want: RemoteNeedsRolePinsMessage},
		{name: "remote, the lab switch misspelled", cfg: remote, env: map[string]string{lab: "yes"}, want: lab + " must be true or false"},
		{name: "remote, pins and the lab switch", cfg: pinned, env: map[string]string{lab: "true"}, want: "are both set: use one"},
		{name: "the lab switch on a flat worker", cfg: Config{EnableCluster: true, NodeRole: NodeRoleWorker}, env: map[string]string{lab: "true"}, want: "is for a remote gateway or worker"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Setenv("SB_CLUSTER_ORCHESTRATOR", "")
			t.Setenv(lab, "")
			for k, v := range tc.env {
				t.Setenv(k, v)
			}
			cfg := tc.cfg
			err := cfg.checkRemoteRolePins()
			if tc.want == "" {
				if err != nil || cfg.ClusterInsecureNoRolePins != tc.labOut {
					t.Fatalf("= %v, lab switch %v; want it to start, lab switch %v", err, cfg.ClusterInsecureNoRolePins, tc.labOut)
				}
				return
			}
			if err == nil || !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("= %v, want %q", err, tc.want)
			}
		})
	}
	// The refusal says what the chart and the operator say: what is
	// missing, why, and the lab switch.
	for _, part := range []string{"SB_CLUSTER_EXTERNAL_CA=true", "SB_CLUSTER_CA_PINS_FILE", "could sign a gateway or worker your nodes would trust", lab + "=true for a lab"} {
		if !strings.Contains(RemoteNeedsRolePinsMessage, part) {
			t.Errorf("the refusal leaves out %q", part)
		}
	}
}

// TestLoadRemoteNeedsRolePins runs the rule through Load, on both remote
// roles: refused with no pins, started with the lab switch or with pins.
// The key tool still loads with neither, since a pod's setup runs it
// before any pins file is there.
func TestLoadRemoteNeedsRolePins(t *testing.T) {
	good := writeCAPinsFile(t, `{"orchestrator":["`+pinA+`"],"data_plane":["`+pinB+`"]}`)
	for _, role := range []string{NodeRoleWorker, NodeRoleIngress} {
		t.Run(role, func(t *testing.T) {
			setJoinClusterEnv(t, role)
			setDataRingEnv(t)
			t.Setenv("SB_CLUSTER_ORCHESTRATOR", "remote")
			t.Setenv("SB_CLUSTER_INSECURE_NO_ROLE_PINS", "")
			t.Setenv("SB_CLUSTER_CA_PINS_FILE", "")
			t.Setenv("SB_CLUSTER_EXTERNAL_CA", "")
			if role == NodeRoleIngress {
				t.Setenv("SB_CLUSTER_ORCHESTRATOR_FILE", writeOrchestratorFile(t, `{"endpoints":["link.cell-1.example:443"]}`))
			}
			if _, err := Load(); err == nil || err.Error() != RemoteNeedsRolePinsMessage {
				t.Fatalf("remote %s with no pins = %v", role, err)
			}
			if _, err := LoadForKeyTool(); err != nil {
				t.Fatalf("key tool on a remote %s with no pins = %v", role, err)
			}
			t.Setenv("SB_CLUSTER_INSECURE_NO_ROLE_PINS", "true")
			if cfg, err := Load(); err != nil || !cfg.ClusterInsecureNoRolePins {
				t.Fatalf("remote %s, lab switch = %v (%v)", role, err, cfg.ClusterInsecureNoRolePins)
			}
			t.Setenv("SB_CLUSTER_INSECURE_NO_ROLE_PINS", "")
			t.Setenv("SB_CLUSTER_EXTERNAL_CA", "true")
			t.Setenv("SB_CLUSTER_CA_PINS_FILE", good)
			if cfg, err := Load(); err != nil || cfg.ClusterInsecureNoRolePins || cfg.ClusterCAPinsFile != good {
				t.Fatalf("remote %s, pinned = %v", role, err)
			}
		})
	}
}
