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
