package safety

import (
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"testing"

	"gopkg.in/yaml.v3"
)

// runOverlayVars are run.sh's variables the overlay reads, all pools off;
// a test appends its own to change one (bash takes the last).
const runOverlayVars = "caps_wasm=false wasm_pool_enabled=false wasm_pool_depth=0 caps_docker_pool=false docker_pool_depth=0 " +
	"caps_docker_netns_pool=false docker_netns_pool_depth=0 caps_containerd_pool=false containerd_pool_depth=0 " +
	"container_engine=containerd caps_platform_volumes=false scenario=s acme_issuer= leased=example.test"

// runOverlay runs run.sh's yq overlay, as run.sh does, on config with
// vars set and lib/common.sh sourced, and returns the scenario's
// cluster.yml it writes.
func runOverlay(t *testing.T, config, vars string) map[string]any {
	t.Helper()
	needTools(t, "yq")
	raw := readRepoFile(t, "integration-tests", "run.sh")
	m := regexp.MustCompile(`(?s)\n\s*(yq '\.auto_import\.enabled = false\n.*?"\$CONFIG_CLUSTER" > "\$\{overlay\}/cluster\.yml")\n`).FindStringSubmatch(raw)
	if m == nil {
		t.Fatal("run.sh no longer writes the scenario's cluster.yml with one yq overlay; update this test")
	}
	dir := t.TempDir()
	in, overlay := filepath.Join(dir, "cluster.yml"), filepath.Join(dir, "overlay")
	if err := os.WriteFile(in, []byte(config), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(overlay, 0o755); err != nil {
		t.Fatal(err)
	}
	common := filepath.Join(integrationDir(t), "lib", "common.sh")
	cmd := exec.Command("bash", "-c", "set -euo pipefail\nsource "+common+"\n"+vars+"\n"+m[1])
	cmd.Env = append(os.Environ(), "CONFIG_CLUSTER="+in, "overlay="+overlay)
	if out, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("the overlay: %v\n%s", err, out)
	}
	out, err := os.ReadFile(filepath.Join(overlay, "cluster.yml"))
	if err != nil {
		t.Fatal(err)
	}
	var got map[string]any
	if err := yaml.Unmarshal(out, &got); err != nil {
		t.Fatal(err)
	}
	return got
}

// run.sh builds each scenario's cluster.yml from config/cluster.yml with one
// yq overlay. Its builds carry an aerolvm-rootd no release key signed, which
// privilege mode split refuses, so a scenario whose node came up split would
// fail at bootstrap: the overlay names single, whatever the config says
// (auto, or split). This runs the overlay as run.sh does, on the shipped
// config and on one that names split.
func TestRunOverlayNamesPrivilegeModeSingle(t *testing.T) {
	shipped := readRepoFile(t, "config", "cluster.yml")
	named := regexp.MustCompile(`(?m)^privilege_mode: .*$`).ReplaceAllString(shipped, `privilege_mode: "split"`)
	if named == shipped {
		t.Fatal("config/cluster.yml has no top-level privilege_mode line")
	}
	for name, config := range map[string]string{"shipped config": shipped, "config naming split": named} {
		t.Run(name, func(t *testing.T) {
			got := runOverlay(t, config, runOverlayVars)
			if got["privilege_mode"] != "single" {
				t.Errorf("the scenario's cluster.yml has privilege_mode %v, want single", got["privilege_mode"])
			}
			if got["container_engine"] != "containerd" || got["auto_import"].(map[string]any)["enabled"] != false {
				t.Errorf("the overlay lost its other settings: container_engine %v, auto_import %v", got["container_engine"], got["auto_import"])
			}
		})
	}
}
