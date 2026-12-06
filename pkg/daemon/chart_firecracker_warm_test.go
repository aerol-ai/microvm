package daemon

import (
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"

	"gopkg.in/yaml.v3"

	"github.com/aerol-ai/microvm/internal/config"
	"github.com/aerol-ai/microvm/pkg/models"
)

// worker.firecracker.warmPool.depth (plans/security-gaps-m1-m4.md §4.4)
// turns on the Firecracker warm VM pool on every worker: two agent
// settings, and nothing at 0, so a chart that leaves it alone renders as
// before. A value the chart cannot honour fails at helm install, not as a
// worker that boots without the pool.

const vmmPoolEnabledEnv, vmmPoolDepthEnv = "SB_FIRECRACKER_VMM_POOL_ENABLED", "SB_FIRECRACKER_VMM_POOL_DEPTH_DEFAULT"

func TestChartFirecrackerWarmPool(t *testing.T) {
	helm := chartHelm(t)
	const fcOn = "worker.firecracker.enabled=true"
	for _, tc := range []struct {
		name  string
		flags []string
		depth string // "" means no warm pool settings at all
		err   string
	}{
		{name: "defaults", depth: ""},
		{name: "Firecracker on, no pool", flags: []string{"--set", fcOn}, depth: ""},
		{name: "depth 0 is off", flags: []string{"--set", fcOn, "--set", "worker.firecracker.warmPool.depth=0"}, depth: ""},
		{name: "single mode", flags: []string{"--set", fcOn, "--set", "worker.firecracker.warmPool.depth=4"}, depth: "4"},
		{name: "cluster mode", flags: append([]string{"--set", fcOn, "--set", "worker.firecracker.warmPool.depth=2"}, chartClusterFlags...), depth: "2"},
		{name: "a number given as a string", flags: []string{"--set", fcOn, "--set-string", "worker.firecracker.warmPool.depth=3"}, depth: "3"},
		{name: "without Firecracker", flags: []string{"--set", "worker.firecracker.warmPool.depth=4"},
			err: "worker.firecracker.warmPool.depth needs worker.firecracker.enabled: true"},
		{name: "below zero", flags: []string{"--set", fcOn, "--set-string", "worker.firecracker.warmPool.depth=-1"},
			err: `worker.firecracker.warmPool.depth is a whole number, 0 or more, got "-1"`},
		{name: "not a number", flags: []string{"--set", fcOn, "--set-string", "worker.firecracker.warmPool.depth=four"},
			err: `got "four"`},
		{name: "a fraction", flags: []string{"--set", fcOn, "--set", "worker.firecracker.warmPool.depth=1.5"},
			err: `got "1.5"`},
		{name: "a Nitro pool", flags: []string{"--set", fcOn, "--set", "worker.firecracker.backend=nitro", "--set", "worker.firecracker.warmPool.depth=2"},
			err: "worker.firecracker.warmPool.depth is the KVM warm pool"},
		{name: "a Nitro pool at depth 0", flags: []string{"--set", fcOn, "--set", "worker.firecracker.backend=nitro", "--set", "worker.firecracker.warmPool.depth=0"}, depth: ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			out, err := renderChart(helm, tc.flags...)
			if tc.err != "" {
				if err == nil || !strings.Contains(err.Error(), tc.err) {
					t.Fatalf("render = %v, want an error naming %q", err, tc.err)
				}
				return
			}
			if err != nil {
				t.Fatal(err)
			}
			env := workerEnv(t, out, "agent")
			on, hasOn := env[vmmPoolEnabledEnv]
			depth, hasDepth := env[vmmPoolDepthEnv]
			if tc.depth == "" {
				if hasOn || hasDepth || strings.Contains(out, "VMM_POOL") {
					t.Fatalf("rendered warm pool settings (%q, %q) with the pool off", on, depth)
				}
				return
			}
			if on != "true" || depth != tc.depth {
				t.Fatalf("%s=%q %s=%q, want true and %s", vmmPoolEnabledEnv, on, vmmPoolDepthEnv, depth, tc.depth)
			}
			if env["SB_ENABLE_FIRECRACKER"] != "true" {
				t.Fatal("the warm pool rendered on a worker without Firecracker")
			}
		})
	}
}

// What the chart renders is what sandboxd reads: the pool on, at the depth
// asked, and not capped by the default TAP pool.
func TestChartFirecrackerWarmPoolReachesSandboxd(t *testing.T) {
	helm := chartHelm(t)
	out, err := renderChart(helm, "--set", "worker.firecracker.enabled=true", "--set", "worker.firecracker.warmPool.depth=4")
	if err != nil {
		t.Fatal(err)
	}
	env := workerEnv(t, out, "agent")
	t.Setenv("SB_PAT_TOKEN", "operator-pat")
	t.Setenv("SB_DB_PATH", filepath.Join(t.TempDir(), "state.db"))
	for _, k := range []string{vmmPoolEnabledEnv, vmmPoolDepthEnv} {
		t.Setenv(k, env[k])
	}
	cfg, err := config.Load()
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	if !cfg.FirecrackerVMMPoolEnabled || cfg.FirecrackerVMMPoolDepthDefault != 4 {
		t.Fatalf("sandboxd reads the pool as enabled=%v depth=%d, want true and 4", cfg.FirecrackerVMMPoolEnabled, cfg.FirecrackerVMMPoolDepthDefault)
	}
	if depth, capped := firecrackerWarmPoolDepth(cfg.FirecrackerVMMPoolDepthDefault, cfg.FirecrackerTapPoolSize); depth != 4 || capped {
		t.Fatalf("the daemon keeps depth %d (capped %v) of 4", depth, capped)
	}
}

// The one-click EKS stack's NestedVirtSandboxes values (packaging/eks/
// aerolvm-eks.yaml: its installer's /tmp/values.yaml, then what
// nested_values writes, given to helm in that order) make the one worker
// pool a KVM Firecracker pool with the warm pool on: every worker checks
// for /dev/kvm and offers gVisor and Firecracker. The stack's own values
// alone render no Firecracker at all.
func TestChartNestedVirtEKSStackValues(t *testing.T) {
	helm := chartHelm(t)
	base, nested := nestedVirtStackValues(t)
	dir := t.TempDir()
	basePath, nestedPath := filepath.Join(dir, "values.yaml"), filepath.Join(dir, "values-nested.yaml")
	for path, body := range map[string]string{basePath: base, nestedPath: nested} {
		if err := os.WriteFile(path, []byte(body), 0o600); err != nil {
			t.Fatal(err)
		}
	}

	out, err := renderChart(helm, "-f", basePath, "-f", nestedPath)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(out, `["sandboxd", "preflight", "--pod", "--kvm"]`) {
		t.Error("the nested-virtualization stack's workers do not check for /dev/kvm")
	}
	env := workerEnv(t, out, "agent")
	if env["SB_ENABLE_FIRECRACKER"] != "true" || env[vmmPoolEnabledEnv] != "true" || env[vmmPoolDepthEnv] != "4" {
		t.Errorf("the nested-virtualization stack's workers: Firecracker %q, warm pool %q at depth %q; want true, true, 4",
			env["SB_ENABLE_FIRECRACKER"], env[vmmPoolEnabledEnv], env[vmmPoolDepthEnv])
	}
	if spec := workerSpec(t, out); spec["shareProcessNamespace"] != true {
		t.Error("the nested-virtualization stack's worker pod does not share its process namespace, so an agent restart would end every VM")
	}
	pools := aerolClusterPools(t, out)
	if len(pools) != 1 || pools[0]["name"] != "firecracker-kvm" {
		t.Fatalf("the nested-virtualization stack's worker pools are %v, want the one firecracker-kvm pool", pools)
	}
	if sel := fmt.Sprint(pools[0]["nodeSelector"]); sel != "map[aerolvm.io/pool:firecracker-kvm]" {
		t.Errorf("the firecracker-kvm pool selects %s", sel)
	}
	// Sized from an m8i.xlarge's allocatable memory: it holds more pods than
	// the m7i, so the kubelet keeps more of it.
	if m := fmt.Sprint(pools[0]["machine"]); m != "map[allocatableMemoryMiB:14075 cpu:4 memoryGiB:16]" {
		t.Errorf("the firecracker-kvm pool's machine is %s", m)
	}
	if rt := fmt.Sprint(pools[0]["runtimes"]); rt != "["+models.RuntimeGvisor+" "+models.RuntimeFirecracker+"]" {
		t.Errorf("the firecracker-kvm pool runs %s", rt)
	}

	out, err = renderChart(helm, "-f", basePath)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(out, `"--kvm"`) || strings.Contains(out, "VMM_POOL") {
		t.Error("the stack without nested virtualization renders Firecracker settings")
	}
	if pools := aerolClusterPools(t, out); len(pools) != 1 || pools[0]["name"] != "gvisor-general" {
		t.Errorf("the stack without nested virtualization has worker pools %v", pools)
	}
}

// nestedVirtStackValues is the stack installer's /tmp/values.yaml and the
// body of its nested_values function, with their ${VARIABLES} given an
// m7i.xlarge stack's values.
func nestedVirtStackValues(t *testing.T) (base, nested string) {
	t.Helper()
	raw, err := os.ReadFile(filepath.Join("..", "..", "packaging", "eks", "aerolvm-eks.yaml"))
	if err != nil {
		t.Fatal(err)
	}
	var stack struct {
		Resources struct {
			Installer struct {
				Properties struct {
					Source struct {
						BuildSpec string `yaml:"BuildSpec"`
					} `yaml:"Source"`
				} `yaml:"Properties"`
			} `yaml:"Installer"`
		} `yaml:"Resources"`
	}
	// The template's !Ref and !Sub tags are on nodes this struct skips.
	if err := yaml.Unmarshal(raw, &stack); err != nil {
		t.Fatal(err)
	}
	var spec struct {
		Phases struct {
			Build struct {
				Commands []string `yaml:"commands"`
			} `yaml:"build"`
		} `yaml:"phases"`
	}
	if err := yaml.Unmarshal([]byte(stack.Resources.Installer.Properties.Source.BuildSpec), &spec); err != nil || len(spec.Phases.Build.Commands) != 1 {
		t.Fatalf("the installer's buildspec: %v", err)
	}
	script := spec.Phases.Build.Commands[0]
	vars := strings.NewReplacer("${z1}", "us-east-1a", "${z2}", "us-east-1b", "${z3}", "us-east-1c",
		"${WORKER_CPU}", "4", "${WORKER_MEMORY_GIB}", "16", "${MAX_WORKERS}", "6",
		// An m7i.xlarge stack with a release whose CRD has the field
		// (WorkerMachine: AllocMiB, NestedAllocMiB; the Nitro pool is AllocMiB
		// less the 6 GiB pool).
		"${gv_alloc}", ", allocatableMemoryMiB: 14735", "${NESTED_ALLOC_MIB}", "14075", "${nitro_alloc}", "8591")
	b := regexp.MustCompile(`(?s)cat > /tmp/values\.yaml <<EOF\n(.*?\n)EOF\n`).FindStringSubmatch(script)
	n := regexp.MustCompile(`(?s)\nnested_values\(\) \{\n  cat <<EOF\n(.*?\n)EOF\n\}\n`).FindStringSubmatch(script)
	if b == nil || n == nil {
		t.Fatalf("the installer writes /tmp/values.yaml: %v; has nested_values: %v", b != nil, n != nil)
	}
	return vars.Replace(b[1]), vars.Replace(n[1])
}

// aerolClusterPools is the rendered AerolCluster's spec.workerPools.
func aerolClusterPools(t *testing.T, rendered string) []map[string]any {
	t.Helper()
	dec := yaml.NewDecoder(strings.NewReader(rendered))
	for {
		var doc map[string]any
		if err := dec.Decode(&doc); err != nil {
			if errors.Is(err, io.EOF) {
				break
			}
			t.Fatal(err)
		}
		if doc["kind"] != "AerolCluster" {
			continue
		}
		list, _ := dig(doc, "spec")["workerPools"].([]any)
		var pools []map[string]any
		for _, p := range list {
			m, _ := p.(map[string]any)
			pools = append(pools, m)
		}
		return pools
	}
	t.Fatal("rendered no AerolCluster")
	return nil
}
