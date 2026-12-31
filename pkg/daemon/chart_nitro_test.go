package daemon

import (
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"testing"

	"gopkg.in/yaml.v3"

	"github.com/aerol-ai/microvm/internal/config"
	"github.com/aerol-ai/microvm/pkg/models"
)

// A Nitro worker pool (worker.firecracker.backend: nitro,
// plans/security-gaps-m1-m4.md §4.3): the preflight checks the Nitro
// device instead of /dev/kvm, the agent runs the Nitro backend from the
// image's Nitro folder and offers firecracker-nitro, and sandboxd takes the
// settings the chart renders. A KVM pool renders exactly as before.
func TestChartNitroWorkerPool(t *testing.T) {
	helm := chartHelm(t)
	fc := []string{"--set", "worker.firecracker.enabled=true"}
	for _, tc := range []struct {
		name      string
		flags     []string
		preflight string
		runtime   string
		env       map[string]string
		absent    []string
	}{
		{name: "kvm (the default)", flags: fc, preflight: "--kvm", runtime: models.RuntimeFirecracker,
			env:    map[string]string{"SB_FIRECRACKER_KERNEL": "/opt/aerolvm/firecracker/vmlinux"},
			absent: []string{"SB_FIRECRACKER_BACKEND", "SB_FIRECRACKER_NITRO_MODE", "SB_FIRECRACKER_BINARY", "SB_JAILER_BINARY"}},
		{name: "nitro", flags: append(fc, "--set", "worker.firecracker.backend=nitro"), preflight: "--nitro", runtime: models.RuntimeFirecrackerNitro,
			env: map[string]string{"SB_FIRECRACKER_BACKEND": "nitro", "SB_FIRECRACKER_NITRO_MODE": "direct",
				"SB_FIRECRACKER_BINARY": "/opt/aerolvm/firecracker-nitro/firecracker", "SB_JAILER_BINARY": "/opt/aerolvm/firecracker-nitro/jailer",
				"SB_FIRECRACKER_KERNEL": "/opt/aerolvm/firecracker-nitro/bzImage"},
			absent: []string{"SB_FIRECRACKER_NITRO_EIF"}},
		{name: "nitro, confidential: the image's measured guest", flags: append(fc, "--set", "worker.firecracker.backend=nitro", "--set", "worker.firecracker.nitroMode=confidential"),
			preflight: "--nitro", runtime: models.RuntimeFirecrackerNitro, env: map[string]string{"SB_FIRECRACKER_NITRO_MODE": "confidential",
				"SB_FIRECRACKER_NITRO_EIF": "/opt/aerolvm/firecracker-nitro/nitro-guest.eif"}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			out, err := renderChart(helm, tc.flags...)
			if err != nil {
				t.Fatal(err)
			}
			if want := fmt.Sprintf(`["sandboxd", "preflight", "--pod", "%s"]`, tc.preflight); !strings.Contains(out, want) {
				t.Fatalf("the preflight is not %s", want)
			}
			env := workerEnv(t, out, "agent")
			for k, v := range tc.env {
				if env[k] != v {
					t.Errorf("%s = %q, want %q", k, env[k], v)
				}
			}
			for _, k := range tc.absent {
				if _, ok := env[k]; ok {
					t.Errorf("a KVM pool renders %s=%q", k, env[k])
				}
			}
			runtimes := strings.Split(env["SB_HOST_RUNTIMES"], ",")
			other := models.RuntimeFirecrackerNitro
			if tc.runtime == other {
				other = models.RuntimeFirecracker
			}
			if !slices.Contains(runtimes, tc.runtime) || slices.Contains(runtimes, other) {
				t.Fatalf("SB_HOST_RUNTIMES = %v, want %s and not %s", runtimes, tc.runtime, other)
			}
			// sandboxd takes what the chart renders.
			t.Setenv("SB_PAT_TOKEN", "chart-test")
			for _, k := range []string{"SB_FIRECRACKER_BACKEND", "SB_FIRECRACKER_NITRO_MODE", "SB_FIRECRACKER_NITRO_EIF"} {
				t.Setenv(k, env[k])
			}
			cfg, err := config.Load()
			if err != nil {
				t.Fatalf("sandboxd refuses the chart's settings: %v", err)
			}
			if got := cfg.FirecrackerRuntime(); got != tc.runtime {
				t.Fatalf("FirecrackerRuntime() = %q, want %q", got, tc.runtime)
			}
		})
	}
}

// A backend or a mode the chart does not know fails at helm install, not
// as a worker that restarts forever.
func TestChartRefusesAnUnknownFirecrackerBackend(t *testing.T) {
	helm := chartHelm(t)
	for flag, want := range map[string]string{
		"worker.firecracker.backend=xen":    `worker.firecracker.backend is kvm or nitro, got "xen"`,
		"worker.firecracker.nitroMode=half": `worker.firecracker.nitroMode is direct or confidential, got "half"`,
	} {
		if _, err := renderChart(helm, "--set", "worker.firecracker.enabled=true", "--set", flag); err == nil || !strings.Contains(err.Error(), want) {
			t.Errorf("%s: err = %v, want %q", flag, err, want)
		}
	}
}

// The one-click EKS stack's NitroSandboxes values (packaging/eks/
// aerolvm-eks.yaml, its installer's /tmp/values.yaml and
// /tmp/values-nitro.yaml, given to helm in that order) make the one worker
// pool a Nitro pool on the Nitro machines: every worker checks for Nitro
// and offers gVisor and firecracker-nitro. The stack's own values alone
// render no Firecracker at all.
func TestChartNitroEKSStackValues(t *testing.T) {
	helm := chartHelm(t)
	files := eksStackValuesFiles(t)
	dir := t.TempDir()
	var nitroFlags, baseFlags []string
	for _, name := range []string{"values.yaml", "values-nitro.yaml"} {
		body, ok := files[name]
		if !ok {
			t.Fatalf("the stack's installer writes no /tmp/%s", name)
		}
		path := filepath.Join(dir, name)
		if err := os.WriteFile(path, []byte(body), 0o600); err != nil {
			t.Fatal(err)
		}
		nitroFlags = append(nitroFlags, "-f", path)
		if name == "values.yaml" {
			baseFlags = append(baseFlags, "-f", path)
		}
	}

	out, err := renderChart(helm, nitroFlags...)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(out, `["sandboxd", "preflight", "--pod", "--nitro"]`) {
		t.Error("the Nitro stack's workers do not run the Nitro preflight")
	}
	env := workerEnv(t, out, "agent")
	if env["SB_FIRECRACKER_BACKEND"] != "nitro" || env["SB_FIRECRACKER_NITRO_MODE"] != "direct" {
		t.Errorf("the Nitro stack's workers run backend %q, mode %q", env["SB_FIRECRACKER_BACKEND"], env["SB_FIRECRACKER_NITRO_MODE"])
	}
	pools := renderedWorkerPools(t, out)
	if len(pools) != 1 || pools[0]["name"] != "firecracker-nitro" {
		t.Fatalf("the Nitro stack's worker pools are %v, want the one firecracker-nitro pool", pools)
	}
	if sel := fmt.Sprint(pools[0]["nodeSelector"]); sel != "map[aerolvm.io/pool:firecracker-nitro]" {
		t.Errorf("the Nitro pool selects %s", sel)
	}
	// Sized from the machine's allocatable memory less the Nitro pool.
	if m := fmt.Sprint(pools[0]["machine"]); m != "map[allocatableMemoryMiB:8591 cpu:4 memoryGiB:16]" {
		t.Errorf("the Nitro pool's machine is %s", m)
	}
	if rt := fmt.Sprint(pools[0]["runtimes"]); rt != "["+models.RuntimeGvisor+" "+models.RuntimeFirecrackerNitro+"]" {
		t.Errorf("the Nitro pool runs %s", rt)
	}

	out, err = renderChart(helm, baseFlags...)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(out, `"--nitro"`) || strings.Contains(out, `"--kvm"`) {
		t.Error("the stack without Nitro renders a Firecracker preflight")
	}
	if _, ok := workerEnv(t, out, "agent")["SB_ENABLE_FIRECRACKER"]; ok {
		t.Error("the stack without Nitro turns Firecracker on")
	}
	if pools := renderedWorkerPools(t, out); len(pools) != 1 || pools[0]["name"] != "gvisor-general" {
		t.Errorf("the stack without Nitro has worker pools %v", pools)
	}
}

// eksInstallerScript is the stack installer's bash script. It rides in the
// Installer project's INSTALLER_SCRIPT environment variable: its buildspec
// only writes it out and runs it, since a buildspec may be at most 25,600
// bytes (integration-tests/safety TestEKSStackFitsCodeBuild).
func eksInstallerScript(t *testing.T) string {
	t.Helper()
	raw, err := os.ReadFile(filepath.Join("..", "..", "packaging", "eks", "aerolvm-eks.yaml"))
	if err != nil {
		t.Fatal(err)
	}
	var stack struct {
		Resources struct {
			Installer struct {
				Properties struct {
					Environment struct {
						EnvironmentVariables []struct {
							Name  string    `yaml:"Name"`
							Value yaml.Node `yaml:"Value"`
						} `yaml:"EnvironmentVariables"`
					} `yaml:"Environment"`
				} `yaml:"Properties"`
			} `yaml:"Installer"`
		} `yaml:"Resources"`
	}
	// The template's !Ref and !Sub tags are on nodes this struct skips, or
	// keeps as a yaml.Node.
	if err := yaml.Unmarshal(raw, &stack); err != nil {
		t.Fatal(err)
	}
	for _, v := range stack.Resources.Installer.Properties.Environment.EnvironmentVariables {
		if v.Name == "INSTALLER_SCRIPT" && v.Value.Tag == "!!str" && v.Value.Value != "" {
			return v.Value.Value
		}
	}
	t.Fatal("the Installer project has no INSTALLER_SCRIPT environment variable with a plain string value")
	return ""
}

// eksStackValuesFiles is each values file the stack's installer writes,
// with its ${VARIABLES} given an m7i.xlarge stack's values.
func eksStackValuesFiles(t *testing.T) map[string]string {
	t.Helper()
	script := eksInstallerScript(t)
	// The Raft log disk's size, as the installer sets it.
	gib := regexp.MustCompile(`(?m)^\s*RAFT_LOG_GIB=([0-9]+)\s*$`).FindStringSubmatch(script)
	if gib == nil {
		t.Fatal("the installer sets no RAFT_LOG_GIB")
	}
	vars := strings.NewReplacer("${z1}", "us-east-1a", "${z2}", "us-east-1b", "${z3}", "us-east-1c",
		"${WORKER_CPU}", "4", "${WORKER_MEMORY_GIB}", "16", "${MAX_WORKERS}", "6",
		// An m7i.xlarge stack with a release whose CRD has the field
		// (WorkerMachine: AllocMiB, NestedAllocMiB; the Nitro pool is AllocMiB
		// less the 6 GiB pool).
		"${gv_alloc}", ", allocatableMemoryMiB: 14735", "${NESTED_ALLOC_MIB}", "14075", "${nitro_alloc}", "8591",
		// The default RaftLogDisk, gp3: the stack's aerolvm-gp3 class.
		"${RAFT_LOG_GIB}", gib[1], "${raft_log_class}", "aerolvm-gp3",
		// Managed mode's values-managed.yaml: the installer quotes each
		// address with yaml_str (JSON), and the endpoints as a JSON list.
		"${q_role}", `"arn:aws:iam::ACCOUNT:role/aerolvm-DataRingRole"`,
		"${dp_pin}", "sha256:"+strings.Repeat("0f", 32),
		"${q_api}", `"https://api.cell-1.example"`, "${q_join}", `"https://join.cell-1.example:443"`,
		"${q_enroll}", `"https://enroll.link.example"`,
		"${q_links}", `["link-a.cell-1.example:443", "link-b.cell-1.example:7443"]`)
	files := map[string]string{}
	for _, m := range regexp.MustCompile(`(?s)cat > /tmp/(values[a-z-]*\.yaml) <<EOF\n(.*?\n)EOF\n`).FindAllStringSubmatch(script, -1) {
		files[m[1]] = vars.Replace(m[2])
	}
	// Managed mode's remote-cell values and the issuer guard's come from
	// aerolvm k8s install, which the stack runs: the files its test pins
	// for the stack's inputs (TestK8sInstallEKSShapedFiles).
	for _, name := range []string{"values-managed.yaml", "values-approver-policy.yaml"} {
		files[name] = eksInstallFile(t, name)
	}
	return files
}

// renderedWorkerPools is the rendered AerolCluster's spec.workerPools.
func renderedWorkerPools(t *testing.T, rendered string) []map[string]any {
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

// worker.firecracker.nitroParkedPool (eng review D21): a Nitro pool renders
// the parked pool as the JSON sandboxd reads, and sandboxd takes it; a pool
// without it renders no setting; a KVM pool with it fails at helm install.
func TestChartNitroParkedPool(t *testing.T) {
	helm := chartHelm(t)
	nitro := []string{"--set", "worker.firecracker.enabled=true", "--set", "worker.firecracker.backend=nitro"}
	parked := []string{
		"--set", "worker.firecracker.nitroParkedPool[0].image=python:3.12-slim",
		"--set", "worker.firecracker.nitroParkedPool[0].vcpus=1",
		"--set", "worker.firecracker.nitroParkedPool[0].memoryMB=512",
		"--set", "worker.firecracker.nitroParkedPool[0].count=2",
		"--set", "worker.firecracker.nitroParkedPool[1].image=alpine:3.20",
		"--set", "worker.firecracker.nitroParkedPool[1].vcpus=2",
		"--set", "worker.firecracker.nitroParkedPool[1].memoryMB=1024",
		"--set", "worker.firecracker.nitroParkedPool[1].diskGB=4",
		"--set", "worker.firecracker.nitroParkedPool[1].count=1",
	}
	out, err := renderChart(helm, append(nitro, parked...)...)
	if err != nil {
		t.Fatal(err)
	}
	env := workerEnv(t, out, "agent")
	t.Setenv("SB_PAT_TOKEN", "chart-test")
	for _, k := range []string{"SB_FIRECRACKER_BACKEND", "SB_FIRECRACKER_NITRO_PARKED_POOL"} {
		t.Setenv(k, env[k])
	}
	cfg, err := config.Load()
	if err != nil {
		t.Fatalf("sandboxd refuses the chart's parked pool %q: %v", env["SB_FIRECRACKER_NITRO_PARKED_POOL"], err)
	}
	want := []config.NitroParkedPoolEntry{
		{Image: "python:3.12-slim", VCPUs: 1, MemoryMB: 512, Count: 2},
		{Image: "alpine:3.20", VCPUs: 2, MemoryMB: 1024, DiskGB: 4, Count: 1},
	}
	if !slices.Equal(cfg.FirecrackerNitroParkedPool, want) {
		t.Fatalf("pool = %+v, want %+v", cfg.FirecrackerNitroParkedPool, want)
	}

	out, err = renderChart(helm, nitro...)
	if err != nil {
		t.Fatal(err)
	}
	if v, ok := workerEnv(t, out, "agent")["SB_FIRECRACKER_NITRO_PARKED_POOL"]; ok {
		t.Fatalf("no parked pool configured, but %q rendered", v)
	}

	_, err = renderChart(helm, append([]string{"--set", "worker.firecracker.enabled=true"}, parked...)...)
	if err == nil || !strings.Contains(err.Error(), "nitroParkedPool needs worker.firecracker.enabled and backend: nitro") {
		t.Fatalf("a KVM pool with a parked pool: err = %v", err)
	}

	// A confidential pool parks nothing: refused at helm install, as
	// sandboxd would refuse it at start.
	_, err = renderChart(helm, append(append(nitro, "--set", "worker.firecracker.nitroMode=confidential"), parked...)...)
	if err == nil || !strings.Contains(err.Error(), "nitroParkedPool cannot work with nitroMode: confidential") {
		t.Fatalf("a confidential pool with a parked pool: err = %v", err)
	}
}

// eksInstallFile is a file aerolvm k8s install writes for the EKS stack's
// managed mode, as cmd/aerolvm's TestK8sInstallEKSShapedFiles pins it.
func eksInstallFile(t *testing.T, name string) string {
	t.Helper()
	raw, err := os.ReadFile(filepath.Join("..", "..", "cmd", "aerolvm", "testdata", "k8s_install", "eks", name))
	if err != nil {
		t.Fatal(err)
	}
	return string(raw)
}
