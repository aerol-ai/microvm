package daemon

import (
	"cmp"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/aerol-ai/microvm/internal/config"
	"github.com/aerol-ai/microvm/pkg/models"
	"github.com/aerol-ai/microvm/pkg/runtimeoffer"
)

// offerKeys are the settings that decide a worker's runtimes besides its
// role, the ones the chart copies to the preflight.
var offerKeys = runtimeoffer.RuntimeEnv()

// offersOf is what sandboxd advertises from a worker's settings.
func offersOf(env map[string]string) []string {
	runtimes, _ := runtimeoffer.FromEnv(mapGetter(env)).Runtimes()
	return runtimes
}

func mapGetter(env map[string]string) func(string) string {
	return func(k string) string { return env[k] }
}

// workerInitEnv is one init container's plain env values in the rendered
// worker pod, as workerEnv is for the containers.
func workerInitEnv(t *testing.T, rendered, container string) map[string]string {
	t.Helper()
	cs, _ := workerSpec(t, rendered)["initContainers"].([]any)
	for _, c := range cs {
		m, _ := c.(map[string]any)
		if m["name"] != container {
			continue
		}
		env := map[string]string{}
		list, _ := m["env"].([]any)
		for _, e := range list {
			kv, _ := e.(map[string]any)
			if name, ok := kv["name"].(string); ok {
				if v, ok := kv["value"]; ok {
					env[name] = fmt.Sprint(v)
				}
			}
		}
		return env
	}
	t.Fatalf("the worker pod has no %s init container", container)
	return nil
}

// TestChartPreflightOffersWhatTheAgentAdvertises (plan §11): the worker's
// preflight container gets the agent's own offer settings, so the report's
// "offers:" line, which sandboxd preflight --pod computes from them with
// pkg/runtimeoffer, is the list the running agent advertises. In
// every install shape, worker.extraEnv included.
func TestChartPreflightOffersWhatTheAgentAdvertises(t *testing.T) {
	helm := chartHelm(t)
	fc := []string{"--set", "worker.firecracker.enabled=true"}
	for _, tc := range []struct {
		name  string
		flags []string
		want  []string
	}{
		{name: "defaults", want: []string{models.RuntimeDocker, models.RuntimeGvisor}},
		{name: "every runtime, KVM", flags: append(slices.Clone(fc), "--set", "worker.wasm.enabled=true", "--set", "worker.isolate.enabled=true"),
			want: []string{models.RuntimeDocker, models.RuntimeGvisor, models.RuntimeWasm, models.RuntimeIsolate, models.RuntimeFirecracker}},
		{name: "Nitro, gVisor by default", flags: append(slices.Clone(fc), "--set", "worker.firecracker.backend=nitro", "--set", "worker.defaultRuntime=gvisor"),
			want: []string{models.RuntimeDocker, models.RuntimeGvisor, models.RuntimeFirecrackerNitro}},
		// FOO is a setting of no runtime: it must not reach the preflight.
		{name: "extraEnv lists the runtimes and turns WASM on", flags: []string{"--set", "worker.extraEnv.SB_HOST_RUNTIMES=gvisor", "--set", "worker.extraEnv.SB_ENABLE_WASM=true", "--set", "worker.extraEnv.FOO=bar"},
			want: []string{models.RuntimeGvisor, models.RuntimeWasm}},
		{name: "split", flags: []string{"--set", "privilegeMode=split", "--set", "worker.wasm.enabled=true"},
			want: []string{models.RuntimeDocker, models.RuntimeGvisor, models.RuntimeWasm}},
		{name: "cluster mode's worker template", flags: append(slices.Clone(chartClusterFlags), fc...),
			want: []string{models.RuntimeDocker, models.RuntimeGvisor, models.RuntimeFirecracker}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			out, err := renderChart(helm, tc.flags...)
			if err != nil {
				t.Fatal(err)
			}
			agent, pre := workerEnv(t, out, "agent"), workerInitEnv(t, out, "preflight")
			for _, k := range offerKeys {
				if agent[k] != pre[k] {
					t.Errorf("%s: the agent has %q, the preflight %q", k, agent[k], pre[k])
				}
			}
			for k := range pre {
				if !slices.Contains(offerKeys, k) {
					t.Errorf("the preflight gets %s, which says nothing about what the worker offers", k)
				}
			}
			advertised, offered := offersOf(agent), offersOf(pre)
			if !slices.Equal(advertised, tc.want) || !slices.Equal(offered, advertised) {
				t.Fatalf("the agent advertises %v and the preflight reports %v; want %v", advertised, offered, tc.want)
			}
		})
	}
}

// stampPool is what the operator does to a worker's agent settings for its
// pool (operator/internal/controller setPoolRuntimes; the operator is its
// own Go module), through the same rule (runtimeoffer.PoolRuntimes): the
// pool's runtimes become SB_HOST_RUNTIMES, and a default the pool leaves
// out becomes its first runtime that can be one. A worker is role worker.
func stampPool(t *testing.T, agent map[string]string, runtimes []string) map[string]string {
	t.Helper()
	env := map[string]string{}
	for k, v := range agent {
		env[k] = v
	}
	env[runtimeoffer.EnvNodeRole] = config.NodeRoleWorker
	had := env[runtimeoffer.EnvDefaultRuntime]
	list, def, err := runtimeoffer.PoolRuntimes(runtimes, had)
	if err != nil {
		t.Fatal(err)
	}
	if len(list) > 0 {
		env[runtimeoffer.EnvHostRuntimes] = strings.Join(list, ",")
		if def != cmp.Or(had, models.RuntimeDocker) {
			env[runtimeoffer.EnvDefaultRuntime] = def
		}
	}
	return env
}

// noteLine is the line the install notes print for a worker's settings:
// what sandboxd advertises from them, and the default a create gets.
func noteLine(env map[string]string) (string, string) {
	return strings.Join(offersOf(env), ", "), cmp.Or(env[runtimeoffer.EnvDefaultRuntime], models.RuntimeDocker)
}

// TestChartNotesListWhatEachPoolOffers (plan §11): the install notes name
// what the worker, or each worker pool, offers and the default a create
// gets, and they are what sandboxd computes from the settings the worker
// starts with: the chart's own, worker.extraEnv's after them, and in
// cluster mode those after the operator applied each pool's runtimes. A
// switch is chart wide, so a pool that lists only gVisor still offers
// Firecracker when it is on; the notes say so rather than hide it. Each
// notes the backend's machine needs.
func TestChartNotesListWhatEachPoolOffers(t *testing.T) {
	helm := chartHelm(t)
	single := []struct {
		name    string
		flags   []string
		backend string // a line the notes must hold; "" = none about Firecracker
	}{
		{name: "defaults"},
		{name: "KVM with WASM, gVisor by default", flags: []string{"--set", "worker.firecracker.enabled=true", "--set", "worker.wasm.enabled=true", "--set", "worker.defaultRuntime=gvisor"},
			backend: "Firecracker runs on kvm: each worker machine needs /dev/kvm"},
		{name: "confidential Nitro", flags: []string{"--set", "worker.firecracker.enabled=true", "--set", "worker.firecracker.backend=nitro", "--set", "worker.firecracker.nitroMode=confidential"},
			backend: "Firecracker runs on nitro (confidential mode)"},
		{name: "pod mode", flags: []string{"--set", "install.mode=pod", "--set", "podMode.networkPolicyEnforced=true", "--set", "podMode.runtimeClasses.docker=runc", "--set", "podMode.allowRunc=true"}},
		// worker.extraEnv comes last in the agent's settings and wins.
		{name: "extraEnv lists gVisor and turns WASM on", flags: []string{"--set", "worker.extraEnv.SB_HOST_RUNTIMES=gvisor", "--set", "worker.extraEnv.SB_ENABLE_WASM=true"}},
		{name: "extraEnv lists docker alone, gVisor by default", flags: []string{"--set", "worker.defaultRuntime=gvisor", "--set", "worker.extraEnv.SB_HOST_RUNTIMES=docker"}},
		{name: "extraEnv turns Firecracker on and isolate off", flags: []string{"--set", "worker.isolate.enabled=true",
			"--set", "worker.extraEnv.SB_ENABLE_FIRECRACKER=TRUE", "--set", "worker.extraEnv.SB_ENABLE_ISOLATE=no", "--set", "worker.extraEnv.SB_FIRECRACKER_BACKEND=Nitro"},
			backend: "Firecracker runs on nitro"},
	}
	for _, tc := range single {
		t.Run(tc.name, func(t *testing.T) {
			out, err := renderChart(helm, tc.flags...)
			if err != nil {
				t.Fatal(err)
			}
			runtimes, def := noteLine(workerEnv(t, out, "agent"))
			notes := renderNotes(t, helm, tc.flags...)
			want := fmt.Sprintf("Runtimes the worker offers, and the one a create that names none gets:\n  %s (default %s)\n", runtimes, def)
			if !strings.Contains(notes, want) {
				t.Fatalf("notes lack %q:\n%s", want, notes)
			}
			if (tc.backend == "") == strings.Contains(notes, "Firecracker runs on") || !strings.Contains(notes, tc.backend) {
				t.Fatalf("notes about the backend, want %q:\n%s", tc.backend, notes)
			}
			if !strings.Contains(notes, "`aerolvm get nodes -o wide` shows what each one offers") {
				t.Fatalf("notes do not point at the live view:\n%s", notes)
			}
		})
	}

	pools := map[string][]string{"general": nil, "gvisor-only": {"gvisor"}, "runc-first": {"runc", "gvisor", "runc"}, "fc-first": {"firecracker", "gvisor"}}
	flags := append(slices.Clone(chartClusterFlags), "--set", "worker.firecracker.enabled=true", "--set", "worker.wasm.enabled=true")
	for i, name := range []string{"gvisor-only", "runc-first", "fc-first"} {
		flags = append(flags, chartPoolFlags(i+1, name, pools[name])...)
	}
	out, err := renderChart(helm, flags...)
	if err != nil {
		t.Fatal(err)
	}
	agent := workerEnv(t, out, "agent")
	notes := renderNotes(t, helm, flags...)
	if !strings.Contains(notes, "Runtimes each worker pool offers, and the one a create that names none gets:") {
		t.Fatalf("cluster notes have no pool list:\n%s", notes)
	}
	for name, runtimes := range pools {
		list, def := noteLine(stampPool(t, agent, runtimes))
		if want := fmt.Sprintf("\n  %s: %s (default %s)\n", name, list, def); !strings.Contains(notes, want) {
			t.Errorf("cluster notes lack %q:\n%s", want, notes)
		}
	}
	// The gVisor-only pool still offers what a chart-wide switch adds, and a
	// pool that lists Firecracker first gets gVisor as its default, which
	// sandboxd starts with (it refuses firecracker there).
	for _, want := range []string{"gvisor-only: gvisor, firecracker, wasm (default gvisor)", "fc-first: firecracker, gvisor, wasm (default gvisor)"} {
		if !strings.Contains(notes, want) {
			t.Errorf("notes lack %q:\n%s", want, notes)
		}
	}
}

// chartPoolFlags are --set flags for worker pool i with the given runtimes.
func chartPoolFlags(i int, name string, runtimes []string) []string {
	p := fmt.Sprintf("cluster.workerPools[%d].", i)
	flags := []string{"--set", p + "name=" + name, "--set", p + "machine.cpu=8", "--set", p + "machine.memoryGiB=32",
		"--set", p + "minWorkers=1", "--set", p + "maxWorkers=3"}
	for j, r := range runtimes {
		flags = append(flags, "--set", fmt.Sprintf("%sruntimes[%d]=%s", p, j, r))
	}
	return flags
}

// TestChartPoolAllocatableMemory: a pool's machine.allocatableMemoryMiB
// reaches the AerolCluster, where the operator sizes the worker pod from
// it, and a figure above the machine's memory (the Ki kubectl shows) is
// refused at install, as the operator refuses it. 14052 MiB is what an
// m8i.xlarge offered in live run m2e-1206a. --set gives the chart an
// integer and --set-json a float, as a values file does: both are read.
func TestChartPoolAllocatableMemory(t *testing.T) {
	helm := chartHelm(t)
	alloc := func(how, mib string) []string {
		return append(slices.Clone(chartClusterFlags), "--set", "cluster.workerPools[0].machine.cpu=4",
			"--set", "cluster.workerPools[0].machine.memoryGiB=16", how, "cluster.workerPools[0].machine.allocatableMemoryMiB="+mib)
	}
	for _, how := range []string{"--set", "--set-json"} {
		out, err := renderChart(helm, alloc(how, "14052")...)
		if err != nil {
			t.Fatal(err)
		}
		ac := chartObject(chartDocs(t, out), "AerolCluster", "aerolvm")
		if pools := fmt.Sprint(dig(ac, "spec")["workerPools"]); !strings.Contains(pools, "machine:map[allocatableMemoryMiB:14052 cpu:4 memoryGiB:16]") {
			t.Errorf("%s: worker pools %s: no allocatableMemoryMiB", how, pools)
		}
		// Equal to the machine is allowed (the operator allows it too).
		if _, err := renderChart(helm, alloc(how, "16384")...); err != nil {
			t.Errorf("%s: allocatableMemoryMiB equal to memoryGiB: %v", how, err)
		}
		for _, mib := range []string{"16385", "14389248"} {
			_, err := renderChart(helm, alloc(how, mib)...)
			want := "cluster.workerPools general: machine.allocatableMemoryMiB (" + mib + ") is more than memoryGiB (16384 MiB)"
			if err == nil || !strings.Contains(err.Error(), want) {
				t.Errorf("%s %s: render = %v, want %q", how, mib, err, want)
			}
		}
		// GiB where MiB belongs: under the CRD's minimum, said plainly.
		if _, err := renderChart(helm, alloc(how, "14")...); err == nil || !strings.Contains(err.Error(), "cluster.workerPools general: machine.allocatableMemoryMiB (14) is under 1025; give MiB, not GiB") {
			t.Errorf("%s 14: render = %v", how, err)
		}
		if _, err := renderChart(helm, alloc(how, "1024")...); err == nil || !strings.Contains(err.Error(), "machine.allocatableMemoryMiB (1024) is under 1025") {
			t.Errorf("%s 1024: render = %v", how, err)
		}
		if _, err := renderChart(helm, alloc(how, "1025")...); err != nil {
			t.Errorf("%s 1025: %v", how, err)
		}
	}
	// A Nitro pool must say it: the memory pool stays inside what the
	// machine counts, and only the pool's owner knows its size. A KVM pool
	// may leave it empty.
	nitro := append(slices.Clone(chartClusterFlags), "--set", "worker.firecracker.enabled=true", "--set", "worker.firecracker.backend=nitro")
	if _, err := renderChart(helm, nitro...); err == nil || !strings.Contains(err.Error(), "cluster.workerPools general: Firecracker on Nitro needs machine.allocatableMemoryMiB") {
		t.Errorf("a Nitro pool with no allocatableMemoryMiB: render = %v", err)
	}
	if _, err := renderChart(helm, append(nitro, "--set", "cluster.workerPools[0].machine.allocatableMemoryMiB=20000")...); err != nil {
		t.Errorf("a Nitro pool with allocatableMemoryMiB: %v", err)
	}
	if _, err := renderChart(helm, append(slices.Clone(chartClusterFlags), "--set", "worker.firecracker.enabled=true")...); err != nil {
		t.Errorf("a KVM pool with no allocatableMemoryMiB: %v", err)
	}
}

// TestChartPoolAgentCPU: a pool's agentCPU (the CPU of its workers'
// sandboxd, which the operator stamps as the agent's request and limit and
// takes out of the runtime container's share) reaches the AerolCluster as
// given, the chart's CRD has the field, and the worker pod template keeps
// worker.agent.resources (500m): the per-pool value is the operator's to
// apply. With no agentCPU the AerolCluster has none. A value that is not
// CPUs of at least 100m, or an unquoted decimal, is refused at install.
func TestChartPoolAgentCPU(t *testing.T) {
	helm := chartHelm(t)
	pool0 := func(c ...string) []string { return append(slices.Clone(chartClusterFlags), c...) }
	poolOf := func(out string) map[string]any {
		pools, _ := dig(chartObject(chartDocs(t, out), "AerolCluster", "aerolvm"), "spec")["workerPools"].([]any)
		if len(pools) != 1 {
			t.Fatalf("worker pools %v", pools)
		}
		p, _ := pools[0].(map[string]any)
		return p
	}
	agentLimit := func(out string) string {
		cs, _ := workerSpec(t, out)["containers"].([]any)
		for _, c := range cs {
			if m, _ := c.(map[string]any); m["name"] == "agent" {
				return fmt.Sprint(dig(m, "resources", "limits")["cpu"], " ", dig(m, "resources", "requests")["cpu"])
			}
		}
		return "no agent"
	}

	def, err := renderChart(helm, chartClusterFlags...)
	if err != nil {
		t.Fatal(err)
	}
	if v, ok := poolOf(def)["agentCPU"]; ok {
		t.Errorf("default render: agentCPU %v, want none", v)
	}
	for _, tc := range []struct {
		how, value, want string
	}{
		{"--set", "1", "1"},
		{"--set-string", "1500m", "1500m"},
		{"--set-string", "1.5", "1.5"},
		{"--set-json", `"2"`, "2"},
	} {
		out, err := renderChart(helm, pool0(tc.how, "cluster.workerPools[0].agentCPU="+tc.value)...)
		if err != nil {
			t.Fatalf("%s %s: %v", tc.how, tc.value, err)
		}
		if got := fmt.Sprint(poolOf(out)["agentCPU"]); got != tc.want {
			t.Errorf("%s %s: AerolCluster agentCPU %q, want %q", tc.how, tc.value, got, tc.want)
		}
		if got := agentLimit(out); got != "500m 500m" {
			t.Errorf("%s %s: worker template agent cpu (limit request) %s, want 500m 500m", tc.how, tc.value, got)
		}
	}
	for _, tc := range []struct{ bad, want string }{
		{"-1", `must be CPUs, at least 100m, such as "1", "1.5" or "1500m"`},
		{"one", `must be CPUs, at least 100m`},
		{"1Gi", `must be CPUs, at least 100m`},
		{"0", `is under 100m, too little for sandboxd; give at least "100m"`},
		{"0m", "is under 100m"},
		{"0.0", "is under 100m"},
		{"99m", "is under 100m"},
		{"0.09", "is under 100m"},
	} {
		_, err := renderChart(helm, pool0("--set-string", "cluster.workerPools[0].agentCPU="+tc.bad)...)
		want := "cluster.workerPools general: agentCPU (" + tc.bad + ") " + tc.want
		if err == nil || !strings.Contains(err.Error(), want) {
			t.Errorf("agentCPU %s: render = %v, want %q", tc.bad, err, want)
		}
	}
	for _, ok := range []string{"100m", "0.1"} {
		if _, err := renderChart(helm, pool0("--set-string", "cluster.workerPools[0].agentCPU="+ok)...); err != nil {
			t.Errorf("agentCPU %s, the least: %v", ok, err)
		}
	}

	// From a values file, where YAML makes an unquoted 1.5 a number. The
	// CRD takes an integer or a string, so the API server would refuse it
	// at apply, after the render passed: the chart says to quote it.
	// Whole numbers and quoted decimals pass.
	values := func(v string) []string {
		f := filepath.Join(t.TempDir(), "values.yaml")
		pool := "cluster:\n  workerPools:\n    - name: general\n      machine: { cpu: 8, memoryGiB: 32 }\n" +
			"      minWorkers: 3\n      maxWorkers: 9\n      agentCPU: " + v + "\n"
		if err := os.WriteFile(f, []byte(pool), 0o600); err != nil {
			t.Fatal(err)
		}
		return []string{"--set", "mode=cluster", "--set", "cluster.zones={z-a,z-b,z-c}", "-f", f}
	}
	for _, tc := range []struct{ in, want, err string }{
		{in: "1.5", err: `cluster.workerPools general: agentCPU (1.5) is a decimal number; quote it, such as "1.5"`},
		{in: "0.5", err: `agentCPU (0.5) is a decimal number; quote it`},
		{in: `"1.5"`, want: "1.5"},
		{in: "1", want: "1"},
		{in: "2.0", want: "2"},
		{in: `"1500m"`, want: "1500m"},
		{in: `"50m"`, err: "agentCPU (50m) is under 100m"},
	} {
		out, err := renderChart(helm, values(tc.in)...)
		if tc.err != "" {
			if err == nil || !strings.Contains(err.Error(), tc.err) {
				t.Errorf("values file agentCPU: %s: render = %v, want %q", tc.in, err, tc.err)
			}
			continue
		}
		if err != nil {
			t.Errorf("values file agentCPU: %s: %v", tc.in, err)
			continue
		}
		if got := fmt.Sprint(poolOf(out)["agentCPU"]); got != tc.want {
			t.Errorf("values file agentCPU: %s: AerolCluster agentCPU %q, want %q", tc.in, got, tc.want)
		}
	}
	// Helm installs crds/ on the first install; the CRD upgrade Job applies
	// the same files later. Without the field the API server would drop it.
	crds, err := renderChart(helm, append(slices.Clone(chartClusterFlags), "--include-crds")...)
	if err != nil {
		t.Fatal(err)
	}
	crd := chartObject(chartDocs(t, crds), "CustomResourceDefinition", "aerolclusters.aerolvm.io")
	versions, _ := dig(crd, "spec")["versions"].([]any)
	if len(versions) == 0 {
		t.Fatal("AerolCluster CRD has no versions")
	}
	v0, _ := versions[0].(map[string]any)
	items := dig(v0, "schema", "openAPIV3Schema", "properties", "spec", "properties", "workerPools", "items", "properties")
	if _, ok := items["agentCPU"]; !ok {
		t.Error("the chart's AerolCluster CRD has no workerPools[].agentCPU")
	}
}

// TestChartRefusesAPoolWithNoDefault: a pool whose runtimes hold no default
// sandboxd starts with (runc or gvisor) is refused at install, as the
// operator refuses it, instead of crash-looping its workers.
func TestChartRefusesAPoolWithNoDefault(t *testing.T) {
	helm := chartHelm(t)
	flags := append(slices.Clone(chartClusterFlags), chartPoolFlags(1, "vms", []string{"firecracker", "wasm"})...)
	_, err := renderChart(helm, flags...)
	if err == nil || !strings.Contains(err.Error(), "cluster.workerPools vms: runtimes [firecracker wasm] has none a create can get by default: add runc or gvisor") {
		t.Fatalf("render = %v", err)
	}
}
