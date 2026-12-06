package daemon

import (
	"fmt"
	"slices"
	"strings"
	"testing"

	"github.com/aerol-ai/microvm/internal/config"
	"github.com/aerol-ai/microvm/pkg/models"
)

// offerKeys are the settings config.AdvertisedRuntimes reads from a worker
// (config.RuntimeOfferFromEnv), the ones the chart copies to the preflight.
var offerKeys = []string{"SB_HOST_RUNTIMES", "SB_CONTAINER_RUNTIME", "SB_ENABLE_WASM", "SB_ENABLE_ISOLATE", "SB_ENABLE_FIRECRACKER", "SB_FIRECRACKER_BACKEND"}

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
// config.AdvertisedRuntimes, is the list the running agent advertises. In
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
		{name: "extraEnv lists the runtimes and turns WASM on", flags: []string{"--set", "worker.extraEnv.SB_HOST_RUNTIMES=gvisor", "--set", "worker.extraEnv.SB_ENABLE_WASM=true"},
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
			advertised, _ := config.RuntimeOfferFromEnv(mapGetter(agent)).AdvertisedRuntimes()
			offered, _ := config.RuntimeOfferFromEnv(mapGetter(pre)).AdvertisedRuntimes()
			if !slices.Equal(advertised, tc.want) || !slices.Equal(offered, advertised) {
				t.Fatalf("the agent advertises %v and the preflight reports %v; want %v", advertised, offered, tc.want)
			}
		})
	}
}

// stampPool is what the operator does to a worker's agent settings for its
// pool (operator/internal/controller setPoolRuntimes; the operator is its
// own Go module): the pool's runtimes become SB_HOST_RUNTIMES, runc being
// docker, and a default outside them becomes the first. A worker is role
// worker.
func stampPool(agent map[string]string, runtimes []string) map[string]string {
	env := map[string]string{}
	for k, v := range agent {
		env[k] = v
	}
	env["SB_NODE_ROLE"] = config.NodeRoleWorker
	var list []string
	for _, r := range runtimes {
		if r == "runc" {
			r = models.RuntimeDocker
		}
		if r != "" && !slices.Contains(list, r) {
			list = append(list, r)
		}
	}
	if len(list) == 0 {
		return env
	}
	env["SB_HOST_RUNTIMES"] = strings.Join(list, ",")
	def := env["SB_CONTAINER_RUNTIME"]
	if def == "" {
		def = models.RuntimeDocker
	}
	if !slices.Contains(list, def) {
		env["SB_CONTAINER_RUNTIME"] = list[0]
	}
	return env
}

// noteLine is the line the install notes print for a worker's settings:
// what sandboxd advertises from them, and the default a create gets.
func noteLine(env map[string]string) (string, string) {
	runtimes, _ := config.RuntimeOfferFromEnv(mapGetter(env)).AdvertisedRuntimes()
	def := env["SB_CONTAINER_RUNTIME"]
	if def == "" {
		def = models.RuntimeDocker
	}
	return strings.Join(runtimes, ", "), def
}

// TestChartNotesListWhatEachPoolOffers (plan §11): the install notes name
// what the worker, or each worker pool, offers and the default a create
// gets, and they are what sandboxd computes from the settings the worker
// starts with: the chart's own, and in cluster mode those after the
// operator applied each pool's runtimes. A switch is chart wide, so a pool
// that lists only gVisor still offers Firecracker when it is on; the notes
// say so rather than hide it. Each notes the backend's machine needs.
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

	pools := map[string][]string{"general": nil, "gvisor-only": {"gvisor"}, "runc-first": {"runc", "gvisor", "runc"}}
	flags := append(slices.Clone(chartClusterFlags), "--set", "worker.firecracker.enabled=true", "--set", "worker.wasm.enabled=true")
	for i, name := range []string{"gvisor-only", "runc-first"} {
		p := fmt.Sprintf("cluster.workerPools[%d].", i+1)
		flags = append(flags, "--set", p+"name="+name, "--set", p+"machine.cpu=8", "--set", p+"machine.memoryGiB=32",
			"--set", p+"minWorkers=1", "--set", p+"maxWorkers=3")
		for j, r := range pools[name] {
			flags = append(flags, "--set", fmt.Sprintf("%sruntimes[%d]=%s", p, j, r))
		}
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
		list, def := noteLine(stampPool(agent, runtimes))
		if want := fmt.Sprintf("\n  %s: %s (default %s)\n", name, list, def); !strings.Contains(notes, want) {
			t.Errorf("cluster notes lack %q:\n%s", want, notes)
		}
	}
	// The gVisor-only pool still offers what a chart-wide switch adds.
	if !strings.Contains(notes, "gvisor-only: gvisor, firecracker, wasm (default gvisor)") {
		t.Errorf("the gVisor-only pool's line:\n%s", notes)
	}
}
