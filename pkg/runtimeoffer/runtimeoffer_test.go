package runtimeoffer

import (
	"slices"
	"strings"
	"testing"

	"github.com/aerol-ai/microvm/pkg/models"
)

// TestFromEnv: the preflight and aerolvm k8s verify read a node's settings
// with FromEnv, and sandboxd's Load reads them through it too, so each
// setting means the same everywhere: trimmed, ParseBool's words for the
// switches, a switch that does not parse is off, the backend lower-cased,
// the default runtime docker when unset.
func TestFromEnv(t *testing.T) {
	for _, tc := range []struct {
		name string
		env  map[string]string
		want Settings
	}{
		{name: "nothing set", env: map[string]string{},
			want: Settings{DefaultRuntime: models.RuntimeDocker, FirecrackerBackend: BackendKVM}},
		{name: "a gVisor worker with WASM",
			env: map[string]string{EnvHostRuntimes: " docker, gvisor ,,wasm ", EnvEnableWasm: "1", EnvNodeRole: "worker", EnvDefaultRuntime: " gvisor "},
			want: Settings{DefaultRuntime: models.RuntimeGvisor, Listed: []string{"docker", "gvisor", "wasm"}, NodeRole: "worker",
				Wasm: true, FirecrackerBackend: BackendKVM}},
		{name: "a Nitro node", env: map[string]string{EnvEnableFirecracker: "TRUE", EnvFirecrackerBackend: " Nitro "},
			want: Settings{DefaultRuntime: models.RuntimeDocker, Firecracker: true, FirecrackerBackend: BackendNitro}},
		{name: "a switch that does not parse is off", env: map[string]string{EnvEnableFirecracker: "yes-please", EnvEnableIsolate: " t "},
			want: Settings{DefaultRuntime: models.RuntimeDocker, Isolate: true, FirecrackerBackend: BackendKVM}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			got := FromEnv(func(k string) string { return tc.env[k] })
			if got.DefaultRuntime != tc.want.DefaultRuntime || !slices.Equal(got.Listed, tc.want.Listed) || got.NodeRole != tc.want.NodeRole ||
				got.Firecracker != tc.want.Firecracker || got.Wasm != tc.want.Wasm || got.Isolate != tc.want.Isolate ||
				got.FirecrackerBackend != tc.want.FirecrackerBackend {
				t.Fatalf("FromEnv = %+v, want %+v", got, tc.want)
			}
		})
	}
	// The six a worker's preflight gets, each read by FromEnv.
	env := RuntimeEnv()
	if len(env) != 6 || slices.Contains(env, EnvNodeRole) {
		t.Fatalf("RuntimeEnv = %v", env)
	}
	env[0] = "changed"
	if RuntimeEnv()[0] != EnvHostRuntimes {
		t.Fatal("RuntimeEnv hands out its own slice")
	}
}

// TestSwitchedOffReasons: each switched-off runtime says which setting to
// change, as the preflight prints it.
func TestSwitchedOffReasons(t *testing.T) {
	for _, tc := range []struct {
		s    Settings
		name string
		want string
	}{
		{Settings{}, models.RuntimeFirecracker, "SB_ENABLE_FIRECRACKER is off"},
		{Settings{}, models.RuntimeFirecrackerNitro, "SB_ENABLE_FIRECRACKER is off"},
		{Settings{Firecracker: true, FirecrackerBackend: BackendKVM}, models.RuntimeFirecrackerNitro, "this node runs Firecracker on kvm, which offers firecracker instead"},
		{Settings{Firecracker: true, FirecrackerBackend: BackendNitro}, models.RuntimeFirecracker, "this node runs Firecracker on nitro, which offers firecracker-nitro instead"},
		{Settings{Firecracker: true}, models.RuntimeFirecracker, ""},
		{Settings{}, models.RuntimeWasm, "SB_ENABLE_WASM is off"},
		{Settings{Wasm: true, NodeRole: "ingress"}, models.RuntimeWasm, "it runs only on a worker, and SB_NODE_ROLE has no worker"},
		{Settings{Wasm: true}, models.RuntimeWasm, ""},
		{Settings{}, models.RuntimeIsolate, "SB_ENABLE_ISOLATE is off"},
		{Settings{Isolate: true, NodeRole: "server"}, models.RuntimeIsolate, "it runs only on a worker, and SB_NODE_ROLE has no worker"},
		{Settings{}, models.RuntimeGvisor, ""},
		{Settings{}, "custom", ""},
	} {
		if got := tc.s.SwitchedOff(tc.name); got != tc.want {
			t.Errorf("%+v SwitchedOff(%s) = %q, want %q", tc.s, tc.name, got, tc.want)
		}
	}
}

// TestIsWorker: the node roles that run sandboxes, and a value sandboxd
// would refuse reads as every role (internal/config holds it to
// Config.IsWorker for every one of these).
func TestIsWorker(t *testing.T) {
	for role, want := range map[string]bool{
		"": true, " ": true, "mixed": true, "worker": true, " Worker ": true, "server,worker": true, "worker,ingress": true,
		"server": false, "ingress": false, "server,ingress": false, "server,server": false,
		"boss": true, "worker,": true, "mixed,server": true, "server,,ingress": true,
	} {
		if got := IsWorker(role); got != want {
			t.Errorf("IsWorker(%q) = %v, want %v", role, got, want)
		}
	}
}

func TestFirecrackerRuntime(t *testing.T) {
	if FirecrackerRuntime(BackendNitro) != models.RuntimeFirecrackerNitro || FirecrackerRuntime(BackendKVM) != models.RuntimeFirecracker ||
		FirecrackerRuntime("") != models.RuntimeFirecracker {
		t.Fatal("FirecrackerRuntime")
	}
}

func TestAppendIfMissing(t *testing.T) {
	if got := appendIfMissing([]string{models.RuntimeDocker}, models.RuntimeFirecracker); !slices.Equal(got, []string{models.RuntimeDocker, models.RuntimeFirecracker}) {
		t.Fatalf("appended = %v", got)
	}
	if got := appendIfMissing([]string{" docker ", models.RuntimeFirecracker}, models.RuntimeFirecracker); len(got) != 2 {
		t.Fatalf("duplicated an existing runtime: %v", got)
	}
}

// TestRuntimes is the regression guard for the cluster
// placement bug: a wasm-enabled host that never advertised "wasm" in
// SupportedRuntimes made every wasm create fail with ErrNoPlacementTarget (the
// firecracker advertisement existed, the wasm one was missing). Each enable
// flag must surface its runtime; SB_HOST_RUNTIMES overrides the docker default.
func TestRuntimes(t *testing.T) {
	tests := []struct {
		name string
		s    Settings
		want []string
	}{
		{name: "docker_only_default", s: Settings{}, want: []string{models.RuntimeDocker}},
		{name: "wasm_enabled_advertises_wasm", s: Settings{Wasm: true}, want: []string{models.RuntimeDocker, models.RuntimeWasm}},
		{name: "wasm_enabled_worker_advertises_wasm", s: Settings{Wasm: true, NodeRole: "worker"}, want: []string{models.RuntimeDocker, models.RuntimeWasm}},
		{name: "wasm_enabled_ingress_does_not_advertise_wasm", s: Settings{Wasm: true, NodeRole: "ingress"}, want: []string{models.RuntimeDocker}},
		{name: "wasm_enabled_server_does_not_advertise_wasm", s: Settings{Wasm: true, NodeRole: "server"}, want: []string{models.RuntimeDocker}},
		{name: "firecracker_enabled_advertises_fc", s: Settings{Firecracker: true}, want: []string{models.RuntimeDocker, models.RuntimeFirecracker}},
		{name: "firecracker_kvm_backend_advertises_fc", s: Settings{Firecracker: true, FirecrackerBackend: BackendKVM}, want: []string{models.RuntimeDocker, models.RuntimeFirecracker}},
		// A Nitro node offers only its own name: a create that asked for
		// KVM's snapshots and pause must never be placed on it.
		{name: "firecracker_nitro_backend_advertises_nitro_only", s: Settings{Firecracker: true, FirecrackerBackend: BackendNitro}, want: []string{models.RuntimeDocker, models.RuntimeFirecrackerNitro}},
		{name: "both_enabled", s: Settings{Firecracker: true, Wasm: true}, want: []string{models.RuntimeDocker, models.RuntimeFirecracker, models.RuntimeWasm}},
		// The isolate flag must advertise like wasm's — same placement-bug
		// class if omitted: cluster mode would reject every isolate create
		// with ErrNoPlacementTarget.
		{name: "isolate_enabled_advertises_isolate", s: Settings{Isolate: true}, want: []string{models.RuntimeDocker, models.RuntimeIsolate}},
		{name: "isolate_enabled_ingress_does_not_advertise", s: Settings{Isolate: true, NodeRole: "ingress"}, want: []string{models.RuntimeDocker}},
		{name: "all_optional_runtimes_enabled", s: Settings{Firecracker: true, Wasm: true, Isolate: true}, want: []string{models.RuntimeDocker, models.RuntimeFirecracker, models.RuntimeWasm, models.RuntimeIsolate}},
		{name: "explicit_host_runtimes_override", s: Settings{Listed: []string{models.RuntimeGvisor}, Wasm: true}, want: []string{models.RuntimeGvisor, models.RuntimeWasm}},
		// What install.sh --with-gvisor writes (SB_HOST_RUNTIMES=docker,gvisor):
		// gVisor has no enable flag, so the install script must advertise it
		// explicitly or placement rejects every gVisor create in cluster mode.
		{name: "gvisor_install_advertises_gvisor", s: Settings{Listed: []string{models.RuntimeDocker, models.RuntimeGvisor}, Wasm: true}, want: []string{models.RuntimeDocker, models.RuntimeGvisor, models.RuntimeWasm}},
		// gVisor has no enable flag, so a node whose default runtime is gvisor
		// (SB_RUNTIME=gvisor) but which never set SB_HOST_RUNTIMES must still
		// advertise gvisor or cluster placement rejects every gVisor create.
		{name: "default_runtime_gvisor_advertises_gvisor", s: Settings{DefaultRuntime: models.RuntimeGvisor}, want: []string{models.RuntimeDocker, models.RuntimeGvisor}},
		{name: "default_runtime_gvisor_with_wasm", s: Settings{DefaultRuntime: models.RuntimeGvisor, Wasm: true}, want: []string{models.RuntimeDocker, models.RuntimeGvisor, models.RuntimeWasm}},
		// Idempotent: explicit SB_HOST_RUNTIMES already containing gvisor must
		// not double-append when the default runtime is also gvisor.
		{name: "default_runtime_gvisor_no_dup", s: Settings{DefaultRuntime: models.RuntimeGvisor, Listed: []string{models.RuntimeDocker, models.RuntimeGvisor}}, want: []string{models.RuntimeDocker, models.RuntimeGvisor}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got, off := tt.s.Runtimes()
			if !slices.Equal(got, tt.want) || len(off) != 0 {
				t.Fatalf("Runtimes = %v (switched off %v), want %v and none switched off", got, off, tt.want)
			}
		})
	}
}

// TestRuntimesDropsSwitchedOffRuntimes: SB_HOST_RUNTIMES cannot
// advertise a runtime whose own switch is off. Such a node used to tell
// GET /v1/runtimes the runtime was available and draw placement's creates
// for it, then refuse every one. The dropped names come back for the start
// warning, and the config's own slice is left as it was.
func TestRuntimesDropsSwitchedOffRuntimes(t *testing.T) {
	worker := "worker"
	for _, tt := range []struct {
		name    string
		s       Settings
		want    []string
		dropped []string
	}{
		{name: "firecracker listed, switch off",
			s:    Settings{Listed: []string{models.RuntimeDocker, models.RuntimeFirecracker}},
			want: []string{models.RuntimeDocker}, dropped: []string{models.RuntimeFirecracker}},
		{name: "firecracker listed, switch on",
			s:    Settings{Listed: []string{models.RuntimeDocker, models.RuntimeFirecracker}, Firecracker: true},
			want: []string{models.RuntimeDocker, models.RuntimeFirecracker}},
		{name: "wasm and isolate listed, switches off",
			s:    Settings{Listed: []string{models.RuntimeDocker, models.RuntimeWasm, models.RuntimeIsolate}, NodeRole: worker},
			want: []string{models.RuntimeDocker}, dropped: []string{models.RuntimeWasm, models.RuntimeIsolate}},
		{name: "wasm listed and on, but not a worker",
			s:    Settings{Listed: []string{models.RuntimeDocker, models.RuntimeWasm}, Wasm: true, NodeRole: "ingress"},
			want: []string{models.RuntimeDocker}, dropped: []string{models.RuntimeWasm}},
		{name: "only a switched-off runtime listed: docker, as with none listed",
			s:    Settings{Listed: []string{" firecracker ", ""}},
			want: []string{models.RuntimeDocker}, dropped: []string{models.RuntimeFirecracker}},
		{name: "nitro listed on a kvm node",
			s:    Settings{Listed: []string{models.RuntimeDocker, models.RuntimeFirecrackerNitro}, Firecracker: true},
			want: []string{models.RuntimeDocker, models.RuntimeFirecracker}, dropped: []string{models.RuntimeFirecrackerNitro}},
		{name: "firecracker listed on a nitro node",
			s:    Settings{Listed: []string{models.RuntimeDocker, models.RuntimeFirecracker}, Firecracker: true, FirecrackerBackend: BackendNitro},
			want: []string{models.RuntimeDocker, models.RuntimeFirecrackerNitro}, dropped: []string{models.RuntimeFirecracker}},
		{name: "nitro listed, switch off",
			s:    Settings{Listed: []string{models.RuntimeDocker, models.RuntimeFirecrackerNitro}, FirecrackerBackend: BackendNitro},
			want: []string{models.RuntimeDocker}, dropped: []string{models.RuntimeFirecrackerNitro}},
		{name: "names with no switch stay",
			s:    Settings{Listed: []string{models.RuntimeGvisor, models.RuntimeKata, "custom"}},
			want: []string{models.RuntimeGvisor, models.RuntimeKata, "custom"}},
	} {
		t.Run(tt.name, func(t *testing.T) {
			listed := slices.Clone(tt.s.Listed)
			got, dropped := tt.s.Runtimes()
			if !slices.Equal(got, tt.want) || !slices.Equal(dropped, tt.dropped) {
				t.Fatalf("Runtimes = %v, dropped %v; want %v, dropped %v", got, dropped, tt.want, tt.dropped)
			}
			if !slices.Equal(tt.s.Listed, listed) {
				t.Fatalf("the caller's list changed to %v", tt.s.Listed)
			}
		})
	}
}

// TestPoolRuntimes: a worker pool's runtimes become the worker's list,
// runc read as docker; a default the list leaves out becomes the list's
// first runtime that can be a default. The first runtime alone could be
// firecracker, which sandboxd refuses as a default at start, and the pool's
// workers would never start; a list with no possible default is refused.
func TestPoolRuntimes(t *testing.T) {
	for _, tc := range []struct {
		name     string
		runtimes []string
		def      string
		wantList []string
		wantDef  string
		wantErr  bool
	}{
		{name: "no list changes nothing", def: models.RuntimeGvisor, wantDef: models.RuntimeGvisor},
		{name: "gVisor only", runtimes: []string{"gvisor"}, wantList: []string{"gvisor"}, wantDef: "gvisor"},
		{name: "runc is docker, each once", runtimes: []string{"runc", " gvisor ", "runc", ""}, wantList: []string{"docker", "gvisor"}, wantDef: "docker"},
		{name: "a default in the list stays", runtimes: []string{"runc", "gvisor"}, def: "gvisor", wantList: []string{"docker", "gvisor"}, wantDef: "gvisor"},
		{name: "Firecracker first: gVisor becomes the default", runtimes: []string{"firecracker", "gvisor"}, def: "docker",
			wantList: []string{"firecracker", "gvisor"}, wantDef: "gvisor"},
		{name: "WASM and runc", runtimes: []string{"wasm", "runc"}, def: "gvisor", wantList: []string{"wasm", "docker"}, wantDef: "docker"},
		{name: "no possible default", runtimes: []string{"firecracker", "wasm"}, wantErr: true},
		{name: "kata cannot be a default here", runtimes: []string{"kata"}, wantErr: true},
	} {
		list, def, err := PoolRuntimes(tc.runtimes, tc.def)
		if (err != nil) != tc.wantErr || !slices.Equal(list, tc.wantList) || def != tc.wantDef {
			t.Errorf("%s: PoolRuntimes(%v, %q) = %v, %q, %v", tc.name, tc.runtimes, tc.def, list, def, err)
		}
		if err != nil && !strings.Contains(err.Error(), "add runc or gvisor") {
			t.Errorf("%s: the refusal does not say what to add: %v", tc.name, err)
		}
	}
	for name, want := range map[string]bool{"docker": true, "gvisor": true, "kata": false, "firecracker": false, "firecracker-nitro": false, "wasm": false, "isolate": false, "": false} {
		if CanBeDefault(name) != want {
			t.Errorf("CanBeDefault(%q) = %v", name, !want)
		}
	}
}
