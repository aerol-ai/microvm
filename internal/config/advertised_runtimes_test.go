package config

import (
	"os"
	"slices"
	"testing"

	"github.com/aerol-ai/microvm/pkg/models"
)

// TestRuntimeOfferFromEnv: the preflight reads a node's offers from its env
// files with RuntimeOfferFromEnv, so each setting must mean there what it
// means to sandboxd: trimmed, ParseBool's words for the switches, a bad
// switch value read as off, the backend lower-cased, the default runtime
// docker when unset.
func TestRuntimeOfferFromEnv(t *testing.T) {
	for _, tc := range []struct {
		name string
		env  map[string]string
		want Config
	}{
		{name: "nothing set", env: map[string]string{},
			want: Config{Runtime: models.RuntimeDocker, FirecrackerBackend: FirecrackerBackendKVM}},
		{name: "a gVisor worker with WASM",
			env: map[string]string{"SB_HOST_RUNTIMES": " docker, gvisor ,,wasm ", "SB_ENABLE_WASM": "1", "SB_NODE_ROLE": "worker", "SB_CONTAINER_RUNTIME": " gvisor "},
			want: Config{Runtime: models.RuntimeGvisor, HostSupportedRuntimes: []string{"docker", "gvisor", "wasm"}, NodeRole: "worker",
				EnableWasm: true, FirecrackerBackend: FirecrackerBackendKVM}},
		{name: "a Nitro node", env: map[string]string{"SB_ENABLE_FIRECRACKER": "TRUE", "SB_FIRECRACKER_BACKEND": " Nitro "},
			want: Config{Runtime: models.RuntimeDocker, EnableFirecracker: true, FirecrackerBackend: FirecrackerBackendNitro}},
		{name: "a switch that does not parse is off", env: map[string]string{"SB_ENABLE_FIRECRACKER": "yes-please", "SB_ENABLE_ISOLATE": "t"},
			want: Config{Runtime: models.RuntimeDocker, EnableIsolate: true, FirecrackerBackend: FirecrackerBackendKVM}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			got := RuntimeOfferFromEnv(func(k string) string { return tc.env[k] })
			if got.Runtime != tc.want.Runtime || !slices.Equal(got.HostSupportedRuntimes, tc.want.HostSupportedRuntimes) || got.NodeRole != tc.want.NodeRole ||
				got.EnableFirecracker != tc.want.EnableFirecracker || got.EnableWasm != tc.want.EnableWasm || got.EnableIsolate != tc.want.EnableIsolate ||
				got.FirecrackerBackend != tc.want.FirecrackerBackend {
				t.Fatalf("RuntimeOfferFromEnv = %+v, want %+v", got, tc.want)
			}
		})
	}
}

// TestLoadReadsOffersThroughRuntimeOfferFromEnv: a Config Load accepted has
// the offer fields RuntimeOfferFromEnv reads from the same environment, so
// `sandboxd preflight` prints the list the running node advertises.
func TestLoadReadsOffersThroughRuntimeOfferFromEnv(t *testing.T) {
	t.Setenv("SB_PAT_TOKEN", "x")
	t.Setenv("SB_HOST_RUNTIMES", "docker,gvisor,wasm")
	t.Setenv("SB_CONTAINER_RUNTIME", "gvisor")
	t.Setenv("SB_NODE_ROLE", "")
	t.Setenv("SB_ENABLE_WASM", "")
	t.Setenv("SB_ENABLE_ISOLATE", "")
	t.Setenv("SB_ENABLE_FIRECRACKER", "")
	t.Setenv("SB_FIRECRACKER_BACKEND", "")
	cfg, err := Load()
	if err != nil {
		t.Fatal(err)
	}
	offer := RuntimeOfferFromEnv(os.Getenv)
	// Load spells an unset role "mixed" afterwards; both read it as every
	// role, which is all AdvertisedRuntimes asks of it.
	if cfg.Runtime != offer.Runtime || !slices.Equal(cfg.HostSupportedRuntimes, offer.HostSupportedRuntimes) || cfg.IsWorker() != offer.IsWorker() ||
		cfg.EnableWasm != offer.EnableWasm || cfg.EnableIsolate != offer.EnableIsolate || cfg.EnableFirecracker != offer.EnableFirecracker ||
		cfg.FirecrackerBackend != offer.FirecrackerBackend {
		t.Fatalf("Load and RuntimeOfferFromEnv disagree: runtime %q/%q, list %v/%v, backend %q/%q", cfg.Runtime, offer.Runtime,
			cfg.HostSupportedRuntimes, offer.HostSupportedRuntimes, cfg.FirecrackerBackend, offer.FirecrackerBackend)
	}
	// WASM is listed but its switch is off: dropped, and said why.
	got, off := cfg.AdvertisedRuntimes()
	if !slices.Equal(got, []string{models.RuntimeDocker, models.RuntimeGvisor}) || !slices.Equal(off, []string{models.RuntimeWasm}) {
		t.Fatalf("AdvertisedRuntimes = %v, off %v", got, off)
	}
	if offerGot, offerOff := offer.AdvertisedRuntimes(); !slices.Equal(offerGot, got) || !slices.Equal(offerOff, off) {
		t.Fatalf("the preflight's list %v (off %v) is not the daemon's %v (off %v)", offerGot, offerOff, got, off)
	}
}

// TestRuntimeSwitchedOffReasons: each switched-off runtime says which
// setting to change, as the preflight prints it.
func TestRuntimeSwitchedOffReasons(t *testing.T) {
	ingress := NodeRoleIngress
	for _, tc := range []struct {
		cfg  Config
		name string
		want string
	}{
		{Config{}, models.RuntimeFirecracker, "SB_ENABLE_FIRECRACKER is off"},
		{Config{}, models.RuntimeFirecrackerNitro, "SB_ENABLE_FIRECRACKER is off"},
		{Config{EnableFirecracker: true, FirecrackerBackend: FirecrackerBackendKVM}, models.RuntimeFirecrackerNitro, "this node runs Firecracker on kvm, which offers firecracker instead"},
		{Config{EnableFirecracker: true, FirecrackerBackend: FirecrackerBackendNitro}, models.RuntimeFirecracker, "this node runs Firecracker on nitro, which offers firecracker-nitro instead"},
		{Config{EnableFirecracker: true}, models.RuntimeFirecracker, ""},
		{Config{}, models.RuntimeWasm, "SB_ENABLE_WASM is off"},
		{Config{EnableWasm: true, NodeRole: ingress}, models.RuntimeWasm, "it runs only on a worker, and SB_NODE_ROLE has no worker"},
		{Config{EnableWasm: true}, models.RuntimeWasm, ""},
		{Config{}, models.RuntimeIsolate, "SB_ENABLE_ISOLATE is off"},
		{Config{EnableIsolate: true, NodeRole: ingress}, models.RuntimeIsolate, "it runs only on a worker, and SB_NODE_ROLE has no worker"},
		{Config{}, models.RuntimeGvisor, ""},
		{Config{}, "custom", ""},
	} {
		if got := tc.cfg.RuntimeSwitchedOff(tc.name); got != tc.want {
			t.Errorf("%+v RuntimeSwitchedOff(%s) = %q, want %q", tc.cfg, tc.name, got, tc.want)
		}
	}
}

func TestAppendRuntimeIfMissing(t *testing.T) {
	got := appendRuntimeIfMissing([]string{models.RuntimeDocker}, models.RuntimeFirecracker)
	if len(got) != 2 || got[0] != models.RuntimeDocker || got[1] != models.RuntimeFirecracker {
		t.Fatalf("appendRuntimeIfMissing appended = %v, want [docker firecracker]", got)
	}

	got = appendRuntimeIfMissing([]string{" docker ", models.RuntimeFirecracker}, models.RuntimeFirecracker)
	if len(got) != 2 {
		t.Fatalf("appendRuntimeIfMissing duplicated existing runtime: %v", got)
	}

	got = appendRuntimeIfMissing([]string{models.RuntimeDocker}, " ")
	if len(got) != 1 || got[0] != models.RuntimeDocker {
		t.Fatalf("appendRuntimeIfMissing blank changed runtimes: %v", got)
	}
}

// TestAdvertisedRuntimes is the regression guard for the cluster
// placement bug: a wasm-enabled host that never advertised "wasm" in
// SupportedRuntimes made every wasm create fail with ErrNoPlacementTarget (the
// firecracker advertisement existed, the wasm one was missing). Each enable
// flag must surface its runtime; SB_HOST_RUNTIMES overrides the docker default.
func TestAdvertisedRuntimes(t *testing.T) {
	tests := []struct {
		name string
		cfg  Config
		want []string
	}{
		{name: "docker_only_default", cfg: Config{}, want: []string{models.RuntimeDocker}},
		{name: "wasm_enabled_advertises_wasm", cfg: Config{EnableWasm: true}, want: []string{models.RuntimeDocker, models.RuntimeWasm}},
		{name: "wasm_enabled_worker_advertises_wasm", cfg: Config{EnableWasm: true, NodeRole: NodeRoleWorker}, want: []string{models.RuntimeDocker, models.RuntimeWasm}},
		{name: "wasm_enabled_ingress_does_not_advertise_wasm", cfg: Config{EnableWasm: true, NodeRole: NodeRoleIngress}, want: []string{models.RuntimeDocker}},
		{name: "wasm_enabled_server_does_not_advertise_wasm", cfg: Config{EnableWasm: true, NodeRole: NodeRoleServer}, want: []string{models.RuntimeDocker}},
		{name: "firecracker_enabled_advertises_fc", cfg: Config{EnableFirecracker: true}, want: []string{models.RuntimeDocker, models.RuntimeFirecracker}},
		{name: "firecracker_kvm_backend_advertises_fc", cfg: Config{EnableFirecracker: true, FirecrackerBackend: FirecrackerBackendKVM}, want: []string{models.RuntimeDocker, models.RuntimeFirecracker}},
		// A Nitro node offers only its own name: a create that asked for
		// KVM's snapshots and pause must never be placed on it.
		{name: "firecracker_nitro_backend_advertises_nitro_only", cfg: Config{EnableFirecracker: true, FirecrackerBackend: FirecrackerBackendNitro}, want: []string{models.RuntimeDocker, models.RuntimeFirecrackerNitro}},
		{name: "both_enabled", cfg: Config{EnableFirecracker: true, EnableWasm: true}, want: []string{models.RuntimeDocker, models.RuntimeFirecracker, models.RuntimeWasm}},
		// The isolate flag must advertise like wasm's — same placement-bug
		// class if omitted: cluster mode would reject every isolate create
		// with ErrNoPlacementTarget.
		{name: "isolate_enabled_advertises_isolate", cfg: Config{EnableIsolate: true}, want: []string{models.RuntimeDocker, models.RuntimeIsolate}},
		{name: "isolate_enabled_ingress_does_not_advertise", cfg: Config{EnableIsolate: true, NodeRole: NodeRoleIngress}, want: []string{models.RuntimeDocker}},
		{name: "all_optional_runtimes_enabled", cfg: Config{EnableFirecracker: true, EnableWasm: true, EnableIsolate: true}, want: []string{models.RuntimeDocker, models.RuntimeFirecracker, models.RuntimeWasm, models.RuntimeIsolate}},
		{name: "explicit_host_runtimes_override", cfg: Config{HostSupportedRuntimes: []string{models.RuntimeGvisor}, EnableWasm: true}, want: []string{models.RuntimeGvisor, models.RuntimeWasm}},
		// What install.sh --with-gvisor writes (SB_HOST_RUNTIMES=docker,gvisor):
		// gVisor has no enable flag, so the install script must advertise it
		// explicitly or placement rejects every gVisor create in cluster mode.
		{name: "gvisor_install_advertises_gvisor", cfg: Config{HostSupportedRuntimes: []string{models.RuntimeDocker, models.RuntimeGvisor}, EnableWasm: true}, want: []string{models.RuntimeDocker, models.RuntimeGvisor, models.RuntimeWasm}},
		// gVisor has no enable flag, so a node whose default runtime is gvisor
		// (SB_RUNTIME=gvisor) but which never set SB_HOST_RUNTIMES must still
		// advertise gvisor or cluster placement rejects every gVisor create.
		{name: "default_runtime_gvisor_advertises_gvisor", cfg: Config{Runtime: models.RuntimeGvisor}, want: []string{models.RuntimeDocker, models.RuntimeGvisor}},
		{name: "default_runtime_gvisor_with_wasm", cfg: Config{Runtime: models.RuntimeGvisor, EnableWasm: true}, want: []string{models.RuntimeDocker, models.RuntimeGvisor, models.RuntimeWasm}},
		// Idempotent: explicit SB_HOST_RUNTIMES already containing gvisor must
		// not double-append when cfg.Runtime is also gvisor.
		{name: "default_runtime_gvisor_no_dup", cfg: Config{Runtime: models.RuntimeGvisor, HostSupportedRuntimes: []string{models.RuntimeDocker, models.RuntimeGvisor}}, want: []string{models.RuntimeDocker, models.RuntimeGvisor}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got, off := tt.cfg.AdvertisedRuntimes()
			if !slices.Equal(got, tt.want) || len(off) != 0 {
				t.Fatalf("AdvertisedRuntimes = %v (switched off %v), want %v and none switched off", got, off, tt.want)
			}
		})
	}
}

// TestAdvertisedRuntimesDropsSwitchedOffRuntimes: SB_HOST_RUNTIMES cannot
// advertise a runtime whose own switch is off. Such a node used to tell
// GET /v1/runtimes the runtime was available and draw placement's creates
// for it, then refuse every one. The dropped names come back for the start
// warning, and the config's own slice is left as it was.
func TestAdvertisedRuntimesDropsSwitchedOffRuntimes(t *testing.T) {
	worker := NodeRoleWorker
	for _, tt := range []struct {
		name    string
		cfg     Config
		want    []string
		dropped []string
	}{
		{name: "firecracker listed, switch off",
			cfg:  Config{HostSupportedRuntimes: []string{models.RuntimeDocker, models.RuntimeFirecracker}},
			want: []string{models.RuntimeDocker}, dropped: []string{models.RuntimeFirecracker}},
		{name: "firecracker listed, switch on",
			cfg:  Config{HostSupportedRuntimes: []string{models.RuntimeDocker, models.RuntimeFirecracker}, EnableFirecracker: true},
			want: []string{models.RuntimeDocker, models.RuntimeFirecracker}},
		{name: "wasm and isolate listed, switches off",
			cfg:  Config{HostSupportedRuntimes: []string{models.RuntimeDocker, models.RuntimeWasm, models.RuntimeIsolate}, NodeRole: worker},
			want: []string{models.RuntimeDocker}, dropped: []string{models.RuntimeWasm, models.RuntimeIsolate}},
		{name: "wasm listed and on, but not a worker",
			cfg:  Config{HostSupportedRuntimes: []string{models.RuntimeDocker, models.RuntimeWasm}, EnableWasm: true, NodeRole: NodeRoleIngress},
			want: []string{models.RuntimeDocker}, dropped: []string{models.RuntimeWasm}},
		{name: "only a switched-off runtime listed: docker, as with none listed",
			cfg:  Config{HostSupportedRuntimes: []string{" firecracker ", ""}},
			want: []string{models.RuntimeDocker}, dropped: []string{models.RuntimeFirecracker}},
		{name: "nitro listed on a kvm node",
			cfg:  Config{HostSupportedRuntimes: []string{models.RuntimeDocker, models.RuntimeFirecrackerNitro}, EnableFirecracker: true},
			want: []string{models.RuntimeDocker, models.RuntimeFirecracker}, dropped: []string{models.RuntimeFirecrackerNitro}},
		{name: "firecracker listed on a nitro node",
			cfg:  Config{HostSupportedRuntimes: []string{models.RuntimeDocker, models.RuntimeFirecracker}, EnableFirecracker: true, FirecrackerBackend: FirecrackerBackendNitro},
			want: []string{models.RuntimeDocker, models.RuntimeFirecrackerNitro}, dropped: []string{models.RuntimeFirecracker}},
		{name: "nitro listed, switch off",
			cfg:  Config{HostSupportedRuntimes: []string{models.RuntimeDocker, models.RuntimeFirecrackerNitro}, FirecrackerBackend: FirecrackerBackendNitro},
			want: []string{models.RuntimeDocker}, dropped: []string{models.RuntimeFirecrackerNitro}},
		{name: "names with no switch stay",
			cfg:  Config{HostSupportedRuntimes: []string{models.RuntimeGvisor, models.RuntimeKata, "custom"}},
			want: []string{models.RuntimeGvisor, models.RuntimeKata, "custom"}},
	} {
		t.Run(tt.name, func(t *testing.T) {
			listed := slices.Clone(tt.cfg.HostSupportedRuntimes)
			got, dropped := tt.cfg.AdvertisedRuntimes()
			if !slices.Equal(got, tt.want) || !slices.Equal(dropped, tt.dropped) {
				t.Fatalf("AdvertisedRuntimes = %v, dropped %v; want %v, dropped %v", got, dropped, tt.want, tt.dropped)
			}
			if !slices.Equal(tt.cfg.HostSupportedRuntimes, listed) {
				t.Fatalf("config's list changed to %v", tt.cfg.HostSupportedRuntimes)
			}
		})
	}
}
