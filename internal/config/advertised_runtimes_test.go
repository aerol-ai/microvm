package config

import (
	"os"
	"slices"
	"testing"

	"github.com/aerol-ai/microvm/pkg/models"
	"github.com/aerol-ai/microvm/pkg/runtimeoffer"
)

// TestAdvertisedRuntimesIsRuntimeOffer: the Config hands every setting the
// rule reads to pkg/runtimeoffer, which holds the rule and its tables
// (runtimeoffer_test.go), so the daemon advertises what the preflight and
// aerolvm k8s verify report.
func TestAdvertisedRuntimesIsRuntimeOffer(t *testing.T) {
	for _, cfg := range []Config{
		{},
		{HostSupportedRuntimes: []string{models.RuntimeDocker, models.RuntimeWasm, models.RuntimeIsolate}, EnableWasm: true, NodeRole: NodeRoleWorker},
		{Runtime: models.RuntimeGvisor, EnableFirecracker: true, FirecrackerBackend: FirecrackerBackendNitro},
		{EnableIsolate: true, NodeRole: NodeRoleIngress, HostSupportedRuntimes: []string{models.RuntimeIsolate}},
	} {
		got, off := cfg.AdvertisedRuntimes()
		s := runtimeoffer.Settings{Listed: cfg.HostSupportedRuntimes, DefaultRuntime: cfg.Runtime, NodeRole: cfg.NodeRole,
			Firecracker: cfg.EnableFirecracker, Wasm: cfg.EnableWasm, Isolate: cfg.EnableIsolate, FirecrackerBackend: cfg.FirecrackerBackend}
		want, wantOff := s.Runtimes()
		if !slices.Equal(got, want) || !slices.Equal(off, wantOff) {
			t.Errorf("%+v: AdvertisedRuntimes = %v (off %v), runtimeoffer = %v (off %v)", cfg.RuntimeOffer(), got, off, want, wantOff)
		}
	}
	if (Config{FirecrackerBackend: FirecrackerBackendNitro}).FirecrackerRuntime() != models.RuntimeFirecrackerNitro ||
		(Config{}).FirecrackerRuntime() != models.RuntimeFirecracker {
		t.Fatal("FirecrackerRuntime")
	}
}

// TestLoadReadsOffersThroughRuntimeOffer: a Config Load accepted has the
// offer settings runtimeoffer.FromEnv reads from the same environment, so
// `sandboxd preflight` prints the list the running node advertises.
func TestLoadReadsOffersThroughRuntimeOffer(t *testing.T) {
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
	offer := runtimeoffer.FromEnv(os.Getenv)
	// Load spells an unset role "mixed" afterwards; both read it as every
	// role, which is all the rule asks of it.
	got := cfg.RuntimeOffer()
	if got.DefaultRuntime != offer.DefaultRuntime || !slices.Equal(got.Listed, offer.Listed) || cfg.IsWorker() != runtimeoffer.IsWorker(offer.NodeRole) ||
		got.Wasm != offer.Wasm || got.Isolate != offer.Isolate || got.Firecracker != offer.Firecracker || got.FirecrackerBackend != offer.FirecrackerBackend {
		t.Fatalf("Load reads %+v, runtimeoffer.FromEnv %+v", got, offer)
	}
	// WASM is listed but its switch is off: dropped, and said why.
	list, off := cfg.AdvertisedRuntimes()
	if !slices.Equal(list, []string{models.RuntimeDocker, models.RuntimeGvisor}) || !slices.Equal(off, []string{models.RuntimeWasm}) {
		t.Fatalf("AdvertisedRuntimes = %v, off %v", list, off)
	}
	if offerList, offerOff := offer.Runtimes(); !slices.Equal(offerList, list) || !slices.Equal(offerOff, off) {
		t.Fatalf("the preflight's list %v (off %v) is not the daemon's %v (off %v)", offerList, offerOff, list, off)
	}
}

// TestRuntimeOfferIsWorkerMatchesConfig: runtimeoffer cannot import this
// package (the CLI uses it and stays small), so it reads SB_NODE_ROLE
// itself. For every value, valid or not, it decides as Config.IsWorker.
func TestRuntimeOfferIsWorkerMatchesConfig(t *testing.T) {
	for _, role := range []string{"", " ", "mixed", "worker", " Worker ", "server,worker", "worker,ingress", "server", "ingress",
		"server,ingress", "server,server", "mixed,mixed", "boss", "worker,", "mixed,server", "server,,ingress"} {
		if got, want := runtimeoffer.IsWorker(role), (Config{NodeRole: role}).IsWorker(); got != want {
			t.Errorf("SB_NODE_ROLE=%q: runtimeoffer.IsWorker = %v, Config.IsWorker = %v", role, got, want)
		}
	}
}

// TestPoolDefaultsLoad: a pool's default runtime is one Load starts with.
// The operator picks it with runtimeoffer.CanBeDefault, which cannot import
// this package; every name it accepts Load accepts as SB_CONTAINER_RUNTIME,
// and it accepts every one Load does but kata.
func TestPoolDefaultsLoad(t *testing.T) {
	for _, name := range []string{models.RuntimeDocker, models.RuntimeGvisor, models.RuntimeKata, models.RuntimeFirecracker,
		models.RuntimeFirecrackerNitro, models.RuntimeWasm, models.RuntimeIsolate} {
		t.Setenv("SB_PAT_TOKEN", "x")
		t.Setenv("SB_CONTAINER_RUNTIME", name)
		_, err := Load()
		switch picks := runtimeoffer.CanBeDefault(name); {
		case picks && err != nil:
			t.Errorf("%s: the pool rule picks it, and Load refuses it: %v", name, err)
		// kata: Load takes it only to refuse every create of it, so the
		// pool rule never picks it.
		case !picks && err == nil && name != models.RuntimeKata:
			t.Errorf("%s: Load takes it as a default, and the pool rule never picks it", name)
		}
	}
}
