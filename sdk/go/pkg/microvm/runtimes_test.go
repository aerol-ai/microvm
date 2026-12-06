package microvm

import (
	"context"
	"net/http"
	"net/http/httptest"
	"testing"

	sdktypes "github.com/aerol-ai/microvm/sdk/go/pkg/types"
)

func TestRuntimesList(t *testing.T) {
	var gotTeam string
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodGet || r.URL.Path != "/v1/runtimes" {
			t.Errorf("request = %s %s, want GET /v1/runtimes", r.Method, r.URL.Path)
		}
		gotTeam = r.Header.Get(HeaderTeam)
		_, _ = w.Write([]byte(`{"runtimes":[` +
			`{"name":"firecracker","isolation":"hardware-vm","backend":"kvm","features":{"snapshots":true,"pause":true,"moves":"memory","warm_pool":"snapshot","confidential":false},"available":true},` +
			`{"name":"wasm","isolation":"wasm","features":{"moves":"memory","warm_pool":"parked"},"limits":{"max_checkpoint_memory_mb":1024},"available":false},` +
			`{"name":"firecracker-nitro","isolation":"hardware-vm","backend":"nitro","features":{"moves":"none","warm_pool":"parked"},"limits":{"min_memory_mb":256},"available":true,` +
			`"free":[{"pool":"nitro","nodes":2,"cpu":6.5,"memory_mb":8192,"nitro_vcpus":0,"nitro_memory_mb":4096}]}]}`))
	}))
	defer server.Close()
	client, err := NewClientWithConfig(&sdktypes.MicroVMConfig{PATToken: "avm_tenant", APIUrl: server.URL, Team: "payments"})
	if err != nil {
		t.Fatalf("NewClientWithConfig: %v", err)
	}
	runtimes, err := client.Runtimes().List(context.Background())
	if err != nil {
		t.Fatalf("Runtimes().List: %v", err)
	}
	if gotTeam != "payments" {
		t.Fatalf("%s = %q, want payments", HeaderTeam, gotTeam)
	}
	if len(runtimes) != 3 {
		t.Fatalf("listed %d runtimes, want 3: %+v", len(runtimes), runtimes)
	}
	fc, wasm, nitro := runtimes[0], runtimes[1], runtimes[2]
	want := sdktypes.RuntimeFeatures{Snapshots: true, Pause: true, Moves: "memory", WarmPool: "snapshot"}
	if fc.Name != "firecracker" || fc.Backend != "kvm" || !fc.Available || fc.Features != want || fc.Limits != nil || fc.Nodes != nil {
		t.Fatalf("firecracker = %+v", fc)
	}
	if wasm.Available || wasm.Limits == nil || wasm.Limits.MaxCheckpointMemoryMB != 1024 || wasm.Backend != "" {
		t.Fatalf("wasm = %+v", wasm)
	}
	if nitro.Backend != "nitro" || nitro.Features.WarmPool != "parked" || nitro.Limits == nil || *nitro.Limits != (sdktypes.RuntimeLimits{MinMemoryMB: 256}) {
		t.Fatalf("firecracker-nitro = %+v, limits %+v", nitro, nitro.Limits)
	}
	if len(nitro.Free) != 1 || nitro.Free[0].Pool != "nitro" || nitro.Free[0].Nodes != 2 || nitro.Free[0].CPU != 6.5 || nitro.Free[0].MemoryMB != 8192 ||
		nitro.Free[0].NitroVCPUs == nil || *nitro.Free[0].NitroVCPUs != 0 || nitro.Free[0].NitroMemoryMB == nil || *nitro.Free[0].NitroMemoryMB != 4096 {
		t.Fatalf("firecracker-nitro free = %+v", nitro.Free)
	}
	if fc.Free != nil || wasm.Free != nil {
		t.Fatalf("free room the server did not send: %+v %+v", fc.Free, wasm.Free)
	}
}

// TestSandboxBackendAndWarm: a sandbox carries the backend it runs on and
// how its create started; a server that sends neither leaves both empty.
func TestSandboxBackendAndWarm(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/v1/sandboxes/sb-vm":
			_, _ = w.Write([]byte(`{"id":"sb-vm","status":"started","runtime":"firecracker","backend":"kvm","warm":"snapshot"}`))
		case "/v1/sandboxes/sb-old":
			_, _ = w.Write([]byte(`{"id":"sb-old","status":"started","runtime":"docker"}`))
		default:
			t.Errorf("unexpected request %s %s", r.Method, r.URL.Path)
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	defer server.Close()
	client, err := NewClientWithConfig(&sdktypes.MicroVMConfig{PATToken: "pat", APIUrl: server.URL})
	if err != nil {
		t.Fatalf("NewClientWithConfig: %v", err)
	}
	vm, err := client.Get(context.Background(), "sb-vm")
	if err != nil || vm.Backend != "kvm" || vm.Warm != "snapshot" {
		t.Fatalf("Get(sb-vm) = %+v, %v; want backend kvm and warm snapshot", vm, err)
	}
	old, err := client.Get(context.Background(), "sb-old")
	if err != nil || old.Backend != "" || old.Warm != "" {
		t.Fatalf("Get(sb-old) = %+v, %v; want both empty", old, err)
	}
}
