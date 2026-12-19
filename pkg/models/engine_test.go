package models

import (
	"errors"
	"testing"
)

func TestResolveContainerEngine(t *testing.T) {
	cases := []struct {
		in    string
		want  string
		isErr bool
	}{
		{"", ContainerEngineDocker, false},
		{"docker", ContainerEngineDocker, false},
		{"DOCKER", ContainerEngineDocker, false},
		{"containerd", ContainerEngineContainerd, false},
		{" kubepod ", ContainerEngineKubepod, false},
		{"podman", "", true},
	}
	for _, tc := range cases {
		got, err := ResolveContainerEngine(tc.in)
		if tc.isErr {
			if err == nil {
				t.Errorf("ResolveContainerEngine(%q) = (%q, nil), want error", tc.in, got)
			}
			continue
		}
		if err != nil {
			t.Errorf("ResolveContainerEngine(%q) = error %v", tc.in, err)
			continue
		}
		if got != tc.want {
			t.Errorf("ResolveContainerEngine(%q) = %q, want %q", tc.in, got, tc.want)
		}
	}
}

func TestSandboxEngine(t *testing.T) {
	if SandboxEngine(nil) != ContainerEngineDocker {
		t.Fatalf("nil sandbox engine = %q", SandboxEngine(nil))
	}
	if SandboxEngine(&Sandbox{}) != ContainerEngineDocker {
		t.Fatalf("empty engine column = %q", SandboxEngine(&Sandbox{}))
	}
	if SandboxEngine(&Sandbox{Engine: ContainerEngineContainerd}) != ContainerEngineContainerd {
		t.Fatalf("containerd engine = %q", SandboxEngine(&Sandbox{Engine: ContainerEngineContainerd}))
	}
}

func TestValidateRuntimeRequest(t *testing.T) {
	if err := ValidateRuntimeRequest(CreateSandboxRequest{}, RuntimeDocker, true, nil); err != nil {
		t.Fatalf("docker+privileged = %v", err)
	}
	if err := ValidateRuntimeRequest(CreateSandboxRequest{}, RuntimeGvisor, true, nil); err == nil {
		t.Fatal("gvisor+privileged want error")
	}
	if err := ValidateRuntimeRequest(CreateSandboxRequest{GPUs: &GPURequest{Count: 1, Vendor: GPUVendorNVIDIA}}, RuntimeGvisor, false, nil); err == nil {
		t.Fatal("gvisor+gpu want error")
	}
	var warned bool
	logf := func(msg string, args ...any) { warned = true }
	if err := ValidateRuntimeRequest(CreateSandboxRequest{DiskGB: 10}, RuntimeGvisor, false, logf); err != nil {
		t.Fatalf("gvisor+disk warn path = %v", err)
	}
	if !warned {
		t.Fatal("expected disk quota warning for gvisor")
	}
	if !errors.Is(ErrContainerEngineNotRegistered, ErrContainerEngineNotRegistered) {
		t.Fatal("sentinel error identity")
	}
}

func TestDiskGBEnforced(t *testing.T) {
	if !DiskGBEnforced(ContainerEngineDocker, RuntimeDocker) {
		t.Fatal("docker+runc should enforce DiskGB when StorageOpt available")
	}
	if DiskGBEnforced(ContainerEngineContainerd, RuntimeDocker) {
		t.Fatal("containerd should not claim DiskGB enforcement yet")
	}
	if DiskGBEnforced(ContainerEngineDocker, RuntimeGvisor) {
		t.Fatal("gvisor never enforces DiskGB")
	}
	if ResolveContainerEngineOrDocker("podman") != ContainerEngineDocker {
		t.Fatal("unknown engine should fall back to docker")
	}
}

// TestHostFirewallFailure: the mark adds the sentinel and keeps the
// failure itself (its text and its chain), so the API answers 503 and the
// node's log reads as before.
func TestHostFirewallFailure(t *testing.T) {
	if HostFirewallFailure(nil) != nil {
		t.Fatal("nil must stay nil")
	}
	cause := errors.New("insert egress policy rule: nft insert: conn.Receive: netlink receive: no such file or directory")
	err := HostFirewallFailure(cause)
	if !errors.Is(err, ErrHostFirewallUnavailable) || !errors.Is(err, cause) {
		t.Fatalf("errors.Is: sentinel %v, cause %v", errors.Is(err, ErrHostFirewallUnavailable), errors.Is(err, cause))
	}
	if err.Error() != cause.Error() {
		t.Fatalf("text = %q, want the failure's own", err.Error())
	}
}
