package config

import (
	"strings"
	"testing"
)

// SB_FIRECRACKER_BACKEND and SB_FIRECRACKER_NITRO_MODE
// (plans/security-gaps-m1-m4.md §4.3): unset is today's KVM node; a value
// that is neither name stops the start; a Nitro node refuses the KVM-only
// settings it would otherwise take and quietly ignore.
func TestLoadFirecrackerBackend(t *testing.T) {
	for _, tc := range []struct {
		name, backend, mode   string
		extra                 map[string]string
		wantBackend, wantMode string
		wantRuntime, wantEIF  string
		wantConfidential      bool
		wantCommandSnapshot   bool
		wantErr               string
	}{
		{name: "unset is kvm, direct", wantBackend: "kvm", wantMode: "direct", wantRuntime: "firecracker"},
		// A command create cold-boots unless the operator opts in (the owner's
		// rule: a new strategy is an add-on, off by default). Every row without
		// the setting checks it is off.
		{name: "commands from a snapshot when asked", extra: map[string]string{"SB_FIRECRACKER_COMMAND_FROM_SNAPSHOT": "true"},
			wantBackend: "kvm", wantMode: "direct", wantRuntime: "firecracker", wantCommandSnapshot: true},
		{name: "kvm spelled out", backend: " KVM ", wantBackend: "kvm", wantMode: "direct", wantRuntime: "firecracker"},
		{name: "confidential on a kvm node is read and ignored", backend: "kvm", mode: "Confidential", wantBackend: "kvm", wantMode: "confidential", wantRuntime: "firecracker"},
		{name: "nitro", backend: "nitro", wantBackend: "nitro", wantMode: "direct", wantRuntime: "firecracker-nitro"},
		{name: "nitro confidential", backend: "Nitro", mode: "confidential", wantBackend: "nitro", wantMode: "confidential", wantRuntime: "firecracker-nitro", wantConfidential: true},
		{name: "kvm keeps nested virtualization and the warm pool", backend: "kvm",
			extra:       map[string]string{"SB_FIRECRACKER_NESTED_VIRT": "true", "SB_FIRECRACKER_VMM_POOL_ENABLED": "true"},
			wantBackend: "kvm", wantMode: "direct", wantRuntime: "firecracker"},
		{name: "nitro refuses nested virtualization", backend: "nitro", extra: map[string]string{"SB_FIRECRACKER_NESTED_VIRT": "true"}, wantErr: "SB_FIRECRACKER_NESTED_VIRT"},
		{name: "nitro refuses the snapshot warm pool", backend: "nitro", extra: map[string]string{"SB_FIRECRACKER_VMM_POOL_ENABLED": "true"}, wantErr: "SB_FIRECRACKER_VMM_POOL_ENABLED"},
		{name: "nitro in privilege mode single", backend: "nitro", extra: map[string]string{"SB_PRIVILEGE_MODE": "single"}, wantBackend: "nitro", wantMode: "direct", wantRuntime: "firecracker-nitro"},
		{name: "nitro refuses privilege mode split", backend: "nitro", extra: map[string]string{"SB_PRIVILEGE_MODE": "split"}, wantErr: "SB_PRIVILEGE_MODE=single"},
		{name: "confidential boots the measured guest at its default path", backend: "nitro", mode: "confidential",
			wantBackend: "nitro", wantMode: "confidential", wantRuntime: "firecracker-nitro", wantEIF: "/var/lib/sandboxd/firecracker/nitro-guest.eif", wantConfidential: true},
		{name: "the agent image's measured guest", backend: "nitro", mode: "confidential",
			extra:       map[string]string{"SB_FIRECRACKER_NITRO_EIF": "/opt/aerolvm/firecracker-nitro/nitro-guest.eif"},
			wantBackend: "nitro", wantMode: "confidential", wantRuntime: "firecracker-nitro", wantEIF: "/opt/aerolvm/firecracker-nitro/nitro-guest.eif", wantConfidential: true},
		{name: "confidential refuses a relative measured guest", backend: "nitro", mode: "confidential",
			extra: map[string]string{"SB_FIRECRACKER_NITRO_EIF": "nitro-guest.eif"}, wantErr: "SB_FIRECRACKER_NITRO_EIF"},
		{name: "direct mode does not read the measured guest", backend: "nitro",
			extra:       map[string]string{"SB_FIRECRACKER_NITRO_EIF": "relative.eif"},
			wantBackend: "nitro", wantMode: "direct", wantRuntime: "firecracker-nitro", wantEIF: "relative.eif"},
		{name: "an unknown backend", backend: "xen", wantErr: "SB_FIRECRACKER_BACKEND"},
		{name: "an unknown mode", mode: "half", wantErr: "SB_FIRECRACKER_NITRO_MODE"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Setenv("SB_PAT_TOKEN", "operator-pat")
			t.Setenv("SB_FIRECRACKER_BACKEND", tc.backend)
			t.Setenv("SB_FIRECRACKER_NITRO_MODE", tc.mode)
			t.Setenv("SB_FIRECRACKER_NITRO_EIF", "")
			t.Setenv("SB_FIRECRACKER_COMMAND_FROM_SNAPSHOT", "")
			for k, v := range tc.extra {
				t.Setenv(k, v)
			}
			cfg, err := Load()
			if tc.wantErr != "" {
				if err == nil || !strings.Contains(err.Error(), tc.wantErr) {
					t.Fatalf("err = %v, want one naming %q", err, tc.wantErr)
				}
				return
			}
			if err != nil {
				t.Fatalf("Load() error = %v", err)
			}
			if cfg.FirecrackerBackend != tc.wantBackend || cfg.FirecrackerNitroMode != tc.wantMode {
				t.Fatalf("backend %q mode %q, want %q %q", cfg.FirecrackerBackend, cfg.FirecrackerNitroMode, tc.wantBackend, tc.wantMode)
			}
			if got := cfg.FirecrackerRuntime(); got != tc.wantRuntime {
				t.Fatalf("FirecrackerRuntime() = %q, want %q", got, tc.wantRuntime)
			}
			// Only a Nitro node in confidential mode runs confidential guests: a
			// KVM node that reads the mode does not (the capacity lease says so).
			if got := cfg.FirecrackerConfidential(); got != tc.wantConfidential {
				t.Fatalf("FirecrackerConfidential() = %v, want %v", got, tc.wantConfidential)
			}
			if cfg.FirecrackerCommandFromSnapshot != tc.wantCommandSnapshot {
				t.Fatalf("FirecrackerCommandFromSnapshot = %v, want %v", cfg.FirecrackerCommandFromSnapshot, tc.wantCommandSnapshot)
			}
			if want := tc.wantEIF; want != "" && cfg.FirecrackerNitroEIF != want {
				t.Fatalf("FirecrackerNitroEIF = %q, want %q", cfg.FirecrackerNitroEIF, want)
			}
		})
	}
}

// The Nitro runtime cannot be the host default, as firecracker cannot: a
// create with no runtime must never land on a VM backend by surprise.
func TestLoadRefusesFirecrackerNitroAsHostDefault(t *testing.T) {
	t.Setenv("SB_PAT_TOKEN", "operator-pat")
	t.Setenv("SB_CONTAINER_RUNTIME", "firecracker-nitro")
	if _, err := Load(); err == nil || !strings.Contains(err.Error(), "not allowed as the host default") {
		t.Fatalf("err = %v", err)
	}
}
