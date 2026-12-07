package config

import (
	"reflect"
	"strings"
	"testing"
	"time"
)

// SB_FIRECRACKER_NITRO_PARKED_POOL (eng review D21): off unless set; only a
// Nitro node parks VMs; every entry a shape a Nitro VM can have; a typo or
// a pool that would take most of the node's TAP slots stops the start.
func TestLoadNitroParkedPool(t *testing.T) {
	const one = `[{"image":"python:3.12-slim","vcpus":1,"memory_mb":512,"count":2}]`
	for _, tc := range []struct {
		name    string
		env     map[string]string
		want    []NitroParkedPoolEntry
		wantErr string
	}{
		{name: "unset is off", env: map[string]string{"SB_FIRECRACKER_BACKEND": "nitro"}},
		{name: "blank is off", env: map[string]string{"SB_FIRECRACKER_BACKEND": "nitro", "SB_FIRECRACKER_NITRO_PARKED_POOL": "  "}},
		{name: "one entry", env: map[string]string{"SB_FIRECRACKER_BACKEND": "nitro", "SB_FIRECRACKER_NITRO_PARKED_POOL": one},
			want: []NitroParkedPoolEntry{{Image: "python:3.12-slim", VCPUs: 1, MemoryMB: 512, Count: 2}}},
		{name: "two shapes of one image, image trimmed", env: map[string]string{"SB_FIRECRACKER_BACKEND": "nitro",
			"SB_FIRECRACKER_NITRO_PARKED_POOL": `[{"image":" alpine:3.20 ","vcpus":1,"memory_mb":256,"count":1},{"image":"alpine:3.20","vcpus":2,"memory_mb":1024,"disk_gb":4,"count":3}]`},
			want: []NitroParkedPoolEntry{{Image: "alpine:3.20", VCPUs: 1, MemoryMB: 256, Count: 1}, {Image: "alpine:3.20", VCPUs: 2, MemoryMB: 1024, DiskGB: 4, Count: 3}}},
		{name: "a kvm node refuses it", env: map[string]string{"SB_FIRECRACKER_NITRO_PARKED_POOL": one}, wantErr: "needs SB_FIRECRACKER_BACKEND=nitro"},
		{name: "confidential mode refuses it: a parked VM has no sandbox to measure", env: map[string]string{"SB_FIRECRACKER_BACKEND": "nitro",
			"SB_FIRECRACKER_NITRO_MODE": "confidential", "SB_FIRECRACKER_NITRO_PARKED_POOL": one}, wantErr: "cannot work with SB_FIRECRACKER_NITRO_MODE=confidential"},
		{name: "not JSON", env: map[string]string{"SB_FIRECRACKER_BACKEND": "nitro", "SB_FIRECRACKER_NITRO_PARKED_POOL": "python=2"}, wantErr: "not a JSON list"},
		{name: "a typo'd field", env: map[string]string{"SB_FIRECRACKER_BACKEND": "nitro",
			"SB_FIRECRACKER_NITRO_PARKED_POOL": `[{"image":"a","vcpus":1,"memoryMB":512,"count":1}]`}, wantErr: "memoryMB"},
		{name: "no image", env: map[string]string{"SB_FIRECRACKER_BACKEND": "nitro",
			"SB_FIRECRACKER_NITRO_PARKED_POOL": `[{"image":"","vcpus":1,"memory_mb":512,"count":1}]`}, wantErr: "must be an image reference"},
		{name: "no vcpus", env: map[string]string{"SB_FIRECRACKER_BACKEND": "nitro",
			"SB_FIRECRACKER_NITRO_PARKED_POOL": `[{"image":"a","memory_mb":512,"count":1}]`}, wantErr: "vcpus must be at least 1"},
		{name: "memory under the Nitro floor", env: map[string]string{"SB_FIRECRACKER_BACKEND": "nitro",
			"SB_FIRECRACKER_NITRO_PARKED_POOL": `[{"image":"a","vcpus":1,"memory_mb":128,"count":1}]`}, wantErr: "memory_mb must be an even number, at least 256"},
		{name: "odd memory", env: map[string]string{"SB_FIRECRACKER_BACKEND": "nitro",
			"SB_FIRECRACKER_NITRO_PARKED_POOL": `[{"image":"a","vcpus":1,"memory_mb":511,"count":1}]`}, wantErr: "memory_mb must be an even number"},
		{name: "negative disk", env: map[string]string{"SB_FIRECRACKER_BACKEND": "nitro",
			"SB_FIRECRACKER_NITRO_PARKED_POOL": `[{"image":"a","vcpus":1,"memory_mb":512,"disk_gb":-1,"count":1}]`}, wantErr: "disk_gb must be >= 0"},
		{name: "count 0", env: map[string]string{"SB_FIRECRACKER_BACKEND": "nitro",
			"SB_FIRECRACKER_NITRO_PARKED_POOL": `[{"image":"a","vcpus":1,"memory_mb":512}]`}, wantErr: "count must be at least 1"},
		{name: "one shape twice", env: map[string]string{"SB_FIRECRACKER_BACKEND": "nitro",
			"SB_FIRECRACKER_NITRO_PARKED_POOL": `[{"image":"a","vcpus":1,"memory_mb":512,"count":1},{"image":"a","vcpus":1,"memory_mb":512,"count":4}]`}, wantErr: "listed twice"},
		{name: "more than half the TAP slots", env: map[string]string{"SB_FIRECRACKER_BACKEND": "nitro", "SB_FIRECRACKER_TAP_POOL_SIZE": "8",
			"SB_FIRECRACKER_NITRO_PARKED_POOL": `[{"image":"a","vcpus":1,"memory_mb":512,"count":5}]`}, wantErr: "at most half of SB_FIRECRACKER_TAP_POOL_SIZE (4)"},
		{name: "a refill interval of 0", env: map[string]string{"SB_FIRECRACKER_BACKEND": "nitro", "SB_FIRECRACKER_NITRO_PARKED_POOL": one,
			"SB_FIRECRACKER_NITRO_PARKED_POOL_REFILL_INTERVAL": "0s"}, wantErr: "REFILL_INTERVAL must be > 0"},
		{name: "the guest firewall off refuses it: nothing could hold a parked VM shut", env: map[string]string{"SB_FIRECRACKER_BACKEND": "nitro",
			"SB_FIRECRACKER_NITRO_PARKED_POOL": one, "SB_ENABLE_NETWORK_RULES": "false"}, wantErr: "needs SB_ENABLE_NETWORK_RULES=true"},
		{name: "the guest firewall off with no pool is fine", env: map[string]string{"SB_FIRECRACKER_BACKEND": "nitro", "SB_ENABLE_NETWORK_RULES": "false"}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Setenv("SB_PAT_TOKEN", "operator-pat")
			for _, k := range []string{"SB_FIRECRACKER_BACKEND", "SB_FIRECRACKER_NITRO_MODE", "SB_FIRECRACKER_NITRO_PARKED_POOL", "SB_FIRECRACKER_NITRO_PARKED_POOL_REFILL_INTERVAL", "SB_FIRECRACKER_TAP_POOL_SIZE", "SB_ENABLE_NETWORK_RULES"} {
				t.Setenv(k, "")
			}
			for k, v := range tc.env {
				t.Setenv(k, v)
			}
			cfg, err := Load()
			if tc.wantErr != "" {
				if err == nil || !strings.Contains(err.Error(), tc.wantErr) {
					t.Fatalf("err = %v, want one saying %q", err, tc.wantErr)
				}
				return
			}
			if err != nil {
				t.Fatalf("Load() error = %v", err)
			}
			if !reflect.DeepEqual(cfg.FirecrackerNitroParkedPool, tc.want) {
				t.Fatalf("pool = %+v, want %+v", cfg.FirecrackerNitroParkedPool, tc.want)
			}
			if cfg.FirecrackerNitroParkedPoolRefillInterval != 5*time.Second {
				t.Fatalf("refill interval = %s, want the 5s default", cfg.FirecrackerNitroParkedPoolRefillInterval)
			}
		})
	}
}
