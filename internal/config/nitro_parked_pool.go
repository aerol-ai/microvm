package config

import (
	"bytes"
	"encoding/json"
	"fmt"
	"strings"

	"github.com/aerol-ai/microvm/pkg/models"
)

// NitroParkedPoolEntry is one line of a Nitro node's parked pool (eng review
// D21, plans/security-gaps-m1-m4.md §4.3; internal/runtime/firecracker
// nitro_park.go): keep Count VMs of Image, with this many vCPUs, this much
// memory and this disk, booted ahead of time. A create of exactly that image
// and shape takes one instead of booting. The JSON names match the create
// request's (memory_mb, disk_gb).
type NitroParkedPoolEntry struct {
	Image    string `json:"image"`
	VCPUs    int    `json:"vcpus"`
	MemoryMB int    `json:"memory_mb"`
	// DiskGB is the root disk's size floor, as a create's disk_gb; 0 is
	// the size a create that names no disk_gb gets (models.DefaultDiskGB),
	// so such a create matches the entry.
	DiskGB int `json:"disk_gb,omitempty"`
	Count  int `json:"count"`
}

// nitroParkedMinMemoryMB is AWS's floor for a Nitro Sandbox, the one the
// driver's admission checks (firecracker nitro_budget.go
// nitroMinMemoryMiB) and GET /v1/runtimes reports. Checked here too so a
// parked pool that could never boot fails at start, not on every refill.
const nitroParkedMinMemoryMB = models.FirecrackerNitroMinMemoryMB

// parseNitroParkedPool reads SB_FIRECRACKER_NITRO_PARKED_POOL: empty is off;
// otherwise a JSON list of entries. An unknown field is an error, so a typo
// ("memoryMB") is not read as 0.
func parseNitroParkedPool(raw string) ([]NitroParkedPoolEntry, error) {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return nil, nil
	}
	dec := json.NewDecoder(bytes.NewReader([]byte(raw)))
	dec.DisallowUnknownFields()
	var entries []NitroParkedPoolEntry
	if err := dec.Decode(&entries); err != nil {
		return nil, fmt.Errorf("SB_FIRECRACKER_NITRO_PARKED_POOL: not a JSON list of {image, vcpus, memory_mb, disk_gb, count}: %w", err)
	}
	for i := range entries {
		entries[i].Image = strings.TrimSpace(entries[i].Image)
	}
	return entries, nil
}

// validateNitroParkedPool checks the parked pool against the node: only a
// Nitro node parks VMs; each entry is a shape a Nitro VM can have; no two
// entries name the same image and shape; and parked VMs together take at
// most half the node's TAP slots, so real creates always have most of them.
func validateNitroParkedPool(c Config) error {
	entries := c.FirecrackerNitroParkedPool
	if len(entries) == 0 {
		return nil
	}
	if c.FirecrackerBackend != FirecrackerBackendNitro {
		return fmt.Errorf("SB_FIRECRACKER_NITRO_PARKED_POOL needs SB_FIRECRACKER_BACKEND=%s: only a Nitro node parks VMs (a KVM node has the snapshot warm pool)", FirecrackerBackendNitro)
	}
	// A parked VM boots before it is anyone's sandbox, and a confidential
	// VM measures its sandbox (PCR18) as it boots (the measured guest,
	// internal/runtime/firecracker nitro_guest.go): there is nothing to
	// measure yet.
	if c.FirecrackerNitroMode == FirecrackerNitroModeConfidential {
		return fmt.Errorf("SB_FIRECRACKER_NITRO_PARKED_POOL cannot work with SB_FIRECRACKER_NITRO_MODE=%s: a confidential VM measures its sandbox as it boots, and a parked VM has none yet",
			FirecrackerNitroModeConfidential)
	}
	// A parked VM's address is held shut on the guest firewall from before
	// it starts until a create takes it; with the firewall off nothing
	// could hold it (internal/runtime/firecracker nitro_park.go).
	if !c.EnableNetworkRules {
		return fmt.Errorf("SB_FIRECRACKER_NITRO_PARKED_POOL needs SB_ENABLE_NETWORK_RULES=true: a parked VM's address is held shut on the guest firewall until a create takes it")
	}
	if c.FirecrackerNitroParkedPoolRefillInterval <= 0 {
		return fmt.Errorf("SB_FIRECRACKER_NITRO_PARKED_POOL_REFILL_INTERVAL must be > 0")
	}
	seen := map[NitroParkedPoolEntry]bool{}
	total := 0
	for i, e := range entries {
		name := fmt.Sprintf("SB_FIRECRACKER_NITRO_PARKED_POOL entry %d", i)
		switch {
		case e.Image == "" || strings.ContainsAny(e.Image, " \t\r\n"):
			return fmt.Errorf("%s: image %q must be an image reference", name, e.Image)
		case e.VCPUs < 1:
			return fmt.Errorf("%s (%s): vcpus must be at least 1", name, e.Image)
		case e.MemoryMB < nitroParkedMinMemoryMB || e.MemoryMB%2 != 0:
			return fmt.Errorf("%s (%s): memory_mb must be an even number, at least %d (a Nitro VM's floor)", name, e.Image, nitroParkedMinMemoryMB)
		case e.DiskGB < 0:
			return fmt.Errorf("%s (%s): disk_gb must be >= 0", name, e.Image)
		case e.Count < 1:
			return fmt.Errorf("%s (%s): count must be at least 1 (leave the entry out to park none)", name, e.Image)
		}
		key := e
		key.Count = 0
		if seen[key] {
			return fmt.Errorf("%s (%s): the same image and shape is listed twice; give it one count", name, e.Image)
		}
		seen[key] = true
		total += e.Count
	}
	if limit := c.FirecrackerTapPoolSize / 2; total > limit {
		return fmt.Errorf("SB_FIRECRACKER_NITRO_PARKED_POOL parks %d VMs; at most half of SB_FIRECRACKER_TAP_POOL_SIZE (%d) may be parked", total, limit)
	}
	return nil
}
