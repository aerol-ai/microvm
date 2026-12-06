package config

import (
	"fmt"
	"path/filepath"

	"github.com/aerol-ai/microvm/internal/privmode"
	"github.com/aerol-ai/microvm/pkg/runtimeoffer"
)

// Firecracker backends (SB_FIRECRACKER_BACKEND) and Nitro modes
// (SB_FIRECRACKER_NITRO_MODE). plans/security-gaps-m1-m4.md §4.3. The
// backends are runtimeoffer's, which the CLI reads too.
const (
	FirecrackerBackendKVM   = runtimeoffer.BackendKVM
	FirecrackerBackendNitro = runtimeoffer.BackendNitro

	FirecrackerNitroModeDirect       = "direct"
	FirecrackerNitroModeConfidential = runtimeoffer.NitroModeConfidential
)

// FirecrackerRuntime is the runtime this node's Firecracker VMs are created
// as: firecracker-nitro on the Nitro backend, firecracker otherwise. A node
// offers one or the other, never both.
func (c Config) FirecrackerRuntime() string {
	return runtimeoffer.FirecrackerRuntime(c.FirecrackerBackend)
}

// FirecrackerConfidential reports whether this node's Firecracker VMs are
// confidential Nitro guests: the Nitro backend in confidential mode.
func (c Config) FirecrackerConfidential() bool {
	return c.FirecrackerBackend == FirecrackerBackendNitro && c.FirecrackerNitroMode == FirecrackerNitroModeConfidential
}

// validateFirecrackerBackend checks the two settings at start, so a typo
// fails there and not on the first create, and refuses the Firecracker
// settings a Nitro node cannot honour: it would otherwise take them and
// quietly do without.
func validateFirecrackerBackend(c Config) error {
	switch c.FirecrackerNitroMode {
	case FirecrackerNitroModeDirect, FirecrackerNitroModeConfidential:
	default:
		return fmt.Errorf("SB_FIRECRACKER_NITRO_MODE=%q: must be %s or %s",
			c.FirecrackerNitroMode, FirecrackerNitroModeDirect, FirecrackerNitroModeConfidential)
	}
	switch c.FirecrackerBackend {
	case FirecrackerBackendKVM:
		return nil
	case FirecrackerBackendNitro:
	default:
		return fmt.Errorf("SB_FIRECRACKER_BACKEND=%q: must be %s or %s",
			c.FirecrackerBackend, FirecrackerBackendKVM, FirecrackerBackendNitro)
	}
	// A Nitro VM gets no CPU template, so nothing can show or hide
	// virtualization extensions, and AWS runs no hypervisor inside it.
	if c.FirecrackerNestedVirt {
		return fmt.Errorf("SB_FIRECRACKER_NESTED_VIRT=true cannot work with SB_FIRECRACKER_BACKEND=%s: a Nitro VM cannot run VMs of its own", FirecrackerBackendNitro)
	}
	// The warm VMM pool restores memory snapshots; a Nitro VM has none.
	if c.FirecrackerVMMPoolEnabled {
		return fmt.Errorf("SB_FIRECRACKER_VMM_POOL_ENABLED=true cannot work with SB_FIRECRACKER_BACKEND=%s: the pool restores memory snapshots, and a Nitro VM has none", FirecrackerBackendNitro)
	}
	// Confidential VMs boot the measured guest, a file staged into each
	// VM's jail like the kernel.
	if c.FirecrackerNitroMode == FirecrackerNitroModeConfidential && !filepath.IsAbs(c.FirecrackerNitroEIF) {
		return fmt.Errorf("SB_FIRECRACKER_NITRO_EIF=%q must be an absolute path: SB_FIRECRACKER_NITRO_MODE=%s boots it for every VM",
			c.FirecrackerNitroEIF, FirecrackerNitroModeConfidential)
	}
	return nil
}

// validateNitroPrivilege refuses the Nitro backend in privilege mode split:
// that mode was never built or proven for Nitro VMs, and its Shutdown
// removes the VM's jail, which holds the disks a Nitro stop must keep
// (review of #1497). The chart already refuses Firecracker in split.
func validateNitroPrivilege(c Config) error {
	if c.FirecrackerBackend == FirecrackerBackendNitro && c.PrivilegeMode == privmode.Split {
		return fmt.Errorf("SB_FIRECRACKER_BACKEND=%s needs SB_PRIVILEGE_MODE=single for now: split mode does not run Nitro VMs yet", FirecrackerBackendNitro)
	}
	return nil
}
