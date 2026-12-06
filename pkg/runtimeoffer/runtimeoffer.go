// Package runtimeoffer is which runtimes a node offers, from its settings
// (plans/security-gaps-m1-m4.md §11). sandboxd advertises the list to
// placement and GET /v1/runtimes (internal/config Config.AdvertisedRuntimes
// wraps it); `sandboxd preflight` prints it before sandboxd starts; `aerolvm
// k8s verify` works it out from a worker pod's settings. One function for
// the three, so the operator's report cannot drift from what placement
// sees.
//
// It imports only pkg/models: the aerolvm CLI uses it and must stay a thin
// static client (cmd/aerolvm deps_test.go), which internal/config, with its
// cloud and telemetry clients, would double in size.
package runtimeoffer

import (
	"fmt"
	"slices"
	"strconv"
	"strings"

	"github.com/aerol-ai/microvm/pkg/models"
)

// Firecracker backends (SB_FIRECRACKER_BACKEND), and the Nitro mode whose
// VMs are confidential guests (SB_FIRECRACKER_NITRO_MODE).
const (
	BackendKVM   = "kvm"
	BackendNitro = "nitro"

	NitroModeConfidential = "confidential"
)

// The settings, by the names sandboxd reads them.
const (
	EnvHostRuntimes       = "SB_HOST_RUNTIMES"
	EnvDefaultRuntime     = "SB_CONTAINER_RUNTIME"
	EnvNodeRole           = "SB_NODE_ROLE"
	EnvEnableFirecracker  = "SB_ENABLE_FIRECRACKER"
	EnvEnableWasm         = "SB_ENABLE_WASM"
	EnvEnableIsolate      = "SB_ENABLE_ISOLATE"
	EnvFirecrackerBackend = "SB_FIRECRACKER_BACKEND"
	EnvNitroMode          = "SB_FIRECRACKER_NITRO_MODE"
)

// RuntimeEnv is the settings, besides the node's role, that decide which
// runtimes a worker offers: the ones a Kubernetes worker's preflight gets
// copies of. A fresh slice each call.
func RuntimeEnv() []string {
	return []string{EnvHostRuntimes, EnvDefaultRuntime, EnvEnableWasm, EnvEnableIsolate, EnvEnableFirecracker, EnvFirecrackerBackend}
}

// Settings is what decides the runtimes a node offers.
type Settings struct {
	// Listed is SB_HOST_RUNTIMES, the explicit list.
	Listed []string
	// DefaultRuntime is SB_CONTAINER_RUNTIME, what a create that names no
	// runtime gets.
	DefaultRuntime string
	// NodeRole is SB_NODE_ROLE; WASM and isolate run only on a worker.
	NodeRole string
	// Firecracker, Wasm and Isolate are the runtimes' switches.
	Firecracker, Wasm, Isolate bool
	// FirecrackerBackend is kvm or nitro.
	FirecrackerBackend string
}

// FromEnv reads the settings from get the way sandboxd does (Load reads
// them through it): each value trimmed; a switch is ParseBool's word, and
// one that does not parse is off; the default runtime docker and the
// backend kvm when unset, the backend lower-cased.
func FromEnv(get func(string) string) Settings {
	return Settings{
		Listed:             splitList(get(EnvHostRuntimes)),
		DefaultRuntime:     orDefault(get(EnvDefaultRuntime), models.RuntimeDocker),
		NodeRole:           get(EnvNodeRole),
		Firecracker:        parseSwitch(get(EnvEnableFirecracker)),
		Wasm:               parseSwitch(get(EnvEnableWasm)),
		Isolate:            parseSwitch(get(EnvEnableIsolate)),
		FirecrackerBackend: strings.ToLower(orDefault(get(EnvFirecrackerBackend), BackendKVM)),
	}
}

func orDefault(v, def string) string {
	if v = strings.TrimSpace(v); v == "" {
		return def
	}
	return v
}

func parseSwitch(v string) bool {
	on, err := strconv.ParseBool(strings.TrimSpace(v))
	return err == nil && on
}

func splitList(s string) []string {
	var out []string
	for part := range strings.SplitSeq(s, ",") {
		if v := strings.TrimSpace(part); v != "" {
			out = append(out, v)
		}
	}
	return out
}

// FirecrackerRuntime is the runtime a node's Firecracker VMs are created
// as: firecracker-nitro on the Nitro backend, firecracker otherwise. A node
// offers one or the other, never both.
func FirecrackerRuntime(backend string) string {
	if backend == BackendNitro {
		return models.RuntimeFirecrackerNitro
	}
	return models.RuntimeFirecracker
}

// Runtimes is the list the node advertises. Cluster placement filters
// candidate nodes against it (placement.go nodeFits): a runtime absent here
// makes the node an invalid target for that runtime, and every create of it
// is refused with ErrNoPlacementTarget, even single-node, which runs as a
// 1-member cluster.
//
// SB_HOST_RUNTIMES is the explicit override; when unset the node offers
// docker, then each runtime it has switched on. Firecracker, WASM and
// isolate each gate on their own switch, so a node that wired the driver
// also tells the cluster it can place that runtime.
//
// The switches gate SB_HOST_RUNTIMES too: a name it lists whose switch is
// off (SwitchedOff) is dropped and returned in switchedOff, which the
// daemon logs once at start. Advertising it made GET /v1/runtimes call it
// available and let placement send its creates to a node that refuses
// every one. If nothing is left, the node offers docker, as with
// SB_HOST_RUNTIMES unset: an empty list would read as a legacy node that
// takes any runtime.
//
// gVisor is the exception: it has no switch (it rides on the docker driver
// and a runsc OCI runtime). install.sh --with-gvisor lists it in
// SB_HOST_RUNTIMES, and a node whose default runtime is gvisor plainly runs
// it too, so that offers it as well. Without this, such a node runs gVisor
// locally yet is invisible to placement.
func (s Settings) Runtimes() (runtimes, switchedOff []string) {
	// A fresh slice: appending to s.Listed could write into the caller's
	// backing array.
	for _, name := range s.Listed {
		name = strings.TrimSpace(name)
		if name == "" {
			continue
		}
		if s.SwitchedOff(name) != "" {
			switchedOff = append(switchedOff, name)
			continue
		}
		runtimes = append(runtimes, name)
	}
	if len(runtimes) == 0 {
		runtimes = []string{models.RuntimeDocker}
	}
	if s.DefaultRuntime == models.RuntimeGvisor {
		runtimes = appendIfMissing(runtimes, models.RuntimeGvisor)
	}
	if s.Firecracker {
		runtimes = appendIfMissing(runtimes, FirecrackerRuntime(s.FirecrackerBackend))
	}
	worker := IsWorker(s.NodeRole)
	if s.Wasm && worker {
		runtimes = appendIfMissing(runtimes, models.RuntimeWasm)
	}
	if s.Isolate && worker {
		runtimes = appendIfMissing(runtimes, models.RuntimeIsolate)
	}
	return runtimes, switchedOff
}

// SwitchedOff says why name is a runtime with its own switch that the node
// has off, or "" when it is not. Names with no switch (docker, gvisor, the
// reserved kata, free text) are never switched off. The two Firecracker
// names are one switch and the backend: only the node's own backend is on.
// The reason names the setting to change, for an operator reading the
// preflight report.
func (s Settings) SwitchedOff(name string) string {
	switch name {
	case models.RuntimeFirecracker, models.RuntimeFirecrackerNitro:
		if !s.Firecracker {
			return EnvEnableFirecracker + " is off"
		}
		if own := FirecrackerRuntime(s.FirecrackerBackend); name != own {
			return "this node runs Firecracker on " + s.FirecrackerBackend + ", which offers " + own + " instead"
		}
	case models.RuntimeWasm:
		return workerSwitchOff(s.Wasm, s.NodeRole, EnvEnableWasm)
	case models.RuntimeIsolate:
		return workerSwitchOff(s.Isolate, s.NodeRole, EnvEnableIsolate)
	}
	return ""
}

// workerSwitchOff is the reason for a runtime that needs its switch on and
// a worker role (WASM, isolate), or "" when it has both.
func workerSwitchOff(on bool, role, setting string) string {
	switch {
	case !on:
		return setting + " is off"
	case !IsWorker(role):
		return "it runs only on a worker, and " + EnvNodeRole + " has no worker"
	}
	return ""
}

func appendIfMissing(runtimes []string, name string) []string {
	for _, existing := range runtimes {
		if strings.TrimSpace(existing) == name {
			return runtimes
		}
	}
	return append(runtimes, name)
}

// IsWorker reports whether the node role (SB_NODE_ROLE) runs sandboxes:
// worker, mixed, or a list with worker. Empty is mixed. A value sandboxd's
// config would refuse (an unknown word, an empty part, mixed beside another
// role) reads as every role, as config.Config.Roles falls back to: such a
// node never starts, and this must not turn a runtime off over a typo.
func IsWorker(role string) bool {
	trimmed := strings.TrimSpace(role)
	if trimmed == "" {
		return true
	}
	var worker, mixed bool
	parts := 0
	for raw := range strings.SplitSeq(trimmed, ",") {
		parts++
		switch strings.ToLower(strings.TrimSpace(raw)) {
		case "worker":
			worker = true
		case "mixed":
			mixed = true
		case "server", "ingress":
		default:
			return true
		}
	}
	if mixed && parts > 1 {
		return true
	}
	return worker || mixed
}

// CanBeDefault reports whether a node may run name as its default runtime,
// the one a create that names none gets (SB_CONTAINER_RUNTIME): docker
// (runc) or gvisor. sandboxd refuses firecracker, WASM and isolate there at
// start, and accepts kata only to refuse every create of it.
func CanBeDefault(name string) bool {
	return name == models.RuntimeDocker || name == models.RuntimeGvisor
}

// PoolRuntimes is what a Kubernetes worker pool's runtimes make of a
// worker's settings (the operator's setPoolRuntimes; the chart's notes
// follow the same rule): the list, with runc read as docker and each name
// once, becomes SB_HOST_RUNTIMES, and def, the default the worker would
// have ("" is docker), stays when the list holds it. Otherwise the default
// becomes the list's first runtime that can be one (CanBeDefault): its
// first runtime alone could be firecracker, which sandboxd refuses as a
// default at start, and the whole pool would never start. A list with no
// such runtime is refused; an empty list changes nothing.
func PoolRuntimes(runtimes []string, def string) (list []string, newDef string, err error) {
	for _, r := range runtimes {
		r = strings.TrimSpace(r)
		if r == "runc" {
			r = models.RuntimeDocker
		}
		if r != "" && !slices.Contains(list, r) {
			list = append(list, r)
		}
	}
	if def == "" {
		def = models.RuntimeDocker
	}
	if len(list) == 0 || slices.Contains(list, def) {
		return list, def, nil
	}
	for _, r := range list {
		if CanBeDefault(r) {
			return list, r, nil
		}
	}
	return nil, "", fmt.Errorf("runtimes %v has none a create can get by default: add runc or gvisor (firecracker, wasm and isolate run only when a create asks for them)", runtimes)
}
