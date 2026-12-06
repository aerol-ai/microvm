package config

import (
	"strings"

	"github.com/aerol-ai/microvm/pkg/models"
)

// AdvertisedRuntimes is the runtime list this node advertises, from its
// settings. Cluster placement filters candidate nodes against it
// (placement.go nodeFits): a runtime absent here makes the node an invalid
// placement target for that runtime and every create is rejected with
// ErrNoPlacementTarget, even single-node, which runs as a 1-member cluster.
// The same list is what GET /v1/runtimes reports as available, what a
// refused create names as offered, and what `sandboxd preflight` prints as
// the node's offers (plan §11): one function, so the operator's report
// cannot drift from what placement sees.
//
// SB_HOST_RUNTIMES (HostSupportedRuntimes) is the explicit override; when
// unset we default to docker and then advertise each runtime the host
// actually has enabled. Firecracker, WASM and isolate each gate on their own
// enable flag so a host that wired the driver also tells the cluster it can
// place that runtime.
//
// The flags gate SB_HOST_RUNTIMES too: a name it lists whose switch is off
// (RuntimeSwitchedOff) is dropped and returned in switchedOff, which the
// daemon logs once at start. Advertising it made GET /v1/runtimes call it
// available and let placement send its creates to a node that refuses every
// one. If nothing is left, the node advertises docker, as it does with
// SB_HOST_RUNTIMES unset: an empty list would read as a legacy node that
// takes any runtime.
//
// gVisor is the exception: it has no SB_ENABLE_* flag (it rides on the
// docker driver + a runsc OCI runtime registered in daemon.json). Its
// capability is only advertised via SB_HOST_RUNTIMES — which install.sh
// --with-gvisor writes. But a node configured with gvisor as its *default*
// runtime (SB_CONTAINER_RUNTIME) can clearly run gVisor too, so infer the
// advertisement from Runtime as well. Without this, such a node runs gVisor
// locally yet is invisible to cluster placement and every gVisor create is
// rejected with ErrNoPlacementTarget (the same class of bug the
// firecracker/wasm flags fixed).
func (c Config) AdvertisedRuntimes() (runtimes, switchedOff []string) {
	// A fresh slice: appending to c.HostSupportedRuntimes could write into
	// the config's own backing array.
	for _, name := range c.HostSupportedRuntimes {
		name = strings.TrimSpace(name)
		if name == "" {
			continue
		}
		if c.RuntimeSwitchedOff(name) != "" {
			switchedOff = append(switchedOff, name)
			continue
		}
		runtimes = append(runtimes, name)
	}
	if len(runtimes) == 0 {
		runtimes = []string{models.RuntimeDocker}
	}
	if c.Runtime == models.RuntimeGvisor {
		runtimes = appendRuntimeIfMissing(runtimes, models.RuntimeGvisor)
	}
	if c.EnableFirecracker {
		// One name per node: firecracker-nitro on the Nitro backend, so a
		// create that asked for KVM's snapshots and pause never lands here.
		runtimes = appendRuntimeIfMissing(runtimes, c.FirecrackerRuntime())
	}
	if c.EnableWasm && c.IsWorker() {
		runtimes = appendRuntimeIfMissing(runtimes, models.RuntimeWasm)
	}
	if c.EnableIsolate && c.IsWorker() {
		runtimes = appendRuntimeIfMissing(runtimes, models.RuntimeIsolate)
	}
	return runtimes, switchedOff
}

// RuntimeSwitchedOff says why name is a runtime with its own switch that
// this node has off, or "" when it is not. Names with no switch (docker,
// gvisor, the reserved kata, free text) are never switched off here. The two
// Firecracker names are one switch and the backend: only the node's own
// backend is on. The reason is for an operator reading the preflight report,
// so it names the setting to change.
func (c Config) RuntimeSwitchedOff(name string) string {
	switch name {
	case models.RuntimeFirecracker, models.RuntimeFirecrackerNitro:
		if !c.EnableFirecracker {
			return "SB_ENABLE_FIRECRACKER is off"
		}
		if name != c.FirecrackerRuntime() {
			return "this node runs Firecracker on " + c.FirecrackerBackend + ", which offers " + c.FirecrackerRuntime() + " instead"
		}
	case models.RuntimeWasm:
		return switchedOffReason(c.EnableWasm, c.IsWorker(), "SB_ENABLE_WASM")
	case models.RuntimeIsolate:
		return switchedOffReason(c.EnableIsolate, c.IsWorker(), "SB_ENABLE_ISOLATE")
	}
	return ""
}

// switchedOffReason is the reason for a runtime that needs its switch on and
// a worker role (WASM, isolate), or "" when it has both.
func switchedOffReason(on, worker bool, setting string) string {
	switch {
	case !on:
		return setting + " is off"
	case !worker:
		return "it runs only on a worker, and SB_NODE_ROLE has no worker"
	}
	return ""
}

func appendRuntimeIfMissing(runtimes []string, runtimeName string) []string {
	runtimeName = strings.TrimSpace(runtimeName)
	if runtimeName == "" {
		return runtimes
	}
	for _, existing := range runtimes {
		if strings.TrimSpace(existing) == runtimeName {
			return runtimes
		}
	}
	return append(runtimes, runtimeName)
}

// RuntimeOfferFromEnv is the part of Config AdvertisedRuntimes reads, parsed
// from get the way Load parses it (Load reads these settings through this
// function, so the two cannot differ). The preflight has no full Config: it
// runs before sandboxd, from the node's env files or the worker pod's own
// environment, and Load would refuse settings that are fine for this
// question (a missing token, say).
func RuntimeOfferFromEnv(get func(string) string) Config {
	return Config{
		Runtime:               envString(get, "SB_CONTAINER_RUNTIME", models.RuntimeDocker),
		HostSupportedRuntimes: splitAndTrim(get("SB_HOST_RUNTIMES"), ","),
		NodeRole:              get("SB_NODE_ROLE"),
		EnableFirecracker:     envBool(get, "SB_ENABLE_FIRECRACKER", false),
		EnableWasm:            envBool(get, "SB_ENABLE_WASM", false),
		EnableIsolate:         envBool(get, "SB_ENABLE_ISOLATE", false),
		FirecrackerBackend:    strings.ToLower(strings.TrimSpace(envString(get, "SB_FIRECRACKER_BACKEND", FirecrackerBackendKVM))),
	}
}
