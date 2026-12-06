package config

import "github.com/aerol-ai/microvm/pkg/runtimeoffer"

// RuntimeOffer is the part of the Config that decides which runtimes this
// node offers, for pkg/runtimeoffer, which holds the rule. Load reads these
// settings through runtimeoffer.FromEnv, as the preflight does.
func (c Config) RuntimeOffer() runtimeoffer.Settings {
	return runtimeoffer.Settings{
		Listed:             c.HostSupportedRuntimes,
		DefaultRuntime:     c.Runtime,
		NodeRole:           c.NodeRole,
		Firecracker:        c.EnableFirecracker,
		Wasm:               c.EnableWasm,
		Isolate:            c.EnableIsolate,
		FirecrackerBackend: c.FirecrackerBackend,
	}
}

// AdvertisedRuntimes is the runtime list this node advertises to placement
// and GET /v1/runtimes, and the SB_HOST_RUNTIMES names it drops because
// their switch is off (runtimeoffer.Settings.Runtimes says why).
func (c Config) AdvertisedRuntimes() (runtimes, switchedOff []string) {
	return c.RuntimeOffer().Runtimes()
}
