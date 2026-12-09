package daemon

import (
	sbruntime "github.com/aerol-ai/microvm/internal/runtime"
	fcruntime "github.com/aerol-ai/microvm/internal/runtime/firecracker"
)

// firecrackerRuntimeSetter is the part of the service that takes the
// Firecracker runtime (service.Service.SetFirecrackerRuntime).
type firecrackerRuntimeSetter interface {
	SetFirecrackerRuntime(sbruntime.Runtime)
}

// registerFirecrackerRuntime gives the service the driver itself, never a
// wrapper. The service's egress policy retry needs two optional methods of
// the driver (runtime.InspectAddressReporter, runtime.StuckReporter), and a
// wrapper would hide them with no build error: the retries would then
// quietly stop acting on Firecracker sandboxes.
func registerFirecrackerRuntime(svc firecrackerRuntimeSetter, d *fcruntime.Driver) {
	svc.SetFirecrackerRuntime(d)
}
