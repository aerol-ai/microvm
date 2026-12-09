package daemon

import (
	"testing"

	sbruntime "github.com/aerol-ai/microvm/internal/runtime"
	fcruntime "github.com/aerol-ai/microvm/internal/runtime/firecracker"
	"github.com/aerol-ai/microvm/internal/service"
)

// The boot wiring registers the Firecracker runtime through
// registerFirecrackerRuntime, with the real service.
var _ firecrackerRuntimeSetter = (*service.Service)(nil)

type recordingFirecrackerSetter struct{ rt sbruntime.Runtime }

func (r *recordingFirecrackerSetter) SetFirecrackerRuntime(rt sbruntime.Runtime) { r.rt = rt }

// What the service gets still has the two methods its policy retry needs.
// A wrapper hides them with no build error, and no service test sees it:
// runningAt then refuses every running VM, and stuck VMs are no longer
// refused a policy change.
func TestRegisterFirecrackerRuntimeKeepsItsCapabilities(t *testing.T) {
	var got recordingFirecrackerSetter
	registerFirecrackerRuntime(&got, fcruntime.New(fcruntime.Config{}, nil))
	if r, ok := got.rt.(sbruntime.InspectAddressReporter); !ok || r.InspectReportsAddress() {
		t.Fatalf("the registered runtime %T does not say its Inspect reports no address", got.rt)
	}
	if _, ok := got.rt.(sbruntime.StuckReporter); !ok {
		t.Fatalf("the registered runtime %T does not report stuck VMs", got.rt)
	}
}
