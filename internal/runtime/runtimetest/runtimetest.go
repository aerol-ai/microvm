// Package runtimetest has runtime.Runtime stand-ins for tests in other
// packages. Only tests import it.
package runtimetest

import "github.com/aerol-ai/microvm/internal/runtime"

// ConfidentialFirecracker is a Firecracker driver on a confidential Nitro
// node (runtime.IsConfidential is true), for tests of the create
// refusals that come before the driver is asked for anything else. The
// nil embedded Runtime stands in for every other method: a call to one
// panics, so a test also proves the refusal came first.
type ConfidentialFirecracker struct{ runtime.Runtime }

// Confidential reports that this node's sandboxes are confidential.
func (ConfidentialFirecracker) Confidential() bool { return true }
