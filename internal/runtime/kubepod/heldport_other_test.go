//go:build !linux

package kubepod

import (
	"syscall"
	"testing"
)

// holdPort holds no port off Linux: macOS drops a dial to a socket that is
// bound but does not listen, where the tests need it refused (see
// heldport_linux_test.go). 0 makes serve take a free port, and stop free
// it again, as before.
func holdPort(*testing.T) int { return 0 }

// reusePort is no Control off Linux: nothing else holds the port.
var reusePort func(network, address string, c syscall.RawConn) error
