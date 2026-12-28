//go:build linux

package rootd

import (
	"os/exec"
	"testing"
)

// openHostPorts builds the helper's forwarder over iptables, with the
// stale-flow flusher an owed port that has a target again needs (#2137).
// It writes nothing: the chains go in on the first write. Where iptables
// is there, it opens; where it is not, it says so.
func TestOpenHostPorts(t *testing.T) {
	h, err := openHostPorts()
	if _, lerr := exec.LookPath("iptables"); lerr != nil {
		if err == nil {
			t.Fatal("openHostPorts opened with no iptables on this host")
		}
		return
	}
	if err != nil {
		t.Fatalf("openHostPorts with iptables on this host: %v", err)
	}
	if k, ok := h.(kernelHostPorts); !ok || k.Forwarder == nil {
		t.Fatalf("openHostPorts = %T, want the kernel forwarder", h)
	}
}
