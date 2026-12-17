//go:build !linux

package egress

import "testing"

// The stubs in peercred_other.go and selftest_other.go. On Linux the same
// names are the real peer check and probe, which peercred_linux_test.go and
// peercred_cover_linux_test.go test; the stubs are not built there.
func TestDarwinStubs(t *testing.T) {
	if err := UnixPeerCheck(nil, "")(nil); err != nil {
		t.Fatal(err)
	}
	if NewProbeNet() != nil {
		t.Fatal("NewProbeNet is nil off Linux")
	}
}
