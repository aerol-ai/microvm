package taphost

import (
	"context"
	"errors"
	"strings"
	"testing"
)

func noopIPv6(string) error { return nil }

// A tuntap add that is not "already exists" must surface. The other
// steps are not reached, so the failure stays the caller's to clean up.
func TestEnsureTuntapAddFailure(t *testing.T) {
	h := &Host{
		run: func(context.Context, string, ...string) ([]byte, error) {
			return []byte("Operation not permitted\n"), errors.New("exit status 1")
		},
		ipv6Off: noopIPv6,
	}
	err := h.Ensure(context.Background(), Slot{TapName: "fctap1", HostIP: "172.16.0.1", CIDR: "172.16.0.0/30"})
	if err == nil || !strings.Contains(err.Error(), "tuntap add") {
		t.Fatalf("Ensure = %v", err)
	}
}

// The address step parses the slot. A CIDR that is not a prefix fails
// there, after the device exists, and does not bring the link up.
func TestEnsureBadCIDR(t *testing.T) {
	var calls int
	h := &Host{
		run: func(context.Context, string, ...string) ([]byte, error) {
			calls++
			return nil, nil
		},
		ipv6Off: noopIPv6,
	}
	err := h.Ensure(context.Background(), Slot{TapName: "fctap1", HostIP: "172.16.0.1", CIDR: "not-a-cidr"})
	if err == nil || !strings.Contains(err.Error(), "build host addr") {
		t.Fatalf("Ensure = %v", err)
	}
	if calls != 1 {
		t.Fatalf("ip calls = %d, want only tuntap add", calls)
	}
}

// noSuchTap names no device, so on Linux the default rp_filter write finds
// no /proc/sys/net/ipv4/conf entry and never changes a real device's
// setting, even when the test runs as root on a Firecracker host.
const noSuchTap = "fctapnone0"

// A nil rpFilter uses the platform default: on Linux the write to the
// TAP's rp_filter, off Linux a no-op (checkDefaultRPFilter says what each
// must return).
func TestEnsureDefaultRPFilter(t *testing.T) {
	h := &Host{
		run:     func(context.Context, string, ...string) ([]byte, error) { return nil, nil },
		ipv6Off: noopIPv6,
	}
	slot := Slot{TapName: noSuchTap, HostIP: "172.16.0.1", GuestIP: "172.16.0.2", CIDR: "172.16.0.0/30", VsockCID: 3}
	checkDefaultRPFilter(t, h.Ensure(context.Background(), slot), setStrictRPFilter(noSuchTap))
}
