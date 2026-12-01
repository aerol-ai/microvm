package taphost

import (
	"fmt"
	"net/netip"
	"strconv"
	"strings"
)

// Slot is one Firecracker guest's network slot: its TAP device, the /30
// the device routes, the host's and the guest's addresses on it, and the
// guest's vsock CID. The TAP pool (internal/network/tap) hands slots out of
// SQLite; GuestMAC is an optional host-neighbor override used by snapshot
// restores whose guest NIC MAC is frozen in snapshot state.
//
// HostMAC is the MAC the host end of the TAP gets; empty leaves the one
// the kernel (or udev) gives a new device. A VM restored from its own
// stop snapshot remembers its gateway's MAC in its ARP cache, and the
// host never ARPs for the guest (Ensure pins the guest's MAC), so the
// guest learns a new one only when that cache entry times out: 15 to 45 s
// and more with no answer to anything it sends (M2 (a), run
// m2a-pod-1201b). The restore re-makes the TAP with the MAC it had.
type Slot struct {
	TapName  string
	CIDR     string
	HostIP   string
	GuestIP  string
	VsockCID uint32
	GuestMAC string
	HostMAC  string
}

// NamePrefix starts every TAP device's name: fctap0, fctap1, ...
const NamePrefix = "fctap"

// MaxPoolSize is the TAP pool's cap (tap.Pool.Seed refuses more).
const MaxPoolSize = 10000

// firstVsockCID is slot 0's vsock CID: 0, 1 and 2 are the hypervisor's,
// the reserved CID and the host's.
const firstVsockCID = 3

// SlotAt is slot index of a pool laid out from baseCIDR with poolSize
// slots, exactly as tap.Pool.Seed lays it out (a /30 per slot, the host
// on .1 and the guest on .2; TestSlotAtMatchesSeed pins the two
// together). The root helper (privilege mode split) works a TAP's
// addresses out from its name with this, from its own settings, so the
// agent names a TAP and nothing else.
func SlotAt(baseCIDR string, poolSize, index int) (Slot, error) {
	p, err := netip.ParsePrefix(baseCIDR)
	if err != nil || !p.Addr().Is4() {
		return Slot{}, fmt.Errorf("tap slot: base %q is not an IPv4 CIDR", baseCIDR)
	}
	if poolSize <= 0 || poolSize > MaxPoolSize {
		return Slot{}, fmt.Errorf("tap slot: pool size %d: want 1 to %d", poolSize, MaxPoolSize)
	}
	if 4*poolSize > 1<<(32-p.Bits()) {
		return Slot{}, fmt.Errorf("tap slot: base %s holds fewer than %d slots", baseCIDR, poolSize)
	}
	// MaxPoolSize also bounds index on its own, and index narrows to a
	// uint32 right after it, outside the closure below: code scanning
	// (go/incorrect-integer-conversion) carries no bound into a closure.
	if index < 0 || index >= poolSize || index >= MaxPoolSize {
		return Slot{}, fmt.Errorf("tap slot: index %d is outside the pool of %d", index, poolSize)
	}
	slot := uint32(index)
	base := p.Masked().Addr().As4()
	v := uint32(base[0])<<24 | uint32(base[1])<<16 | uint32(base[2])<<8 | uint32(base[3])
	at := func(delta uint32) netip.Addr {
		n := v + 4*slot + delta
		return netip.AddrFrom4([4]byte{byte(n >> 24), byte(n >> 16), byte(n >> 8), byte(n)})
	}
	return Slot{
		TapName:  NamePrefix + strconv.Itoa(index),
		CIDR:     at(0).String() + "/30",
		HostIP:   at(1).String(),
		GuestIP:  at(2).String(),
		VsockCID: firstVsockCID + slot,
	}, nil
}

// MACFromCID is the guest MAC a VM with vsock CID cid is booted with, as
// internal/runtime/firecracker macFromCID makes it (TestMACFromCID there
// pins the two together): a locally administered unicast address that
// holds the CID's low 24 bits. A snapshot keeps the MAC it froze, so a VM
// restored from one needs its TAP's neighbor entry made for that MAC.
func MACFromCID(cid uint32) string {
	return fmt.Sprintf("02:00:00:%02x:%02x:%02x", byte(cid>>16), byte(cid>>8), byte(cid))
}

// IndexOf is the slot index a TAP name holds: NamePrefix and a decimal
// index with no sign and no leading zero, below poolSize. Anything else is
// not one of the pool's TAPs.
func IndexOf(name string, poolSize int) (int, bool) {
	digits, ok := strings.CutPrefix(name, NamePrefix)
	if !ok || digits == "" || len(digits) > 5 || (len(digits) > 1 && digits[0] == '0') {
		return 0, false
	}
	for _, c := range digits {
		if c < '0' || c > '9' {
			return 0, false
		}
	}
	n, ok := parseIndex(digits)
	if !ok || n >= poolSize || poolSize > MaxPoolSize {
		return 0, false
	}
	return n, true
}

// parseIndex reads a TAP index's decimal digits into at most 16 bits. Every
// index is below MaxPoolSize, so the bound refuses no pool's TAP; it is the
// parse's own, so the index plainly fits the uint32 SlotAt narrows it to.
func parseIndex(digits string) (int, bool) {
	n, err := strconv.ParseUint(digits, 10, 16)
	if err != nil {
		return 0, false
	}
	return int(n), true
}
