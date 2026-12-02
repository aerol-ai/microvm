package taphost

// host.go implements the host-side realization of TAP slots: the actual
// `ip link add ... type tap`, `ip addr add ...`, `ip link set ... up`
// sequence the runtime driver needs once a slot has been allocated from
// the pool.
//
// What lives here vs. pool.go:
//
//   - pool.go: pure allocation bookkeeping. Pick a /30, write a row,
//     return a Slot. No side effects outside SQLite. Cross-platform
//     because there are no `ip` invocations.
//
//   - host.go: the realization step. Given a Slot, create the TAP device,
//     assign the host-side IP, bring the link up. Inverse: tear it down
//     on Destroy. Linux-only at runtime (uses `iproute2`), but the type
//     and the test-double interface compile on darwin so the firecracker
//     driver's tests can stub it.
//
// Why shell out rather than netlink: this is operator-visible plumbing
// during early bring-up. `ip link show fctap0` is the diagnostic everyone
// reaches for; matching that mental model has been worth more than the
// 5-10 ms of `exec` overhead per Create/Destroy. A future optimization
// step can swap in github.com/vishvananda/netlink without changing the
// callers — the HostManager interface is the seam.
//
// Idempotency is the load-bearing contract here, same as the rest of the
// boot-path: Ensure called twice on the same slot is a no-op, Remove
// called on a missing TAP is a no-op. Without it, a daemon restart
// mid-create would leak interfaces (because the SQLite row already
// records the slot as allocated, but `ip link add` would fail because
// the device exists, and the driver would then return an error and
// release the slot — leaving the device orphaned).

import (
	"context"
	"errors"
	"fmt"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"

	"github.com/aerol-ai/microvm/internal/network/hostnet"
)

// HostManager is the operations the firecracker runtime driver depends on
// for putting a Slot onto the host's network surface. Declared here as
// an exported interface so the driver can hold this type without
// importing internal/network/tap (driver tests would otherwise drag in
// the SQLite-backed pool just to satisfy the type).
//
// Production implementation is *Host below. Tests inject a fake that
// records calls.
type HostManager interface {
	// Ensure brings the slot's TAP device up. Idempotent: a call against a
	// device that already exists with the right address is a no-op (no
	// error). A call against a device that exists with the WRONG address
	// surfaces an error — that's a state-mismatch the operator needs to
	// see, not silently fix, because the wrong address may be in use by
	// another sandbox.
	Ensure(ctx context.Context, slot Slot) error
	// Remove tears the slot's TAP device down. Idempotent: missing device
	// returns nil. Used by Destroy and by the rollback-on-Create-failure
	// path; both must be safe to retry.
	Remove(ctx context.Context, tapName string) error
}

// Host is the production HostManager. It shells out to /sbin/ip (or
// whichever IPCmd points at on this host). All methods are concurrency-
// safe — `ip` does its own kernel-side serialization, and the methods
// hold no per-host state.
type Host struct {
	// IPCmd is the absolute path to the `ip` binary. Empty defaults to "ip"
	// (resolved from $PATH). Operators with a hardened iproute2 install
	// (e.g. /usr/sbin/ip not in the daemon's PATH) point this at it.
	IPCmd string
	// run is the seam tests use to intercept exec. Production code leaves
	// it nil and the methods fall through to exec.CommandContext. Kept
	// unexported so the public surface stays narrow.
	run runFn
	// rpFilter turns on strict reverse-path filtering on a TAP; nil is the
	// platform's (a /proc write on Linux). Seam for tests.
	rpFilter func(tap string) error
	// ipv6Off turns IPv6 off on a TAP; nil is hostnet.DisableIPv6OnLink.
	// Seam for tests.
	ipv6Off func(tap string) error
	// tapOwner reads the user and group a TAP was made for; nil is
	// readTapOwner (sysfs). Seam for tests.
	tapOwner func(tap string) (uid, gid int, err error)
	// Owner, when set, owns each TAP it makes: the user and group the
	// jailed Firecracker runs as. A process without CAP_NET_ADMIN may
	// attach to a TAP only if it owns it; a TAP with no owner turned the
	// jailed VM away ("Open tap device failed ... Operation not
	// permitted", Phase 5 on kernel 6.18). Firecracker's own setup makes
	// its TAPs the same way.
	Owner *Owner
}

// Owner is the user and group a TAP is made for.
type Owner struct {
	UID, GID int
}

// runFn is the type the test seam injects. Mirrors exec.CommandContext's
// shape closely so the wiring is trivial in production.
type runFn func(ctx context.Context, name string, args ...string) ([]byte, error)

// NewHost constructs a Host with the given ip-binary path. Empty path
// means "use `ip` from $PATH". Most callers leave it at "" because the
// daemon's launchd/systemd unit already has /usr/sbin on PATH.
func NewHost(ipCmd string) *Host {
	return &Host{IPCmd: ipCmd}
}

// ipBinary returns the resolved binary name for exec. Centralized so
// every method stays in agreement and a future "embed iproute2" change
// has one site to touch.
func (h *Host) ipBinary() string {
	if h.IPCmd != "" {
		return h.IPCmd
	}
	return "ip"
}

// exec runs `ip <args...>` and returns combined stdout+stderr. Combined
// because `ip` puts useful diagnostics on stderr ("RTNETLINK answers:
// File exists") and we surface those verbatim. Returns the raw output
// alongside any error so the caller can inspect "already exists" lines
// without re-running.
func (h *Host) exec(ctx context.Context, args ...string) ([]byte, error) {
	if h.run != nil {
		return h.run(ctx, h.ipBinary(), args...)
	}
	cmd := exec.CommandContext(ctx, h.ipBinary(), args...)
	return cmd.CombinedOutput()
}

// Ensure creates the TAP device, assigns the host-side /30 IP, brings
// the link up, and pins the guest's L2 neighbor entry. Each step is
// idempotent on its own; the
// composition is idempotent overall because each step recognizes the
// "already in desired state" output and treats it as success.
//
// Order matters:
//
//  1. `ip tuntap add` first — we need the device to exist before
//     `ip addr add` can target it. IPv6 goes off right after, before
//     anything brings the link up.
//  2. `ip addr add` next — putting the IP on first means the link is
//     usable the moment step 3 makes it up. Reverse order would race
//     against the guest's DHCP/static-IP probe.
//  3. `ip link set ... up` — flipping IFF_UP is what the guest's
//     virtio-net device sees.
//  4. `ip neigh replace` last — host-to-guest connects should not depend
//     on ARP discovery during Firecracker's early boot window.
//
// Rollback on partial failure: if step 2 or 3 fails we DO NOT call
// Remove. The caller is expected to call Remove from its
// error-cleanup path (the firecracker driver's deferred-release runs
// it), which keeps the "single owner of cleanup" rule pr-review.md §4
// describes. Mixing rollback in here would mean a Destroy after a
// failed Ensure double-Removes — harmless on idempotent Remove, but
// makes the failure log noisier.
func (h *Host) Ensure(ctx context.Context, slot Slot) error {
	if slot.TapName == "" {
		return errors.New("tap host: slot has empty TapName")
	}
	if slot.HostIP == "" || slot.CIDR == "" {
		return errors.New("tap host: slot has empty HostIP or CIDR")
	}

	// Step 1: create the tap: `ip tuntap add NAME mode tap`, with
	// `user UID group GID` when the jailed Firecracker runs as someone
	// else (Owner), so that process can attach to it. Keep the form
	// stable: every operator in the bring-up channel knows `ip tuntap
	// add NAME mode tap user X` and will misread alternative forms as a
	// typo.
	add := []string{"tuntap", "add", slot.TapName, "mode", "tap"}
	if h.Owner != nil {
		add = append(add, "user", strconv.Itoa(h.Owner.UID), "group", strconv.Itoa(h.Owner.GID))
	}
	if out, err := h.exec(ctx, add...); err != nil {
		// "File exists" / "Device or resource busy" mean the device is
		// already present from a previous Create; that's the idempotent
		// case. Anything else surfaces as an error with the `ip` output
		// attached, because every other failure (no permission, kernel
		// module missing) needs operator eyes.
		if !looksLikeExists(out) {
			return fmt.Errorf("tap host: tuntap add %s: %w (%s)", slot.TapName, err, strings.TrimSpace(string(out)))
		}
		if err := h.remakeForOwner(ctx, slot.TapName, add); err != nil {
			return err
		}
	}

	// Step 1b: IPv6 off on the host end, before the link comes up, so the
	// host never gets a link-local address on it. The guest is IPv4-only;
	// an fe80 address here was a way to every host service listening on
	// [::] that the IPv4 rules between a guest and its node never see.
	// The node's IPv6 fence drops whatever a guest still sends.
	off := h.ipv6Off
	if off == nil {
		off = hostnet.DisableIPv6OnLink
	}
	if err := off(slot.TapName); err != nil {
		return fmt.Errorf("tap host: disable ipv6 on %s: %w", slot.TapName, err)
	}

	// Step 2: assign the host-side IP. The CIDR carries the /30 mask;
	// pairing the host IP with that mask gives the guest IP its peer
	// route in the host's routing table. We compute the host's prefix
	// notation from slot.HostIP + the mask in slot.CIDR (e.g.
	// "172.16.0.1/30").
	addr, err := hostAddrCIDR(slot.HostIP, slot.CIDR)
	if err != nil {
		return fmt.Errorf("tap host: build host addr: %w", err)
	}
	if out, err := h.exec(ctx, "addr", "add", addr, "dev", slot.TapName); err != nil {
		// `ip addr add` with an already-present address returns
		// "RTNETLINK answers: File exists" — idempotent for us.
		if !looksLikeExists(out) {
			return fmt.Errorf("tap host: addr add %s dev %s: %w (%s)", addr, slot.TapName, err, strings.TrimSpace(string(out)))
		}
	}

	// Step 3: bring it up. No idempotency check here — `ip link set ...
	// up` is intrinsically idempotent (a device that's already up stays
	// up, with no stderr output). A slot with a HostMAC gets it in the
	// same call, before the VM attaches: no extra exec. Without one the
	// command is unchanged.
	up := []string{"link", "set", slot.TapName, "up"}
	if slot.HostMAC != "" {
		mac, ok := ValidHostMAC(slot.HostMAC)
		if !ok {
			return fmt.Errorf("tap host: %s: host MAC %q is not a locally administered unicast MAC", slot.TapName, slot.HostMAC)
		}
		up = []string{"link", "set", slot.TapName, "address", mac, "up"}
	}
	if out, err := h.exec(ctx, up...); err != nil {
		return fmt.Errorf("tap host: %s: %w (%s)", strings.Join(up, " "), err, strings.TrimSpace(string(out)))
	}

	// Step 3b: strict reverse-path filtering, so a guest can't send with
	// another sandbox's source address: the egress gateway and the host
	// firewall key a sandbox by its source IP (egress Phase 4). A packet
	// from this TAP whose source routes elsewhere is dropped.
	rp := h.rpFilter
	if rp == nil {
		rp = setStrictRPFilter
	}
	if err := rp(slot.TapName); err != nil {
		return fmt.Errorf("tap host: rp_filter on %s: %w", slot.TapName, err)
	}

	// Step 4: pin host -> guest L2 resolution when the slot carries a
	// guest endpoint. Cold boots derive the deterministic MAC from the
	// slot CID. Snapshot restores can override GuestMAC because the
	// guest NIC MAC is frozen in the snapshot while the host TAP/IP slot
	// changes per clone.
	if slot.GuestIP != "" && (slot.VsockCID >= 3 || slot.GuestMAC != "") {
		mac := slot.GuestMAC
		if mac == "" {
			mac = guestMACFromSlot(slot)
		}
		if out, err := h.exec(ctx, "neigh", "replace", slot.GuestIP, "lladdr", mac, "dev", slot.TapName, "nud", "permanent"); err != nil {
			return fmt.Errorf("tap host: neigh replace %s dev %s: %w (%s)", slot.GuestIP, slot.TapName, err, strings.TrimSpace(string(out)))
		}
	}
	return nil
}

// remakeForOwner makes again a TAP an earlier VM left that was made for
// another user than Owner: the jailed VM could not attach to it. That is
// a TAP from before sandboxd moved the jailer to a user of its own, which
// a failed teardown kept (Stop logs and goes on). The slot is this VM's
// alone and none of its VMs runs (a running sandbox's Start returns before
// Ensure), so no VM is using the device. A TAP whose owner cannot be read
// is kept as before. Only this path, after "exists", reads the owner: a
// create that makes a new TAP pays nothing.
func (h *Host) remakeForOwner(ctx context.Context, tapName string, add []string) error {
	if h.Owner == nil {
		return nil
	}
	read := h.tapOwner
	if read == nil {
		read = readTapOwner
	}
	uid, gid, err := read(tapName)
	if err != nil || (uid == h.Owner.UID && gid == h.Owner.GID) {
		return nil
	}
	if err := h.Remove(ctx, tapName); err != nil {
		return fmt.Errorf("tap host: %s was made for %d:%d, not the jailer's %d:%d: %w", tapName, uid, gid, h.Owner.UID, h.Owner.GID, err)
	}
	if out, err := h.exec(ctx, add...); err != nil {
		return fmt.Errorf("tap host: tuntap add %s again for %d:%d: %w (%s)", tapName, h.Owner.UID, h.Owner.GID, err, strings.TrimSpace(string(out)))
	}
	return nil
}

// sysClassNet is where the kernel lists network devices; tests point it
// at their own folder.
var sysClassNet = "/sys/class/net"

// readTapOwner reads the user and group a TAP was made for from sysfs;
// -1 is none.
func readTapOwner(tapName string) (uid, gid int, err error) {
	read := func(attr string) (int, error) {
		b, err := os.ReadFile(filepath.Join(sysClassNet, tapName, attr))
		if err != nil {
			return 0, err
		}
		return strconv.Atoi(strings.TrimSpace(string(b)))
	}
	if uid, err = read("owner"); err != nil {
		return 0, 0, err
	}
	gid, err = read("group")
	return uid, gid, err
}

// Remove deletes the TAP device. Idempotent: a missing device returns
// nil (the operator's restart path doesn't need to know whether
// teardown already happened).
func (h *Host) Remove(ctx context.Context, tapName string) error {
	if tapName == "" {
		return errors.New("tap host: empty TapName")
	}
	out, err := h.exec(ctx, "link", "delete", tapName)
	if err == nil {
		return nil
	}
	// "Cannot find device" is what `ip link delete` says when the device
	// is gone; treat that as success so a double-Remove or a Remove
	// after a daemon restart is a no-op.
	if looksLikeMissing(out) {
		return nil
	}
	return fmt.Errorf("tap host: link delete %s: %w (%s)", tapName, err, strings.TrimSpace(string(out)))
}

// hostAddrCIDR joins a host IP with the prefix length from a /30 CIDR.
// We don't accept the full /30 here directly because slot.CIDR encodes
// the *network* address (172.16.0.0/30), not the host's address — that
// would attach the network IP to the device, which the kernel rejects.
// Synthesizing "<HostIP>/<prefix>" is the only correct shape.
func hostAddrCIDR(hostIP, cidr string) (string, error) {
	slash := strings.IndexByte(cidr, '/')
	if slash < 0 {
		return "", fmt.Errorf("malformed CIDR %q", cidr)
	}
	return hostIP + cidr[slash:], nil
}

// ValidHostMAC returns mac in the form `ip` prints it (lower case, colons)
// when it is a MAC a TAP's host end may take: six bytes, unicast, locally
// administered and not all zero. Every MAC a new TAP gets has that shape:
// the kernel's random one and udev's persistent one both set the locally
// administered bit.
func ValidHostMAC(mac string) (string, bool) {
	hw, err := net.ParseMAC(strings.TrimSpace(mac))
	if err != nil || len(hw) != 6 || hw[0]&0x01 != 0 || hw[0]&0x02 == 0 {
		return "", false
	}
	return hw.String(), true
}

// ReadMAC reads the MAC of a network device from sysfs; no privilege is
// needed. Firecracker's Stop reads its TAP's before it removes it, so the
// next Start can make the TAP again with it (Slot.HostMAC).
func ReadMAC(tapName string) (string, error) {
	if tapName == "" || strings.ContainsAny(tapName, "/\x00") || tapName == "." || tapName == ".." {
		return "", fmt.Errorf("tap host: bad device name %q", tapName)
	}
	b, err := os.ReadFile(filepath.Join(sysClassNet, tapName, "address"))
	if err != nil {
		return "", err
	}
	mac, ok := ValidHostMAC(string(b))
	if !ok {
		return "", fmt.Errorf("tap host: %s has MAC %q, which a TAP's host end does not take", tapName, strings.TrimSpace(string(b)))
	}
	return mac, nil
}

func guestMACFromSlot(slot Slot) string {
	cid := slot.VsockCID
	return fmt.Sprintf("02:00:00:%02x:%02x:%02x",
		byte(cid>>16), byte(cid>>8), byte(cid))
}

// looksLikeExists matches the `ip` output for an idempotent "already
// present" condition. Kept as a substring match because `ip` does not
// expose stable machine-readable error codes; this is the operationally
// stable hook the iproute2 community has used for years.
//
// The list is exhaustive for the cases we care about — if a future
// kernel adds a new "already exists" phrasing we'll surface it as an
// error and revisit. Better to fail loud than to silently accept a
// state we didn't model.
func looksLikeExists(out []byte) bool {
	s := strings.ToLower(string(out))
	return strings.Contains(s, "file exists") ||
		strings.Contains(s, "already exists") ||
		strings.Contains(s, "device or resource busy")
}

// looksLikeMissing matches the `ip` output for "device not found" — the
// idempotent case for Remove.
func looksLikeMissing(out []byte) bool {
	s := strings.ToLower(string(out))
	return strings.Contains(s, "cannot find device") ||
		strings.Contains(s, "does not exist") ||
		strings.Contains(s, "no such device")
}
