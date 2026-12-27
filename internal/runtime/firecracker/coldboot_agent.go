package firecracker

import (
	_ "embed"
	"fmt"
	"net"
	"runtime"
	"strconv"
	"strings"

	"github.com/aerol-ai/microvm/internal/runtime/resolvconf"
)

// toolboxdInitScript is the PID-1 shim baked into every cold-boot rootfs.
// See assets/toolboxd-init.sh for the rationale; embedding keeps it in the
// binary so there's no runtime asset path to misconfigure.
//
//go:embed assets/toolboxd-init.sh
var toolboxdInitScript []byte

const (
	// guestToolboxPath / guestInitPath / guestEnvPath are where the
	// cold-boot injector places the agent, its init shim, and the
	// per-sandbox env file inside the guest rootfs. guestInitPath must
	// match the init= in coldBootArgs.
	guestToolboxPath = "/usr/local/bin/toolboxd"
	guestInitPath    = "/usr/local/bin/toolboxd-init"
	guestEnvPath     = "/etc/toolboxd.env"
	// guestResolvConfPath is where the host's resolvers go, on the disk as
	// it is built (guestResolvConf). Written there, not at boot: a
	// template's guest whose root stays read-only (no overlayfs in its
	// kernel, SB_FIRECRACKER_TEMPLATE_OVERLAY_GB=0) cannot write it, and
	// then had no DNS at all (#1792).
	guestResolvConfPath = "/etc/resolv.conf"
	// guestResolvPath is where disks built before #1792 have the host's
	// resolvers, for their toolboxd-init to copy to /etc/resolv.conf at
	// boot. Nothing writes it now; a snapshot export still leaves it out of
	// such a disk.
	guestResolvPath = "/etc/toolboxd.resolv.conf"

	// guestToolboxPort is the in-guest HTTP port toolboxd listens on
	// (toolboxd's SB_TOOLBOX_PORT default, cmd/toolboxd/main.go). The host
	// reaches exec/files/sessions at GuestIP:guestToolboxPort over the TAP.
	guestToolboxPort = 2280
)

// ColdBootInjectFiles returns the files to bake into a Firecracker rootfs so
// the guest comes up running the agent. It is exported for the daemon's
// template builder adapter: templates built from stock OCI images need the
// same injected agent/init as one-off cold boots before SnapshotTemplate can
// capture a ready guest.
func ColdBootInjectFiles(toolboxBinaryPath, toolboxToken string, slot *TapSlot) []InjectFile {
	return coldBootInjectFiles(toolboxBinaryPath, toolboxToken, slot)
}

// InjectsResolvConf reports whether files put /etc/resolv.conf on the disk.
// The template build records the answer next to the disk, so sandboxd can
// tell a template disk built with a resolv.conf from one built before #1792,
// whose sandboxes may have no DNS (service.templateNeedsRecreate).
func InjectsResolvConf(files []InjectFile) bool {
	for _, f := range files {
		if f.GuestPath == guestResolvConfPath {
			return true
		}
	}
	return false
}

// coldBootInjectFiles returns the files to bake into a cold-boot rootfs so
// the guest comes up running the agent. Returns nil when no toolbox binary
// is configured — the caller then cold-boots an agent-less guest (Create's
// vsock handshake will time out, which is the honest failure for a
// misconfigured daemon rather than a silently broken sandbox).
//
// The token is per-sandbox, so these files are regenerated on every
// cold-boot Create (cold-boot already builds a fresh rootfs per sandbox).
func coldBootInjectFiles(toolboxBinaryPath, toolboxToken string, slot *TapSlot) []InjectFile {
	agent := coldBootAgentFiles(toolboxBinaryPath)
	if agent == nil {
		return nil
	}
	return append(agent,
		InjectFile{Content: []byte(toolboxEnvFile(toolboxToken, slot)), GuestPath: guestEnvPath, Mode: 0o600},
		// Images ship /etc/resolv.conf as a symlink (to systemd's stub,
		// which no guest runs), as a file of their own, or not at all. The
		// build replaces whatever is there with the host's resolvers.
		InjectFile{Content: guestResolvConf(), GuestPath: guestResolvConfPath, Mode: 0o644, ReplaceExisting: true},
	)
}

// coldBootAgentFiles is the agent and its init shim, the part of the
// injected files that is the same for every sandbox. A confidential VM's
// disk gets only these: its measured guest writes the env file and
// resolv.conf from the boot config instead (nitro_guest.go). nil with no
// toolbox binary.
func coldBootAgentFiles(toolboxBinaryPath string) []InjectFile {
	if toolboxBinaryPath == "" {
		return nil
	}
	return []InjectFile{
		{HostPath: toolboxBinaryPath, GuestPath: guestToolboxPath, Mode: 0o755},
		{Content: toolboxdInitScript, GuestPath: guestInitPath, Mode: 0o755},
	}
}

// toolboxEnvFile is the agent's per-sandbox env file (guestEnvPath): its
// token, its port and the guest's network, sourced by toolboxd-init.
func toolboxEnvFile(toolboxToken string, slot *TapSlot) string {
	// Shell-quote the token defensively even though tokens are
	// host-generated hex today — keeps a future token format from
	// breaking the `.`-sourced env file.
	env := fmt.Sprintf("SB_TOOLBOX_TOKEN=%s\nSB_TOOLBOX_PORT='%d'\n", shellSingleQuote(toolboxToken), guestToolboxPort)
	return env + toolboxNetworkEnv(slot)
}

// guestResolvConf is the resolver configuration a guest gets: the host's
// upstream resolvers, as a container gets them. A container runtime mounts
// one in; a VM has only what its disk holds, and stock images (alpine)
// ship none, so musl asked 127.0.0.1 and no lookup left the guest, not even
// to the egress gateway's DNS redirect on the TAP (UC-204). The guest runs
// with IPv6 off (guestNoIPv6Arg), and on a systemd-resolved host the
// servers come from systemd's upstream list (resolvconf.Read, #1945).
// Variables so tests can stand in a host.
var (
	hostResolvSources = resolvconf.HostSources
	guestResolvConf   = func() []byte {
		body, err := resolvconf.Generate(hostResolvSources)
		if err != nil {
			return []byte(resolvconf.Fallback)
		}
		return []byte(body)
	}
)

func shellSingleQuote(s string) string {
	return "'" + strings.ReplaceAll(s, "'", "'\\''") + "'"
}

// guestNoIPv6Arg starts every guest interface with IPv6 off: no address,
// not even a link-local one or ::1. A guest is IPv4-only (the ip= clause
// below, the TAP /30), and every host rule between a guest and its node is
// IPv4. This is defence in depth; the boundary is the node: the TAP's host
// end has IPv6 off and the node's IPv6 fence drops whatever a guest sends,
// so root in a guest switching the sysctl back on gains nothing. That is
// also why it is ipv6.disable_ipv6=1 (the ipv6 module's default for every
// interface, honoured on the command line with IPv6 built in, as in the
// Firecracker CI guest kernels) and not ipv6.disable=1: that one removes the
// IPv6 stack, so socket(AF_INET6) fails with EAFNOSUPPORT and a workload
// that listens on [::] (nginx's stock listen [::]:80, python3 -m
// http.server) fails in a VM while it works on every other runtime. With
// disable_ipv6, [::] still binds dual-stack and takes IPv4, as in a
// container. Templates take it at snapshot time; one snapshotted before it
// keeps IPv6 in its guests, held back by the node the same way.
const guestNoIPv6Arg = "ipv6.disable_ipv6=1"

// coldBootArgs builds the kernel command line for a cold-boot guest that
// runs the injected agent. It extends the base args with:
//
//   - ipv6.disable_ipv6=1 — always (guestNoIPv6Arg).
//   - ip=<guest>::<gw>:<mask>::eth0:off — kernel IP autoconfig (CONFIG_IP_PNP)
//     so eth0 is up before userspace; the agent's HTTP server is then
//     reachable at GuestIP:2280 over the TAP without an in-guest DHCP client.
//   - init=/usr/local/bin/toolboxd-init — run our injected shim as PID 1
//     instead of the stock image's (absent or unrelated) init.
//
// When slot is nil or carries no usable IP, the ip= clause is omitted (the
// guest still boots; only host→guest networking is unconfigured). When
// toolboxInjected is false the init= clause is omitted so an agent-less
// cold-boot falls back to the image's own init.
func coldBootArgs(slot *TapSlot, toolboxInjected bool) string {
	args := baseBootArgsFor(runtime.GOARCH) + " " + guestNoIPv6Arg
	if ipClause := kernelIPArg(slot); ipClause != "" {
		args += " " + ipClause
	}
	if toolboxInjected {
		args += " init=" + guestInitPath
	}
	return args
}

// kernelIPArg renders the Linux `ip=` kernel-autoconfig clause from a TAP
// slot, or "" if the slot lacks the data. Form:
//
//	ip=<client-ip>::<gateway-ip>:<netmask>::<device>:off
//
// gateway is the host side of the /30 (slot.HostIP); netmask is derived
// from slot.CIDR. "off" disables any autoconfig protocol (we supply
// everything statically).
func kernelIPArg(slot *TapSlot) string {
	if slot == nil || slot.GuestIP == "" || slot.HostIP == "" || slot.CIDR == "" {
		return ""
	}
	mask := netmaskFromCIDR(slot.CIDR)
	if mask == "" {
		return ""
	}
	return fmt.Sprintf("ip=%s::%s:%s::%s:off", slot.GuestIP, slot.HostIP, mask, primaryIfaceID)
}

func toolboxNetworkEnv(slot *TapSlot) string {
	cfg, ok := guestNetworkConfig(slot)
	if !ok {
		return ""
	}
	return fmt.Sprintf(
		"SB_TOOLBOX_GUEST_IP=%s\nSB_TOOLBOX_GATEWAY_IP=%s\nSB_TOOLBOX_NETMASK=%s\nSB_TOOLBOX_PREFIX_LEN='%d'\n",
		shellSingleQuote(cfg.GuestIP),
		shellSingleQuote(cfg.GatewayIP),
		shellSingleQuote(cfg.Netmask),
		cfg.PrefixLen,
	)
}

// toolboxEnvVars is toolboxEnvFile's variables as a map: the measured
// guest's init starts the agent with them itself, with no shell to source
// a file (nitro_guest.go).
func toolboxEnvVars(toolboxToken string, slot *TapSlot) map[string]string {
	env := map[string]string{"SB_TOOLBOX_TOKEN": toolboxToken, "SB_TOOLBOX_PORT": strconv.Itoa(guestToolboxPort)}
	if cfg, ok := guestNetworkConfig(slot); ok {
		env["SB_TOOLBOX_GUEST_IP"], env["SB_TOOLBOX_GATEWAY_IP"] = cfg.GuestIP, cfg.GatewayIP
		env["SB_TOOLBOX_NETMASK"], env["SB_TOOLBOX_PREFIX_LEN"] = cfg.Netmask, strconv.Itoa(cfg.PrefixLen)
	}
	return env
}

func toolboxNetworkPayload(slot *TapSlot) map[string]any {
	cfg, ok := guestNetworkConfig(slot)
	if !ok {
		return nil
	}
	return map[string]any{
		"guest_ip":   cfg.GuestIP,
		"gateway_ip": cfg.GatewayIP,
		"netmask":    cfg.Netmask,
		"prefix_len": cfg.PrefixLen,
	}
}

type guestNetworkDetails struct {
	GuestIP   string
	GatewayIP string
	Netmask   string
	PrefixLen int
}

func guestNetworkConfig(slot *TapSlot) (guestNetworkDetails, bool) {
	if slot == nil || slot.GuestIP == "" || slot.HostIP == "" || slot.CIDR == "" {
		return guestNetworkDetails{}, false
	}
	mask := netmaskFromCIDR(slot.CIDR)
	prefix := prefixLenFromCIDR(slot.CIDR)
	if mask == "" || prefix < 0 {
		return guestNetworkDetails{}, false
	}
	return guestNetworkDetails{
		GuestIP:   slot.GuestIP,
		GatewayIP: slot.HostIP,
		Netmask:   mask,
		PrefixLen: prefix,
	}, true
}

// netmaskFromCIDR turns "172.16.0.2/30" into dotted "255.255.255.252".
// Returns "" on a malformed or non-IPv4 CIDR — the caller then drops the
// ip= clause rather than booting with a bogus mask.
func netmaskFromCIDR(cidr string) string {
	_, ipnet, err := net.ParseCIDR(cidr)
	if err != nil || ipnet == nil {
		return ""
	}
	m := ipnet.Mask
	if len(m) != net.IPv4len {
		return ""
	}
	return fmt.Sprintf("%d.%d.%d.%d", m[0], m[1], m[2], m[3])
}

func prefixLenFromCIDR(cidr string) int {
	_, ipnet, err := net.ParseCIDR(cidr)
	if err != nil || ipnet == nil {
		return -1
	}
	ones, bits := ipnet.Mask.Size()
	if bits != 32 {
		return -1
	}
	return ones
}
