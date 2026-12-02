package main

import (
	"bytes"
	"crypto/sha512"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"net"
	"os"
	"regexp"
	"time"
)

// BOOT: the host hands the guest its sandbox over vsock. A confidential
// VM boots the same EIF for every sandbox, so nothing per sandbox can be
// on its command line (that is measured into PCR0 and PCR1). What the
// command line used to carry (the address, the gateway, the root disk)
// and the toolbox's per-sandbox files come here instead, and the init
// measures what the sandbox is into PCR16-18 before anything of it runs
// (plans/security-gaps-m1-m4.md §5.2, "A measured guest").

// The paths the sandbox's root disk expects, the same ones the host's
// cold boot uses on a KVM VM (internal/runtime/firecracker
// coldboot_agent.go guestInitPath, guestEnvPath, guestResolvPath).
const (
	newRootDefault = "/newroot"
	toolboxInit    = "/usr/local/bin/toolboxd-init"
	toolboxEnvPath = "/etc/toolboxd.env"
	toolboxResolv  = "/etc/toolboxd.resolv.conf"
	// maxBootConfig is the most JSON a BOOT takes: its base64 fits in a
	// line (maxLine), so a config too big is told so, not cut off.
	maxBootConfig   = 40 << 10
	maxBootFile     = 16 << 10
	maxOwner        = 256
	maxSandboxID    = 128
	firstSandboxPCR = 16
	// waitStep and waitTries bound the wait for the sandbox's disk and
	// network interface to appear: 10 seconds. Both are there by the time
	// the init runs on every boot seen so far.
	waitStep  = 50 * time.Millisecond
	waitTries = 200
)

// The texts measured into PCR16, PCR17 and PCR18, one each. The init
// extends each PCR once with SHA-384(text) and locks it, so a PCR holds
// SHA-384(48 zero bytes || SHA-384(text)): the recipe of PCR0-2 and of AWS's
// own PCR4. A verifier rebuilds the text from what it knows of the sandbox
// and compares. The /1 is the text's version: a new field is a new number.
const (
	// PCR16: the image. "disk=host-built": the host built the root disk
	// from the image and the guest does not check it; a release in which
	// the guest checks the image's layers itself measures another word
	// there, so a verifier can never take one for the other. digest is
	// the manifest digest the host pulled by, or "none" for an image the
	// host did not pull by digest.
	imageMeasure = "aerolvm-image/1 disk=host-built digest=%s"
	// PCR17: the confidential profile, the host operations the sandbox
	// allows (§5.2 point 5).
	profileMeasure = "aerolvm-profile/1 name=%s"
	// PCR18: the sandbox and its owner (empty for an operator's).
	sandboxMeasure = "aerolvm-sandbox/1 id=%s owner=%s"
)

// profiles are the confidential profiles this init can keep. "open" allows
// every host operation (exec, files, sessions, process lists, logs), as
// every sandbox does today. The init takes no other until toolboxd keeps
// one, so PCR17 never names a profile that nothing enforces.
var profiles = map[string]bool{"open": true}

// newRoot is where the sandbox's root disk is mounted before the init
// makes it the root. A variable so the tests can use a folder of their own.
var newRoot = newRootDefault

// machine is what BOOT and the start need from the guest, past the NSM.
type machine interface {
	// links lists the network interfaces.
	links() ([]link, error)
	// netlink sends one rtnetlink request and returns the kernel's answer.
	netlink(req []byte) ([]byte, error)
	// mountRoot mounts /dev/<device>, ext4, read-write, on newRoot. An
	// error that is fs.ErrNotExist means the disk is not there yet.
	mountRoot(device string) error
	// writeFile writes a file under newRoot, in place of what was there,
	// following no symbolic link.
	writeFile(path string, data []byte, perm os.FileMode) error
	// switchRoot makes newRoot the root: /dev moves with it, /proc and
	// /sys are left behind for the sandbox's init to mount again.
	switchRoot() error
	// exec runs path in place of the init. It returns only on failure.
	exec(path string, argv, env []string) error
}

// link is one network interface.
type link struct {
	name  string
	index int
	mac   string
}

// bootConfig is the sandbox, as the host's BOOT line carries it (JSON).
// internal/runtime/firecracker nitro_guest.go writes it.
type bootConfig struct {
	SandboxID string `json:"sandbox_id"`
	Owner     string `json:"owner"`
	// Image is the manifest digest (sha256:...) the host pulled the
	// image by, or empty.
	Image   string      `json:"image"`
	Profile string      `json:"profile"`
	Network bootNetwork `json:"network"`
	// Root is the root disk's device name (vda).
	Root string `json:"root"`
	// ToolboxEnv and ResolvConf are written to toolboxEnvPath and
	// toolboxResolv on the root disk, for toolboxd-init.
	ToolboxEnv string `json:"toolbox_env"`
	ResolvConf string `json:"resolv_conf"`
}

type bootNetwork struct {
	// MAC names the sandbox's interface (the host sets it).
	MAC string `json:"mac"`
	// Address is the guest's IPv4 address with its prefix (172.16.0.2/30).
	Address string `json:"address"`
	// Gateway is the host's end of the TAP.
	Gateway string `json:"gateway"`
}

var (
	digestRE    = regexp.MustCompile(`^sha256:[0-9a-f]{64}$`)
	sandboxIDRE = regexp.MustCompile(`^[A-Za-z0-9_-]+$`)
	ownerRE     = regexp.MustCompile(`^[\x21-\x7e]*$`)
	diskRE      = regexp.MustCompile(`^vd[a-z]$`)
)

// parseBootConfig reads and checks a BOOT line's argument. Unknown fields
// are refused: a host that asks for something this init does not do must
// not boot a sandbox without it.
func parseBootConfig(arg string) (bootConfig, error) {
	var cfg bootConfig
	raw, err := base64.StdEncoding.DecodeString(arg)
	if err != nil {
		return cfg, errors.New("not base64")
	}
	if len(raw) > maxBootConfig {
		return cfg, fmt.Errorf("%d bytes, over %d", len(raw), maxBootConfig)
	}
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&cfg); err != nil {
		return cfg, fmt.Errorf("not the JSON this init reads: %v", err)
	}
	if _, err := dec.Token(); !errors.Is(err, io.EOF) {
		return cfg, errors.New("more than one JSON value")
	}
	return cfg, cfg.check()
}

func (c bootConfig) check() error {
	switch {
	case len(c.SandboxID) > maxSandboxID || !sandboxIDRE.MatchString(c.SandboxID):
		return fmt.Errorf("sandbox_id %q: 1 to %d letters, digits, - or _", c.SandboxID, maxSandboxID)
	case len(c.Owner) > maxOwner || !ownerRE.MatchString(c.Owner):
		return fmt.Errorf("owner: at most %d printable ASCII characters, no space", maxOwner)
	case c.Image != "" && !digestRE.MatchString(c.Image):
		return fmt.Errorf("image %q: empty or sha256:<64 hex digits>", c.Image)
	case !profiles[c.Profile]:
		return fmt.Errorf("profile %q: this guest keeps only the open profile", c.Profile)
	case !diskRE.MatchString(c.Root):
		return fmt.Errorf("root %q: a virtio disk name (vda)", c.Root)
	case len(c.ToolboxEnv) > maxBootFile || len(c.ResolvConf) > maxBootFile:
		return fmt.Errorf("toolbox_env and resolv_conf: at most %d bytes each", maxBootFile)
	case bytes.IndexByte([]byte(c.ToolboxEnv+c.ResolvConf), 0) >= 0:
		return errors.New("toolbox_env and resolv_conf: no NUL bytes")
	}
	_, _, _, _, err := c.Network.parse()
	return err
}

// parse reads the network: the interface's MAC, the address, its prefix
// and the gateway, which must be in the address's network.
func (n bootNetwork) parse() (mac net.HardwareAddr, ip net.IP, prefix int, gateway net.IP, err error) {
	mac, err = net.ParseMAC(n.MAC)
	if err != nil || len(mac) != 6 {
		return nil, nil, 0, nil, fmt.Errorf("network.mac %q: a 6-byte MAC", n.MAC)
	}
	ip, ipnet, err := net.ParseCIDR(n.Address)
	if err != nil || ip.To4() == nil {
		return nil, nil, 0, nil, fmt.Errorf("network.address %q: IPv4 with a prefix", n.Address)
	}
	prefix, _ = ipnet.Mask.Size()
	gateway = net.ParseIP(n.Gateway)
	if gateway == nil || gateway.To4() == nil || !ipnet.Contains(gateway) || gateway.Equal(ip) {
		return nil, nil, 0, nil, fmt.Errorf("network.gateway %q: another IPv4 address in %s", n.Gateway, ipnet)
	}
	return mac, ip, prefix, gateway, nil
}

// measurements are the texts for PCR16, PCR17 and PCR18.
func (c bootConfig) measurements() [3]string {
	digest := c.Image
	if digest == "" {
		digest = "none"
	}
	return [3]string{
		fmt.Sprintf(imageMeasure, digest),
		fmt.Sprintf(profileMeasure, c.Profile),
		fmt.Sprintf(sandboxMeasure, c.SandboxID, c.Owner),
	}
}

// prepare measures the sandbox into PCR16-18 and locks them, then sets up
// its network, mounts its root disk and writes the toolbox's files there.
// It returns the three PCR values the NSM answered. Nothing of the sandbox
// runs before start.
func prepare(s system, cfg bootConfig) ([3][]byte, error) {
	var pcrs [3][]byte
	for i, text := range cfg.measurements() {
		index := firstSandboxPCR + i
		sum := sha512.Sum384([]byte(text))
		raw, err := s.nsm(extendPCRRequest(index, sum[:]))
		if err != nil {
			return pcrs, fmt.Errorf("extend PCR%d: nsm: %w", index, err)
		}
		fields, err := nsmAnswer(raw, "ExtendPCR")
		if err != nil {
			return pcrs, fmt.Errorf("extend PCR%d: %w", index, err)
		}
		value, ok := fields["data"].([]byte)
		if !ok || len(value) != sha512.Size384 {
			return pcrs, fmt.Errorf("extend PCR%d: the NSM answered no 48-byte value", index)
		}
		pcrs[i] = value
	}
	for i := range pcrs {
		index := firstSandboxPCR + i
		raw, err := s.nsm(lockPCRRequest(index))
		if err == nil {
			_, err = nsmAnswer(raw, "LockPCR")
		}
		if err != nil {
			return pcrs, fmt.Errorf("lock PCR%d: %w", index, err)
		}
	}
	if err := network(s, cfg.Network); err != nil {
		return pcrs, fmt.Errorf("network: %w", err)
	}
	for try := 0; ; try++ {
		err := s.mountRoot(cfg.Root)
		if err == nil {
			break
		}
		if !errors.Is(err, fs.ErrNotExist) || try == waitTries {
			return pcrs, fmt.Errorf("mount the root disk /dev/%s: %w", cfg.Root, err)
		}
		s.sleep(waitStep)
	}
	if err := s.writeFile(toolboxEnvPath, []byte(cfg.ToolboxEnv), 0o600); err != nil {
		return pcrs, fmt.Errorf("write %s: %w", toolboxEnvPath, err)
	}
	if err := s.writeFile(toolboxResolv, []byte(cfg.ResolvConf), 0o644); err != nil {
		return pcrs, fmt.Errorf("write %s: %w", toolboxResolv, err)
	}
	return pcrs, nil
}

// network brings up the loopback and the sandbox's interface, gives the
// interface its address and sets the default route: what the kernel's
// ip= argument did. It waits for the interface to appear.
func network(s system, n bootNetwork) error {
	mac, ip, prefix, gateway, err := n.parse()
	if err != nil {
		return err
	}
	lo, eth := 0, 0
	for try := 0; ; try++ {
		links, err := s.links()
		if err == nil {
			for _, l := range links {
				switch {
				case l.name == "lo":
					lo = l.index
				case l.mac == mac.String():
					eth = l.index
				}
			}
		}
		if lo > 0 && eth > 0 {
			break
		}
		if try == waitTries {
			return fmt.Errorf("no loopback or no interface with MAC %s (list: %v)", mac, err)
		}
		s.sleep(waitStep)
	}
	for seq, req := range [][]byte{
		linkUpRequest(lo, 1),
		linkUpRequest(eth, 2),
		addrRequest(eth, ip, prefix, 3),
		defaultRouteRequest(eth, gateway, 4),
	} {
		resp, err := s.netlink(req)
		if err == nil {
			err = parseAck(resp, uint32(seq+1))
		}
		if err != nil {
			return fmt.Errorf("%s: %w", [...]string{"loopback up", "interface up", "address " + n.Address, "default route via " + n.Gateway}[seq], err)
		}
	}
	return nil
}

// start makes the sandbox's disk the root and runs its init, as the
// kernel did with root= and init= before: toolboxd-init, with the
// kernel's environment for an init. It returns only if that fails.
func start(s system) error {
	if err := s.switchRoot(); err != nil {
		return fmt.Errorf("switch to the sandbox's root: %w", err)
	}
	err := s.exec(toolboxInit, []string{toolboxInit}, []string{"HOME=/", "TERM=linux"})
	return fmt.Errorf("run %s: %w", toolboxInit, err)
}
