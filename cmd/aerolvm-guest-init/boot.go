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
	"sort"
	"strings"
	"time"
)

// BOOT: the host hands the guest its sandbox over vsock. A confidential
// VM boots the same EIF for every sandbox, so nothing per sandbox can be
// on its command line (that is measured into PCR0 and PCR1). The sandbox
// comes here instead, and the guest builds it itself (plans/security-
// gaps-m1-m4.md §5.2 point 3): it encrypts the empty disk the host
// attached with a key it makes (disk.go), unpacks the image from the
// read-only image drive onto it, checking every layer against the digest
// the create names (image.go, unpack.go), writes the agent that came last
// on the drive, and measures what it built into PCR16-18 before anything
// of it runs. Then it starts the agent itself: no file of the image runs
// before the agent, not even its /bin/sh.

// The paths in the sandbox's root.
const (
	newRootDefault = "/newroot"
	// agentPath is where the agent goes, as on every Firecracker guest
	// (internal/runtime/firecracker coldboot_agent.go guestToolboxPath).
	agentPath   = "/usr/local/bin/toolboxd"
	resolvPath  = "/etc/resolv.conf"
	agentPATH   = "PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin"
	maxBootFile = 16 << 10
	// maxBootConfig is the most JSON a BOOT takes: its base64 fits in a
	// line (maxLine), so a config too big is told so, not cut off.
	maxBootConfig   = 40 << 10
	maxOwner        = 256
	maxSandboxID    = 128
	firstSandboxPCR = 16
	// waitStep and waitTries bound the wait for the sandbox's drives and
	// network interface to appear: 10 seconds. All are there by the time
	// the init runs on every boot seen so far.
	waitStep  = 50 * time.Millisecond
	waitTries = 200
)

// The texts measured into PCR16, PCR17 and PCR18, one each. The init
// extends each PCR once with SHA-384(text) and locks it, so a PCR holds
// SHA-384(48 zero bytes || SHA-384(text)): the recipe of PCR0-2 and of AWS's
// own PCR4. A verifier rebuilds the text from what it knows of the sandbox
// and compares. The /N is the text's version: a new field is a new number.
// internal/runtime/firecracker nitro_guest.go holds the same texts, and
// integration-tests/safety keeps the two equal.
const (
	// PCR16: the image and the agent. "disk=guest-verified": this guest
	// unpacked the image itself from layers it checked against digest
	// (the index or manifest digest the create named) onto a disk it
	// encrypted; agent is the SHA-256 of the agent it runs. Version 1 was
	// "disk=host-built", a disk the host made: a verifier can never take
	// one for the other.
	imageMeasure = "aerolvm-image/2 disk=guest-verified digest=%s agent=%s"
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

// newRoot is where the sandbox's disk is mounted before the init makes it
// the root. A variable so the tests can use a folder of their own.
var newRoot = newRootDefault

// machine is what BOOT and the start need from the guest, past the NSM.
type machine interface {
	// links lists the network interfaces.
	links() ([]link, error)
	// netlink sends one rtnetlink request and returns the kernel's answer.
	netlink(req []byte) ([]byte, error)
	// openDrive opens /dev/<device> to read. An error that is
	// fs.ErrNotExist means the drive is not there yet.
	openDrive(device string) (io.ReadCloser, error)
	// diskSectors is the size of /dev/<device> in 512-byte sectors.
	diskSectors(device string) (uint64, error)
	// cryptDisk maps /dev/<device> through dm-crypt with key and returns
	// the mapping's device name (dm-0).
	cryptDisk(device string, sectors uint64, key []byte) (string, error)
	// mkfs makes an empty ext4 file system on /dev/<device>.
	mkfs(device string) error
	// mountRoot mounts /dev/<device>, ext4, read-write, on newRoot.
	mountRoot(device string) error
	// switchRoot makes newRoot the root: /dev moves with it, and /proc,
	// /sys, /tmp and /dev/pts are mounted there for the agent.
	switchRoot() error
	// exec runs the open file agent in place of the init (execveat, by
	// the file, not by a name). It returns only on failure.
	exec(agent *os.File, argv, env []string) error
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
	// Image is the digest (sha256:...) the create named: an image index
	// or a manifest. The guest checks the image drive against it.
	Image   string      `json:"image"`
	Profile string      `json:"profile"`
	Network bootNetwork `json:"network"`
	// Disk is the sandbox's empty drive (vda), which the guest encrypts;
	// ImageDrive is the read-only drive with the image (vdb).
	Disk       string `json:"disk"`
	ImageDrive string `json:"image_drive"`
	// AgentEnv is the agent's environment (its token, port and address):
	// only the names in agentEnvKeys.
	AgentEnv map[string]string `json:"agent_env"`
	// ResolvConf replaces the image's /etc/resolv.conf: nameserver,
	// search and options lines only (resolvConfLineRE).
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
	// resolvConfLineRE is one line of the resolv.conf the driver writes
	// (internal/runtime/resolvconf Render): printable ASCII words after
	// one of three keywords.
	resolvConfLineRE = regexp.MustCompile(`^(nameserver|search|options)( [\x21-\x7e]+)+$`)
)

// agentEnvKeys are the only variables BOOT may hand the agent: the ones
// the driver sends (internal/runtime/firecracker coldboot_agent.go
// toolboxEnvVars; integration-tests/safety keeps the two lists equal).
// The environment is not measured, so it may hold nothing that changes
// what the agent runs or loads, as LD_PRELOAD or GODEBUG would.
var agentEnvKeys = map[string]bool{
	"SB_TOOLBOX_TOKEN":      true,
	"SB_TOOLBOX_PORT":       true,
	"SB_TOOLBOX_GUEST_IP":   true,
	"SB_TOOLBOX_GATEWAY_IP": true,
	"SB_TOOLBOX_NETMASK":    true,
	"SB_TOOLBOX_PREFIX_LEN": true,
}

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
	case !digestRE.MatchString(c.Image):
		return fmt.Errorf("image %q: a confidential sandbox's image is named by sha256:<64 hex digits>", c.Image)
	case !profiles[c.Profile]:
		return fmt.Errorf("profile %q: this guest keeps only the open profile", c.Profile)
	case !diskRE.MatchString(c.Disk) || !diskRE.MatchString(c.ImageDrive) || c.Disk == c.ImageDrive:
		return fmt.Errorf("disk %q and image_drive %q: two virtio disk names (vda, vdb)", c.Disk, c.ImageDrive)
	case len(c.ResolvConf) > maxBootFile || strings.IndexByte(c.ResolvConf, 0) >= 0:
		return fmt.Errorf("resolv_conf: at most %d bytes, no NUL", maxBootFile)
	}
	size := 0
	for k, v := range c.AgentEnv {
		if !agentEnvKeys[k] {
			return fmt.Errorf("agent_env: %q is not a variable the agent takes from the host", k)
		}
		if strings.IndexByte(v, 0) >= 0 {
			return fmt.Errorf("agent_env: %s has a NUL", k)
		}
		size += len(k) + len(v)
	}
	if size > maxBootFile {
		return fmt.Errorf("agent_env: at most %d bytes", maxBootFile)
	}
	if err := checkResolvConf(c.ResolvConf); err != nil {
		return err
	}
	_, _, _, _, err := c.Network.parse()
	return err
}

// checkResolvConf takes only what a resolv.conf from the driver holds:
// nameserver lines with an IP address, and search and options lines.
func checkResolvConf(body string) error {
	for i, line := range strings.Split(strings.TrimSuffix(body, "\n"), "\n") {
		if line == "" && body == "" {
			break
		}
		if !resolvConfLineRE.MatchString(line) {
			return fmt.Errorf("resolv_conf line %d: not a nameserver, search or options line", i+1)
		}
		if f := strings.Fields(line); f[0] == "nameserver" && (len(f) != 2 || net.ParseIP(f[1]) == nil) {
			return fmt.Errorf("resolv_conf line %d: a nameserver line names one IP address", i+1)
		}
	}
	return nil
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

// measurements are the texts for PCR16, PCR17 and PCR18, for an image whose
// agent has digest agent.
func (c bootConfig) measurements(agent string) [3]string {
	return [3]string{
		fmt.Sprintf(imageMeasure, c.Image, agent),
		fmt.Sprintf(profileMeasure, c.Profile),
		fmt.Sprintf(sandboxMeasure, c.SandboxID, c.Owner),
	}
}

// agentEnv is the agent's environment: a fixed home, terminal and PATH,
// then the host's variables (agentEnvKeys only), sorted.
func (c bootConfig) agentEnv() []string {
	env := []string{"HOME=/", "TERM=linux", agentPATH}
	keys := make([]string, 0, len(c.AgentEnv))
	for k := range c.AgentEnv {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	for _, k := range keys {
		env = append(env, k+"="+c.AgentEnv[k])
	}
	return env
}

// prepare builds the sandbox and measures it: the encrypted disk, the
// image checked and unpacked onto it, the agent, then PCR16-18 extended
// and locked, then the network and resolv.conf. It returns the three PCR
// values the NSM answered and the agent, open to read, for start. Nothing
// of the sandbox runs before start; a failure leaves a disk whose key dies
// with this guest.
func prepare(s system, cfg bootConfig) (pcrs [3][]byte, agent *os.File, err error) {
	defer func() {
		if err != nil && agent != nil {
			_ = agent.Close()
			agent = nil
		}
	}()
	log := s.console()
	began := time.Now()
	if err := waitDrive(s, cfg.Disk); err != nil {
		return pcrs, agent, err
	}
	sectors, err := s.diskSectors(cfg.Disk)
	if err != nil {
		return pcrs, agent, fmt.Errorf("the disk /dev/%s: %w", cfg.Disk, err)
	}
	key, err := diskKey(s.nsm)
	if err != nil {
		return pcrs, agent, fmt.Errorf("the disk's key: %w", err)
	}
	mapped, err := s.cryptDisk(cfg.Disk, sectors, key)
	clear(key)
	if err != nil {
		return pcrs, agent, fmt.Errorf("encrypt the disk /dev/%s: %w", cfg.Disk, err)
	}
	if err := s.mkfs(mapped); err != nil {
		return pcrs, agent, fmt.Errorf("format the encrypted disk: %w", err)
	}
	if err := s.mountRoot(mapped); err != nil {
		return pcrs, agent, fmt.Errorf("mount the encrypted disk: %w", err)
	}
	fmt.Fprintf(log, "aerolvm-guest-init: disk /dev/%s encrypted (%s) and formatted in %s\n", cfg.Disk, cryptCipher, time.Since(began).Round(time.Millisecond))
	img, err := installFromDrive(s, cfg)
	agent = img.agentFile
	if err != nil {
		return pcrs, agent, err
	}
	fmt.Fprintf(log, "aerolvm-guest-init: image %s checked and unpacked, agent %s (%d device files skipped), %s in all\n",
		cfg.Image, img.agent, img.skipped, time.Since(began).Round(time.Millisecond))
	for i, text := range cfg.measurements(img.agent) {
		index := firstSandboxPCR + i
		sum := sha512.Sum384([]byte(text))
		raw, err := s.nsm(extendPCRRequest(index, sum[:]))
		if err != nil {
			return pcrs, agent, fmt.Errorf("extend PCR%d: nsm: %w", index, err)
		}
		fields, err := nsmAnswer(raw, "ExtendPCR")
		if err != nil {
			return pcrs, agent, fmt.Errorf("extend PCR%d: %w", index, err)
		}
		value, ok := fields["data"].([]byte)
		if !ok || len(value) != sha512.Size384 {
			return pcrs, agent, fmt.Errorf("extend PCR%d: the NSM answered no 48-byte value", index)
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
			return pcrs, agent, fmt.Errorf("lock PCR%d: %w", index, err)
		}
	}
	if err := network(s, cfg.Network); err != nil {
		return pcrs, agent, fmt.Errorf("network: %w", err)
	}
	if err := withRoot(func(root *os.Root) error {
		return writeInRoot(root, resolvPath, strings.NewReader(cfg.ResolvConf), 0o644)
	}); err != nil {
		return pcrs, agent, fmt.Errorf("write %s: %w", resolvPath, err)
	}
	return pcrs, agent, nil
}

// waitDrive waits for /dev/<device> to appear.
func waitDrive(s system, device string) error {
	for try := 0; ; try++ {
		f, err := s.openDrive(device)
		if err == nil {
			return f.Close()
		}
		if !errors.Is(err, fs.ErrNotExist) || try == waitTries {
			return fmt.Errorf("the drive /dev/%s: %w", device, err)
		}
		s.sleep(waitStep)
	}
}

// installFromDrive checks and unpacks the image drive onto the mounted
// disk and makes the root's mount points real folders. On success the
// result holds the agent's open file.
func installFromDrive(s system, cfg bootConfig) (imageResult, error) {
	var img imageResult
	if err := waitDrive(s, cfg.ImageDrive); err != nil {
		return img, err
	}
	drive, err := s.openDrive(cfg.ImageDrive)
	if err != nil {
		return img, fmt.Errorf("the image drive /dev/%s: %w", cfg.ImageDrive, err)
	}
	defer drive.Close()
	err = withRoot(func(root *os.Root) error {
		if img, err = installImage(drive, cfg.Image, root); err != nil {
			return err
		}
		if err := mountPoints(root); err != nil {
			_ = img.agentFile.Close()
			img.agentFile = nil
			return fmt.Errorf("mount points: %w", err)
		}
		return nil
	})
	if err != nil {
		return img, fmt.Errorf("the image: %w", err)
	}
	return img, nil
}

// withRoot runs fn on the sandbox's root, opened as an os.Root.
func withRoot(fn func(*os.Root) error) error {
	root, err := os.OpenRoot(newRoot)
	if err != nil {
		return err
	}
	defer root.Close()
	return fn(root)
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

// start makes the sandbox's disk the root and runs the agent there as its
// first process, with env: the file prepare wrote and measured, run
// through its open file. It returns only if that fails.
func start(s system, agent *os.File, env []string) error {
	if agent == nil {
		return errors.New("no agent was written")
	}
	defer agent.Close()
	if err := s.switchRoot(); err != nil {
		return fmt.Errorf("switch to the sandbox's root: %w", err)
	}
	err := s.exec(agent, []string{agentPath}, env)
	return fmt.Errorf("run %s: %w", agentPath, err)
}
