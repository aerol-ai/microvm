package main

import (
	"bytes"
	"crypto/rsa"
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
	"strconv"
	"strings"
	"time"
)

// BOOT and DISK: the host hands the guest its sandbox over vsock. A
// confidential VM boots the same EIF for every sandbox, so nothing per
// sandbox can be on its command line (that is measured into PCR0 and
// PCR1). The sandbox comes here instead, and the guest builds it itself
// (plans/security-gaps-m1-m4.md §5.2 point 3):
//
//	BOOT  the guest measures the sandbox into PCR16-19 and locks them,
//	      before anything of it exists: the image digest and the agent's
//	      SHA-256 the host declares (DISK checks the agent it writes
//	      against it), the profile, the sandbox and its owner, and where
//	      its disk key lives (KMS, or nowhere: it stays in the guest). Then
//	      it brings up the network and, with KMS, makes its own key, whose
//	      public half every document carries from then on (release.go).
//	DISK  the guest gets its disk key (from KMS, with the token a server
//	      released to that key, or from the NSM), encrypts the empty disk
//	      the host attached (disk.go), unpacks the image from the
//	      read-only image drive onto it, checking every layer against the
//	      digest (image.go, unpack.go), and writes the agent that comes
//	      last on the drive. A cold start (the disk kept, its key wrapped
//	      by KMS) reopens the disk and writes only the agent again.
//
// Then it starts the agent itself: no file of the image runs before the
// agent, not even its /bin/sh.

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
	// line (maxLine), so a config too big is told so, not cut off. A
	// sealed env (at most maxSealedEnv, base64 in the JSON) takes most of
	// it; the rest was 40 KiB before sealed env.
	maxBootConfig = 160 << 10
	maxOwner      = 256
	maxSandboxID  = 128
	// maxWrappedKey bounds a wrapped key's base64: KMS's CiphertextBlob
	// is at most 6 KiB.
	maxWrappedKey   = 8192
	firstSandboxPCR = 16
	// measuredPCRs is how many PCRs the init measures: 16 to 19.
	measuredPCRs = 4
	// waitStep and waitTries bound the wait for the sandbox's drives and
	// network interface to appear: 10 seconds. All are there by the time
	// the init runs on every boot seen so far.
	waitStep  = 50 * time.Millisecond
	waitTries = 200
)

// The texts measured into PCR16-19, one each (pkg/confidential holds the
// same). The init
// extends each PCR once with SHA-384(text) and locks it, so a PCR holds
// SHA-384(48 zero bytes || SHA-384(text)): the recipe of PCR0-2 and of AWS's
// own PCR4. A verifier rebuilds the text from what it knows of the sandbox
// and compares. The /N is the text's version: a new field is a new number.
// internal/runtime/firecracker nitro_guest.go holds the same texts, and
// integration-tests/safety keeps the two equal.
const (
	// PCR16: the image, the agent and the program. "disk=guest-verified":
	// this guest unpacked the image itself from layers it checked against
	// digest (the index or manifest digest the create named) onto a disk
	// it encrypted; agent is the SHA-256 of the agent it runs; cmd is the
	// program the agent starts (commandText: BOOT's command, or "image"
	// for the image's own Entrypoint and Cmd). env is the create's sealed
	// env (envbox.go envText): "none", or the SHA-256 of the box BOOT
	// carries, which the server's record names; with none the text is the
	// same bytes as before sealed env. Version 1 was "disk=host-built", a
	// disk the host made; version 2 had no cmd= or env=, and its guests ran
	// no program: a verifier can never take one for another.
	imageMeasure = "aerolvm-image/3 disk=guest-verified digest=%s agent=%s cmd=%s env=%s"
	// PCR17: the confidential profile, the host operations the sandbox
	// allows (§5.2 point 5).
	profileMeasure = "aerolvm-profile/1 name=%s"
	// PCR18: the sandbox and its owner (empty for an operator's).
	sandboxMeasure = "aerolvm-sandbox/1 id=%s owner=%s"
	// PCR19: where the disk key lives: the KMS key's region, the role the
	// guest assumes, the key and the issuer of its token; or nowhere (the
	// key stays in the guest, and the sandbox cannot stop and start).
	kmsMeasure = "aerolvm-kms/1 region=%s role=%s key=%s issuer=%s"
	kmsNone    = "aerolvm-kms/1 none"
)

// The hand-off (pkg/confidential HandoffPCR). The init extends PCR20
// twice. BOOT extends it with SHA-384(handoffBoot), before any KMS call,
// and leaves it open. start, before it switches to the sandbox's root,
// extends it with SHA-384(handoffRun) and locks it. The customer's key
// policies pin PCR20 to the one-extend value, so KMS answers only
// documents the init made, before any sandbox code could run. A document
// made later, by the agent, the program or anything else in the guest
// (root too, which has /dev/nsm), shows the two-extend value, and KMS
// refuses it. The pin is a value, not zeros: a document leaves out a PCR
// no one extended, and a key policy cannot pin a PCR the document leaves
// out.
const (
	handoffPCR  = 20
	handoffBoot = "aerolvm-handoff/1 boot"
	handoffRun  = "aerolvm-handoff/1 run"
)

// profiles are the confidential profiles the agent keeps (PCR17). "open"
// allows every host operation (exec, files, sessions, process lists,
// logs). "sealed" refuses the host's exec, files, sessions, process lists
// and code interpreter: the init hands the agent its profile itself
// (agentEnv), so the host cannot change it.
var profiles = map[string]bool{"open": true, "sealed": true}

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
	// resolver writes the initramfs's own /etc/resolv.conf, which the
	// init's AWS calls resolve names with.
	resolver(conf string) error
	// switchRoot makes newRoot the root: /dev moves with it, and /proc,
	// /sys, /tmp and /dev/pts are mounted there for the agent.
	switchRoot() error
	// envFile puts env in a sealed memfd the agent inherits across exec
	// (not close-on-exec) and returns its number. It is in memory only:
	// never in a file on a disk or a drive.
	envFile(env []byte) (int, error)
	// exec runs the open file agent in place of the init (execveat, by
	// the file, not by a name), in the folder dir of the new root (made
	// if missing, as Docker makes an image's WorkingDir; "" stays at /).
	// It returns only on failure.
	exec(agent *os.File, argv, env []string, dir string) error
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
	Image string `json:"image"`
	// Agent is the SHA-256 (sha256:<hex>) of the agent on the drive, as
	// the host declares it: measured at BOOT, checked at DISK.
	Agent   string      `json:"agent"`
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
	// KMS is where the disk key lives (PCR19); nil keeps it in the guest.
	KMS *bootKMS `json:"kms,omitempty"`
	// WrappedKey is a cold start's: the CiphertextBlob of the disk key KMS
	// made at the first boot (base64). Empty on a first boot.
	WrappedKey string `json:"wrapped_key,omitempty"`
	// Command is the create's container_command, the program the agent
	// starts (program.go): measured in PCR16 (cmd=). None runs the
	// image's own Entrypoint and Cmd.
	Command []string `json:"command,omitempty"`
	// SealedEnv is the create's env, sealed to the customer's env key
	// (envbox.go): its digest is measured in PCR16 (env=), and DISK opens
	// it with KMS. None gives the program no env from the create.
	SealedEnv []byte `json:"sealed_env,omitempty"`
}

// bootKMS is where the disk key lives: the customer's KMS key, the role
// the guest assumes with its sandbox's OIDC token, and the token's issuer.
type bootKMS struct {
	Region  string `json:"region"`
	RoleARN string `json:"role_arn"`
	KeyARN  string `json:"key_arn"`
	Issuer  string `json:"issuer"`
}

// check takes only what PCR19's text can name unambiguously: no field is
// empty or holds a space.
func (k bootKMS) check() error {
	m := kmsKeyARNRE.FindStringSubmatch(k.KeyARN)
	switch {
	case m == nil:
		return fmt.Errorf("kms.key_arn %q: a KMS key ARN", k.KeyARN)
	case m[1] != k.Region:
		return fmt.Errorf("kms.region %q is not the key's (%s)", k.Region, m[1])
	case !iamRoleARNRE.MatchString(k.RoleARN):
		return fmt.Errorf("kms.role_arn %q: an IAM role ARN", k.RoleARN)
	case !issuerRE.MatchString(k.Issuer):
		return fmt.Errorf("kms.issuer %q: an https URL", k.Issuer)
	}
	return nil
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
	// The KMS settings (pkg/confidential checks the same).
	kmsKeyARNRE  = regexp.MustCompile(`^arn:aws[a-z-]*:kms:([a-z]{2}(-[a-z]+)+-[0-9]):[0-9]{12}:key/(mrk-[0-9a-f]{32}|[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12})$`)
	iamRoleARNRE = regexp.MustCompile(`^arn:aws[a-z-]*:iam::[0-9]{12}:role/[A-Za-z0-9+=,.@_/-]{1,512}$`)
	issuerRE     = regexp.MustCompile(`^https://[A-Za-z0-9.-]+(:[0-9]+)?(/[A-Za-z0-9._~/-]*)?$`)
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
	case !digestRE.MatchString(c.Agent):
		return fmt.Errorf("agent %q: the agent's sha256:<64 hex digits>", c.Agent)
	case !profiles[c.Profile]:
		return fmt.Errorf("profile %q: this guest keeps the open and sealed profiles only", c.Profile)
	case c.WrappedKey != "" && c.KMS == nil:
		return errors.New("wrapped_key without kms: only a key KMS wrapped can be opened again")
	case len(c.WrappedKey) > maxWrappedKey:
		return fmt.Errorf("wrapped_key: at most %d bytes", maxWrappedKey)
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
	if err := checkCommand(c.Command); err != nil {
		return err
	}
	if c.KMS != nil {
		if err := c.KMS.check(); err != nil {
			return err
		}
	}
	if err := c.checkSealedEnv(); err != nil {
		return fmt.Errorf("sealed_env: %w", err)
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
func (c bootConfig) measurements() [measuredPCRs]string {
	kms := kmsNone
	if c.KMS != nil {
		kms = fmt.Sprintf(kmsMeasure, c.KMS.Region, c.KMS.RoleARN, c.KMS.KeyARN, c.KMS.Issuer)
	}
	return [measuredPCRs]string{
		fmt.Sprintf(imageMeasure, c.Image, c.Agent, commandText(c.Command), c.envText()),
		fmt.Sprintf(profileMeasure, c.Profile),
		fmt.Sprintf(sandboxMeasure, c.SandboxID, c.Owner),
		kms,
	}
}

// agentProfileEnv names the agent's profile (PCR17) in its environment:
// the init sets it from what it measured, and the host can set none
// (agentEnvKeys), so the agent keeps the measured profile.
const agentProfileEnv = "SB_TOOLBOX_PROFILE"

// identityTokenFile is where the agent writes the sandbox's token
// (cmd/toolboxd identity_token.go; internal/cloudidentity TokenFile).
const identityTokenFile = "/run/aerolvm/identity/token"

// booted is what BOOT left for DISK: the PCR values the NSM answered and,
// with KMS, the guest's own key, which DISK wipes once it is done with it
// (wipeKey).
type booted struct {
	pcrs [measuredPCRs][]byte
	key  *rsa.PrivateKey
	pub  []byte
}

// bootGuest is BOOT's work: PCR16-19 extended with cfg's measurements and
// locked, PCR20 extended for the hand-off and left open, then the network,
// and with KMS the resolver the AWS calls use and the guest's own key.
// Nothing of the sandbox exists yet.
func bootGuest(s system, cfg bootConfig) (booted, error) {
	var b booted
	for i, text := range cfg.measurements() {
		value, err := extendPCR(s, firstSandboxPCR+i, text)
		if err != nil {
			return b, err
		}
		b.pcrs[i] = value
	}
	// PCR20's first extend: before DISK's KMS calls, the value the key
	// policies pin. start makes the second.
	if err := extendHandoff(s, handoffBoot); err != nil {
		return b, err
	}
	for i := range b.pcrs {
		if err := lockPCR(s, firstSandboxPCR+i); err != nil {
			return b, err
		}
	}
	if err := network(s, cfg.Network); err != nil {
		return b, fmt.Errorf("network: %w", err)
	}
	if cfg.KMS != nil {
		if err := s.resolver(cfg.ResolvConf); err != nil {
			return b, fmt.Errorf("the resolver for STS and KMS: %w", err)
		}
		key, pub, err := newReleaseKey()
		if err != nil {
			return b, fmt.Errorf("the guest's key: %w", err)
		}
		b.key, b.pub = key, pub
	}
	return b, nil
}

// extendPCR extends PCR index with SHA-384(text) and returns the value the
// NSM answered.
func extendPCR(s system, index int, text string) ([]byte, error) {
	sum := sha512.Sum384([]byte(text))
	raw, err := s.nsm(extendPCRRequest(index, sum[:]))
	if err != nil {
		return nil, fmt.Errorf("extend PCR%d: nsm: %w", index, err)
	}
	fields, err := nsmAnswer(raw, "ExtendPCR")
	if err != nil {
		return nil, fmt.Errorf("extend PCR%d: %w", index, err)
	}
	value, ok := fields["data"].([]byte)
	if !ok || len(value) != sha512.Size384 {
		return nil, fmt.Errorf("extend PCR%d: the NSM answered no 48-byte value", index)
	}
	return value, nil
}

// lockPCR locks PCR index: no request changes it again.
func lockPCR(s system, index int) error {
	raw, err := s.nsm(lockPCRRequest(index))
	if err == nil {
		_, err = nsmAnswer(raw, "LockPCR")
	}
	if err != nil {
		return fmt.Errorf("lock PCR%d: %w", index, err)
	}
	return nil
}

// handOff is PCR20's second extend, and its lock (above). Any failure ends
// the boot: the root never switches, and the agent never starts, while a
// document could still show the value the key policies pin.
func handOff(s system) error {
	if err := extendHandoff(s, handoffRun); err != nil {
		return err
	}
	return lockPCR(s, handoffPCR)
}

// extendHandoff extends PCR20 with text and checks the NSM's answer is the
// value of the hand-off's extends so far, in order (handoffValue): BOOT's
// one only, then start's two. Any other value means PCR20 was extended
// out of order, and ends the boot.
func extendHandoff(s system, text string) error {
	value, err := extendPCR(s, handoffPCR, text)
	if err != nil {
		return err
	}
	want := handoffValue(handoffBoot)
	if text == handoffRun {
		want = handoffValue(handoffBoot, handoffRun)
	}
	if !bytes.Equal(value, want) {
		return fmt.Errorf("extend PCR%d: the NSM answered %x, not the hand-off's %q", handoffPCR, value, text)
	}
	return nil
}

// kernelLocks are the sysctls the init sets as soon as /proc is mounted,
// before it measures anything or asks KMS for anything (lockKernel), each
// with the value it must read back.
//
// The first two are the kernel's user-mode helpers: programs the kernel
// itself runs, as root with every capability, from a path it keeps in a
// sysctl. The uevent helper (kernel/hotplug; the guest kernel sets it to
// /sbin/hotplug) runs on any device event, which the host can cause, by
// resizing a drive say. modprobe (kernel/modprobe) runs when something
// asks for a module. After the root switch those paths name the image's
// own files, and /dev/nsm is there: such a helper would be the image's
// code, run as root before the agent. Both are emptied.
//
// The last two are one-way switches, set to 1 until the guest stops: no
// module loads (kernel/modules_disabled; this kernel, CONFIG_MICROVM,
// starts with it set) and no other kernel is loaded (kexec_load and
// kexec_file_load; kernel/kexec_load_disabled). With either, root in the
// sandbox could run code of its own in the kernel, and that code could
// read all of the guest's memory. The guest kernel has no /proc/kcore
// (packaging/guest-kernel), and the measured command line zeroes each page
// as it is freed (init_on_free=1, packaging/guest-initrd): what the init
// held is gone when it execs the agent, and these keep it so.
var kernelLocks = []struct{ name, value string }{
	{"kernel/hotplug", "\n"},
	{"kernel/modprobe", "\n"},
	{"kernel/modules_disabled", "1\n"},
	{"kernel/kexec_load_disabled", "1\n"},
}

// lockKernel sets every sysctl in kernelLocks and reads each one back. A
// write that fails, a value that does not read back, or a sysctl the
// kernel lacks ends the boot: a kernel without one of them is not the
// guest kernel this init was built for (the safety suite checks the guest
// kernel's config makes each one).
func lockKernel(s system) error {
	for _, l := range kernelLocks {
		got, err := s.sysctl(l.name, l.value)
		switch {
		case err != nil:
			return fmt.Errorf("set %s: %w", l.name, err)
		case strings.TrimRight(got, "\n") != strings.TrimRight(l.value, "\n"):
			return fmt.Errorf("%s is %q after it was set to %q", l.name, got, l.value)
		}
	}
	return nil
}

// handoffValue is PCR20 after extends with SHA-384 of each text, from
// zeros (pkg/confidential HandoffPinned is the value after handoffBoot).
func handoffValue(texts ...string) []byte {
	v := make([]byte, sha512.Size384)
	for _, text := range texts {
		sum := sha512.Sum384([]byte(text))
		next := sha512.Sum384(append(v, sum[:]...))
		v = next[:]
	}
	return v
}

// buildDisk is DISK's work: the disk key (from KMS with the sealed token,
// or from the NSM), the encrypted disk, the image unpacked onto it (or on
// a cold start only the agent written again), the agent checked against
// the one BOOT measured, and resolv.conf. It returns the agent, open to
// read, for start, and on a first boot with KMS the wrapped key the host
// keeps. Nothing of the sandbox runs before start; a failure leaves a disk
// whose key dies with this guest.
//
// With a sealed env, KMS opens it after the disk key and before the disk
// is touched (envbox.go); env is the opened env, which start hands the
// agent. A box that does not open ends the boot like a key that does not.
func buildDisk(s system, cfg bootConfig, b booted, sealed []byte) (agent *os.File, wrapped, env []byte, err error) {
	defer func() {
		if err != nil {
			if agent != nil {
				_ = agent.Close()
				agent = nil
			}
			clear(env)
			env = nil
		}
	}()
	log := s.console()
	began := time.Now()
	if err := waitDrive(s, cfg.Disk); err != nil {
		return nil, nil, nil, err
	}
	sectors, err := s.diskSectors(cfg.Disk)
	if err != nil {
		return nil, nil, nil, fmt.Errorf("the disk /dev/%s: %w", cfg.Disk, err)
	}
	var key []byte
	switch {
	case cfg.KMS != nil && len(sealed) == 0:
		return nil, nil, nil, errors.New("the disk's key: KMS needs the token a server released to this guest")
	case cfg.KMS != nil:
		key, wrapped, env, err = kmsRelease(s, cfg, b.key, b.pub, sealed)
	case len(sealed) != 0:
		return nil, nil, nil, errors.New("the disk's key: a released token, but no KMS was measured")
	default:
		key, err = diskKey(s.nsm)
	}
	if err != nil {
		return nil, nil, nil, fmt.Errorf("the disk's key: %w", err)
	}
	mapped, err := s.cryptDisk(cfg.Disk, sectors, key)
	clear(key)
	if err != nil {
		return nil, nil, env, fmt.Errorf("encrypt the disk /dev/%s: %w", cfg.Disk, err)
	}
	cold := cfg.WrappedKey != ""
	if !cold {
		if err := s.mkfs(mapped); err != nil {
			return nil, nil, env, fmt.Errorf("format the encrypted disk: %w", err)
		}
	}
	if err := s.mountRoot(mapped); err != nil {
		return nil, nil, env, fmt.Errorf("mount the encrypted disk: %w", err)
	}
	fmt.Fprintf(log, "aerolvm-guest-init: disk /dev/%s encrypted (%s), %s, in %s\n", cfg.Disk, cryptCipher,
		map[bool]string{false: "formatted", true: "opened again"}[cold], time.Since(began).Round(time.Millisecond))
	img, err := installFromDrive(s, cfg)
	agent = img.agentFile
	if err != nil {
		return agent, nil, env, err
	}
	if img.agent != cfg.Agent {
		return agent, nil, env, fmt.Errorf("the agent on the drive is %s, not the %s BOOT measured", img.agent, cfg.Agent)
	}
	fmt.Fprintf(log, "aerolvm-guest-init: image %s, agent %s (%d device files skipped), %s in all\n",
		cfg.Image, img.agent, img.skipped, time.Since(began).Round(time.Millisecond))
	if err := withRoot(func(root *os.Root) error {
		if err := writeInRoot(root, resolvPath, strings.NewReader(cfg.ResolvConf), 0o644); err != nil {
			return fmt.Errorf("write %s: %w", resolvPath, err)
		}
		// A first boot saves the checked config's program fields for
		// every later start (program.go); a cold start keeps the saved
		// ones.
		if img.config != nil {
			if err := saveImageConfig(root, *img.config); err != nil {
				return fmt.Errorf("save the image config: %w", err)
			}
		}
		return nil
	}); err != nil {
		return agent, nil, env, err
	}
	return agent, wrapped, env, nil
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
// disk (on a cold start, writes the agent the drive holds) and makes the
// root's mount points real folders. On success the result holds the
// agent's open file.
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
		install := func(r io.Reader, root *os.Root) (imageResult, error) { return installImage(r, cfg.Image, root) }
		if cfg.WrappedKey != "" {
			// A cold start: the disk holds the image; the drive holds
			// the agent only, written again in place of whatever the
			// sandbox left at its path.
			install = installAgentOnly
		}
		if img, err = install(drive, root); err != nil {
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
// first process, the file prepare wrote and measured, run through its
// open file, with the sandbox's program (program.go): its argv after the
// agent's path, its environment, its working folder. env is the opened
// sealed env, if any: the agent inherits it in a sealed memfd, whose
// number sealedEnvFDEnv names. It returns only if any of that fails.
//
// The order is what keeps KMS from the sandbox's code. The hand-off
// (handOff) comes first, before the init reads anything of the root. The
// env goes into its memfd next, and the init's copy is wiped. Only then
// does the root switch: from there on a path such as /sbin/hotplug names
// the image's own file, so the switch is the first point where the
// image's code could run, before the agent does. The kernel's helpers
// that run such a path by themselves are off (lockKernel), and DISK wiped
// the guest's key (wipeKey).
func start(s system, agent *os.File, cfg bootConfig, env []byte) error {
	defer clear(env)
	if agent == nil {
		return errors.New("no agent was written")
	}
	defer agent.Close()
	if len(cfg.SealedEnv) != 0 && len(env) == 0 {
		// DISK opened no env for a BOOT that measured one: never run the
		// program without the env the create sealed for it.
		return errors.New("the sealed env was not opened")
	}
	// From here no document the guest makes opens a KMS key. Nothing in
	// this step and none after it asks the NSM or KMS for anything else.
	if err := handOff(s); err != nil {
		return fmt.Errorf("the hand-off: %w", err)
	}
	var img imageConfig
	var user execUser
	var userErr error
	note := ""
	if err := withRoot(func(root *os.Root) error {
		img, note = loadImageConfig(root)
		if note == "" {
			user, userErr = lookupUser(root, img.User)
		}
		return nil
	}); err != nil {
		note = fmt.Sprintf("the sandbox's root: %v", err)
	}
	p := cfg.program(img, user)
	switch {
	case note != "":
		// Without the saved fields the program would run as root, in /,
		// without the image's Env: not as the image says. The disk is
		// encrypted but has no integrity check, so the host can garble
		// the file, though not choose what it says. Fail closed, as for a
		// User that cannot be found.
		fmt.Fprintf(s.console(), "aerolvm-guest-init: %s; the program does not start\n", note)
		p.argv = p.argv[:1]
	case userErr != nil:
		// As Docker, which fails the start: the program never runs as
		// another user than the image names. The agent still starts, so
		// the sandbox can be reached and ended.
		fmt.Fprintf(s.console(), "aerolvm-guest-init: the image's User: %v; the program does not start\n", userErr)
		p.argv = p.argv[:1]
	}
	fmt.Fprintf(s.console(), "aerolvm-guest-init: starting the sandbox (%s, program cmd=%s, %d arguments)\n",
		agentPath, commandText(cfg.Command), len(p.argv)-1)
	if len(env) != 0 {
		// The memfd belongs to this process, not to a root: made here, it
		// is the agent's after the switch all the same.
		fd, err := s.envFile(env)
		if err != nil {
			return fmt.Errorf("hand the agent its sealed env: %w", err)
		}
		clear(env)
		p.env = append(p.env, sealedEnvFDEnv+"="+strconv.Itoa(fd))
	}
	if err := s.switchRoot(); err != nil {
		return fmt.Errorf("switch to the sandbox's root: %w", err)
	}
	err := s.exec(agent, p.argv, p.env, p.dir)
	return fmt.Errorf("run %s: %w", agentPath, err)
}
