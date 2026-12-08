package firecracker

import (
	"archive/tar"
	"bufio"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"maps"
	"net"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"syscall"
	"time"

	"github.com/aerol-ai/microvm/internal/config"
	sbruntime "github.com/aerol-ai/microvm/internal/runtime"
	"github.com/aerol-ai/microvm/pkg/confidential"
	"github.com/aerol-ai/microvm/pkg/createtiming"
	dockerpkg "github.com/aerol-ai/microvm/pkg/docker"
	"github.com/aerol-ai/microvm/pkg/envbox"
	"github.com/aerol-ai/microvm/pkg/models"
	"github.com/aerol-ai/microvm/pkg/nitroattest"
)

// The measured guest (plans/security-gaps-m1-m4.md §5.2 and §5.4): on a
// Nitro node in confidential mode every VM boots the EIF a release
// publishes (packaging/guest-initrd), byte for byte, so the PCR0, PCR1 and
// PCR2 the Nitro System measures are the published ones.
//
// Firecracker boots a pre-built EIF as it is: it ignores boot_args and
// initrd_path, so the kernel command line is the EIF's own, the same for
// every sandbox. What the command line carried on a KVM VM (the guest's
// address and gateway, the root disk, the agent's init) and the agent's
// per-sandbox files (its env file and resolv.conf, which a KVM VM gets
// baked into its disk) reach the guest's init over vsock instead: the
// init dials the parent on port guestInitPort, and the driver answers with
// one BOOT line (cmd/aerolvm-guest-init protocol.go and boot.go). The init
// measures the image, the profile and the sandbox into PCR16-18 and locks
// them, sets up the network, mounts the disk and writes the files; the
// driver checks the PCR values the init's NSM answered, asks for one
// attestation document, checks it (pkg/nitroattest: AWS's root, the
// signature, the nonce, the time, the published PCR0-2 and PCR6 and the
// sandbox's PCR16-18), keeps it next to the VM (guestAttestationName), and
// says DONE. The init then makes the disk the root, mounts what the agent
// needs there itself, and runs toolboxd directly (no toolboxd-init, so no
// file of the image runs first), and the create goes on as on any Nitro
// VM. A document that fails a check fails the boot, and the create or
// start unwinds as any failed one does. Every measured boot, good or not,
// writes one guest_attestation record to the audit log
// (GuestAttestationRecorder).
//
// The direct mode and KVM do none of this (R18): every place below is
// behind d.confidential().

const (
	// guestInitPort is the vsock port aerolvm-guest-init dials on the
	// parent; Firecracker hands it to <vsock UDS>_<port> next to the VM.
	guestInitPort = 5000
	// guestInitProtocol is the init's protocol this driver speaks. 6:
	// BOOT names the program (command) and the sealed env (sealed_env),
	// and measures both in PCR16 with PCR16-19; DISK builds the disk, its
	// key from KMS released to the guest's own key or from the NSM, and
	// opens the sealed env with KMS (cmd/aerolvm-guest-init protocol.go).
	guestInitProtocol = 6
	// eifFileName is the EIF's name inside the VM's run folder (the jail).
	eifFileName = "nitro-guest.eif"
	// guestAttestationName is the record of the boot's attestation, in the
	// VM's run folder: the document, its nonce and the PCR16-18 texts, so
	// anyone on the node can check the document (the live check does).
	guestAttestationName = "guest-attestation.json"
	// guestProfileOpen is the profile a node gets when it names none
	// (SB_FIRECRACKER_NITRO_PROFILE): every host operation allowed.
	guestProfileOpen = confidential.ProfileOpen
	// guestRootDisk and guestImageDisk are the guest's devices for the
	// two drives configureVMM attaches: the empty disk the guest encrypts
	// first, the image drive second.
	guestRootDisk  = "vda"
	guestImageDisk = "vdb"
	// confidentialDefaultDiskGB is a confidential sandbox's disk when the
	// create names none (the service names models.DefaultDiskGB). Sparse:
	// the host stores only what the guest writes.
	confidentialDefaultDiskGB = 10
	// guestInitDialBase, guestInitDialPerGiB and guestInitDialMax bound the
	// wait from InstanceStart to the init's dial (guestInitDialTimeout).
	// The live check measured about 1.2 s before the guest's command line
	// had init_on_free=1 (packaging/guest-initrd). With it, the kernel
	// zeroes all of the guest's memory before the init starts, so the
	// wait grows with the memory: 30 s, plus 4 s for every GiB, at most 30
	// minutes. Under QEMU with software emulation the zeroing cost about
	// 4 s per GiB (+3.7 s at 1 GiB, +8.0 s at 2 GiB); a real core does it
	// in about 0.05-0.1 s per GiB, and a node that runs 5 sandbox vCPUs
	// per host vCPU (nitro_budget.go) can be several times slower than
	// that. The bound only ends a guest that hangs, so it is generous.
	guestInitDialBase   = 30 * time.Second
	guestInitDialPerGiB = 4 * time.Second
	guestInitDialMax    = 30 * time.Minute
	// guestInitStepTimeout bounds each answer of the init but BOOT's.
	guestInitStepTimeout = 30 * time.Second
	// guestBootBase, guestBootRate and guestBootMax bound BOOT's answer: the
	// guest encrypts and formats its disk, then reads and unpacks the whole
	// image drive, so the wait grows with the drive: a minute, plus a
	// second for every 2 MiB of it, at most 30 minutes. The guest's unpack
	// ran at about 15 MiB/s of gzip layer on a laptop (146 MB of files from
	// a 38 MB layer in 2.3 s); the bound leaves room for a guest several
	// times slower, since it only ends a guest that hangs.
	guestBootBase = time.Minute
	guestBootRate = 2 << 20
	guestBootMax  = 30 * time.Minute
	// guestInitMaxLine bounds a line from the init: a DOC line is the
	// longest (the NSM's answer is at most 12 KiB, base64 makes it 16).
	guestInitMaxLine = 64 << 10
	// guestBootStepTimeout bounds BOOT's answer: the measuring, the
	// network and, with KMS, the guest's RSA key.
	guestBootStepTimeout = time.Minute
	// guestMaxWrappedKey bounds a wrapped key's base64 (KMS's
	// CiphertextBlob is at most 6 KiB).
	guestMaxWrappedKey = 8192
)

// publishedGuestPCRs are the measured guest's published PCR0-2 and PCR6
// (pkg/confidential, which integration-tests/safety keeps equal to
// packaging/guest-initrd/nitro.env): every confidential VM boots that EIF
// as it is, so its document must carry exactly these. Compiled in, so a
// node's files cannot change what a boot is checked against.
var publishedGuestPCRs = confidential.PublishedPCRs()

// guestAttestPolicy is what a measured boot's document is checked against,
// besides the sandbox's own PCR16-18. Its zero value is production: AWS's
// root, the published PCRs, the wall clock and crypto/rand. Tests replace
// parts of it (a root of their own, a live document's nonce and time).
type guestAttestPolicy struct {
	root  string                    // nitroattest Want.RootSHA256; "" is AWS's root
	pcrs  map[int]string            // nil is publishedGuestPCRs
	now   func() time.Time          // nil is time.Now
	nonce func([]byte) (int, error) // nil is crypto/rand.Read
}

// SetGuestReleaser wires what releases a confidential guest's token
// (*service.Service): a node with SB_CONFIDENTIAL_KMS_KEY_ARN needs it.
// Called once from pkg/daemon after the service is built.
func (d *Driver) SetGuestReleaser(r sbruntime.GuestReleaser) { d.releaser = r }

// GuestAttestationRecorder takes the result of every measured boot's
// attestation check, for the audit log; *service.Service implements it
// (internal/service guest_attestation_audit.go). It is called on the boot
// path and must not block.
type GuestAttestationRecorder interface {
	RecordGuestAttestation(ctx context.Context, rec sbruntime.GuestAttestation)
}

// SetGuestAttestationRecorder wires the recorder. Called once from
// pkg/daemon after the service is built; nil records nothing.
func (d *Driver) SetGuestAttestationRecorder(r GuestAttestationRecorder) {
	d.attestRecorder = r
}

// The texts measured into PCR16, PCR17 and PCR18 (pkg/confidential, the
// same as the init's: integration-tests/safety keeps the two in step). Each
// PCR holds SHA-384(48 zero bytes || SHA-384(text)). PCR16 names the digest
// the create named and the SHA-256 of the agent on the image drive;
// "disk=guest-verified" says the guest checked and unpacked the image
// itself, onto a disk it encrypted.
const (
	guestImageMeasure   = confidential.ImageMeasure
	guestProfileMeasure = confidential.ProfileMeasure
	guestSandboxMeasure = confidential.SandboxMeasure
)

// confidential reports a Nitro node in confidential mode: its VMs boot the
// measured guest.
func (d *Driver) confidential() bool {
	return d.nitro() && d.cfg.NitroMode == config.FirecrackerNitroModeConfidential
}

// Confidential implements runtime.ConfidentialReporter: the service refuses
// a create that would hand this node's guests a secret in the clear.
func (d *Driver) Confidential() bool { return d.confidential() }

// errConfidentialEnv is a plaintext env for a confidential guest. The
// service refuses such a create first (internal/service confidential.go);
// the driver refuses it again at Create, before a VM exists, and at
// delivery (deliverGuestEnv), for any caller that skipped the service. A
// confidential sandbox never starts again (errConfidentialStop), so no
// start delivers one either. It names no key.
var errConfidentialEnv = errors.New("a confidential sandbox takes no env yet: it would reach the guest through this machine in the clear")

// guestMeasure is what a confidential VM measures into PCR16-18. It is
// kept with the VM (its record, and a stopped VM's manifest), so a start
// measures exactly what the create did.
type guestMeasure struct {
	SandboxID string `json:"sandbox_id"`
	Owner     string `json:"owner"`
	// Image is the digest the create named (an index or a manifest).
	Image   string `json:"image,omitempty"`
	Profile string `json:"profile"`
	// Agent is the SHA-256 of the agent on the image drive.
	Agent string `json:"agent,omitempty"`
	// Command is the create's container_command, the program the guest's
	// agent starts (PCR16 cmd=); none runs the image's own Entrypoint and
	// Cmd. Kept with the VM like the rest, so a start runs and measures
	// the create's command.
	Command []string `json:"command,omitempty"`
	// KMS is where the disk key lives (PCR19); nil keeps it in the guest.
	KMS *confidential.KMS `json:"kms,omitempty"`
	// WrappedKey is the disk key KMS made at the first boot, wrapped by the
	// customer's key (base64 of the CiphertextBlob): ciphertext only, kept
	// with the VM and its stopped disk so a start opens the disk again.
	WrappedKey string `json:"wrapped_key,omitempty"`
	// SealedEnv is the create's sealed env (pkg/envbox): a box only the
	// guest opens, with KMS. Ciphertext only, kept with the VM and its
	// stopped disk like the wrapped key, so a start, here or on the node a
	// move takes it to, hands the guest the same box and the program gets
	// its env back. Its digest is PCR16's env=.
	SealedEnv []byte `json:"sealed_env,omitempty"`
}

// newGuestMeasure is a create's measure: the sandbox, its owner (the
// service pins it on the create's context, runtime.CreateOwner), the
// image's digest when the disk was pulled by one, the node's profile and,
// on a node with SB_CONFIDENTIAL_KMS_KEY_ARN, where the disk key lives:
// the customer's key, the role the sandbox's identity names, the issuer.
func (d *Driver) newGuestMeasure(req models.CreateSandboxRequest, sandboxID, owner string) (guestMeasure, error) {
	m := guestMeasure{SandboxID: sandboxID, Owner: owner, Image: pulledDigest(req.Image), Profile: d.guestProfile(),
		Command: slices.Clone(req.ContainerCommand)}
	if req.Confidential != nil {
		m.SealedEnv = slices.Clone(req.Confidential.SealedEnv)
	}
	if d.confidential() && d.cfg.ConfidentialKMSKeyARN != "" {
		k, err := d.guestKMS(req)
		if err != nil {
			return m, err
		}
		m.KMS = &k
	}
	return m, nil
}

// guestProfile is the node's profile (PCR17).
func (d *Driver) guestProfile() string {
	if p := strings.TrimSpace(d.cfg.NitroProfile); p != "" {
		return p
	}
	return guestProfileOpen
}

// errConfidentialKMSIdentity is a confidential create on a KMS node with no
// role to assume.
var errConfidentialKMSIdentity = errors.New("a confidential sandbox on this node wraps its disk key with the customer's KMS key (SB_CONFIDENTIAL_KMS_KEY_ARN) as its own team role: the create needs identity.aws_role_arn")

// guestKMS is a create's KMS settings: the customer's key and this
// deployment's issuer, and the role the sandbox's identity names.
func (d *Driver) guestKMS(req models.CreateSandboxRequest) (confidential.KMS, error) {
	if req.Identity == nil || strings.TrimSpace(req.Identity.AWSRoleARN) == "" {
		return confidential.KMS{}, fmt.Errorf("firecracker runtime: %w", errConfidentialKMSIdentity)
	}
	k, err := confidential.NewKMS(strings.TrimSpace(req.Identity.AWSRoleARN), d.cfg.ConfidentialKMSKeyARN, d.cfg.IdentityIssuerURL)
	if err != nil {
		return confidential.KMS{}, fmt.Errorf("firecracker runtime: %w", err)
	}
	return k, nil
}

var sha256DigestRE = regexp.MustCompile(`^sha256:[0-9a-f]{64}$`)

// pulledDigest is the manifest digest the rootfs builder pulls image by:
// a registry image named repo@sha256:... (the service pins a create's
// image_digest that way), which skopeo fetches by that digest and checks.
// Empty for an image named by a tag, and for a local image (a snapshot or
// an archive), which no registry pull checks.
func pulledDigest(image string) string {
	if dockerpkg.IsSnapshotImageRef(image) || strings.HasPrefix(image, "oci-archive:") {
		return ""
	}
	if _, digest, ok := strings.Cut(image, "@"); ok && sha256DigestRE.MatchString(digest) {
		return digest
	}
	return ""
}

// measures is m as pkg/confidential names it.
func (m guestMeasure) measures() confidential.Measures {
	out := confidential.Measures{Image: m.Image, Agent: m.Agent, Command: m.Command, Profile: m.Profile, SandboxID: m.SandboxID, Owner: m.Owner}
	if m.KMS != nil {
		out.KMS = *m.KMS
	}
	if len(m.SealedEnv) > 0 {
		out.Env = envbox.Digest(m.SealedEnv)
	}
	return out
}

// awsCalls are the AWS calls the guest makes before it answers DISK: none
// without KMS; STS AssumeRoleWithWebIdentity and one KMS call for the
// disk key (GenerateDataKey on the first boot, Decrypt on a start); and
// KMS DeriveSharedSecret for a sealed env.
func (m guestMeasure) awsCalls() int {
	switch {
	case m.KMS == nil:
		return 0
	case len(m.SealedEnv) > 0:
		return 3
	}
	return 2
}

// texts are the PCR16-19 texts.
func (m guestMeasure) texts() [4]string { return m.measures().Texts() }

// pcrs are the values PCR16-19 hold once the init measured texts, in hex.
func (m guestMeasure) pcrs() [4]string { return m.measures().PCRs() }

// measurePCR is a PCR measured once with text, in hex.
func measurePCR(text string) string { return confidential.MeasuredPCRHex(text) }

// measuredPCR is a PCR measured once with text: SHA-384(48 zero bytes ||
// SHA-384(text)).
func measuredPCR(text string) []byte { return confidential.MeasuredPCR(text) }

// guestBootConfig is the BOOT line's JSON (cmd/aerolvm-guest-init boot.go
// bootConfig): the measure, the network, the two drives, the agent's
// environment, the guest's resolv.conf, and where the disk key lives with,
// on a start, the key KMS wrapped at the first boot.
type guestBootConfig struct {
	SandboxID  string            `json:"sandbox_id"`
	Owner      string            `json:"owner"`
	Image      string            `json:"image"`
	Agent      string            `json:"agent"`
	Profile    string            `json:"profile"`
	Network    guestBootNetwork  `json:"network"`
	Disk       string            `json:"disk"`
	ImageDrive string            `json:"image_drive"`
	AgentEnv   map[string]string `json:"agent_env"`
	ResolvConf string            `json:"resolv_conf"`
	KMS        *confidential.KMS `json:"kms,omitempty"`
	WrappedKey string            `json:"wrapped_key,omitempty"`
	Command    []string          `json:"command,omitempty"`
	SealedEnv  []byte            `json:"sealed_env,omitempty"`
}

type guestBootNetwork struct {
	MAC     string `json:"mac"`
	Address string `json:"address"`
	Gateway string `json:"gateway"`
}

// guestBoot is the BOOT config for a VM on slot with this measure and
// agent token.
func guestBoot(m guestMeasure, slot *TapSlot, toolboxToken string) (guestBootConfig, error) {
	n, ok := guestNetworkConfig(slot)
	if !ok {
		return guestBootConfig{}, errors.New("the sandbox's TAP slot has no usable IPv4 address")
	}
	return guestBootConfig{
		SandboxID: m.SandboxID, Owner: m.Owner, Image: m.Image, Agent: m.Agent, Profile: m.Profile, KMS: m.KMS, WrappedKey: m.WrappedKey,
		Command: m.Command, SealedEnv: m.SealedEnv,
		Network: guestBootNetwork{
			MAC:     macFromSlot(slot),
			Address: n.GuestIP + "/" + strconv.Itoa(n.PrefixLen),
			Gateway: n.GatewayIP,
		},
		Disk:       guestRootDisk,
		ImageDrive: guestImageDisk,
		AgentEnv:   toolboxEnvVars(toolboxToken, slot),
		ResolvConf: string(guestResolvConf()),
	}, nil
}

// checkConfidentialCreate refuses a confidential create the measured
// guest cannot build: an image not named by its digest (the guest checks
// the drive against it, and measures it), an overlay (the image drive
// takes its slot), and a node whose builder cannot write image drives.
// Nothing on any other node.
func (d *Driver) checkConfidentialCreate(sandboxID string, req models.CreateSandboxRequest) error {
	if !d.confidential() {
		return nil
	}
	if pulledDigest(req.Image) == "" {
		return fmt.Errorf("firecracker runtime: a confidential sandbox's image must be named by its digest (repo@sha256:...); %q is not", req.Image)
	}
	if req.OverlaySizeGB > 0 {
		return fmt.Errorf("firecracker runtime: a confidential sandbox has one encrypted disk and no overlay (overlay_size_gb): %w",
			models.ErrRuntimeNotImplemented)
	}
	// The guest runs the command it measured (PCR16 cmd=). It takes the
	// KVM backend's rules, checked here before a VM exists: a program
	// name, no NUL byte, and at most 768 bytes as JSON, which also keeps
	// BOOT inside the init's bound.
	if _, err := models.FirecrackerCommandJSON(req.ContainerCommand); err != nil {
		return fmt.Errorf("firecracker runtime: %w", err)
	}
	if _, ok := d.rootfs.(ImageDriveBuilder); !ok {
		return fmt.Errorf("firecracker runtime: this node's image builder cannot write the image drive a confidential sandbox needs: %w",
			models.ErrRuntimeNotImplemented)
	}
	if d.cfg.ConfidentialKMSKeyARN != "" {
		if _, err := d.guestKMS(req); err != nil {
			return err
		}
		if d.releaser == nil {
			return fmt.Errorf("firecracker runtime: nothing releases a confidential guest's token on this node (the service sets it at start): %w",
				models.ErrRuntimeNotImplemented)
		}
	}
	if req.Confidential != nil && len(req.Confidential.SealedEnv) > 0 {
		if err := d.checkSealedEnv(sandboxID, req.Confidential.SealedEnv); err != nil {
			return fmt.Errorf("firecracker runtime: %w", err)
		}
	}
	return nil
}

// errNoSealedEnv is a sealed env on a node whose guests cannot open one:
// no KMS (SB_CONFIDENTIAL_KMS_KEY_ARN), no env key
// (SB_CONFIDENTIAL_ENV_KEY_ARN), or a profile other than sealed.
var errNoSealedEnv = errors.New("this node does not open a sealed env: it needs SB_CONFIDENTIAL_KMS_KEY_ARN, SB_CONFIDENTIAL_ENV_KEY_ARN and the sealed profile")

// checkSealedEnv refuses a sealed env this node's guest would refuse at
// boot, before a VM exists: one this node cannot open, or one sealed to
// another env key or for another profile. The guest checks the rest of
// the header (the image, the owner, the command) against what it
// measures; the service checks them at the create's edge.
func (d *Driver) checkSealedEnv(sandboxID string, box []byte) error {
	if !confidential.OpensSealedEnv(d.cfg.ConfidentialKMSKeyARN, d.cfg.ConfidentialEnvKeyARN, d.guestProfile()) {
		return fmt.Errorf("%w: %w", errNoSealedEnv, models.ErrRuntimeNotImplemented)
	}
	h, err := envbox.ParseHeader(box)
	if err != nil {
		return err
	}
	// A refusal, not a failure: a 409 the caller can act on (start the
	// sandbox where the create's env key is), as the service's create
	// check (checkSealedEnvKey) answers. The API sends it whole, so it
	// names the box's env key (the caller's) and never this node's: a
	// worker's key can be another customer's, and a node shares only a
	// fingerprint of it. This node's key goes to its log.
	if h.KeyARN != d.cfg.ConfidentialEnvKeyARN {
		d.logger.Warn("firecracker runtime: refused a sealed env sealed to another env key than this node's",
			"sandbox_id", sandboxID, "sealed_env_key_arn", h.KeyARN, "node_env_key_arn", d.cfg.ConfidentialEnvKeyARN)
		return fmt.Errorf("%w: the sealed env is sealed to env key %s, and this node uses another env key (SB_CONFIDENTIAL_ENV_KEY_ARN): seal it to the key GET /v1/confidential names, or start it on a node with that key",
			models.ErrConfidentialUnavailable, h.KeyARN)
	}
	return nil
}

// buildConfidentialDisks writes a confidential VM's two drives: the image
// drive at imagePath (the image by digest, then the agent) and, at
// diskPath, an empty sparse disk the guest encrypts and formats. Nothing
// on them is trusted by the guest; the drive's checks here only fail a
// bad pull before a VM boots. The VM's run folder holds both, so a failed
// create's cleanup removes them.
func (d *Driver) buildConfidentialDisks(ctx context.Context, req models.CreateSandboxRequest, diskPath, imagePath string) (*ImageDrive, error) {
	start := time.Now()
	source, auth, release, err := d.rootfsSource(ctx, req.Image, req.ImageRegistryRef, req.Registry)
	if err != nil {
		return nil, fmt.Errorf("firecracker runtime: image source: %w", err)
	}
	drive, err := d.rootfs.(ImageDriveBuilder).BuildImageDrive(ctx, ImageDriveRequest{
		ImageRef: source, Digest: pulledDigest(req.Image), Auth: auth,
		AgentPath: d.cfg.ToolboxBinaryPath, OutPath: imagePath,
	})
	release()
	if err != nil {
		return nil, fmt.Errorf("firecracker runtime: image drive: %w", err)
	}
	gb := req.DiskGB
	if gb <= 0 {
		gb = confidentialDefaultDiskGB
	}
	if err := allocateSparse(diskPath, int64(gb)<<30); err != nil {
		return nil, fmt.Errorf("firecracker runtime: the confidential disk: %w", err)
	}
	createtiming.From(ctx).RecordStage("fc_image_drive", time.Since(start))
	return drive, nil
}

// guestInitDialTimeout bounds the wait for the init's dial in a guest of
// memMiB of memory. No Nitro Sandbox has less than nitroMinMemoryMiB; the
// clamp only keeps the product from overflowing.
func guestInitDialTimeout(memMiB int) time.Duration {
	perMiB := guestInitDialPerGiB / 1024
	return min(guestInitDialBase+time.Duration(min(max(memMiB, 0), 1<<30))*perMiB, guestInitDialMax)
}

// guestBootTimeout bounds DISK's answer for an image drive of size bytes.
func guestBootTimeout(size int64) time.Duration {
	return min(guestBootBase+time.Duration(size/guestBootRate)*time.Second, guestBootMax)
}

// The guest init's AWS retries (cmd/aerolvm-guest-init aws.go: awsTries,
// awsCallTimeout, awsRetryWait), copied by hand since the init is its own
// small binary; TestGuestDiskTimeoutCoversTheAWSBudget reads its source and
// fails when they drift apart. One call may take every try to its timeout,
// with a wait of try×awsRetryWait after each failed try but the last:
// 6×30 s + (1+2+3+4+5)×2 s = 210 s.
const (
	guestAWSTries       = 6
	guestAWSCallTimeout = 30 * time.Second
	guestAWSRetryWait   = 2 * time.Second
	guestAWSCallBudget  = guestAWSTries*guestAWSCallTimeout + guestAWSTries*(guestAWSTries-1)/2*guestAWSRetryWait
)

// guestDiskTimeout bounds DISK's answer: the disk work for an image drive
// of size bytes and the guest's AWS calls (guestMeasure.awsCalls) with all
// their retries (3.5 minutes each), so the driver never gives up on a
// guest that is still retrying.
func guestDiskTimeout(size int64, awsCalls int) time.Duration {
	return guestBootTimeout(size) + time.Duration(awsCalls)*guestAWSCallBudget
}

// checkConfidential refuses a confidential create or start this node
// cannot boot: the measured guest starts the agent from the sandbox's
// disk, and boots the EIF.
func (d *Driver) checkConfidential() error {
	if !d.confidential() {
		return nil
	}
	if d.cfg.ToolboxBinaryPath == "" {
		return fmt.Errorf("firecracker runtime: confidential mode needs SB_TOOLBOX_BINARY_PATH: the measured guest runs the agent from the sandbox's disk: %w",
			models.ErrRuntimeNotImplemented)
	}
	if _, err := os.Stat(d.cfg.NitroEIF); err != nil {
		return fmt.Errorf("firecracker runtime: the measured guest SB_FIRECRACKER_NITRO_EIF=%q: %w", d.cfg.NitroEIF, err)
	}
	return nil
}

// listenGuestInit listens on the init's vsock port, next to the VM's
// vsock socket, before the VM starts. In jailer mode the socket goes to
// the jailer's user, which Firecracker runs as.
func (d *Driver) listenGuestInit(runDir string) (*net.UnixListener, error) {
	path := filepath.Join(runDir, hostVsockUDSName+"_"+strconv.Itoa(guestInitPort))
	// A socket left by an earlier attempt in this run folder.
	if err := os.Remove(path); err != nil && !errors.Is(err, os.ErrNotExist) {
		return nil, err
	}
	ln, err := net.ListenUnix("unix", &net.UnixAddr{Name: path, Net: "unix"})
	if err != nil {
		return nil, err
	}
	if d.cfg.UseJailer && (d.cfg.JailerUID != 0 || d.cfg.JailerGID != 0) {
		// Lchown: the socket itself, never what a link at its name points to.
		if err := lchownStaged(path, d.cfg.JailerUID, d.cfg.JailerGID); err != nil {
			_ = ln.Close()
			return nil, fmt.Errorf("chown %s to jailer %d:%d: %w", filepath.Base(path), d.cfg.JailerUID, d.cfg.JailerGID, err)
		}
	}
	return ln, nil
}

// lchownStaged is os.Lchown; tests replace it, since only root may give a
// file away.
var lchownStaged = os.Lchown

// guestAttestation is the record of a measured boot (guestAttestationName).
type guestAttestation struct {
	SandboxID string       `json:"sandbox_id"`
	Hello     string       `json:"hello"`
	Measure   guestMeasure `json:"measure"`
	// Texts and PCRs are PCR16-18's texts and values, keyed "16" to "18".
	Texts map[string]string `json:"texts"`
	PCRs  map[string]string `json:"pcrs"`
	// Nonce (hex) is the one the document must carry; Document is the
	// NSM's answer (CBOR, base64), as the init sent it.
	Nonce    string    `json:"nonce"`
	Document string    `json:"document"`
	At       time.Time `json:"at"`
	// Verified says sandboxd checked the document (pkg/nitroattest) and it
	// passed; a record is kept only then. DocumentSHA256 is the SHA-256 of
	// the document inside the NSM's answer, as the audit record names it.
	Verified       bool   `json:"verified"`
	DocumentSHA256 string `json:"document_sha256"`
}

// bootMeasuredGuest talks to the init of a confidential VM that has just
// started: it takes the init's connection on ln, checks its protocol,
// sends BOOT, checks the PCR16-18 values the init's NSM answered against
// the measure, asks for an attestation document on a fresh nonce, checks
// the document (checkGuestDocument), writes the record into runDir, and
// says DONE. Every wait is bounded; ctx ends them all. Whatever the
// outcome, it hands the recorder one result.
func (d *Driver) bootMeasuredGuest(ctx context.Context, ln *net.UnixListener, runDir string, boot guestBootConfig, m *guestMeasure, driveSize int64, memMiB int) (err error) {
	res := sbruntime.GuestAttestation{SandboxID: m.SandboxID, Owner: m.Owner, Check: sbruntime.GuestAttestationGuestFailed}
	defer func() {
		if err == nil {
			res.Verified, res.Check = true, sbruntime.GuestAttestationVerified
		}
		if d.attestRecorder != nil {
			d.attestRecorder.RecordGuestAttestation(ctx, res)
		}
	}()
	deadline := time.Now().Add(guestInitDialTimeout(memMiB))
	if dl, ok := ctx.Deadline(); ok && dl.Before(deadline) {
		deadline = dl
	}
	_ = ln.SetDeadline(deadline)
	stopAccept := context.AfterFunc(ctx, func() { _ = ln.SetDeadline(time.Now()) })
	c, err := ln.AcceptUnix()
	stopAccept()
	if err != nil {
		if ctx.Err() != nil {
			err = ctx.Err()
		}
		return fmt.Errorf("the guest's init did not dial vsock port %d: %w", guestInitPort, err)
	}
	defer c.Close()
	stopTalk := context.AfterFunc(ctx, func() { _ = c.SetDeadline(time.Now()) })
	defer stopTalk()
	r := bufio.NewReaderSize(c, guestInitMaxLine+1)
	step := func(send string, wait time.Duration) (string, error) {
		_ = c.SetDeadline(time.Now().Add(wait))
		if send != "" {
			if _, err := io.WriteString(c, send+"\n"); err != nil {
				return "", err
			}
		}
		raw, err := r.ReadSlice('\n')
		if errors.Is(err, bufio.ErrBufferFull) {
			return "", fmt.Errorf("a line longer than %d bytes", guestInitMaxLine)
		}
		if err != nil {
			if ctx.Err() != nil {
				return "", ctx.Err()
			}
			return "", err
		}
		return strings.TrimRight(string(raw), "\r\n"), nil
	}

	hello, err := step("", guestInitStepTimeout)
	if err != nil {
		return fmt.Errorf("read the init's hello: %w", err)
	}
	if f := strings.Fields(hello); len(f) < 2 || f[0] != "AEROLVM-GUEST-INIT" || f[1] != strconv.Itoa(guestInitProtocol) {
		return fmt.Errorf("the guest's init said %q; this sandboxd speaks AEROLVM-GUEST-INIT %d: boot the EIF of this release (SB_FIRECRACKER_NITRO_EIF)",
			guestLine(hello), guestInitProtocol)
	}
	raw, err := json.Marshal(boot)
	if err != nil {
		return err
	}
	answer, err := step("BOOT "+base64.StdEncoding.EncodeToString(raw), guestBootStepTimeout)
	if err != nil {
		return fmt.Errorf("BOOT: %w", err)
	}
	got, ok := strings.CutPrefix(answer, "MEASURED ")
	if !ok {
		return fmt.Errorf("the guest refused its boot: %s", guestLine(answer))
	}
	values := strings.Fields(got)
	want := m.pcrs()
	texts := m.texts()
	if len(values) != len(want) {
		return fmt.Errorf("the guest answered %q, not %d PCR values", guestLine(answer), len(want))
	}
	rec := guestAttestation{SandboxID: m.SandboxID, Hello: hello, Measure: *m, Texts: map[string]string{}, PCRs: map[string]string{}}
	for i := range want {
		index := strconv.Itoa(16 + i)
		if values[i] != want[i] {
			res.Check = sbruntime.GuestAttestationMeasureMismatch
			return fmt.Errorf("PCR%s is %s, but %q measures as %s", index, guestLine(values[i]), texts[i], want[i])
		}
		rec.Texts[index], rec.PCRs[index] = texts[i], want[i]
	}
	// With KMS a server makes the nonce: it checks the same document
	// before it releases the sandbox's token (D12). Otherwise this node
	// makes one.
	var nonce []byte
	if m.KMS != nil {
		if d.releaser == nil {
			return errors.New("nothing releases a confidential guest's token on this node")
		}
		if nonce, err = d.releaser.GuestReleaseNonce(ctx, m.SandboxID); err != nil {
			res.Check = sbruntime.GuestAttestationReleaseRefused
			return fmt.Errorf("a nonce for the release: %w", err)
		}
	} else {
		nonce = make([]byte, 32)
		readNonce := d.guestAttest.nonce
		if readNonce == nil {
			readNonce = rand.Read
		}
		if _, err := readNonce(nonce); err != nil {
			return err
		}
	}
	rec.Nonce = hex.EncodeToString(nonce)
	res.Nonce = rec.Nonce
	now := d.guestAttest.now
	if now == nil {
		now = time.Now
	}
	sent := now()
	answer, err = step("ATTEST "+rec.Nonce, guestInitStepTimeout)
	if err != nil {
		return fmt.Errorf("ATTEST: %w", err)
	}
	received := now()
	doc, ok := strings.CutPrefix(answer, "DOC ")
	if !ok {
		res.Check = sbruntime.GuestAttestationNoDocument
		return fmt.Errorf("the guest gave no attestation document: %s", guestLine(answer))
	}
	nsmAnswer, err := base64.StdEncoding.DecodeString(doc)
	if err != nil || len(nsmAnswer) == 0 {
		res.Check = sbruntime.GuestAttestationNoDocument
		return errors.New("the guest's attestation document is not base64")
	}
	if err := d.checkGuestDocument(nsmAnswer, *m, nonce, sent, received, &res); err != nil {
		return err
	}
	// The disk: with KMS, the token a server sealed to the guest's key,
	// which the worker carries and cannot open.
	disk := "DISK"
	if m.KMS != nil {
		rel, err := d.releaser.ReleaseGuestToken(ctx, m.SandboxID, nonce, nsmAnswer)
		if err != nil {
			res.Check = sbruntime.GuestAttestationReleaseRefused
			return fmt.Errorf("the release of the sandbox's token: %w", err)
		}
		disk += " " + base64.StdEncoding.EncodeToString(rel.Sealed)
		// On DISK the guest calls STS and KMS, inside this create or
		// start: the sandbox's egress policy goes on its address first,
		// or the block-all of a hostname-filtered sandbox would drop the
		// calls (runtime.EgressOpener). The guest runs nothing of the
		// tenant's before DONE, so the policy is all that is opened.
		if err := sbruntime.OpenEgress(ctx); err != nil {
			return fmt.Errorf("the sandbox's egress for STS and KMS: %w", err)
		}
	}
	answer, err = step(disk, guestDiskTimeout(driveSize, m.awsCalls()))
	if err != nil {
		return fmt.Errorf("DISK: %w", err)
	}
	ready, ok := strings.CutPrefix(answer+" ", "READY ")
	if !ok {
		return fmt.Errorf("the guest could not build its disk: %s", guestLine(answer))
	}
	ready = strings.TrimSpace(ready)
	switch {
	case m.KMS != nil && m.WrappedKey == "":
		// The first boot: KMS made the disk key; keep it, wrapped.
		if _, err := base64.StdEncoding.DecodeString(ready); err != nil || ready == "" || len(ready) > guestMaxWrappedKey {
			return fmt.Errorf("the guest's first boot gave no wrapped disk key: %q", guestLine(answer))
		}
		m.WrappedKey = ready
	case ready != "":
		return fmt.Errorf("the guest answered %q, with a wrapped key it should not have made", guestLine(answer))
	}
	rec.Measure = *m
	rec.Document, rec.At = doc, time.Now().UTC()
	rec.Verified, rec.DocumentSHA256 = true, res.DocumentSHA256
	if err := writeGuestAttestation(runDir, rec); err != nil {
		return fmt.Errorf("keep the attestation document: %w", err)
	}
	if answer, err = step("DONE", guestInitStepTimeout); err != nil || answer != "BYE" {
		return fmt.Errorf("DONE: the guest answered %q (%v)", guestLine(answer), err)
	}
	d.logger.Info("firecracker create: measured guest booted",
		"sandbox_id", m.SandboxID, "hello", hello, "pcr0", res.PCR0, "pcr16", want[0], "pcr17", want[1], "pcr18", want[2], "pcr19", want[3],
		"kms", m.KMS != nil, "document_sha256", res.DocumentSHA256)
	return nil
}

// checkGuestDocument checks the init's NSM answer: an Attestation whose
// document chains to AWS's root, is signed by its certificate, carries
// nonce, was made between sent and received (give or take
// nitroattest.MaxClockSkew), and shows the published PCR0-2 and PCR6 and
// the sandbox's PCR16-18. It fills res with what the document carried and,
// on a refusal, the check that refused it.
func (d *Driver) checkGuestDocument(nsmAnswer []byte, m guestMeasure, nonce []byte, sent, received time.Time, res *sbruntime.GuestAttestation) error {
	cose, err := nitroattest.FromNSMAnswer(nsmAnswer)
	if err != nil {
		res.Check = string(nitroattest.CheckOf(err))
		return fmt.Errorf("the guest's attestation: %w", err)
	}
	sum := sha256.Sum256(cose)
	res.DocumentSHA256 = hex.EncodeToString(sum[:])
	want, err := d.guestAttestWant(m, nonce, sent, received)
	if err != nil {
		return err
	}
	doc, err := nitroattest.Verify(cose, want)
	if doc != nil {
		res.PCR0, res.PCR16, res.PCR17, res.PCR18, res.PCR19 = doc.PCR(0), doc.PCR(16), doc.PCR(17), doc.PCR(18), doc.PCR(19)
		// Which PCRs the document lists, never their values. An NSM
		// document lists only the PCRs locked when it is made, and a KMS
		// key policy sees only those: here, before the hand-off, PCR20
		// must be missing. One line per boot shows it in the node's log.
		d.logger.Info("firecracker create: the guest's attestation document",
			"sandbox_id", m.SandboxID, "pcrs", pcrIndices(doc.PCRs))
	}
	if err != nil {
		if c := nitroattest.CheckOf(err); c != "" {
			res.Check = string(c)
		}
		return fmt.Errorf("the guest's attestation: %w", err)
	}
	return nil
}

// pcrIndices names the PCRs in pcrs by index, with runs as ranges:
// "0-19", or "0-2,6,16-19". "none" when there are none.
func pcrIndices(pcrs map[int][]byte) string {
	if len(pcrs) == 0 {
		return "none"
	}
	idx := slices.Sorted(maps.Keys(pcrs))
	var parts []string
	for i := 0; i < len(idx); {
		j := i
		for j+1 < len(idx) && idx[j+1] == idx[j]+1 {
			j++
		}
		if i == j {
			parts = append(parts, strconv.Itoa(idx[i]))
		} else {
			parts = append(parts, strconv.Itoa(idx[i])+"-"+strconv.Itoa(idx[j]))
		}
		i = j + 1
	}
	return strings.Join(parts, ",")
}

// guestAttestWant is what m's boot's document must show.
func (d *Driver) guestAttestWant(m guestMeasure, nonce []byte, sent, received time.Time) (nitroattest.Want, error) {
	published := d.guestAttest.pcrs
	if published == nil {
		published = publishedGuestPCRs
	}
	pcrs := make(map[int][]byte, len(published)+4)
	for i, h := range published {
		if h == "" {
			// A test's policy: this PCR is not checked (a live document
			// from a guest that measured fewer PCRs).
			continue
		}
		b, err := hex.DecodeString(h)
		if err != nil {
			return nitroattest.Want{}, fmt.Errorf("the measured guest's pinned PCR%d is not hex: %w", i, err)
		}
		pcrs[i] = b
	}
	for i, text := range m.texts() {
		// A PCR the policy pins wins: a test pins a live document's.
		// Production's pins (publishedGuestPCRs) are PCR0-2 and PCR6 only.
		if _, pinned := published[16+i]; !pinned {
			pcrs[16+i] = measuredPCR(text)
		}
	}
	return nitroattest.Want{
		Nonce:      nonce,
		PCRs:       pcrs,
		NotBefore:  sent.Add(-nitroattest.MaxClockSkew),
		NotAfter:   received.Add(nitroattest.MaxClockSkew),
		RootSHA256: d.guestAttest.root,
	}, nil
}

// writeGuestAttestation writes the record into the VM's run folder, the
// jail, whose files the VM's user may change. sandboxd writes it as a new
// file: whatever is at its name is removed first, and the create refuses a
// name that appears again in between (O_EXCL) or is a link (O_NOFOLLOW).
func writeGuestAttestation(runDir string, rec guestAttestation) error {
	raw, err := json.MarshalIndent(rec, "", "  ")
	if err != nil {
		return err
	}
	path := filepath.Join(runDir, guestAttestationName)
	if err := os.Remove(path); err != nil && !errors.Is(err, os.ErrNotExist) {
		return err
	}
	f, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL|syscall.O_NOFOLLOW, 0o644)
	if err != nil {
		return err
	}
	if _, err := f.Write(append(raw, '\n')); err != nil {
		_ = f.Close()
		_ = os.Remove(path)
		return err
	}
	if err := f.Close(); err != nil {
		_ = os.Remove(path)
		return err
	}
	return nil
}

// guestLineMax is how much of a line from the guest an error keeps. A KMS
// or STS refusal from DISK runs to about 500 bytes with the longest role
// and session names, and its last words say which policy refused (an
// explicit deny, or no statement that allows). 1 KiB keeps all of it.
const guestLineMax = 1 << 10

// guestLine cuts a line from the guest for an error message.
func guestLine(s string) string {
	if len(s) > guestLineMax {
		return s[:guestLineMax] + "..."
	}
	return s
}

// guestMeasureOf is the measure of sandboxID's running VM, if it booted the
// measured guest.
func (d *Driver) guestMeasureOf(sandboxID string) (guestMeasure, bool) {
	d.mu.Lock()
	defer d.mu.Unlock()
	m, ok := d.guestMeasures[sandboxID]
	return m, ok
}

func (d *Driver) setGuestMeasure(sandboxID string, m guestMeasure) {
	d.mu.Lock()
	d.guestMeasures[sandboxID] = m
	d.mu.Unlock()
}

// startMeasuredGuest is the confidential part of a cold boot, around
// InstanceStart: before it (prepare), the BOOT config is built and the
// init's port listened on; after it (finish), the init is booted. Both are
// no-ops on any other node. close releases the listener.
type measuredBoot struct {
	d       *Driver
	ln      *net.UnixListener
	runDir  string
	boot    guestBootConfig
	measure guestMeasure
	// driveSize is the image drive's, which bounds BOOT's answer.
	driveSize int64
	// memMiB is the guest's memory, which bounds the wait for its dial.
	memMiB int
}

func (d *Driver) prepareMeasuredBoot(m guestMeasure, slot *TapSlot, toolboxToken, runDir string, driveSize int64, memMiB int) (*measuredBoot, error) {
	if !d.confidential() {
		return nil, nil
	}
	boot, err := guestBoot(m, slot, toolboxToken)
	if err != nil {
		return nil, fmt.Errorf("firecracker runtime: measured guest: %w", err)
	}
	ln, err := d.listenGuestInit(runDir)
	if err != nil {
		return nil, fmt.Errorf("firecracker runtime: listen for the measured guest's init: %w", err)
	}
	return &measuredBoot{d: d, ln: ln, runDir: runDir, boot: boot, measure: m, driveSize: driveSize, memMiB: memMiB}, nil
}

// finish boots the init; nil-safe. b.measure then holds what the boot
// added to it (the wrapped disk key of a first boot with KMS).
func (b *measuredBoot) finish(ctx context.Context) error {
	if b == nil {
		return nil
	}
	if err := b.d.bootMeasuredGuest(ctx, b.ln, b.runDir, b.boot, &b.measure, b.driveSize, b.memMiB); err != nil {
		return fmt.Errorf("firecracker runtime: measured guest: %w", err)
	}
	return nil
}

// close stops listening; nil-safe.
func (b *measuredBoot) close() {
	if b != nil {
		_ = b.ln.Close()
	}
}

// confidentialStartMeasure is what a start of a confidential sandbox
// measures (nil on any other node): the create's measure, which the
// stopped folder's manifest keeps with the disk key KMS wrapped at the
// first boot. The profile, the image and the KMS settings stay the
// create's, so PCR16-19 say what the sandbox is; only the agent is this
// node's (startNitro sets it from writeAgentDrive), as a start after an
// upgrade runs the new agent and a server releases only to agents it
// knows. A start this node cannot finish is refused before anything is
// spent: no wrapped key (a sandbox stopped without KMS cannot be), a key
// or issuer this node no longer uses (its server would refuse PCR19), or
// nothing that boots the measured guest or releases its token.
func (d *Driver) confidentialStartMeasure(sandboxID string, manifest *sandboxSnapshotManifest) (*guestMeasure, error) {
	if !d.confidential() {
		return nil, nil
	}
	m := manifest.GuestMeasure
	if m == nil || m.KMS == nil || m.WrappedKey == "" || m.SandboxID != sandboxID || manifest.HasOverlay {
		return nil, fmt.Errorf("firecracker runtime: start %s: %w", sandboxID, errConfidentialStop)
	}
	// A refusal the caller can act on (start it where the create's key and
	// issuer are), as for the sealed env's key below: the same 409, which
	// sends its whole text. As a 400 it was cut to 200 bytes, before the
	// fix. So it names the sandbox's own key and issuer (the caller's) and
	// never this node's: a worker's key can be another customer's, and a
	// node shares only a fingerprint of it. This node's go to its log.
	if m.KMS.KeyARN != d.cfg.ConfidentialKMSKeyARN || m.KMS.Issuer != d.cfg.IdentityIssuerURL {
		d.logger.Warn("firecracker runtime: refused a confidential sandbox whose disk key this node's KMS key or issuer cannot open",
			"sandbox_id", sandboxID, "sandbox_kms_key_arn", m.KMS.KeyARN, "sandbox_issuer", m.KMS.Issuer,
			"node_kms_key_arn", d.cfg.ConfidentialKMSKeyARN, "node_issuer", d.cfg.IdentityIssuerURL)
		return nil, fmt.Errorf("firecracker runtime: start %s: %w: its disk key is wrapped by KMS key %s for issuer %s, and this node uses another KMS key or issuer: start it where SB_CONFIDENTIAL_KMS_KEY_ARN and SB_IDENTITY_ISSUER_URL are the create's",
			sandboxID, models.ErrConfidentialUnavailable, m.KMS.KeyARN, m.KMS.Issuer)
	}
	if err := d.checkConfidential(); err != nil {
		return nil, err
	}
	if d.releaser == nil {
		return nil, fmt.Errorf("firecracker runtime: start %s: nothing releases a confidential guest's token on this node (the service sets it at start): %w",
			sandboxID, models.ErrRuntimeNotImplemented)
	}
	// A sealed env goes with the disk: a node that cannot open it, or
	// opens another env key's, would boot the program without its env.
	if len(m.SealedEnv) > 0 {
		if err := d.checkSealedEnv(sandboxID, m.SealedEnv); err != nil {
			return nil, fmt.Errorf("firecracker runtime: start %s: %w", sandboxID, err)
		}
	}
	out := *m
	out.SealedEnv = slices.Clone(m.SealedEnv)
	return &out, nil
}

// driveAgentEntry is the name of the agent's entry on an image drive
// (pkg/oci DriveAgent; cmd/aerolvm-guest-init image.go driveAgent).
const driveAgentEntry = "agent"

// writeAgentDrive writes a cold start's image drive at path: one tar
// entry, the agent at agentPath, as pkg/oci writes the last entry of a
// create's drive (the guest reads it with installAgentOnly: the kept disk
// holds the image already). It returns the drive's size and the agent's
// SHA-256 (sha256:<hex>), which the guest measures into PCR16.
func writeAgentDrive(agentPath, path string) (size int64, agent string, err error) {
	in, err := os.Open(agentPath)
	if err != nil {
		return 0, "", err
	}
	defer in.Close()
	st, err := in.Stat()
	if err != nil {
		return 0, "", err
	}
	// A file left at path (a stop's run folder kept by a failed cleanup)
	// is removed, never followed or written through: a new file only.
	if err := os.Remove(path); err != nil && !errors.Is(err, os.ErrNotExist) {
		return 0, "", err
	}
	out, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o644)
	if err != nil {
		return 0, "", err
	}
	defer func() {
		if cerr := out.Close(); err == nil && cerr != nil {
			err = cerr
		}
	}()
	w := tar.NewWriter(out)
	if err := w.WriteHeader(&tar.Header{Name: driveAgentEntry, Typeflag: tar.TypeReg, Mode: 0o444, Size: st.Size(), Format: tar.FormatPAX}); err != nil {
		return 0, "", err
	}
	h := sha256.New()
	if _, err := io.Copy(io.MultiWriter(w, h), in); err != nil {
		return 0, "", err
	}
	if err := w.Close(); err != nil {
		return 0, "", err
	}
	end, err := out.Seek(0, io.SeekCurrent)
	if err != nil {
		return 0, "", err
	}
	return end, "sha256:" + hex.EncodeToString(h.Sum(nil)), nil
}
