package firecracker

import (
	"bufio"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"crypto/sha512"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"time"

	"github.com/aerol-ai/microvm/internal/config"
	dockerpkg "github.com/aerol-ai/microvm/pkg/docker"
	"github.com/aerol-ai/microvm/pkg/models"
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
// attestation document, keeps it next to the VM (guestAttestationName),
// and says DONE. The init then makes the disk the root and runs
// toolboxd-init, and the create goes on as on any Nitro VM.
//
// The direct mode and KVM do none of this (R18): every place below is
// behind d.confidential().

const (
	// guestInitPort is the vsock port aerolvm-guest-init dials on the
	// parent; Firecracker hands it to <vsock UDS>_<port> next to the VM.
	guestInitPort = 5000
	// guestInitProtocol is the init's protocol this driver speaks.
	guestInitProtocol = 2
	// eifFileName is the EIF's name inside the VM's run folder (the jail).
	eifFileName = "nitro-guest.eif"
	// guestAttestationName is the record of the boot's attestation, in the
	// VM's run folder: the document, its nonce and the PCR16-18 texts, so
	// anyone on the node can check the document (the live check does).
	guestAttestationName = "guest-attestation.json"
	// guestProfileOpen is the confidential profile every sandbox gets for
	// now: every host operation allowed, as today. The init takes no
	// profile it cannot keep (cmd/aerolvm-guest-init boot.go profiles).
	guestProfileOpen = "open"
	// guestRootDisk is the root drive's device in the guest: the first
	// drive configureVMM attaches.
	guestRootDisk = "vda"
	// guestInitDialTimeout bounds the wait from InstanceStart to the
	// init's dial; the live check measured about 1.2 s.
	guestInitDialTimeout = 30 * time.Second
	// guestInitStepTimeout bounds each answer of the init. BOOT's is the
	// longest: it waits up to 10 s each for the network interface and the
	// disk, and then answers why if one never came.
	guestInitStepTimeout = 30 * time.Second
	// guestInitMaxLine bounds a line from the init: a DOC line is the
	// longest (the NSM's answer is at most 12 KiB, base64 makes it 16).
	guestInitMaxLine = 64 << 10
)

// The texts measured into PCR16, PCR17 and PCR18, the same as the init's
// (cmd/aerolvm-guest-init boot.go; integration-tests/safety keeps the two in
// step). Each PCR holds SHA-384(48 zero bytes || SHA-384(text)).
const (
	guestImageMeasure   = "aerolvm-image/1 disk=host-built digest=%s"
	guestProfileMeasure = "aerolvm-profile/1 name=%s"
	guestSandboxMeasure = "aerolvm-sandbox/1 id=%s owner=%s"
)

// confidential reports a Nitro node in confidential mode: its VMs boot the
// measured guest.
func (d *Driver) confidential() bool {
	return d.nitro() && d.cfg.NitroMode == config.FirecrackerNitroModeConfidential
}

// guestMeasure is what a confidential VM measures into PCR16-18. It is
// kept with the VM (its record, and a stopped VM's manifest), so a start
// measures exactly what the create did.
type guestMeasure struct {
	SandboxID string `json:"sandbox_id"`
	Owner     string `json:"owner"`
	// Image is the manifest digest the disk was built from, or empty.
	Image   string `json:"image,omitempty"`
	Profile string `json:"profile"`
}

// newGuestMeasure is a create's measure: the sandbox, its owner (the
// service pins it on the create's context, runtime.CreateOwner), the
// image's digest when the disk was pulled by one, and the open profile.
func newGuestMeasure(req models.CreateSandboxRequest, sandboxID, owner string) guestMeasure {
	return guestMeasure{SandboxID: sandboxID, Owner: owner, Image: pulledDigest(req.Image), Profile: guestProfileOpen}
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

// texts are the PCR16, PCR17 and PCR18 texts.
func (m guestMeasure) texts() [3]string {
	digest := m.Image
	if digest == "" {
		digest = "none"
	}
	return [3]string{
		fmt.Sprintf(guestImageMeasure, digest),
		fmt.Sprintf(guestProfileMeasure, m.Profile),
		fmt.Sprintf(guestSandboxMeasure, m.SandboxID, m.Owner),
	}
}

// pcrs are the values PCR16-18 hold once the init measured texts, in hex.
func (m guestMeasure) pcrs() [3]string {
	var out [3]string
	for i, text := range m.texts() {
		out[i] = measurePCR(text)
	}
	return out
}

// measurePCR is a PCR measured once with text: SHA-384(48 zero bytes ||
// SHA-384(text)), in hex.
func measurePCR(text string) string {
	inner := sha512.Sum384([]byte(text))
	outer := sha512.Sum384(append(make([]byte, sha512.Size384), inner[:]...))
	return hex.EncodeToString(outer[:])
}

// guestBootConfig is the BOOT line's JSON (cmd/aerolvm-guest-init boot.go
// bootConfig): the measure, the network, the root disk and the agent's
// two per-sandbox files.
type guestBootConfig struct {
	SandboxID  string           `json:"sandbox_id"`
	Owner      string           `json:"owner"`
	Image      string           `json:"image"`
	Profile    string           `json:"profile"`
	Network    guestBootNetwork `json:"network"`
	Root       string           `json:"root"`
	ToolboxEnv string           `json:"toolbox_env"`
	ResolvConf string           `json:"resolv_conf"`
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
		SandboxID: m.SandboxID, Owner: m.Owner, Image: m.Image, Profile: m.Profile,
		Network: guestBootNetwork{
			MAC:     macFromSlot(slot),
			Address: n.GuestIP + "/" + strconv.Itoa(n.PrefixLen),
			Gateway: n.GatewayIP,
		},
		Root:       guestRootDisk,
		ToolboxEnv: toolboxEnvFile(toolboxToken, slot),
		ResolvConf: string(guestResolvConf()),
	}, nil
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
		if err := chownStaged(path, d.cfg.JailerUID, d.cfg.JailerGID); err != nil {
			_ = ln.Close()
			return nil, fmt.Errorf("chown %s to jailer %d:%d: %w", filepath.Base(path), d.cfg.JailerUID, d.cfg.JailerGID, err)
		}
	}
	return ln, nil
}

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
}

// bootMeasuredGuest talks to the init of a confidential VM that has just
// started: it takes the init's connection on ln, checks its protocol,
// sends BOOT, checks the PCR16-18 values the init's NSM answered against
// the measure, asks for an attestation document on a fresh nonce, writes
// the record into runDir, and says DONE. Every wait is bounded; ctx ends
// them all.
func (d *Driver) bootMeasuredGuest(ctx context.Context, ln *net.UnixListener, runDir string, boot guestBootConfig, m guestMeasure) error {
	deadline := time.Now().Add(guestInitDialTimeout)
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
	step := func(send string) (string, error) {
		_ = c.SetDeadline(time.Now().Add(guestInitStepTimeout))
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

	hello, err := step("")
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
	answer, err := step("BOOT " + base64.StdEncoding.EncodeToString(raw))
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
		return fmt.Errorf("the guest answered %q, not three PCR values", guestLine(answer))
	}
	rec := guestAttestation{SandboxID: m.SandboxID, Hello: hello, Measure: m, Texts: map[string]string{}, PCRs: map[string]string{}}
	for i := range want {
		index := strconv.Itoa(16 + i)
		if values[i] != want[i] {
			return fmt.Errorf("PCR%s is %s, but %q measures as %s", index, guestLine(values[i]), texts[i], want[i])
		}
		rec.Texts[index], rec.PCRs[index] = texts[i], want[i]
	}
	nonce := make([]byte, 32)
	if _, err := rand.Read(nonce); err != nil {
		return err
	}
	rec.Nonce = hex.EncodeToString(nonce)
	answer, err = step("ATTEST " + rec.Nonce)
	if err != nil {
		return fmt.Errorf("ATTEST: %w", err)
	}
	doc, ok := strings.CutPrefix(answer, "DOC ")
	if !ok {
		return fmt.Errorf("the guest gave no attestation document: %s", guestLine(answer))
	}
	docBytes, err := base64.StdEncoding.DecodeString(doc)
	if err != nil || len(docBytes) == 0 {
		return errors.New("the guest's attestation document is not base64")
	}
	rec.Document, rec.At = doc, time.Now().UTC()
	if err := writeGuestAttestation(runDir, rec); err != nil {
		return fmt.Errorf("keep the attestation document: %w", err)
	}
	if answer, err = step("DONE"); err != nil || answer != "BYE" {
		return fmt.Errorf("DONE: the guest answered %q (%v)", guestLine(answer), err)
	}
	sum := sha256.Sum256(docBytes)
	d.logger.Info("firecracker create: measured guest booted",
		"sandbox_id", m.SandboxID, "hello", hello, "pcr16", want[0], "pcr17", want[1], "pcr18", want[2],
		"document_sha256", hex.EncodeToString(sum[:]))
	return nil
}

func writeGuestAttestation(runDir string, rec guestAttestation) error {
	raw, err := json.MarshalIndent(rec, "", "  ")
	if err != nil {
		return err
	}
	return os.WriteFile(filepath.Join(runDir, guestAttestationName), append(raw, '\n'), 0o644)
}

// guestLine cuts a line from the guest for an error message.
func guestLine(s string) string {
	if len(s) > 300 {
		return s[:300] + "..."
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
}

func (d *Driver) prepareMeasuredBoot(m guestMeasure, slot *TapSlot, toolboxToken, runDir string) (*measuredBoot, error) {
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
	return &measuredBoot{d: d, ln: ln, runDir: runDir, boot: boot, measure: m}, nil
}

// finish boots the init; nil-safe.
func (b *measuredBoot) finish(ctx context.Context) error {
	if b == nil {
		return nil
	}
	if err := b.d.bootMeasuredGuest(ctx, b.ln, b.runDir, b.boot, b.measure); err != nil {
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
