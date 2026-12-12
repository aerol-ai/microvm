package firecracker

// guest_command.go runs a create's container_command in a KVM guest.
//
// A container runtime starts toolboxd with the command as its arguments
// (pkg/docker, internal/runtime/containerd), and toolboxd starts it. A
// Firecracker guest boots from a disk that never saw the create request, so
// until this file existed the command was dropped: a create with
// container_command booted a VM that ran nothing.
//
// The command travels on the cold boot's kernel command line, the channel
// toolboxd-init already reads (aerolvm.root_overlay). It goes there as one
// opaque word: base64url, no padding, of the argv as JSON. The kernel and
// the init's shell only move that word; toolboxd turns it back into an
// argv (cmd/toolboxd held_command.go), so no byte of the command is ever
// read by a shell, whatever quotes, spaces, newlines or '=' it holds.
//
// toolboxd holds the command until the host sends start_command, after
// set_env and adopt: the env reaches a VM over vsock after the boot, and a
// program started at boot would run without it. Started then, it gets the
// sandbox's env, as in a container.
//
// Only a cold boot can carry it on the boot line: a template snapshot or a
// warm-pool VM started its toolboxd long before this create. With
// CommandFromSnapshot (SB_FIRECRACKER_COMMAND_FROM_SNAPSHOT) on, such a VM
// gets the command as start_command's data instead ({"argv":[...]}, the
// same JSON under the same rules), after set_env and adopt as on a cold
// boot, and its agent starts it the same way (cmd/toolboxd
// held_command.go). Then a create with a command takes the warm pool or the
// snapshot like any other, with the template's CPU and memory. An agent
// built before the argv answers "no command": errGuestCommandPredates.
//
// With the setting off, the default, a create with a command skips both and
// cold-boots. A template with a snapshot is booted with the
// disks its snapshot VM had (templateBoot): the template's rootfs, shared
// and read-only, and the sandbox's own copy of the template's overlay
// image, which toolboxd-init puts under the root as its write layer
// (root_overlay.go). So the sandbox's disk is the one a snapshot clone
// gets: the same writable root, the same size, checked against the
// template's checksum as a load checks it (verifyTemplateSnapshot). A
// template without a snapshot, or an image, cold-boots as it always has.
//
// A create without a command boots exactly as before: the same boot line,
// the same warm-pool and snapshot paths, and no start_command.
//
// The command's rules (models.FirecrackerCommandJSON) are checked where
// the create arrives, before placement; the driver checks them again here
// before it boots.
//
// The Nitro backend has its own guest init. A confidential Nitro guest
// takes the command in its BOOT config, under the same rules, and its init
// measures and starts it (nitro_guest.go); no start_command is sent.

import (
	"context"
	"encoding/base64"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/aerol-ai/microvm/pkg/createtiming"
	"github.com/aerol-ai/microvm/pkg/models"
)

const (
	// guestCommandBootArg is the kernel command-line name toolboxd-init
	// reads the command from. The dot keeps the kernel from handing it to
	// init as an environment variable (it takes a dotted name for a module
	// parameter and drops it), as with rootOverlayBootArg.
	guestCommandBootArg = "aerolvm.cmd"
	// guestCommandOp is cmd/toolboxd's OpStartCommand. No payload: the
	// agent starts the command it was booted with, once.
	guestCommandOp = "start_command"
	// guestCommandTimeout bounds the op, retries included. The guest's work
	// is one fork and exec.
	guestCommandTimeout = 5 * time.Second
)

var (
	// errGuestCommandPredates is a guest whose agent or init is older than
	// this file: a template built before it, or an old binary at
	// SB_TOOLBOX_BINARY_PATH. Its agent answers start_command with
	// "unknown op", or holds no command because its init never read one.
	// A template keeps the agent it was built with, and one that sandboxes
	// still use cannot be deleted, so the remedy is a new template.
	errGuestCommandPredates = fmt.Errorf("the guest agent predates container_command on Firecracker. A template keeps the agent it was built with: create a new template from the same image and create from it (an old template can be deleted only once no sandbox uses it). For a sandbox made from an image, make sure SB_TOOLBOX_BINARY_PATH is the current release: %w",
		models.ErrRuntimeNotImplemented)
	// errTemplateRootNotWritable is a template boot whose guest did not put
	// its root on the overlay disk, though the template's snapshot VM did.
	errTemplateRootNotWritable = errors.New("the template's writable root did not come up on this boot, so the sandbox could write only to /tmp; its overlay image may be damaged: delete and create the template again")
)

// guestCommandData is start_command's data for a guest that did not boot
// with the command (cmd/toolboxd startCommandData).
type guestCommandData struct {
	Argv []string `json:"argv"`
}

// encodeGuestCommand is the boot-line value for argv: base64url of its JSON.
// "" for no command. It refuses, naming no argument, a command the guest
// could not run or the boot line could not carry.
func encodeGuestCommand(argv []string) (string, error) {
	raw, err := models.FirecrackerCommandJSON(argv)
	if err != nil || raw == nil {
		return "", err
	}
	return base64.RawURLEncoding.EncodeToString(raw), nil
}

// withGuestCommand adds the command to a cold boot's kernel command line.
// With no command the line is returned as it is, byte for byte.
func withGuestCommand(bootArgs string, argv []string) (string, error) {
	encoded, err := encodeGuestCommand(argv)
	if err != nil || encoded == "" {
		return bootArgs, err
	}
	return bootArgs + " " + guestCommandBootArg + "=" + encoded, nil
}

// runsGuestCommand reports a create whose command this driver runs: a KVM
// one with a command.
func (d *Driver) runsGuestCommand(req models.CreateSandboxRequest) bool {
	return !d.nitro() && len(req.ContainerCommand) > 0
}

// bootsForCommand reports a create that must cold-boot to carry its command:
// one this driver runs, with CommandFromSnapshot off.
func (d *Driver) bootsForCommand(req models.CreateSandboxRequest) bool {
	return d.runsGuestCommand(req) && !d.cfg.CommandFromSnapshot
}

// templateBoot is how a cold boot lays out a template's disks when the
// template has a snapshot: as its snapshot VM had them (SnapshotTemplate),
// not as a template without one (a private read-write copy of the rootfs).
// The zero value is the plain cold boot.
type templateBoot struct {
	// sharedRoot attaches the template's rootfs read-only, staged as a
	// shared file, as SnapshotTemplate and a snapshot load do. Every
	// sandbox of the template reads the one file; none can write it.
	sharedRoot bool
	// rootOverlay asks toolboxd-init for the writable root on the overlay
	// disk (rootOverlayBootArg), whose image the create copied from the
	// template's. Set only when the template's snapshot VM had one.
	rootOverlay bool
	// vcpu and memoryMiB, when not zero, are the VM's size in place of the
	// request's: the size the template's snapshot VM had, for a boot in
	// place of a load the binary cannot do (template_format.go), so the
	// sandbox gets what a load would have given it. A create with a command
	// keeps the request's size, as before.
	vcpu, memoryMiB int
}

// size is the VM's vCPU count and memory: the template's where the boot
// carries them, else the request's.
func (b templateBoot) size(req models.CreateSandboxRequest) (vcpu, memoryMiB int) {
	vcpu, memoryMiB = vcpuFromRequest(req.CPU), req.MemoryMB
	if b.vcpu > 0 {
		vcpu = b.vcpu
	}
	if b.memoryMiB > 0 {
		memoryMiB = b.memoryMiB
	}
	return vcpu, memoryMiB
}

// bootArgs is the template boot's addition to a cold boot's line: the
// writable root, as the template's snapshot VM booted with it.
func (b templateBoot) bootArgs(line string) string {
	if b.rootOverlay {
		return line + " " + rootOverlayBootArg
	}
	return line
}

// startGuestCommand has the agent behind socketPath/guestCID start argv.
// booted says the guest was booted with it on its boot line, so the op
// carries no data, byte for byte as before; otherwise (a snapshot clone, a
// warm VM) the op carries argv. A fresh boot of kept disks has it on its
// boot line and still sends argv: its agent may be newer than its init
// (kept_boot.go). Nothing is sent without a command. The
// agent starts it at most once, so a re-send after a lost ack converges. A
// command that cannot start (a missing program) is still acked: the
// sandbox runs on, and its main program reads as exited with 127, as on
// Docker.
func (d *Driver) startGuestCommand(ctx context.Context, socketPath string, guestCID uint32, sandboxID string, argv []string, booted bool) error {
	if len(argv) == 0 {
		return nil
	}
	start := time.Now()
	defer func() {
		createtiming.From(ctx).RecordStage("fc_command", time.Since(start))
	}()
	ctx, cancel := context.WithTimeout(ctx, guestCommandTimeout)
	defer cancel()
	var data any
	if !booted {
		data = guestCommandData{Argv: argv}
	}
	attempt, err := d.sendVsockOpAckRetry(ctx, socketPath, guestCID, guestCommandOp, data)
	if err == nil {
		d.logger.Info("firecracker: container command started in guest",
			"sandbox_id", sandboxID, "args", len(argv), "attempts", attempt)
		return nil
	}
	var rejected *guestRejectedError
	if errors.As(err, &rejected) && (strings.Contains(rejected.msg, "unknown op") || strings.Contains(rejected.msg, "no command")) {
		return fmt.Errorf("firecracker runtime: start container command: %w", errGuestCommandPredates)
	}
	return fmt.Errorf("firecracker runtime: start container command (%d attempts): %w", attempt, err)
}

// checkTemplateRoot makes sure a template boot's guest put its root on the
// overlay disk, as the template's snapshot VM did. One vsock round trip,
// only for a template boot with a writable root; the op only reads, so a
// lost reply is asked again. A guest that kept a read-only root would look
// healthy but fail every write outside /tmp, unlike every snapshot clone
// of the same template, so the create fails.
func (d *Driver) checkTemplateRoot(ctx context.Context, socketPath string, guestCID uint32, boot templateBoot) error {
	if !boot.rootOverlay {
		return nil
	}
	ctx, cancel := context.WithTimeout(ctx, guestCommandTimeout)
	defer cancel()
	attempt, err := d.sendVsockOpAckRetry(ctx, socketPath, guestCID, rootOverlayOp, nil)
	var rejected *guestRejectedError
	switch {
	case err == nil:
		return nil
	case errors.As(err, &rejected):
		return fmt.Errorf("firecracker runtime: %w", errTemplateRootNotWritable)
	default:
		return fmt.Errorf("firecracker runtime: ask the guest whether its root is the writable overlay (%d attempts): %w", attempt, err)
	}
}

// sendPostResume sends post_resume to a resumed guest. A snapshot clone that
// will run the create's command (requireAck) must be reseeded before the
// program starts, so its ack is read and a missing, late or failed one is
// an error. Every other create sends it best effort, as before. The host
// waits for the ack line either way (sendVsockOp), so reading it costs
// nothing. The agent acks once it has tried; a reseed or a clock set that
// fails inside the guest is still acked (TODOS.md).
func (d *Driver) sendPostResume(ctx context.Context, socketPath string, guestCID uint32, data any, requireAck bool) error {
	if requireAck {
		return d.sendVsockOpAck(ctx, socketPath, guestCID, "post_resume", data)
	}
	return d.sendVsockOp(ctx, socketPath, guestCID, "post_resume", data)
}
