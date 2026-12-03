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
// Only a cold boot can carry it: a template snapshot or a warm-pool VM
// started its toolboxd long before this create. So a create with a command
// skips both and cold-boots, from the template's disk when it names one.
// A create without a command boots exactly as before: the same boot line,
// the same warm-pool and snapshot paths, and no start_command.
//
// The Nitro backend is left as it was; it has its own guest init.

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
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
	// maxGuestCommandJSONBytes caps the command, as JSON. The kernel's
	// command line holds 2048 bytes on x86_64 and arm64 (COMMAND_LINE_SIZE;
	// Firecracker refuses a longer one). The base line, the ip= clause and
	// init= take under 200, and Firecracker adds root= and one
	// virtio_mmio.device= per device. 768 bytes of JSON are 1024 encoded,
	// which leaves the rest a margin of about 400 bytes.
	maxGuestCommandJSONBytes = 768
)

var (
	errGuestCommandNoProgram = errors.New("container_command[0] is empty; it names the program to run")
	errGuestCommandNUL       = errors.New("container_command has a NUL byte, which no program argument can hold")
	// errGuestCommandPredates is a guest whose agent or init is older than
	// this file: a template built before it, or an old binary at
	// SB_TOOLBOX_BINARY_PATH. Its agent answers start_command with
	// "unknown op", or holds no command because its init never read one.
	errGuestCommandPredates = fmt.Errorf("the guest agent predates container_command on Firecracker; delete and re-create the template so its disk gets the current toolboxd, and make sure SB_TOOLBOX_BINARY_PATH is the current release: %w",
		models.ErrRuntimeNotImplemented)
)

// encodeGuestCommand is the boot-line value for argv: base64url of its JSON.
// "" for no command. It refuses, naming no argument, a command the guest
// could not run or the boot line could not carry.
func encodeGuestCommand(argv []string) (string, error) {
	if len(argv) == 0 {
		return "", nil
	}
	if argv[0] == "" {
		return "", errGuestCommandNoProgram
	}
	for _, a := range argv {
		if strings.ContainsRune(a, 0) {
			return "", errGuestCommandNUL
		}
	}
	// HTML escaping off: it would turn each < > & of a shell command into
	// six bytes and spend the boot line on nothing.
	var buf bytes.Buffer
	enc := json.NewEncoder(&buf)
	enc.SetEscapeHTML(false)
	if err := enc.Encode(argv); err != nil {
		return "", fmt.Errorf("encode container_command: %w", err)
	}
	raw := bytes.TrimSuffix(buf.Bytes(), []byte("\n"))
	if len(raw) > maxGuestCommandJSONBytes {
		return "", fmt.Errorf("container_command is %d bytes as JSON; a Firecracker VM takes at most %d, because it travels on the guest kernel's command line. Put a longer script in a file in the image and run that file",
			len(raw), maxGuestCommandJSONBytes)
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
// one with a command. It is the create that must cold-boot.
func (d *Driver) runsGuestCommand(req models.CreateSandboxRequest) bool {
	return !d.nitro() && len(req.ContainerCommand) > 0
}

// coldBootTemplate is snap with its snapshot set aside, for a create that
// must cold-boot from the template's disk. A copy: the resolution may be
// the resolver's own.
func coldBootTemplate(snap *TemplateResolution) *TemplateResolution {
	cold := *snap
	cold.HasSnapshot = false
	return &cold
}

// startGuestCommand has the agent behind socketPath/guestCID start the
// command it was booted with. Nothing is sent without a command. The agent
// starts it at most once, so a re-send after a lost ack converges. A
// command that cannot start (a missing program) is still acked: the
// sandbox runs on, and its main program reads as exited with 127, as on
// Docker.
func (d *Driver) startGuestCommand(ctx context.Context, socketPath string, guestCID uint32, sandboxID string, argv []string) error {
	if len(argv) == 0 {
		return nil
	}
	start := time.Now()
	defer func() {
		createtiming.From(ctx).RecordStage("fc_command", time.Since(start))
	}()
	ctx, cancel := context.WithTimeout(ctx, guestCommandTimeout)
	defer cancel()
	attempt, err := d.sendVsockOpAckRetry(ctx, socketPath, guestCID, guestCommandOp, nil)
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
