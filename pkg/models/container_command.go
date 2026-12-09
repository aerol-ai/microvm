package models

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
)

// A KVM Firecracker sandbox gets its container_command on the guest kernel's
// command line (internal/runtime/firecracker guest_command.go), which has
// room for little. These rules are checked where a create arrives (the v1
// handler's service call, and the cluster router before placement), so a
// command the VM cannot take is refused before any node does work for it.
// The driver checks the same rules again before it boots. A confidential
// guest on the Nitro backend takes the same rules, as its command rides the
// guest init's BOOT line. A create with the confidential field gets them
// from NormalizeConfidentialCreate, which the router runs before placement
// and the reservation, and the node runs again; the driver checks them
// once more (internal/runtime/firecracker nitro_guest.go
// checkConfidentialCreate). A firecracker-nitro create without the field
// runs only on a node in direct mode, whose guest runs no command, so a
// command on it is refused (RefuseNitroDirectCommand).

// MaxFirecrackerCommandJSONBytes caps container_command on the KVM
// Firecracker runtime, as JSON. The kernel's command line holds 2048 bytes
// on x86_64 and arm64 (COMMAND_LINE_SIZE; Firecracker refuses a longer one).
// The base line, the ip= clause, init= and the writable-root argument take
// under 250, and Firecracker adds root= and one virtio_mmio.device= per
// device. 768 bytes of JSON are 1024 in base64url, which leaves the rest a
// margin of about 350 bytes.
const MaxFirecrackerCommandJSONBytes = 768

var (
	// ErrContainerCommandNoProgram is a command whose first element, the
	// program to run, is empty.
	ErrContainerCommandNoProgram = errors.New("container_command[0] is empty; it names the program to run")
	// ErrContainerCommandNUL is a command with a NUL byte, which no
	// program argument can hold.
	ErrContainerCommandNUL = errors.New("container_command has a NUL byte, which no program argument can hold")
)

// FirecrackerCommandJSON is argv as the KVM Firecracker runtime carries it:
// JSON with HTML escaping off (it would turn each < > & of a shell command
// into six bytes). nil for no command. It refuses, naming no argument, a
// command the guest could not run or the boot line could not carry. All
// three errors map to 400 through apihttp's default branch.
func FirecrackerCommandJSON(argv []string) ([]byte, error) {
	if len(argv) == 0 {
		return nil, nil
	}
	if argv[0] == "" {
		return nil, ErrContainerCommandNoProgram
	}
	for _, a := range argv {
		if strings.ContainsRune(a, 0) {
			return nil, ErrContainerCommandNUL
		}
	}
	var buf bytes.Buffer
	enc := json.NewEncoder(&buf)
	enc.SetEscapeHTML(false)
	if err := enc.Encode(argv); err != nil {
		return nil, fmt.Errorf("encode container_command: %w", err)
	}
	raw := bytes.TrimSuffix(buf.Bytes(), []byte("\n"))
	if len(raw) > MaxFirecrackerCommandJSONBytes {
		return nil, fmt.Errorf("container_command is %d bytes as JSON; a Firecracker VM takes at most %d, because it travels on the guest's boot line. Put a longer script in a file in the image and run that file",
			len(raw), MaxFirecrackerCommandJSONBytes)
	}
	return raw, nil
}

// ValidateFirecrackerCommand applies FirecrackerCommandJSON's rules to a
// create for runtime. Only the KVM Firecracker runtime has them here. Every
// other runtime takes the command as it is, except the Nitro backend:
// NormalizeConfidentialCreate applies the same rules to a create with the
// confidential field, and RefuseNitroDirectCommand refuses a command on
// any other firecracker-nitro create.
// A create that names a template and no runtime runs on KVM Firecracker
// (the service picks it), so it gets the rules too. An empty runtime
// without a template is the node's default, which only the node knows:
// the node's own check (Service.CreateSandbox) covers it.
func ValidateFirecrackerCommand(runtime, templateID string, argv []string) error {
	kvm := runtime == RuntimeFirecracker || (runtime == "" && strings.TrimSpace(templateID) != "")
	if len(argv) == 0 || !kvm {
		return nil
	}
	_, err := FirecrackerCommandJSON(argv)
	return err
}

// ErrorCodeContainerCommandUnsupported is the API code of a create whose
// container_command its sandbox would never run (HTTP 400): a
// firecracker-nitro create without the confidential field.
const ErrorCodeContainerCommandUnsupported = "container_command_unsupported"

// ErrContainerCommandUnsupported is that refusal (400,
// ErrorCodeContainerCommandUnsupported).
var ErrContainerCommandUnsupported = errors.New(ErrorCodeContainerCommandUnsupported)

// errNitroDirectCommand is RefuseNitroDirectCommand's refusal. It names
// the two ways to run the command, in words that fit every surface: the
// agent-sandbox API (kubectl) cannot set confidential, and only its KVM
// way applies there.
var errNitroDirectCommand = fmt.Errorf("%w: a %s sandbox without confidential runs no container_command, because its guest in direct mode starts none. Use a confidential create, whose measured guest runs the command, or runtime %q (KVM)",
	ErrContainerCommandUnsupported, RuntimeFirecrackerNitro, RuntimeFirecracker)

// RefuseNitroDirectCommand refuses a firecracker-nitro create without the
// confidential field that sets container_command (owner decision, 9 Dec
// 2026). Such a create runs only on a node in direct mode (placement keeps
// it off confidential nodes), and a direct-mode guest starts no command:
// the create used to answer 201 and the program never ran. A
// firecracker-nitro create names its runtime, since a node's default is
// never firecracker-nitro (config.Load refuses it), so the request alone
// decides. It reads req only: the router before placement and the node
// give the same answer.
func RefuseNitroDirectCommand(req *CreateSandboxRequest) error {
	if req == nil || len(req.ContainerCommand) == 0 || req.Confidential != nil ||
		strings.TrimSpace(req.Runtime) != RuntimeFirecrackerNitro {
		return nil
	}
	return errNitroDirectCommand
}
