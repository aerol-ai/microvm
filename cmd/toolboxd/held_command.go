package main

// held_command.go is a Firecracker guest's main program: the create's
// container_command.
//
// In a container the engine starts toolboxd with the command as its
// arguments and the sandbox's env in its own, so toolboxd starts it at once
// (startUserCommand). A KVM Firecracker guest boots from a disk that never
// saw the create request. The host puts the command on the guest kernel's
// command line, toolboxd-init hands it here in heldCommandEnv
// (internal/runtime/firecracker guest_command.go), and the env comes later,
// over vsock (set_env). So the command is held until the host sends
// start_command, after set_env and adopt, and then starts with the
// sandbox's env, as it would in a container. It is the VM's form of a
// parked container's deferredCmd, which waits for its adopt frame.
//
// heldCommandEnv holds base64url (no padding) of the argv as JSON: the
// kernel and the init's shell carry it as one word, and it becomes an argv
// here, so no shell ever reads a byte of the command.
//
// The flag that it has started lives in the guest's memory, which a stopped
// VM's snapshot keeps: Start resumes the program where it was and never
// runs it a second time.
//
// A template snapshot clone or a warm-pool VM booted before its create, so
// it holds no command. With SB_FIRECRACKER_COMMAND_FROM_SNAPSHOT on, the
// host sends the argv as start_command's data instead (the boot word's JSON
// argv, under the same rules), and the agent takes it and starts it as it
// would the boot word's: same function, same env, same PID 1. It takes one
// only once it is adopted, once, never one that differs from the command it
// holds or started, and never on a confidential guest.

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"os"
	"slices"
	"strings"
)

// heldCommandEnv is where toolboxd-init puts the command it read from
// the kernel command line (aerolvm.cmd=).
const heldCommandEnv = "SB_HELD_COMMAND"

// defaultCommandPath is the PATH the held command gets when the sandbox's
// env sets none: the one Docker and containerd give a container whose image
// sets none. A VM's toolboxd has no PATH of its own (the kernel starts init
// with HOME and TERM only, and the init's shell exports none), and the
// image's ENV never reaches a VM, so without it no bare program name such
// as python3 would be found.
const defaultCommandPath = "/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin"

// errNoHeldCommand answers a start_command to an agent booted without a
// command. The host reads "no command" in it as a guest whose init is too
// old to pass one.
var errNoHeldCommand = errors.New("start_command: no command was passed to this agent at boot")

// startHeldCommandFn is a test seam.
var startHeldCommandFn = startHeldProgram

// heldCommandStarter is the part of the server start_command drives. argv is
// the op's command for an agent that booted without one; nil starts the one
// it booted with.
type heldCommandStarter interface {
	startHeldCommand(argv []string) (started bool, err error)
}

// errDeliveredToConfidential refuses a command sent over vsock to a
// confidential guest: it runs only the program its init measured.
var errDeliveredToConfidential = errors.New("start_command: a confidential guest runs only the program its init measured, never one sent over vsock")

// startCommandData is start_command's data for a guest that booted without
// the command.
type startCommandData struct {
	Argv []string `json:"argv"`
}

// decodeStartCommandData is the argv in start_command's data, or nil when the
// op has none. It holds the argv to the boot word's rules (a program name,
// no NUL byte), so a command reaches a warm VM only if it could have reached
// a cold one. Errors name no argument.
func decodeStartCommandData(raw json.RawMessage) ([]string, error) {
	trimmed := strings.TrimSpace(string(raw))
	if trimmed == "" || trimmed == "null" {
		return nil, nil
	}
	var d startCommandData
	if json.Unmarshal(raw, &d) != nil {
		return nil, errors.New(`start_command: data is not {"argv":[...]}`)
	}
	if len(d.Argv) == 0 || d.Argv[0] == "" {
		return nil, errors.New("start_command: no program to run")
	}
	for _, a := range d.Argv {
		if strings.ContainsRune(a, 0) {
			return nil, errors.New("start_command: an argument has a NUL byte")
		}
	}
	return d.Argv, nil
}

// takeHeldCommand reads the command from heldCommandEnv and removes the
// variable, so no child inherits it. No variable, no command.
//
// A confidential guest never holds one. Its measured init starts the agent
// with the program it measured into PCR16 as arguments
// (cmd/aerolvm-guest-init), and passes no SB_ name of anyone else's; a
// command from anywhere else is one the guest never measured, so it is
// refused, and start_command with it.
func takeHeldCommand() ([]string, error) {
	raw, ok := os.LookupEnv(heldCommandEnv)
	if !ok {
		return nil, nil
	}
	_ = os.Unsetenv(heldCommandEnv)
	if agentSettingsFromInit(os.Getenv) {
		return nil, errors.New("held command: a confidential guest runs only the program its init measured")
	}
	return decodeHeldCommand(raw)
}

// decodeHeldCommand turns the boot line's word back into an argv. Errors
// name no argument.
func decodeHeldCommand(encoded string) ([]string, error) {
	raw, err := base64.RawURLEncoding.DecodeString(strings.TrimSpace(encoded))
	if err != nil {
		return nil, errors.New("held command: not base64url")
	}
	var argv []string
	if json.Unmarshal(raw, &argv) != nil {
		return nil, errors.New("held command: not a JSON array of strings")
	}
	if len(argv) == 0 || argv[0] == "" {
		return nil, errors.New("held command: no program to run")
	}
	for _, a := range argv {
		if strings.ContainsRune(a, 0) {
			return nil, errors.New("held command: an argument has a NUL byte")
		}
	}
	return argv, nil
}

// startHeldCommand starts the held command, once. argv, when not nil, is the
// command for an agent that booted without one: it becomes the held command
// if there is none, and must be the same one if there is. A repeat (the
// host's re-send after a lost ack) reports started=false and no error. It
// refuses before the agent has a token: the host adopts the guest first, so
// a start before that is out of order and would run the command before the
// sandbox is set up.
func (s *server) startHeldCommand(argv []string) (bool, error) {
	if !s.servingRequests() {
		return false, errors.New("start_command: the agent has no identity yet; the host adopts it first")
	}
	if argv != nil && confidentialGuest() {
		return false, errDeliveredToConfidential
	}
	s.heldMu.Lock()
	defer s.heldMu.Unlock()
	switch {
	case s.heldErr != nil:
		return false, fmt.Errorf("start_command: %w", s.heldErr)
	case argv != nil && len(s.heldCmd) > 0 && !slices.Equal(argv, s.heldCmd):
		return false, errors.New("start_command: this agent holds another command")
	case argv != nil && len(s.heldCmd) == 0:
		s.heldCmd = slices.Clone(argv)
	}
	switch {
	case len(s.heldCmd) == 0:
		return false, errNoHeldCommand
	case s.heldStarted:
		return false, nil
	}
	s.heldStarted = true
	startHeldCommandFn(s.logger, s.heldCmd)
	return true, nil
}

// startHeldProgram starts argv as the main program with the sandbox env and
// a default PATH when that env has none. A program that cannot start is
// recorded as exited with 127 (startMainProgram), as on Docker; the sandbox
// runs on.
func startHeldProgram(logger *slog.Logger, argv []string) {
	env := childEnviron()
	if lastEnv(env, "PATH") == "" {
		env = append(env, "PATH="+defaultCommandPath)
	}
	startMainProgram(logger, argv, env, true)
}

// OnStartCommand starts the command the guest was booted with, or the one
// raw carries for a guest that booted without one.
func (h *quiesceHandler) OnStartCommand(_ context.Context, raw json.RawMessage) error {
	if h.command == nil {
		return errors.New("start_command: this agent cannot start a command")
	}
	argv, err := decodeStartCommandData(raw)
	if err == nil {
		var started bool
		if started, err = h.command.startHeldCommand(argv); err == nil {
			h.logger.Info("vsock: start_command applied", "started", started, "delivered", argv != nil)
			return nil
		}
	}
	h.logger.Warn("vsock: start_command refused", "error", err)
	return err
}
