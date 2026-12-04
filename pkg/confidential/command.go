package confidential

import (
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"strings"
)

// The program a confidential guest runs is measured into PCR16 (cmd=), so
// root on the worker cannot change what runs in the guest: a guest told
// to run another command measures another PCR16, and no server releases
// its token (D12). The text names the command by the SHA-256 of one
// canonical encoding of its argv. The init (cmd/aerolvm-guest-init
// command.go) keeps its own copy of this encoding, as it imports the
// standard library only; testdata/command_vectors.json holds the vectors
// both sides' tests check, and integration-tests/safety keeps the
// constants equal.
const (
	// CommandImage is the text for a create with no container_command:
	// the guest runs the image's own Entrypoint and Cmd, which the
	// image's digest (digest=) already binds.
	CommandImage = "image"
	// CommandDomain starts the encoding, so these bytes are never taken
	// for another hash input. The /N is the encoding's version.
	CommandDomain = "aerolvm-argv/1"
	// MaxCommandArgs and MaxCommandBytes bound a confidential create's
	// container_command (CheckCommand): the command rides the guest's
	// BOOT line, whose JSON is at most 47 KiB, next to the agent's
	// environment and the resolver.
	MaxCommandArgs  = 1024
	MaxCommandBytes = 12 << 10
)

// ErrInvalidCommand is a container_command a confidential guest does not
// take.
var ErrInvalidCommand = errors.New("confidential: container_command")

// CommandEncoding is argv's canonical bytes: CommandDomain, then the
// number of arguments, then each argument's length and bytes, every
// number a 4-byte big-endian unsigned integer. Each argument is framed by
// its length, so no two argv lists share an encoding ("a b" is not "a",
// "b").
func CommandEncoding(argv []string) []byte {
	n := len(CommandDomain) + 4
	for _, a := range argv {
		n += 4 + len(a)
	}
	out := make([]byte, 0, n)
	out = append(out, CommandDomain...)
	out = binary.BigEndian.AppendUint32(out, uint32(len(argv)))
	for _, a := range argv {
		out = binary.BigEndian.AppendUint32(out, uint32(len(a)))
		out = append(out, a...)
	}
	return out
}

// CommandText is PCR16's cmd= for argv: CommandImage for none, else
// sha256:<hex> of CommandEncoding(argv).
func CommandText(argv []string) string {
	if len(argv) == 0 {
		return CommandImage
	}
	sum := sha256.Sum256(CommandEncoding(argv))
	return "sha256:" + hex.EncodeToString(sum[:])
}

// ImageText is PCR16's text: the image's digest, the agent's, and cmd=
// (CommandText).
func ImageText(image, agent, cmd string) string {
	return fmt.Sprintf(ImageMeasure, image, agent, cmd)
}

// CheckCommand refuses a container_command a confidential guest cannot
// run as given: more than MaxCommandArgs arguments or MaxCommandBytes in
// all, an empty program name, or a NUL byte (exec ends an argument there,
// so the guest would run other bytes than it measured).
func CheckCommand(argv []string) error {
	if len(argv) == 0 {
		return nil
	}
	if len(argv) > MaxCommandArgs {
		return fmt.Errorf("%w: %d arguments, at most %d on a confidential sandbox", ErrInvalidCommand, len(argv), MaxCommandArgs)
	}
	if argv[0] == "" {
		return fmt.Errorf("%w: the program's name (the first argument) is empty", ErrInvalidCommand)
	}
	size := 0
	for i, a := range argv {
		if strings.IndexByte(a, 0) >= 0 {
			return fmt.Errorf("%w: argument %d holds a NUL byte", ErrInvalidCommand, i)
		}
		size += len(a)
	}
	if size > MaxCommandBytes {
		return fmt.Errorf("%w: %d bytes, at most %d on a confidential sandbox", ErrInvalidCommand, size, MaxCommandBytes)
	}
	return nil
}
