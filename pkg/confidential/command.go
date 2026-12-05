package confidential

import (
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"fmt"
)

// The program a confidential guest runs is measured into PCR16 (cmd=), so
// root on the worker cannot change what runs in the guest: a guest told
// to run another command measures another PCR16, and no server releases
// its token (D12). The text names the command by the SHA-256 of one
// canonical encoding of its argv. The init (cmd/aerolvm-guest-init
// command.go) keeps its own copy of this encoding, as it imports the
// standard library only; testdata/command_vectors.json holds the vectors
// both sides' tests check, and integration-tests/safety keeps the
// constants equal. Which commands a guest takes is not decided here: a
// confidential guest takes the KVM backend's rules
// (models.FirecrackerCommandJSON), which the driver checks at create.
const (
	// CommandImage is the text for a create with no container_command:
	// the guest runs the image's own Entrypoint and Cmd, which the
	// image's digest (digest=) already binds.
	CommandImage = "image"
	// CommandDomain starts the encoding, so these bytes are never taken
	// for another hash input. The /N is the encoding's version.
	CommandDomain = "aerolvm-argv/1"
)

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

// ImageText is PCR16's text: the image's digest, the agent's, cmd=
// (CommandText) and env= (EnvText).
func ImageText(image, agent, cmd, env string) string {
	return fmt.Sprintf(ImageMeasure, image, agent, cmd, env)
}

// EnvText is PCR16's env= for a sealed env's digest: EnvNone for none.
func EnvText(digest string) string {
	if digest == "" {
		return EnvNone
	}
	return digest
}
