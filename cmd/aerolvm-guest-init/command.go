package main

import (
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"strings"
)

// The program the sandbox runs (PCR16 cmd=). BOOT names the create's
// container_command, or none for the image's own Entrypoint and Cmd; the
// init measures it before anything of the sandbox exists, then runs
// exactly that. pkg/confidential (CommandEncoding, CommandText) is the
// server's copy: this init imports the standard library only.
// pkg/confidential/testdata/command_vectors.json holds the vectors both
// copies' tests check, and integration-tests/safety keeps these constants
// equal to that package's. Which commands a create may name is the
// driver's check (pkg/models FirecrackerCommandJSON, the KVM backend's
// rules); BOOT's size bounds the rest.
const (
	// commandImage is cmd= for no container_command.
	commandImage = "image"
	// commandDomain starts the encoding (pkg/confidential CommandDomain).
	commandDomain = "aerolvm-argv/1"
)

// commandEncoding is argv's canonical bytes: commandDomain, the number of
// arguments, then each argument's length and bytes, every number a 4-byte
// big-endian unsigned integer.
func commandEncoding(argv []string) []byte {
	out := []byte(commandDomain)
	out = binary.BigEndian.AppendUint32(out, uint32(len(argv)))
	for _, a := range argv {
		out = binary.BigEndian.AppendUint32(out, uint32(len(a)))
		out = append(out, a...)
	}
	return out
}

// commandText is PCR16's cmd= for argv.
func commandText(argv []string) string {
	if len(argv) == 0 {
		return commandImage
	}
	sum := sha256.Sum256(commandEncoding(argv))
	return "sha256:" + hex.EncodeToString(sum[:])
}

// checkCommand takes only a command the init can run as measured: a
// program name, and no NUL byte (exec would end the argument there and
// run other bytes than the ones measured). The texts are pkg/models'
// (ErrContainerCommandNoProgram, ErrContainerCommandNUL).
func checkCommand(argv []string) error {
	if len(argv) == 0 {
		return nil
	}
	if argv[0] == "" {
		return errors.New("container_command[0] is empty; it names the program to run")
	}
	for _, a := range argv {
		if strings.IndexByte(a, 0) >= 0 {
			return errors.New("container_command has a NUL byte, which no program argument can hold")
		}
	}
	return nil
}
