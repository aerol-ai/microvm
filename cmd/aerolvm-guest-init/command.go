package main

import (
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"fmt"
	"strings"
)

// The program the sandbox runs (PCR16 cmd=). BOOT names the create's
// container_command, or none for the image's own Entrypoint and Cmd; the
// init measures it before anything of the sandbox exists, then runs
// exactly that. pkg/confidential (CommandEncoding, CommandText,
// CheckCommand) is the server's copy: this init imports the standard
// library only. pkg/confidential/testdata/command_vectors.json holds the
// vectors both copies' tests check, and integration-tests/safety keeps
// these constants equal to that package's.
const (
	// commandImage is cmd= for no container_command.
	commandImage = "image"
	// commandDomain starts the encoding (pkg/confidential CommandDomain).
	commandDomain   = "aerolvm-argv/1"
	maxCommandArgs  = 1024
	maxCommandBytes = 12 << 10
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

// checkCommand takes only a command the init can run as measured: at most
// maxCommandArgs arguments and maxCommandBytes in all, a program name,
// and no NUL byte (exec would end the argument there and run other bytes
// than the ones measured).
func checkCommand(argv []string) error {
	if len(argv) == 0 {
		return nil
	}
	if len(argv) > maxCommandArgs {
		return fmt.Errorf("command: %d arguments, at most %d", len(argv), maxCommandArgs)
	}
	if argv[0] == "" {
		return fmt.Errorf("command: the program's name is empty")
	}
	size := 0
	for i, a := range argv {
		if strings.IndexByte(a, 0) >= 0 {
			return fmt.Errorf("command: argument %d holds a NUL byte", i)
		}
		size += len(a)
	}
	if size > maxCommandBytes {
		return fmt.Errorf("command: %d bytes, at most %d", size, maxCommandBytes)
	}
	return nil
}
