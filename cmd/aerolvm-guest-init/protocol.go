package main

import (
	"bufio"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"strings"
	"time"
)

const (
	// hostCID is the parent instance's vsock address (VMADDR_CID_HOST).
	hostCID = 2
	// hostPort is the vsock port the guest dials on the parent. Firecracker
	// hands a guest's connection to port N to the Unix socket <uds_path>_N
	// next to the VM, so the parent listens there before the VM starts.
	hostPort = 5000
	// protocolVersion is the number in the hello line. A new request or
	// answer shape gets a new number, so a host can tell which init it
	// talks to.
	protocolVersion = 1
	// maxNonce is the NSM's limit on a nonce, in bytes.
	maxNonce = 512
	// maxLine bounds one request line: "ATTEST " and a nonce in hex. A
	// longer line ends the connection instead of growing a buffer.
	maxLine = len("ATTEST ") + 2*maxNonce
	// retryDelay is the wait between two dials of the parent. The guest
	// dials until the parent listens; once a second costs nothing.
	retryDelay = time.Second
)

// system is what the init needs from the machine. The real one makes
// system calls (sys_linux.go); the tests use a fake.
type system interface {
	// pid is the process ID: the init runs only as PID 1.
	pid() int
	// mount mounts /proc, /sys and /dev, and opens the console.
	mount() error
	// console is where the init logs: the kernel's console once mounted.
	console() io.Writer
	// release is the running kernel's release (`uname -r`).
	release() string
	// dial connects to the parent instance on hostPort.
	dial() (io.ReadWriteCloser, error)
	// nsm sends one raw request to /dev/nsm and returns its raw answer.
	nsm(req []byte) ([]byte, error)
	sleep(time.Duration)
	powerOff() error
}

// errNotInit stops the program anywhere but as a guest's first process:
// mounting over /proc, /sys and /dev of a running host would break it.
var errNotInit = errors.New("runs only as PID 1, the /init of the measured guest")

// run mounts the guest's file systems, then serves the parent: it dials
// it, serves the connection until the parent closes it, and dials again.
// It tries `attempts` dials, or forever when attempts is negative (main).
// Only a failed start ends it.
func run(s system, attempts int) error {
	if s.pid() != 1 {
		return errNotInit
	}
	if err := s.mount(); err != nil {
		return fmt.Errorf("mount: %w", err)
	}
	log := s.console()
	hello := fmt.Sprintf("AEROLVM-GUEST-INIT %d %s", protocolVersion, s.release())
	fmt.Fprintf(log, "aerolvm-guest-init: kernel %s; dialing the parent on vsock port %d\n", s.release(), hostPort)
	quiet := false
	for n := 0; attempts < 0 || n < attempts; n++ {
		conn, err := s.dial()
		if err != nil {
			// Log the first failure only: the parent may not listen yet,
			// and a line a second would flood the console.
			if !quiet {
				fmt.Fprintf(log, "aerolvm-guest-init: dial the parent: %v (trying again every %s)\n", err, retryDelay)
				quiet = true
			}
			s.sleep(retryDelay)
			continue
		}
		quiet = false
		if err := serve(conn, hello, s.nsm); err != nil {
			fmt.Fprintf(log, "aerolvm-guest-init: connection: %v\n", err)
		}
		_ = conn.Close()
	}
	return nil
}

// serve runs one connection. The guest sends its hello line, then answers
// each request line with one line, until the parent closes the connection
// or sends DONE:
//
//	guest: AEROLVM-GUEST-INIT 1 <kernel release>
//	host:  ATTEST [<nonce in hex>]
//	guest: DOC <the NSM's raw CBOR answer, base64>   or   ERR <reason>
//	host:  DONE
//	guest: BYE
func serve(rw io.ReadWriter, hello string, nsm func([]byte) ([]byte, error)) error {
	if _, err := io.WriteString(rw, hello+"\n"); err != nil {
		return err
	}
	r := bufio.NewReaderSize(rw, maxLine+1)
	for {
		raw, err := r.ReadSlice('\n')
		if errors.Is(err, bufio.ErrBufferFull) {
			return fmt.Errorf("a request line is longer than %d bytes", maxLine)
		}
		if err != nil {
			// The parent closed the connection; a last line without its
			// newline is not a request.
			if errors.Is(err, io.EOF) {
				return nil
			}
			return err
		}
		line := strings.TrimRight(string(raw), "\r\n")
		if _, err := io.WriteString(rw, answer(line, nsm)+"\n"); err != nil {
			return err
		}
		if line == "DONE" {
			return nil
		}
	}
}

// answer is the reply to one request line.
func answer(line string, nsm func([]byte) ([]byte, error)) string {
	cmd, arg, _ := strings.Cut(line, " ")
	switch cmd {
	case "ATTEST":
		nonce, err := hex.DecodeString(arg)
		if err != nil {
			return "ERR the nonce is not hex"
		}
		if len(nonce) > maxNonce {
			return fmt.Sprintf("ERR the nonce is longer than %d bytes", maxNonce)
		}
		doc, err := nsm(attestationRequest(nonce))
		if err != nil {
			return "ERR nsm: " + err.Error()
		}
		return "DOC " + base64.StdEncoding.EncodeToString(doc)
	case "DONE":
		return "BYE"
	default:
		return "ERR unknown request"
	}
}

// attestationRequest is the NSM's CBOR request for an attestation
// document, the same shape the SP-B spike's nsm-attest sent:
//
//	{"Attestation": {"user_data": null, "nonce": <nonce, or null when empty>, "public_key": null}}
//
// The next M3 step adds a public key, so KMS can answer to this guest only.
func attestationRequest(nonce []byte) []byte {
	r := []byte{0xA1} // a map with one pair
	r = cborText(r, "Attestation")
	r = append(r, 0xA3) // a map with three pairs
	r = cborText(r, "user_data")
	r = append(r, 0xF6) // null
	r = cborText(r, "nonce")
	if len(nonce) == 0 {
		r = append(r, 0xF6)
	} else {
		r = cborHead(r, 2, len(nonce))
		r = append(r, nonce...)
	}
	r = cborText(r, "public_key")
	return append(r, 0xF6)
}

func cborText(b []byte, s string) []byte {
	return append(cborHead(b, 3, len(s)), s...)
}

// cborHead appends a CBOR item head: the major type and a length. Lengths
// here are below 65536 (a nonce is at most maxNonce bytes).
func cborHead(b []byte, major byte, n int) []byte {
	switch {
	case n < 24:
		return append(b, major<<5|byte(n))
	case n < 256:
		return append(b, major<<5|24, byte(n))
	default:
		return append(b, major<<5|25, byte(n>>8), byte(n))
	}
}
