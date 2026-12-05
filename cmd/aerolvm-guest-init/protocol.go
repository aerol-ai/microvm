package main

import (
	"bufio"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"os"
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
	// talks to. 1 answered ATTEST only. 2 adds BOOT: the host hands the
	// guest its sandbox (what to measure, its network, its disk and the
	// toolbox's files) here instead of on the kernel command line, so the
	// measured command line is the same for every sandbox. 3: the guest
	// builds the sandbox itself from an image drive it checks, on a disk it
	// encrypts, measures "aerolvm-image/2" with the agent's digest, and
	// starts the agent with the environment BOOT names. 4: BOOT measures
	// PCR16-19 (19: where the disk key lives) before the disk exists, and
	// a new DISK builds it, with a key from KMS released to the guest's
	// own key (or from the NSM, as 3 did); a cold start reopens the disk.
	// 5: BOOT names the program (command), PCR16 measures it
	// ("aerolvm-image/3 ... cmd= env=none"), and the agent starts it with
	// the image config's Env, WorkingDir and User. 6: BOOT may carry a
	// sealed env (sealed_env), measured in PCR16 (env=<its digest>), which
	// DISK opens with KMS and the agent gets in a memfd (envbox.go).
	protocolVersion = 6
	// maxNonce is the NSM's limit on a nonce, in bytes.
	maxNonce = 512
	// maxLine bounds one request line. A BOOT line, its config in base64,
	// is the longest (maxBootConfig). A longer line ends the connection
	// instead of growing a buffer.
	maxLine = 256 << 10
	// retryDelay is the wait between two dials of the parent. The guest
	// dials until the parent listens; once a second costs nothing.
	retryDelay = time.Second
	// ioTimeout bounds each read of the parent's next line and each write
	// of an answer. A parent that accepts the connection and then says
	// nothing cannot hold the guest: the connection is closed and the
	// guest dials again. The work between the two (a BOOT unpacks the
	// image) is not bounded here: the parent bounds its own wait.
	ioTimeout = 30 * time.Second
)

// conn is one connection to the parent: a stream with deadlines.
type conn interface {
	io.ReadWriteCloser
	SetDeadline(time.Time) error
}

// system is what the init needs from the machine. The real one makes
// system calls (sys_linux.go); the tests use a fake.
type system interface {
	// pid is the process ID: the init runs only as PID 1.
	pid() int
	// mount mounts /proc, /sys and /dev, and opens the console.
	mount() error
	// sysctl writes value to /proc/sys/<name> and returns what reading
	// the file back gives. A name the kernel has no sysctl for is an
	// error that is fs.ErrNotExist.
	sysctl(name, value string) (string, error)
	// console is where the init logs: the kernel's console once mounted.
	console() io.Writer
	// release is the running kernel's release (`uname -r`).
	release() string
	// dial connects to the parent instance on hostPort.
	dial() (conn, error)
	// nsm sends one raw request to /dev/nsm and returns its raw answer.
	nsm(req []byte) ([]byte, error)
	sleep(time.Duration)
	powerOff() error
	machine
}

// errNotInit stops the program anywhere but as a guest's first process:
// mounting over /proc, /sys and /dev of a running host would break it.
var errNotInit = errors.New("runs only as PID 1, the /init of the measured guest")

// errBootFailed ends a guest whose BOOT failed: it takes no other BOOT,
// so it powers off rather than wait for a parent that has given up.
var errBootFailed = errors.New("the sandbox's boot failed")

// guest is the init's state across connections. A sandbox is measured
// once: the PCRs only extend, and the init locks them after.
type guest struct {
	sys system
	// measuring is set once a BOOT got past its checks: another BOOT is
	// refused from then on, whatever happened to this one.
	measuring bool
	// measured: BOOT measured the sandbox; DISK may build it.
	measured bool
	measure  booted
	// booted: DISK built the sandbox. The init starts it once the parent
	// says DONE, with cfg's agent environment.
	booted bool
	cfg    bootConfig
	// agent is the agent DISK wrote and checked, open to read: start runs
	// it through this file.
	agent *os.File
	// env is the sealed env DISK opened (JSON), for start to hand the
	// agent; nil without one. It lives in this process's memory only.
	env []byte
}

// run mounts the guest's file systems, then serves the parent: it dials
// it, serves the connection until the parent closes it, and dials again.
// It tries `attempts` dials, or forever when attempts is negative (main).
// Once a BOOT has prepared the sandbox and the parent said DONE, it
// starts the sandbox (start), which returns only if that fails.
func run(s system, attempts int) error {
	if s.pid() != 1 {
		return errNotInit
	}
	if err := s.mount(); err != nil {
		return fmt.Errorf("mount: %w", err)
	}
	// First, before BOOT measures anything and long before any KMS call:
	// no kernel helper runs a program in this guest, and no module or
	// other kernel loads (boot.go).
	if err := lockKernel(s); err != nil {
		return fmt.Errorf("lock the kernel: %w", err)
	}
	log := s.console()
	hello := fmt.Sprintf("AEROLVM-GUEST-INIT %d %s", protocolVersion, s.release())
	fmt.Fprintf(log, "aerolvm-guest-init: kernel %s; dialing the parent on vsock port %d\n", s.release(), hostPort)
	g := &guest{sys: s}
	quiet := false
	for n := 0; attempts < 0 || n < attempts; n++ {
		c, err := s.dial()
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
		done, err := serve(c, hello, g.answer)
		if err != nil {
			fmt.Fprintf(log, "aerolvm-guest-init: connection: %v\n", err)
		}
		_ = c.Close()
		if done && g.booted {
			return start(s, g.agent, g.cfg, g.env)
		}
		if g.measuring && !g.booted {
			return errBootFailed
		}
	}
	return nil
}

// serve runs one connection. The guest sends its hello line, then answers
// each request line with one line, until the parent closes the connection
// or sends DONE (done is true then):
//
//	guest: AEROLVM-GUEST-INIT 6 <kernel release>
//	host:  ATTEST [<nonce in hex>]
//	guest: DOC <the NSM's raw CBOR answer, an Attestation, base64>   or   ERR <reason>
//	host:  BOOT <the sandbox's boot config, JSON in base64>   (boot.go)
//	guest: MEASURED <PCR16> <PCR17> <PCR18> <PCR19>, each in hex   or   ERR <reason>
//	host:  DISK [<the sandbox's token, sealed to the guest's key, base64>]
//	guest: READY [<the wrapped disk key, base64>]                  or   ERR <reason>
//	host:  DONE
//	guest: BYE
//
// ATTEST may come any number of times, before BOOT or after it (then the
// document carries PCR16-19, and until DISK the guest's key). Each read
// and write has ioTimeout.
func serve(c conn, hello string, answer func(string) string) (done bool, err error) {
	if err := c.SetDeadline(time.Now().Add(ioTimeout)); err != nil {
		return false, fmt.Errorf("set a deadline: %w", err)
	}
	if _, err := io.WriteString(c, hello+"\n"); err != nil {
		return false, err
	}
	r := bufio.NewReaderSize(c, maxLine+1)
	for {
		_ = c.SetDeadline(time.Now().Add(ioTimeout))
		raw, err := r.ReadSlice('\n')
		if errors.Is(err, bufio.ErrBufferFull) {
			return false, fmt.Errorf("a request line is longer than %d bytes", maxLine)
		}
		if errors.Is(err, os.ErrDeadlineExceeded) {
			return false, fmt.Errorf("the parent sent nothing for %s", ioTimeout)
		}
		if err != nil {
			// The parent closed the connection; a last line without its
			// newline is not a request.
			if errors.Is(err, io.EOF) {
				return false, nil
			}
			return false, err
		}
		line := strings.TrimRight(string(raw), "\r\n")
		reply := answer(line)
		// The deadline starts once the answer is ready: a BOOT's work can
		// take longer than ioTimeout.
		_ = c.SetDeadline(time.Now().Add(ioTimeout))
		if _, err := io.WriteString(c, reply+"\n"); err != nil {
			return false, err
		}
		if line == "DONE" {
			return true, nil
		}
	}
}

// answer is the reply to one request line.
func (g *guest) answer(line string) string {
	cmd, arg, _ := strings.Cut(line, " ")
	switch cmd {
	case "ATTEST":
		return attest(arg, g.sys.nsm, g.measure.pub)
	case "BOOT":
		return g.boot(arg)
	case "DISK":
		return g.disk(arg)
	case "DONE":
		return "BYE"
	default:
		return "ERR unknown request"
	}
}

// attest answers one ATTEST: the NSM's answer on the nonce, as it came,
// when it is an Attestation with a document. Any other answer (the NSM's
// {"Error": ...} among them) is ERR, so a DOC line always carries a
// document; the host checks the document itself either way. pub, the
// guest's own key from BOOT until DISK wiped it, goes in the document: a
// server seals the sandbox's token to it.
func attest(arg string, nsm func([]byte) ([]byte, error), pub []byte) string {
	nonce, err := hex.DecodeString(arg)
	if err != nil {
		return "ERR the nonce is not hex"
	}
	if len(nonce) > maxNonce {
		return fmt.Sprintf("ERR the nonce is longer than %d bytes", maxNonce)
	}
	answer, err := nsm(attestationRequest(nonce, pub))
	if err != nil {
		return "ERR nsm: " + err.Error()
	}
	fields, err := nsmAnswer(answer, "Attestation")
	if err != nil {
		return "ERR nsm: " + err.Error()
	}
	if doc, ok := fields["document"].([]byte); !ok || len(doc) == 0 {
		return "ERR nsm: the NSM's Attestation answer has no document"
	}
	return "DOC " + base64.StdEncoding.EncodeToString(answer)
}

// boot answers one BOOT: it reads the config, measures the sandbox into
// PCR16-19 and locks them, and brings up the network (boot.go bootGuest).
// A config that fails its checks changes nothing and may be sent again;
// once the measuring has begun, the guest takes no other BOOT.
func (g *guest) boot(arg string) string {
	if g.measuring {
		return "ERR this guest has already measured its sandbox; it takes one BOOT"
	}
	cfg, err := parseBootConfig(arg)
	if err != nil {
		return "ERR boot config: " + err.Error()
	}
	g.measuring = true
	b, err := bootGuest(g.sys, cfg)
	if err != nil {
		fmt.Fprintf(g.sys.console(), "aerolvm-guest-init: boot: %v\n", err)
		return "ERR " + err.Error()
	}
	g.measured, g.measure, g.cfg = true, b, cfg
	return fmt.Sprintf("MEASURED %x %x %x %x", b.pcrs[0], b.pcrs[1], b.pcrs[2], b.pcrs[3])
}

// disk answers one DISK: arg is the sandbox's token a server sealed to the
// guest's key (base64), when BOOT measured KMS; the guest builds the
// sandbox's disk (boot.go buildDisk) and answers READY, with the wrapped
// disk key the host keeps on a first boot with KMS. A DISK that fails ends
// the guest's boot: its disk is half made.
func (g *guest) disk(arg string) string {
	switch {
	case g.booted:
		return "ERR this guest has built its disk; it takes one DISK"
	case !g.measured:
		return "ERR DISK comes after a BOOT that measured the sandbox"
	}
	var sealed []byte
	if arg != "" {
		var err error
		if sealed, err = base64.StdEncoding.DecodeString(arg); err != nil {
			return "ERR the released token is not base64"
		}
	}
	g.measured = false // one try: a failure ends the boot
	agent, wrapped, env, err := buildDisk(g.sys, g.cfg, g.measure, sealed)
	// DISK made the guest's last KMS call, so its key has nothing left to
	// open. Wiped here, whatever DISK's outcome, it is gone long before
	// the root switch (start). Its public part goes too: a document made
	// after DISK names no key, so nothing is sealed to a key that is gone.
	wipeKey(g.measure.key)
	g.measure.key, g.measure.pub = nil, nil
	if err != nil {
		fmt.Fprintf(g.sys.console(), "aerolvm-guest-init: disk: %v\n", err)
		return "ERR " + err.Error()
	}
	g.booted, g.agent, g.env = true, agent, env
	if len(wrapped) == 0 {
		return "READY"
	}
	return "READY " + base64.StdEncoding.EncodeToString(wrapped)
}
