package main

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"crypto/sha512"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"maps"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/aerol-ai/microvm/internal/cloudidentity"
	"github.com/aerol-ai/microvm/pkg/confidential"
)

func TestAttestationRequest(t *testing.T) {
	head := []byte("\xA1\x6BAttestation\xA3\x69user_data\xF6\x65nonce")
	tail := []byte("\x6Apublic_key\xF6")
	join := func(mid ...[]byte) []byte {
		return bytes.Join(append(append([][]byte{head}, mid...), tail), nil)
	}
	long := bytes.Repeat([]byte{7}, 300)
	for _, tc := range []struct {
		name  string
		nonce []byte
		want  []byte
	}{
		{"no nonce is null", nil, join([]byte{0xF6})},
		{"empty nonce is null", []byte{}, join([]byte{0xF6})},
		// The bytes the SP-B spike's nsm-attest sent, which /dev/nsm answered
		// with a document that checked to AWS's root.
		{"short nonce", []byte("spb-nonce"), join([]byte{0x49}, []byte("spb-nonce"))},
		{"24 bytes takes a length byte", bytes.Repeat([]byte{1}, 24), join([]byte{0x58, 24}, bytes.Repeat([]byte{1}, 24))},
		{"300 bytes takes two length bytes", long, join([]byte{0x59, 0x01, 0x2C}, long)},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if got := attestationRequest(tc.nonce, nil); !bytes.Equal(got, tc.want) {
				t.Errorf("attestationRequest(%q)\n got % x\nwant % x", tc.nonce, got, tc.want)
			}
		})
	}
	// The guest's own key goes in as a byte string.
	want := append(append(append([]byte(nil), head...), 0xF6), []byte("\x6Apublic_key\x43\x01\x02\x03")...)
	if got := attestationRequest(nil, []byte{1, 2, 3}); !bytes.Equal(got, want) {
		t.Errorf("with a key\n got % x\nwant % x", got, want)
	}
}

// fakeConn is a fake connection: the host's lines in, the guest's lines out.
type fakeConn struct {
	in          io.Reader
	out         bytes.Buffer
	failAt      int // fail the Nth write (1-based); 0 never
	writes      int
	closed      bool
	closeErr    error
	deadlines   int
	deadlineErr error
}

func (c *fakeConn) Read(p []byte) (int, error) { return c.in.Read(p) }

func (c *fakeConn) Write(p []byte) (int, error) {
	c.writes++
	if c.writes == c.failAt {
		return 0, errors.New("broken pipe")
	}
	return c.out.Write(p)
}

func (c *fakeConn) Close() error { c.closed = true; return c.closeErr }

func (c *fakeConn) SetDeadline(time.Time) error { c.deadlines++; return c.deadlineErr }

// timeoutReader answers every read with the deadline's error, as a polled
// file does once its deadline passed.
type timeoutReader struct{}

func (timeoutReader) Read([]byte) (int, error) { return 0, os.ErrDeadlineExceeded }

func TestServe(t *testing.T) {
	doc := attestationAnswer([]byte("a document"))
	docLine := "DOC " + base64.StdEncoding.EncodeToString(doc)
	nonce := bytes.Repeat([]byte{0xAB}, maxNonce)
	for _, tc := range []struct {
		name      string
		host      string
		in        io.Reader
		failAt    int
		nsmErr    error
		nsmAnswer []byte // what the NSM answers; nil is doc
		deadline  error
		wantOut   string
		wantDone  bool
		wantErr   string
		wantNonce [][]byte // the nonces /dev/nsm was asked for
	}{
		{name: "one document, then the parent closes", host: "ATTEST 0a0b\n",
			wantOut: "HELLO\n" + docLine + "\n", wantNonce: [][]byte{{0x0a, 0x0b}}},
		{name: "no nonce", host: "ATTEST\nATTEST \n",
			wantOut: "HELLO\n" + docLine + "\n" + docLine + "\n", wantNonce: [][]byte{nil, nil}},
		{name: "the longest nonce", host: "ATTEST " + hex.EncodeToString(nonce) + "\n",
			wantOut: "HELLO\n" + docLine + "\n", wantNonce: [][]byte{nonce}},
		{name: "a nonce of 513 bytes", host: "ATTEST " + hex.EncodeToString(append(nonce, 1)) + "\n",
			wantOut: "HELLO\nERR the nonce is longer than 512 bytes\n"},
		{name: "not hex", host: "ATTEST zz\n", wantOut: "HELLO\nERR the nonce is not hex\n"},
		{name: "the NSM fails", host: "ATTEST 01\n", nsmErr: errors.New("ioctl: no such device"),
			wantOut: "HELLO\nERR nsm: ioctl: no such device\n", wantNonce: [][]byte{{1}}},
		// The NSM's own error answer is not a document: never a DOC line.
		{name: "the NSM answers an error", host: "ATTEST 01\n", nsmAnswer: cborText([]byte{0xA1, 0x65, 'E', 'r', 'r', 'o', 'r'}, "InvalidArgument"),
			wantOut: "HELLO\nERR nsm: the NSM answered error InvalidArgument\n", wantNonce: [][]byte{{1}}},
		{name: "the NSM answers an Attestation with no document", host: "ATTEST 01\n",
			nsmAnswer: append(cborText([]byte{0xA1, 0x6B, 'A', 't', 't', 'e', 's', 't', 'a', 't', 'i', 'o', 'n', 0xA1}, "public_key"), 0xF6),
			wantOut:   "HELLO\nERR nsm: the NSM's Attestation answer has no document\n", wantNonce: [][]byte{{1}}},
		{name: "the NSM answers the bare name Attestation", host: "ATTEST 01\n", nsmAnswer: cborText(nil, "Attestation"),
			wantOut: "HELLO\nERR nsm: the NSM's Attestation answer has no document\n", wantNonce: [][]byte{{1}}},
		{name: "the NSM answers another variant", host: "ATTEST 01\n", nsmAnswer: cborText(nil, "LockPCR"),
			wantOut: "HELLO\nERR nsm: the NSM did not answer Attestation\n", wantNonce: [][]byte{{1}}},
		{name: "the NSM answers an empty document", host: "ATTEST 01\n", nsmAnswer: attestationAnswer(nil),
			wantOut: "HELLO\nERR nsm: the NSM's Attestation answer has no document\n", wantNonce: [][]byte{{1}}},
		{name: "the NSM answers no CBOR", host: "ATTEST 01\n", nsmAnswer: []byte{0xA1, 0x6B, 'A', 't', 't'},
			wantOut: "HELLO\nERR nsm: the NSM's answer is not CBOR: cut short\n", wantNonce: [][]byte{{1}}},
		{name: "an unknown request, then CRLF lines", host: "HELLO\r\nATTEST 01\r\n",
			wantOut: "HELLO\nERR unknown request\n" + docLine + "\n", wantNonce: [][]byte{{1}}},
		{name: "DONE ends the connection", host: "DONE\nATTEST 01\n", wantOut: "HELLO\nBYE\n", wantDone: true},
		{name: "a last line without a newline is not a request", host: "ATTEST 01",
			wantOut: "HELLO\n"},
		{name: "a line too long", host: strings.Repeat("A", maxLine+1) + "\n",
			wantOut: "HELLO\n", wantErr: "longer than"},
		{name: "the hello cannot be sent", host: "ATTEST\n", failAt: 1, wantErr: "broken pipe"},
		{name: "an answer cannot be sent", host: "ATTEST\n", failAt: 2, wantOut: "HELLO\n",
			wantErr: "broken pipe", wantNonce: [][]byte{nil}},
		{name: "a parent that says nothing times out", in: timeoutReader{}, wantOut: "HELLO\n",
			wantErr: "the parent sent nothing for 30s"},
		{name: "a read error ends the connection", in: io.MultiReader(strings.NewReader("ATT"), errReader{}),
			wantOut: "HELLO\n", wantErr: "connection reset"},
		{name: "no deadline, no talk", host: "ATTEST\n", deadline: errors.New("not pollable"),
			wantErr: "set a deadline: not pollable"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			in := tc.in
			if in == nil {
				in = strings.NewReader(tc.host)
			}
			c := &fakeConn{in: in, failAt: tc.failAt, deadlineErr: tc.deadline}
			var got [][]byte
			g := &guest{sys: &fakeSystem{nsmFn: func(req []byte) ([]byte, error) {
				got = append(got, nonceOf(t, req))
				if tc.nsmAnswer != nil {
					return tc.nsmAnswer, tc.nsmErr
				}
				return doc, tc.nsmErr
			}}}
			done, err := serve(c, "HELLO", g.answer)
			if (err != nil) != (tc.wantErr != "") || (err != nil && !strings.Contains(err.Error(), tc.wantErr)) {
				t.Fatalf("serve error = %v, want %q", err, tc.wantErr)
			}
			if done != tc.wantDone {
				t.Errorf("done = %v, want %v", done, tc.wantDone)
			}
			if c.out.String() != tc.wantOut {
				t.Errorf("guest wrote %q, want %q", c.out.String(), tc.wantOut)
			}
			if len(got) != len(tc.wantNonce) {
				t.Fatalf("asked the NSM %d times, want %d", len(got), len(tc.wantNonce))
			}
			for i := range got {
				if !bytes.Equal(got[i], tc.wantNonce[i]) {
					t.Errorf("request %d nonce = % x, want % x", i, got[i], tc.wantNonce[i])
				}
			}
			// Every read and write is bounded: a deadline before each.
			if tc.deadline == nil && tc.failAt != 1 && c.deadlines < 2 {
				t.Errorf("set %d deadlines", c.deadlines)
			}
		})
	}
}

type errReader struct{}

func (errReader) Read([]byte) (int, error) { return 0, errors.New("connection reset") }

// attestationAnswer is the NSM's answer to an Attestation request:
// {"Attestation": {"document": doc}}.
func attestationAnswer(doc []byte) []byte {
	r := cborText([]byte{0xA1}, "Attestation")
	r = cborText(append(r, 0xA1), "document")
	return cborBytes(r, doc)
}

// fakeDocLine is the DOC line for fakeNSM's document.
var fakeDocLine = "DOC " + base64.StdEncoding.EncodeToString(attestationAnswer([]byte{1}))

// nonceOf reads the nonce out of a request attestationRequest made: nil
// when it carries null.
func nonceOf(t *testing.T, req []byte) []byte {
	t.Helper()
	v, _, err := cborDecode(req, 0)
	m, _ := v.(map[string]any)
	fields, ok := m["Attestation"].(map[string]any)
	if err != nil || !ok {
		t.Fatalf("not an attestation request: % x", req)
	}
	nonce, _ := fields["nonce"].([]byte)
	return nonce
}

// fakeSystem plays the machine for run, BOOT and the start. Its NSM keeps
// PCRs the way the real one does (fakeNSM) unless nsmFn replaces it; its
// netlink acknowledges every request unless netlinkFn replaces it.
type fakeSystem struct {
	pidVal    int
	mountErr  error
	log       bytes.Buffer
	dials     []error // one entry per dial: nil connects
	conns     []*fakeConn
	host      string // what the parent sends on each connection
	sleeps    []time.Duration
	closeErrs error

	nsmFn  func([]byte) ([]byte, error)
	nsmLog []string // the variant of each NSM request
	pcrs   map[int][]byte
	locked map[int]bool
	// nsmPub is the public key the last attestation request carried, and
	// nsmDoc the document answered with it.
	nsmPub []byte
	nsmDoc []byte

	resolved    string // the initramfs's resolv.conf
	resolverErr error

	linksFn     func() ([]link, error)
	netlinkFn   func([]byte) ([]byte, error)
	netlinkReqs [][]byte
	// drives is each drive's bytes by device; driveErrs, per device, the
	// errors its next opens answer first.
	drives     map[string][]byte
	driveErrs  map[string][]error
	sectorsErr error
	cryptErr   error
	crypted    string // the device and key of the last cryptDisk
	cryptKey   []byte
	mkfsErr    error
	mkfsd      string
	rootErr    error // mountRoot's answer
	mounted    string
	switchErr  error
	switched   bool
	// onSwitch runs when the root switches, to look at what the init
	// still holds then.
	onSwitch func()
	execErr  error
	execd    []string
	execEnv  []string
	execDir  string
	execBody []byte // the bytes of the file exec ran
	// execHandoff and execHandoffLocked are PCR20 and its lock when exec
	// ran.
	execHandoff       []byte
	execHandoffLocked bool
	// handoff is every step whose order keeps KMS from the sandbox's
	// code: each kernel lock set (by its sysctl), each PCR20 extend (by
	// its text), the lock, each document (by PCR20's value then), the
	// sealed env's memfd, the root switch and exec.
	handoff []string
	// sysctls are the sysctls the kernel has, by name, as written last;
	// a name not here is one the kernel lacks. sysctlFn replaces sysctl's
	// answer.
	sysctls  map[string]string
	sysctlFn func(name, value string) (string, error)
	// envFileErr is envFile's answer; envFiled is the env it was given.
	envFileErr error
	envFiled   []byte
}

// guestKernelSysctls are the guest kernel's sysctls that lockKernel sets,
// as the kernel boots with them.
func guestKernelSysctls() map[string]string {
	return map[string]string{
		"kernel/hotplug": "/sbin/hotplug\n", "kernel/modprobe": "/sbin/modprobe\n",
		"kernel/modules_disabled": "0\n", "kernel/kexec_load_disabled": "0\n",
	}
}

func (f *fakeSystem) pid() int     { return f.pidVal }
func (f *fakeSystem) mount() error { return f.mountErr }

// sysctl keeps value as the kernel would and answers it back. Unless a
// test sets sysctls, the kernel has the guest kernel's four, set as a
// kernel boots: the two helpers' paths, and modules and kexec on.
func (f *fakeSystem) sysctl(name, value string) (string, error) {
	f.handoff = append(f.handoff, "set "+name)
	if f.sysctlFn != nil {
		return f.sysctlFn(name, value)
	}
	if f.sysctls == nil {
		f.sysctls = guestKernelSysctls()
	}
	if _, ok := f.sysctls[name]; !ok {
		return "", fs.ErrNotExist
	}
	f.sysctls[name] = value
	return value, nil
}
func (f *fakeSystem) console() io.Writer { return &f.log }
func (f *fakeSystem) release() string    { return "6.18.62" }
func (f *fakeSystem) dial() (conn, error) {
	err := f.dials[0]
	f.dials = f.dials[1:]
	if err != nil {
		return nil, err
	}
	c := &fakeConn{in: strings.NewReader(f.host), closeErr: f.closeErrs}
	f.conns = append(f.conns, c)
	return c, nil
}
func (f *fakeSystem) sleep(d time.Duration) { f.sleeps = append(f.sleeps, d) }
func (f *fakeSystem) powerOff() error       { return nil }

func (f *fakeSystem) nsm(req []byte) ([]byte, error) {
	v, _, err := cborDecode(req, 0)
	if err == nil {
		if m, ok := v.(map[string]any); ok {
			for k := range m {
				f.nsmLog = append(f.nsmLog, k)
			}
		}
		if name, ok := v.(string); ok {
			f.nsmLog = append(f.nsmLog, name)
		}
	}
	if f.nsmFn != nil {
		return f.nsmFn(req)
	}
	return f.fakeNSM(req)
}

// lockedPCRs are the PCRs a document lists now: the locked ones ("map of
// all locked PCRs at the moment the attestation document was generated",
// aws-nitro-enclaves-nsm-api docs/attestation_process.md). PCR0-15 are
// the Nitro System's, locked from the start (zeros here); the rest are
// the ones the init locked. An open PCR is left out, extended or not.
func (f *fakeSystem) lockedPCRs() map[int][]byte {
	pcrs := map[int][]byte{}
	for i := range 16 {
		pcrs[i] = make([]byte, 48)
	}
	for i, locked := range f.locked {
		if locked {
			pcrs[i] = f.pcrs[i]
			if pcrs[i] == nil {
				pcrs[i] = make([]byte, 48)
			}
		}
	}
	return pcrs
}

// fakeNSM answers as the NSM does: Attestation with a document of the
// locked PCRs (lockedPCRs), ExtendPCR with SHA-384(old || data) (refused
// once locked), LockPCR with its name, GetRandom with 256 bytes.
func (f *fakeSystem) fakeNSM(req []byte) ([]byte, error) {
	if f.pcrs == nil {
		f.pcrs, f.locked = map[int][]byte{}, map[int]bool{}
	}
	v, _, err := cborDecode(req, 0)
	if err != nil {
		return nil, err
	}
	if v == "GetRandom" {
		return getRandomAnswer(bytes.Repeat([]byte{0x5A}, 256)), nil
	}
	m := v.(map[string]any)
	if a, ok := m["Attestation"].(map[string]any); ok {
		pcrs := f.lockedPCRs()
		if v, listed := pcrs[handoffPCR]; listed {
			f.handoff = append(f.handoff, "document with PCR20 "+handoffState(v))
		} else {
			f.handoff = append(f.handoff, "document without PCR20")
		}
		pub, _ := a["public_key"].([]byte)
		if pub == nil {
			return attestationAnswer([]byte{1}), nil
		}
		f.nsmPub, f.nsmDoc = pub, coseDoc(time.Now(), pub, pcrs)
		return attestationAnswer(f.nsmDoc), nil
	}
	if e, ok := m["ExtendPCR"].(map[string]any); ok {
		i := int(e["index"].(uint64))
		if i == handoffPCR {
			f.handoff = append(f.handoff, "extend "+handoffText(e["data"].([]byte)))
		}
		if f.locked[i] {
			return cborText([]byte{0xA1, 0x65, 'E', 'r', 'r', 'o', 'r'}, "ReadOnlyIndex"), nil
		}
		old := f.pcrs[i]
		if old == nil {
			old = make([]byte, 48)
		}
		sum := sha512.Sum384(append(append([]byte(nil), old...), e["data"].([]byte)...))
		f.pcrs[i] = sum[:]
		return cborBytes(cborText([]byte{0xA1, 0x69, 'E', 'x', 't', 'e', 'n', 'd', 'P', 'C', 'R', 0xA1}, "data"), sum[:]), nil
	}
	if l, ok := m["LockPCR"].(map[string]any); ok {
		if l["index"] == uint64(handoffPCR) {
			f.handoff = append(f.handoff, "lock")
		}
		f.locked[int(l["index"].(uint64))] = true
		return cborText(nil, "LockPCR"), nil
	}
	return nil, fmt.Errorf("fake NSM: unknown request %v", m)
}

// handoffState names a PCR20 value: unextended, after the hand-off's
// extend, or another.
func handoffState(v []byte) string {
	switch {
	case v == nil || bytes.Equal(v, make([]byte, 48)):
		return "unextended"
	case bytes.Equal(v, handoffValue(handoffRun)):
		return "run"
	}
	return "other"
}

// handoffText names the text an extend's SHA-384 is of.
func handoffText(sum []byte) string {
	if s := sha512.Sum384([]byte(handoffRun)); bytes.Equal(sum, s[:]) {
		return handoffRun
	}
	return "another text"
}

// nsmFailPCR makes the NSM answer answer, err to one kind of request
// (ExtendPCR, LockPCR) for PCR index, and the rest as fakeNSM does.
func nsmFailPCR(f *fakeSystem, kind string, index int, answer []byte, err error) func([]byte) ([]byte, error) {
	return func(req []byte) ([]byte, error) {
		v, _, _ := cborDecode(req, 0)
		if m, ok := v.(map[string]any); ok {
			if r, ok := m[kind].(map[string]any); ok && r["index"] == uint64(index) {
				return answer, err
			}
		}
		return f.fakeNSM(req)
	}
}

func (f *fakeSystem) links() ([]link, error) {
	if f.linksFn != nil {
		return f.linksFn()
	}
	return []link{{name: "lo", index: 1}, {name: "eth0", index: 2, mac: "02:00:00:00:00:03"}}, nil
}

func (f *fakeSystem) netlink(req []byte) ([]byte, error) {
	f.netlinkReqs = append(f.netlinkReqs, req)
	if f.netlinkFn != nil {
		return f.netlinkFn(req)
	}
	return ackFor(req, 0), nil
}

func (f *fakeSystem) openDrive(device string) (io.ReadCloser, error) {
	if errs := f.driveErrs[device]; len(errs) > 0 {
		f.driveErrs[device] = errs[1:]
		if errs[0] != nil {
			return nil, errs[0]
		}
	}
	raw, ok := f.drives[device]
	if !ok {
		return nil, fs.ErrNotExist
	}
	return io.NopCloser(bytes.NewReader(raw)), nil
}

func (f *fakeSystem) diskSectors(string) (uint64, error) { return 2097152, f.sectorsErr }

func (f *fakeSystem) cryptDisk(device string, sectors uint64, key []byte) (string, error) {
	f.crypted, f.cryptKey = device, append([]byte(nil), key...)
	if f.cryptErr != nil {
		return "", f.cryptErr
	}
	return "dm-0", nil
}

func (f *fakeSystem) mkfs(device string) error { f.mkfsd = device; return f.mkfsErr }

func (f *fakeSystem) mountRoot(device string) error {
	if f.rootErr != nil {
		return f.rootErr
	}
	f.mounted = device
	return nil
}

func (f *fakeSystem) switchRoot() error {
	f.handoff = append(f.handoff, "switch root")
	f.switched = true
	if f.onSwitch != nil {
		f.onSwitch()
	}
	return f.switchErr
}

func (f *fakeSystem) resolver(conf string) error { f.resolved = conf; return f.resolverErr }

// envFile keeps a copy of env; the agent's memfd is number 3.
func (f *fakeSystem) envFile(env []byte) (int, error) {
	f.handoff = append(f.handoff, "env file")
	if f.envFileErr != nil {
		return -1, f.envFileErr
	}
	f.envFiled = append([]byte(nil), env...)
	return 3, nil
}

func (f *fakeSystem) exec(agent *os.File, argv, env []string, dir string) error {
	body, err := io.ReadAll(io.NewSectionReader(agent, 0, maxAgent))
	if err != nil {
		return err
	}
	f.execBody, f.execd, f.execEnv, f.execDir = body, argv, env, dir
	f.execHandoff, f.execHandoffLocked = f.pcrs[handoffPCR], f.locked[handoffPCR]
	f.handoff = append(f.handoff, "exec")
	if f.execErr == nil {
		return errors.New("fake exec returned")
	}
	return f.execErr
}

// ackFor is the kernel's answer to a netlink request: an NLMSG_ERROR with
// errno (0: the acknowledgement), then the request's header.
func ackFor(req []byte, errno int32) []byte {
	m := make([]byte, 36)
	binary.NativeEndian.PutUint32(m[0:], 36)
	binary.NativeEndian.PutUint16(m[4:], nlmsgError)
	copy(m[8:12], req[8:12])
	binary.NativeEndian.PutUint32(m[16:], uint32(-errno))
	copy(m[20:], req[:16])
	return m
}

func TestRun(t *testing.T) {
	refused := errors.New("connection refused")
	t.Run("not PID 1: touches nothing", func(t *testing.T) {
		f := &fakeSystem{pidVal: 42, mountErr: errors.New("must not mount")}
		if err := run(f, 1); !errors.Is(err, errNotInit) {
			t.Fatalf("run = %v, want errNotInit", err)
		}
	})
	t.Run("a failed mount ends it", func(t *testing.T) {
		f := &fakeSystem{pidVal: 1, mountErr: errors.New("EPERM")}
		if err := run(f, 1); err == nil || !strings.Contains(err.Error(), "mount: EPERM") {
			t.Fatalf("run = %v, want the mount error", err)
		}
	})
	t.Run("dials until the parent listens, then serves", func(t *testing.T) {
		f := &fakeSystem{pidVal: 1, dials: []error{refused, refused, nil, refused, nil}, host: "ATTEST 01\nDONE\n",
			closeErrs: errors.New("already closed")}
		if err := run(f, 5); err != nil {
			t.Fatal(err)
		}
		if len(f.conns) != 2 || len(f.nsmLog) != 2 {
			t.Fatalf("served %d connections and %d requests, want 2 and 2", len(f.conns), len(f.nsmLog))
		}
		for i, c := range f.conns {
			if !c.closed {
				t.Errorf("connection %d left open", i)
			}
			if !strings.HasPrefix(c.out.String(), "AEROLVM-GUEST-INIT 6 6.18.62\n"+fakeDocLine+"\nBYE\n") {
				t.Errorf("connection %d got %q", i, c.out.String())
			}
		}
		// DONE without a BOOT starts nothing: the init dials again.
		if f.switched || f.execd != nil {
			t.Error("a DONE with no BOOT started the sandbox")
		}
		if len(f.sleeps) != 3 || f.sleeps[0] != retryDelay {
			t.Errorf("slept %v, want three waits of %s", f.sleeps, retryDelay)
		}
		log := f.log.String()
		if !strings.Contains(log, "kernel 6.18.62; dialing the parent on vsock port 5000") {
			t.Errorf("no start line in the log:\n%s", log)
		}
		// One line per run of failures, not one per dial.
		if n := strings.Count(log, "dial the parent: connection refused"); n != 2 {
			t.Errorf("logged %d dial failures, want 2 (one per run of failures):\n%s", n, log)
		}
	})
	t.Run("a broken connection is logged and dialed again", func(t *testing.T) {
		f := &fakeSystem{pidVal: 1, dials: []error{nil, nil}, host: strings.Repeat("A", maxLine+1) + "\n"}
		if err := run(f, 2); err != nil {
			t.Fatal(err)
		}
		if n := strings.Count(f.log.String(), "connection: a request line is longer than"); n != 2 {
			t.Errorf("logged %d broken connections, want 2:\n%s", n, f.log.String())
		}
	})
	t.Run("BOOT, ATTEST, DISK, DONE: the sandbox starts", func(t *testing.T) {
		f := bootSystem(t)
		f.pidVal, f.dials, f.host = 1, []error{nil}, "BOOT "+bootArg(t, goodConfig())+"\nATTEST 01\nDISK\nDONE\n"
		err := run(f, 1)
		if err == nil || !strings.Contains(err.Error(), "run /usr/local/bin/toolboxd: fake exec returned") {
			t.Fatalf("run = %v, want the start's exec", err)
		}
		out := f.conns[0].out.String()
		want := fmt.Sprintf("AEROLVM-GUEST-INIT 6 6.18.62\nMEASURED %s\n"+fakeDocLine+"\nREADY\nBYE\n", wantPCRs(goodConfig()))
		if out != want {
			t.Errorf("guest wrote %q, want %q", out, want)
		}
		wantEnv := "HOME=/ TERM=linux " + agentPATH + " SB_TOOLBOX_PROFILE=open SB_TOOLBOX_PORT=2280 SB_TOOLBOX_TOKEN=t"
		if !f.switched || strings.Join(f.execd, " ") != agentPath || strings.Join(f.execEnv, " ") != wantEnv ||
			!bytes.Equal(f.execBody, fixtureAgent) {
			t.Errorf("start: switched %v, exec %q (argv %v) with %v", f.switched, f.execBody, f.execd, f.execEnv)
		}
		if !strings.Contains(f.log.String(), "starting the sandbox (/usr/local/bin/toolboxd, program cmd=image, 0 arguments)") {
			t.Errorf("no start line:\n%s", f.log.String())
		}
	})
	t.Run("a connection lost after DISK, before DONE: nothing starts, BOOT is not taken again", func(t *testing.T) {
		f := bootSystem(t)
		f.pidVal, f.dials, f.host = 1, []error{nil, nil}, "BOOT "+bootArg(t, goodConfig())+"\nDISK\n"
		if err := run(f, 2); err != nil {
			t.Fatalf("run = %v; with no DONE nothing starts", err)
		}
		if f.switched {
			t.Error("the sandbox started with no DONE")
		}
		// The second connection's BOOT is refused: the PCRs are measured.
		if got := f.conns[1].out.String(); !strings.Contains(got, "ERR this guest has already measured its sandbox") {
			t.Errorf("second connection got %q", got)
		}
	})
	t.Run("a failed DISK powers the guest off: it takes no other", func(t *testing.T) {
		f := bootSystem(t)
		f.drives["vdb"] = []byte("not a tar")
		f.pidVal, f.dials, f.host = 1, []error{nil, nil}, "BOOT "+bootArg(t, goodConfig())+"\nDISK\n"
		if err := run(f, 2); !errors.Is(err, errBootFailed) {
			t.Fatalf("run = %v, want errBootFailed", err)
		}
		if len(f.conns) != 1 || !strings.Contains(f.conns[0].out.String(), "ERR the image: ") {
			t.Fatalf("connections %d, out %q", len(f.conns), f.conns[0].out.String())
		}
		if !strings.Contains(f.log.String(), "aerolvm-guest-init: disk: the image: ") {
			t.Errorf("the disk's error is not on the console:\n%s", f.log.String())
		}
	})
	t.Run("a connection lost after BOOT, before DISK: the boot cannot end, the guest powers off", func(t *testing.T) {
		f := bootSystem(t)
		f.pidVal, f.dials, f.host = 1, []error{nil, nil}, "BOOT "+bootArg(t, goodConfig())+"\n"
		if err := run(f, 2); !errors.Is(err, errBootFailed) || len(f.conns) != 1 {
			t.Fatalf("run = %v after %d connections", err, len(f.conns))
		}
	})
}

// The test image every BOOT here boots: one layer, the agent last.
var (
	fixtureAgent = []byte("#!/the agent\n")
	fixtureDrive []byte
	fixtureImage string // its manifest digest
)

func init() {
	var layer bytes.Buffer
	z := gzip.NewWriter(&layer)
	w := tar.NewWriter(z)
	_ = w.WriteHeader(&tar.Header{Name: "etc/os-release", Typeflag: tar.TypeReg, Mode: 0o644, Size: 8})
	_, _ = w.Write([]byte("ID=test\n"))
	_ = w.Close()
	_ = z.Close()
	config := []byte(`{"os":"linux"}`)
	manifest, _ := json.Marshal(imageManifest{SchemaVersion: 2, MediaType: mediaOCIManifest,
		Config: descriptor{MediaType: mediaOCIConfig, Digest: digestOf(config), Size: int64(len(config))},
		Layers: []descriptor{{MediaType: mediaOCILayerGzip, Digest: digestOf(layer.Bytes()), Size: int64(layer.Len())}}})
	fixtureImage = digestOf(manifest)
	var drive bytes.Buffer
	dw := tar.NewWriter(&drive)
	for _, e := range []struct {
		name string
		body []byte
	}{{driveManifest, manifest}, {driveConfig, config}, {driveLayer, layer.Bytes()}, {driveAgent, fixtureAgent}} {
		_ = dw.WriteHeader(&tar.Header{Name: e.name, Typeflag: tar.TypeReg, Mode: 0o444, Size: int64(len(e.body))})
		_, _ = dw.Write(e.body)
	}
	_ = dw.Close()
	fixtureDrive = drive.Bytes()
}

// bootSystem is a fake guest with an empty disk (vda), the fixture's image
// drive (vdb) and a fresh folder as the sandbox's root.
func bootSystem(t *testing.T) *fakeSystem {
	t.Helper()
	old := newRoot
	newRoot = t.TempDir()
	t.Cleanup(func() { newRoot = old })
	return &fakeSystem{drives: map[string][]byte{"vda": nil, "vdb": fixtureDrive}, driveErrs: map[string][]error{}}
}

// bootArg is a BOOT line's argument for cfg.
func bootArg(t *testing.T, cfg map[string]any) string {
	t.Helper()
	var b strings.Builder
	b.WriteString("{")
	first := true
	for _, k := range []string{"sandbox_id", "owner", "image", "agent", "profile", "network", "disk", "image_drive", "agent_env", "resolv_conf", "kms", "wrapped_key", "command", "sealed_env", "extra"} {
		v, ok := cfg[k]
		if !ok {
			continue
		}
		if !first {
			b.WriteString(",")
		}
		first = false
		fmt.Fprintf(&b, "%q:%s", k, jsonOf(t, v))
	}
	b.WriteString("}")
	return base64.StdEncoding.EncodeToString([]byte(b.String()))
}

func jsonOf(t *testing.T, v any) string {
	t.Helper()
	raw, err := json.Marshal(v)
	if err != nil {
		t.Fatal(err)
	}
	return string(raw)
}

func goodConfig() map[string]any {
	return map[string]any{
		"sandbox_id": "sb-7Kq_x", "owner": "team:acme", "image": fixtureImage, "agent": digestOf(fixtureAgent), "profile": "open",
		"network": map[string]string{"mac": "02:00:00:00:00:03", "address": "172.16.0.2/30", "gateway": "172.16.0.1"},
		"disk":    "vda", "image_drive": "vdb", "agent_env": map[string]string{"SB_TOOLBOX_TOKEN": "t", "SB_TOOLBOX_PORT": "2280"},
		"resolv_conf": "nameserver 169.254.169.253\n",
	}
}

// wantPCRs is what MEASURED says for cfg: SHA-384(48 zero bytes ||
// SHA-384(text)) for each text, the recipe a verifier uses.
func wantPCRs(cfg map[string]any) string {
	var out []string
	kms := "aerolvm-kms/1 none"
	if k, ok := cfg["kms"].(map[string]string); ok {
		kms = "aerolvm-kms/1 region=" + k["region"] + " role=" + k["role_arn"] + " key=" + k["key_arn"] + " issuer=" + k["issuer"]
	}
	cmd, _ := cfg["command"].([]string)
	for _, text := range []string{
		"aerolvm-image/3 disk=guest-verified digest=" + cfg["image"].(string) + " agent=" + cfg["agent"].(string) +
			" cmd=" + commandText(cmd) + " env=none",
		"aerolvm-profile/1 name=" + cfg["profile"].(string),
		"aerolvm-sandbox/1 id=" + cfg["sandbox_id"].(string) + " owner=" + cfg["owner"].(string),
		kms,
	} {
		inner := sha512.Sum384([]byte(text))
		outer := sha512.Sum384(append(make([]byte, 48), inner[:]...))
		out = append(out, hex.EncodeToString(outer[:]))
	}
	return strings.Join(out, " ")
}

func TestBootAnswer(t *testing.T) {
	with := func(k string, v any) map[string]any {
		c := goodConfig()
		c[k] = v
		return c
	}
	operator := with("owner", "")
	net := func(mac, addr, gw string) map[string]string {
		return map[string]string{"mac": mac, "address": addr, "gateway": gw}
	}
	for _, tc := range []struct {
		name    string
		cfg     map[string]any
		raw     string // instead of cfg
		want    string
		measure bool // the boot began: the PCRs were extended
	}{
		{name: "a good config", cfg: goodConfig(), want: "MEASURED " + wantPCRs(goodConfig()), measure: true},
		{name: "an operator's sandbox", cfg: operator, want: "MEASURED " + wantPCRs(operator), measure: true},
		{name: "not base64", raw: "!!", want: "ERR boot config: not base64"},
		{name: "not JSON", raw: base64.StdEncoding.EncodeToString([]byte("{")), want: "ERR boot config: not the JSON this init reads"},
		{name: "two JSON values", raw: base64.StdEncoding.EncodeToString([]byte("{} {}")), want: "ERR boot config: more than one JSON value"},
		{name: "too long", raw: base64.StdEncoding.EncodeToString(make([]byte, maxBootConfig+1)), want: "ERR boot config: 163841 bytes, over 163840"},
		{name: "an unknown field", cfg: with("extra", "x"), want: `ERR boot config: not the JSON this init reads: json: unknown field "extra"`},
		{name: "protocol 2's root field", cfg: with("extra", nil), raw: base64.StdEncoding.EncodeToString([]byte(`{"root":"vda"}`)),
			want: `ERR boot config: not the JSON this init reads: json: unknown field "root"`},
		{name: "no sandbox", cfg: with("sandbox_id", ""), want: `ERR boot config: sandbox_id ""`},
		{name: "a sandbox ID with a space", cfg: with("sandbox_id", "sb 1"), want: `ERR boot config: sandbox_id "sb 1"`},
		{name: "a sandbox ID too long", cfg: with("sandbox_id", strings.Repeat("a", 129)), want: "ERR boot config: sandbox_id"},
		{name: "an owner with a space", cfg: with("owner", "a b"), want: "ERR boot config: owner: at most 256"},
		{name: "no image digest", cfg: with("image", ""), want: `ERR boot config: image "": a confidential sandbox's image is named by sha256`},
		{name: "an image that is a tag", cfg: with("image", "alpine:3.20"), want: `ERR boot config: image "alpine:3.20"`},
		{name: "the sealed profile", cfg: with("profile", "sealed"), want: "MEASURED " + wantPCRs(with("profile", "sealed")), measure: true},
		{name: "a profile nothing keeps", cfg: with("profile", "debug"), want: `ERR boot config: profile "debug": this guest keeps the open and sealed profiles only`},
		{name: "no agent digest", cfg: with("agent", ""), want: `ERR boot config: agent "": the agent's sha256`},
		{name: "KMS settings", cfg: with("kms", testKMS), want: "MEASURED " + wantPCRs(with("kms", testKMS)), measure: true},
		{name: "a wrapped key with no KMS", cfg: with("wrapped_key", "AAAA"), want: "ERR boot config: wrapped_key without kms"},
		{name: "a wrapped key too long", cfg: with("wrapped_key", strings.Repeat("A", maxWrappedKey+4)), want: "ERR boot config: wrapped_key without kms"},
		{name: "a KMS alias", cfg: with("kms", kmsWith("key_arn", "arn:aws:kms:eu-west-1:111122223333:alias/x")), want: "ERR boot config: kms.key_arn"},
		{name: "a KMS region not the key's", cfg: with("kms", kmsWith("region", "us-east-1")), want: "ERR boot config: kms.region"},
		{name: "a KMS role that is a user", cfg: with("kms", kmsWith("role_arn", "arn:aws:iam::111122223333:user/x")), want: "ERR boot config: kms.role_arn"},
		{name: "an issuer over http", cfg: with("kms", kmsWith("issuer", "http://id.example.com")), want: "ERR boot config: kms.issuer"},
		{name: "an issuer with a space", cfg: with("kms", kmsWith("issuer", "https://id.example.com/a b")), want: "ERR boot config: kms.issuer"},
		{name: "a disk that is not a virtio disk", cfg: with("disk", "sda"), want: `ERR boot config: disk "sda" and image_drive "vdb"`},
		{name: "the image drive is the disk", cfg: with("image_drive", "vda"), want: `ERR boot config: disk "vda" and image_drive "vda"`},
		{name: "a resolv.conf too big", cfg: with("resolv_conf", strings.Repeat("x", maxBootFile+1)), want: "ERR boot config: resolv_conf: at most"},
		{name: "a NUL in resolv.conf", cfg: with("resolv_conf", "a\x00b"), want: "ERR boot config: resolv_conf: at most"},
		{name: "a resolv.conf with another kind of line", cfg: with("resolv_conf", "nameserver 10.0.0.2\nsortlist 10.0.0.0/8\n"),
			want: "ERR boot config: resolv_conf line 2: not a nameserver, search or options line"},
		{name: "a resolv.conf with a blank line", cfg: with("resolv_conf", "nameserver 10.0.0.2\n\n"), want: "ERR boot config: resolv_conf line 2: not a"},
		{name: "a resolv.conf with a tab", cfg: with("resolv_conf", "search a\tb\n"), want: "ERR boot config: resolv_conf line 1: not a"},
		{name: "a resolv.conf with no newline but text", cfg: with("resolv_conf", "#!/bin/sh"), want: "ERR boot config: resolv_conf line 1: not a"},
		{name: "a nameserver that is a name", cfg: with("resolv_conf", "nameserver dns.example\n"),
			want: "ERR boot config: resolv_conf line 1: a nameserver line names one IP address"},
		{name: "a nameserver line with two", cfg: with("resolv_conf", "nameserver 10.0.0.2 10.0.0.3\n"), want: "ERR boot config: resolv_conf line 1: a nameserver line"},
		{name: "the driver's whole resolv.conf", cfg: with("resolv_conf", "search ec2.internal\noptions ndots:2 timeout:1\nnameserver 10.0.0.2\nnameserver fd00::53\n"),
			want: "MEASURED ", measure: true},
		{name: "no resolv.conf", cfg: with("resolv_conf", ""), want: "MEASURED ", measure: true},
		{name: "an env name in lower case", cfg: with("agent_env", map[string]string{"path": "x"}), want: `ERR boot config: agent_env: "path"`},
		{name: "an env variable the driver never sends", cfg: with("agent_env", map[string]string{"SB_TOOLBOX_TOKEN": "t", "LD_PRELOAD": "/x.so"}),
			want: `ERR boot config: agent_env: "LD_PRELOAD" is not a variable the agent takes from the host`},
		{name: "PATH from the host", cfg: with("agent_env", map[string]string{"PATH": "/evil"}), want: `ERR boot config: agent_env: "PATH" is not a variable`},
		{name: "a NUL in an env value", cfg: with("agent_env", map[string]string{"SB_TOOLBOX_TOKEN": "x\x00"}), want: "ERR boot config: agent_env: SB_TOOLBOX_TOKEN has a NUL"},
		{name: "an env too big", cfg: with("agent_env", map[string]string{"SB_TOOLBOX_TOKEN": strings.Repeat("x", maxBootFile)}),
			want: "ERR boot config: agent_env: at most 16384 bytes"},
		{name: "a bad MAC", cfg: with("network", net("zz", "172.16.0.2/30", "172.16.0.1")), want: `ERR boot config: network.mac "zz"`},
		{name: "an 8-byte MAC", cfg: with("network", net("02:00:00:00:00:00:00:03", "172.16.0.2/30", "172.16.0.1")), want: "ERR boot config: network.mac"},
		{name: "IPv6", cfg: with("network", net("02:00:00:00:00:03", "fd00::2/64", "fd00::1")), want: `ERR boot config: network.address "fd00::2/64"`},
		{name: "a gateway in another network", cfg: with("network", net("02:00:00:00:00:03", "172.16.0.2/30", "10.0.0.1")), want: `ERR boot config: network.gateway "10.0.0.1"`},
		{name: "the gateway is the guest", cfg: with("network", net("02:00:00:00:00:03", "172.16.0.2/30", "172.16.0.2")), want: "ERR boot config: network.gateway"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := bootSystem(t)
			g := &guest{sys: f}
			arg := tc.raw
			if arg == "" {
				arg = bootArg(t, tc.cfg)
			}
			got := g.answer("BOOT " + arg)
			if !strings.HasPrefix(got, tc.want) {
				t.Fatalf("answer = %q, want %q", got, tc.want)
			}
			if began := f.locked[16]; began != tc.measure || g.measuring != tc.measure || f.crypted != "" {
				t.Errorf("PCRs locked %v; measuring %v; want %v; the disk touched %q", began, g.measuring, tc.measure, f.crypted)
			}
			if !tc.measure {
				// A config that fails its checks may be sent again.
				if again := g.answer("BOOT " + bootArg(t, goodConfig())); !strings.HasPrefix(again, "MEASURED ") {
					t.Errorf("a good BOOT after a refused one = %q", again)
				}
			}
		})
	}
}

// testKMS is a guest's KMS settings in a BOOT, and kmsWith one field
// changed.
var testKMS = map[string]string{
	"region": "eu-west-1", "role_arn": "arn:aws:iam::111122223333:role/team-acme",
	"key_arn": "arn:aws:kms:eu-west-1:111122223333:key/1234abcd-12ab-34cd-56ef-1234567890ab", "issuer": "https://id.example.com",
}

func kmsWith(k, v string) map[string]string {
	out := map[string]string{}
	for key, val := range testKMS {
		out[key] = val
	}
	out[k] = v
	return out
}

func parsedConfig(t *testing.T, cfg map[string]any) bootConfig {
	t.Helper()
	c, err := parseBootConfig(bootArg(t, cfg))
	if err != nil {
		t.Fatal(err)
	}
	return c
}

// nsmFail answers variant's requests with answer and err, and every other
// as the fake NSM does.
func nsmFail(f *fakeSystem, variant string, answer []byte, err error) func([]byte) ([]byte, error) {
	return func(req []byte) ([]byte, error) {
		v, _, _ := cborDecode(req, 0)
		if m, ok := v.(map[string]any); ok {
			if _, ok := m[variant]; ok {
				return answer, err
			}
		} else if v == variant {
			return answer, err
		}
		return f.fakeNSM(req)
	}
}

// BOOT measures and locks PCR16-19 before anything of the sandbox exists,
// then brings up the network; with KMS it also writes the initramfs's
// resolver and makes the guest's key. The disk is not touched.
func TestBootGuest(t *testing.T) {
	t.Run("measure, lock, network: in that order", func(t *testing.T) {
		f := bootSystem(t)
		b, err := bootGuest(f, parsedConfig(t, goodConfig()))
		if err != nil {
			t.Fatal(err)
		}
		if got := fmt.Sprintf("%x %x %x %x", b.pcrs[0], b.pcrs[1], b.pcrs[2], b.pcrs[3]); got != wantPCRs(goodConfig()) {
			t.Errorf("PCRs %s, want %s", got, wantPCRs(goodConfig()))
		}
		if got := strings.Join(f.nsmLog, ","); got != "ExtendPCR,ExtendPCR,ExtendPCR,ExtendPCR,LockPCR,LockPCR,LockPCR,LockPCR" {
			t.Errorf("NSM requests %s", got)
		}
		for i := 16; i <= 19; i++ {
			if !f.locked[i] {
				t.Errorf("PCR%d not locked", i)
			}
		}
		// PCR20 is untouched and open: DISK's documents leave it out.
		if got := strings.Join(f.handoff, ", "); got != "" || f.locked[handoffPCR] || f.pcrs[handoffPCR] != nil {
			t.Errorf("PCR20 steps %q, value %x, locked %v", got, f.pcrs[handoffPCR], f.locked[handoffPCR])
		}
		// After the lock, no one changes them.
		if raw, _ := f.nsm(extendPCRRequest(19, make([]byte, 48))); !bytes.Contains(raw, []byte("ReadOnlyIndex")) {
			t.Error("a locked PCR took an extend")
		}
		want := [][]byte{linkUpRequest(1, 1), linkUpRequest(2, 2), addrRequest(2, []byte{172, 16, 0, 2}, 30, 3), defaultRouteRequest(2, []byte{172, 16, 0, 1}, 4)}
		if len(f.netlinkReqs) != len(want) {
			t.Fatalf("sent %d netlink requests, want %d", len(f.netlinkReqs), len(want))
		}
		for i := range want {
			if !bytes.Equal(f.netlinkReqs[i], want[i]) {
				t.Errorf("netlink request %d\n got % x\nwant % x", i, f.netlinkReqs[i], want[i])
			}
		}
		if b.key != nil || b.pub != nil || f.resolved != "" || f.crypted != "" {
			t.Errorf("without KMS: key %v, resolver %q, disk %q", b.key != nil, f.resolved, f.crypted)
		}
	})
	t.Run("with KMS: the resolver and the guest's key", func(t *testing.T) {
		f := bootSystem(t)
		cfg := goodConfig()
		cfg["kms"] = testKMS
		b, err := bootGuest(f, parsedConfig(t, cfg))
		if err != nil {
			t.Fatal(err)
		}
		if b.key == nil || len(b.pub) == 0 || f.resolved != "nameserver 169.254.169.253\n" {
			t.Fatalf("key %v, resolver %q", b.key != nil, f.resolved)
		}
		// Every document from now on carries the key.
		g := &guest{sys: f, measure: b}
		if got := g.answer("ATTEST 01"); !strings.HasPrefix(got, "DOC ") || !bytes.Equal(f.nsmPub, b.pub) {
			t.Errorf("ATTEST after BOOT = %q, key %x", got, f.nsmPub)
		}
	})
	for _, tc := range []struct {
		name string
		kms  bool
		edit func(f *fakeSystem)
		want string
	}{
		{"the NSM refuses an extend", false, func(f *fakeSystem) { f.nsmFn = nsmFail(f, "ExtendPCR", nil, errors.New("ioctl: EIO")) }, "extend PCR16: nsm: ioctl: EIO"},
		{"the NSM answers an extend with an error", false, func(f *fakeSystem) {
			f.nsmFn = nsmFail(f, "ExtendPCR", cborText([]byte{0xA1, 0x65, 'E', 'r', 'r', 'o', 'r'}, "InvalidIndex"), nil)
		}, "extend PCR16: the NSM answered error InvalidIndex"},
		{"an extend's value is not 48 bytes", false, func(f *fakeSystem) {
			f.nsmFn = nsmFail(f, "ExtendPCR", cborBytes(cborText([]byte{0xA1, 0x69, 'E', 'x', 't', 'e', 'n', 'd', 'P', 'C', 'R', 0xA1}, "data"), []byte{1}), nil)
		}, "extend PCR16: the NSM answered no 48-byte value"},
		{"a lock fails", false, func(f *fakeSystem) { f.nsmFn = nsmFail(f, "LockPCR", nil, errors.New("EIO")) }, "lock PCR16: EIO"},
		{"a lock answers something else", false, func(f *fakeSystem) { f.nsmFn = nsmFail(f, "LockPCR", cborText(nil, "LockPCRs"), nil) }, "lock PCR16: the NSM did not answer LockPCR"},
		{"no interface with the MAC", false, func(f *fakeSystem) {
			f.linksFn = func() ([]link, error) { return []link{{name: "lo", index: 1}}, nil }
		}, "network: no loopback or no interface with MAC 02:00:00:00:00:03"},
		{"the interfaces cannot be listed", false, func(f *fakeSystem) { f.linksFn = func() ([]link, error) { return nil, errors.New("EPERM") } },
			"network: no loopback or no interface with MAC 02:00:00:00:00:03 (list: EPERM)"},
		{"netlink fails", false, func(f *fakeSystem) { f.netlinkFn = func([]byte) ([]byte, error) { return nil, errors.New("ENOBUFS") } }, "network: loopback up: ENOBUFS"},
		{"the kernel refuses the route", false, func(f *fakeSystem) {
			f.netlinkFn = func(req []byte) ([]byte, error) {
				if binary.NativeEndian.Uint16(req[4:]) == rtmNewRoute {
					return ackFor(req, 101), nil
				}
				return ackFor(req, 0), nil
			}
		}, "network: default route via 172.16.0.1: "},
		{"the resolver cannot be written", true, func(f *fakeSystem) { f.resolverErr = errors.New("EROFS") }, "the resolver for STS and KMS: EROFS"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := bootSystem(t)
			tc.edit(f)
			cfg := goodConfig()
			if tc.kms {
				cfg["kms"] = testKMS
			}
			if _, err := bootGuest(f, parsedConfig(t, cfg)); err == nil || !strings.HasPrefix(err.Error(), tc.want) {
				t.Fatalf("bootGuest = %v, want %q", err, tc.want)
			}
		})
	}
	t.Run("waits for the interface", func(t *testing.T) {
		calls := 0
		f := bootSystem(t)
		f.linksFn = func() ([]link, error) {
			calls++
			if calls < 3 {
				return []link{{name: "lo", index: 1}}, nil
			}
			return []link{{name: "lo", index: 1}, {name: "eth0", index: 7, mac: "02:00:00:00:00:03"}}, nil
		}
		if _, err := bootGuest(f, parsedConfig(t, goodConfig())); err != nil {
			t.Fatal(err)
		}
		if len(f.sleeps) != 2 || f.sleeps[0] != waitStep {
			t.Errorf("slept %v, want two waits of %s", f.sleeps, waitStep)
		}
	})
}

// DISK without KMS: a key from the NSM, the disk encrypted, formatted and
// mounted through the mapping, the image unpacked, the agent checked
// against the one BOOT measured, resolv.conf written.
func TestBuildDisk(t *testing.T) {
	t.Run("key, disk, image, agent, resolv.conf", func(t *testing.T) {
		f := bootSystem(t)
		agent, wrapped, _, err := buildDisk(f, parsedConfig(t, goodConfig()), booted{}, nil)
		if err != nil {
			t.Fatal(err)
		}
		// The agent comes back open: the file written, to run by its fd.
		body, err := io.ReadAll(agent)
		if err != nil || !bytes.Equal(body, fixtureAgent) {
			t.Errorf("the agent file holds %q (%v), want the drive's agent", body, err)
		}
		_ = agent.Close()
		if wrapped != nil || strings.Join(f.nsmLog, ",") != "GetRandom" {
			t.Errorf("wrapped %x; NSM requests %v", wrapped, f.nsmLog)
		}
		if f.crypted != "vda" || !bytes.Equal(f.cryptKey, bytes.Repeat([]byte{0x5A}, 64)) || f.mkfsd != "dm-0" || f.mounted != "dm-0" {
			t.Errorf("crypt %q key %x, mkfs %q, mounted %q", f.crypted, f.cryptKey, f.mkfsd, f.mounted)
		}
		if got := readIn(t, newRoot, "etc/os-release"); got != "ID=test\n" {
			t.Errorf("the image's file %q", got)
		}
		if got := readIn(t, newRoot, "usr/local/bin/toolboxd"); got != string(fixtureAgent) {
			t.Errorf("the agent %q", got)
		}
		if got := readIn(t, newRoot, "etc/resolv.conf"); got != "nameserver 169.254.169.253\n" {
			t.Errorf("resolv.conf %q", got)
		}
		if log := f.log.String(); !strings.Contains(log, "disk /dev/vda encrypted (aes-xts-plain64), formatted") ||
			!strings.Contains(log, "image "+fixtureImage+", agent "+digestOf(fixtureAgent)) {
			t.Errorf("console:\n%s", log)
		}
	})
	for _, tc := range []struct {
		name   string
		edit   func(f *fakeSystem)
		sealed []byte
		cfg    func(map[string]any)
		want   string
	}{
		{name: "no disk", edit: func(f *fakeSystem) { delete(f.drives, "vda") }, want: "the drive /dev/vda: file does not exist"},
		{name: "the disk cannot be opened", edit: func(f *fakeSystem) { f.driveErrs["vda"] = []error{errors.New("EIO")} }, want: "the drive /dev/vda: EIO"},
		{name: "its size cannot be read", edit: func(f *fakeSystem) { f.sectorsErr = errors.New("ENOENT") }, want: "the disk /dev/vda: ENOENT"},
		{name: "the NSM gives no key", edit: func(f *fakeSystem) { f.nsmFn = nsmFail(f, "GetRandom", nil, errors.New("EIO")) }, want: "the disk's key: nsm: EIO"},
		{name: "a released token with no KMS", sealed: []byte("box"), want: "the disk's key: a released token, but no KMS was measured"},
		{name: "KMS with no released token", cfg: func(c map[string]any) { c["kms"] = testKMS }, want: "the disk's key: KMS needs the token"},
		{name: "dm-crypt refuses", edit: func(f *fakeSystem) { f.cryptErr = errors.New("EINVAL") }, want: "encrypt the disk /dev/vda: EINVAL"},
		{name: "mkfs fails", edit: func(f *fakeSystem) { f.mkfsErr = errors.New("exit status 1") }, want: "format the encrypted disk: exit status 1"},
		{name: "the disk does not mount", edit: func(f *fakeSystem) { f.rootErr = errors.New("EINVAL") }, want: "mount the encrypted disk: EINVAL"},
		{name: "no image drive", edit: func(f *fakeSystem) { delete(f.drives, "vdb") }, want: "the drive /dev/vdb: file does not exist"},
		{name: "the image drive fails to open after it appeared", edit: func(f *fakeSystem) { f.driveErrs["vdb"] = []error{nil, errors.New("EIO")} },
			want: "the image drive /dev/vdb: EIO"},
		{name: "the image is not the create's", edit: func(f *fakeSystem) { f.drives["vdb"] = fixtureDrive[:len(fixtureDrive)/2] }, want: "the image: "},
		{name: "another image than BOOT measured", cfg: func(c map[string]any) { c["image"] = digestOf([]byte("x")) }, want: "the image: manifest: digest"},
		{name: "another agent than BOOT measured", cfg: func(c map[string]any) { c["agent"] = digestOf([]byte("another agent")) },
			want: "the agent on the drive is " + digestOf(fixtureAgent) + ", not the"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := bootSystem(t)
			if tc.edit != nil {
				tc.edit(f)
			}
			cfg := goodConfig()
			if tc.cfg != nil {
				tc.cfg(cfg)
			}
			agent, _, _, err := buildDisk(f, parsedConfig(t, cfg), booted{}, tc.sealed)
			if err == nil || !strings.HasPrefix(err.Error(), tc.want) {
				t.Fatalf("buildDisk = %v, want %q", err, tc.want)
			}
			if agent != nil {
				t.Error("a failed DISK handed back the agent")
			}
		})
	}
	for _, tc := range []struct {
		name  string
		entry entry
		want  string
	}{
		{"an image that leaves no room for resolv.conf", file("etc", "a file where a folder belongs"), "write /etc/resolv.conf"},
		{"an image that leaves no room for the saved config", file("etc/aerolvm", "a file where a folder belongs"), "save the image config"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			img := newImage(t, []entry{tc.entry})
			f := bootSystem(t)
			f.drives["vdb"] = img.drive(t)
			cfg := goodConfig()
			cfg["image"], cfg["agent"] = img.digest(), digestOf(img.agent)
			if agent, _, _, err := buildDisk(f, parsedConfig(t, cfg), booted{}, nil); err == nil || !strings.Contains(err.Error(), tc.want) || agent != nil {
				t.Fatalf("buildDisk = %v, agent %v", err, agent)
			}
		})
	}
	t.Run("waits for the drives", func(t *testing.T) {
		f := bootSystem(t)
		f.driveErrs["vda"] = []error{fs.ErrNotExist}
		f.driveErrs["vdb"] = []error{fs.ErrNotExist}
		agent, _, _, err := buildDisk(f, parsedConfig(t, goodConfig()), booted{}, nil)
		if err != nil {
			t.Fatal(err)
		}
		_ = agent.Close()
		if len(f.sleeps) != 2 || f.sleeps[0] != waitStep {
			t.Errorf("slept %v, want two waits of %s", f.sleeps, waitStep)
		}
	})
}

// DISK as the protocol takes it: only after a BOOT, once, with a token in
// base64.
func TestDiskAnswer(t *testing.T) {
	f := bootSystem(t)
	g := &guest{sys: f}
	if got := g.answer("DISK"); !strings.HasPrefix(got, "ERR DISK comes after a BOOT") {
		t.Fatalf("DISK before BOOT = %q", got)
	}
	if got := g.answer("BOOT " + bootArg(t, goodConfig())); !strings.HasPrefix(got, "MEASURED ") {
		t.Fatal(got)
	}
	if got := g.answer("DISK !!"); got != "ERR the released token is not base64" {
		t.Fatalf("DISK with garbage = %q", got)
	}
	if got := g.answer("DISK"); got != "READY" || !g.booted {
		t.Fatalf("DISK = %q", got)
	}
	_ = g.agent.Close()
	if got := g.answer("DISK"); !strings.HasPrefix(got, "ERR this guest has built its disk") {
		t.Fatalf("a second DISK = %q", got)
	}
	// A failed DISK is final: the next one is refused.
	f = bootSystem(t)
	g = &guest{sys: f}
	g.answer("BOOT " + bootArg(t, goodConfig()))
	f.cryptErr = errors.New("EINVAL")
	if got := g.answer("DISK"); !strings.HasPrefix(got, "ERR encrypt the disk") {
		t.Fatalf("DISK = %q", got)
	}
	if got := g.answer("DISK"); !strings.HasPrefix(got, "ERR DISK comes after a BOOT") {
		t.Fatalf("DISK after a failed one = %q", got)
	}
}

// The largest config the init takes fits in one request line.
func TestBootConfigFitsALine(t *testing.T) {
	if n := len("BOOT ") + base64.StdEncoding.EncodedLen(maxBootConfig); n > maxLine {
		t.Fatalf("a BOOT line of the largest config is %d bytes, over the %d-byte line", n, maxLine)
	}
	// The driver takes a command of at most 768 bytes as JSON (pkg/models
	// MaxFirecrackerCommandJSONBytes); BOOT's own JSON writes a byte of it
	// as at most six.
	const command = 768 * 6
	// A sealed env of the largest size is base64 in BOOT's JSON.
	sealedEnv := base64.StdEncoding.EncodedLen(maxSealedEnv)
	if 2*maxBootFile+command+sealedEnv >= maxBootConfig {
		t.Fatalf("resolv.conf and the env (%d bytes each), a command (%d) and a sealed env (%d) do not fit a %d-byte config",
			maxBootFile, command, sealedEnv, maxBootConfig)
	}
}

// The agent's environment: the fixed four first (the profile the init
// measured among them), then the host's sorted.
func TestAgentEnv(t *testing.T) {
	c := bootConfig{Profile: "sealed", AgentEnv: map[string]string{"SB_TOOLBOX_TOKEN": "t", "SB_TOOLBOX_PORT": "2280"}}
	if got := strings.Join(c.agentEnv(imageConfig{}, execUser{}), " "); got != "HOME=/ TERM=linux "+agentPATH+" SB_TOOLBOX_PROFILE=sealed SB_TOOLBOX_PORT=2280 SB_TOOLBOX_TOKEN=t" {
		t.Fatalf("agentEnv = %s", got)
	}
	// With KMS the cloud identity's variables, from the measured role, and
	// the measured region with STS's regional endpoint, so an AWS SDK in
	// the sandbox calls the endpoints the guest's egress keeps open.
	c.KMS = &bootKMS{RoleARN: "arn:aws:iam::111122223333:role/team-acme", Region: "eu-west-1"}
	want := "HOME=/ TERM=linux " + agentPATH + " SB_TOOLBOX_PROFILE=sealed AEROLVM_IDENTITY_TOKEN_FILE=/run/aerolvm/identity/token" +
		" AWS_ROLE_ARN=arn:aws:iam::111122223333:role/team-acme AWS_WEB_IDENTITY_TOKEN_FILE=/run/aerolvm/identity/token" +
		" AWS_REGION=eu-west-1 AWS_STS_REGIONAL_ENDPOINTS=regional SB_TOOLBOX_PORT=2280 SB_TOOLBOX_TOKEN=t"
	if got := strings.Join(c.agentEnv(imageConfig{}, execUser{}), " "); got != want {
		t.Fatalf("agentEnv with KMS = %s", got)
	}
	// The names are the ones sandboxd gives any other sandbox.
	env := cloudidentity.Request{AWSRoleARN: c.KMS.RoleARN}.Env()
	for _, kv := range c.agentEnv(imageConfig{}, execUser{})[4:7] {
		k, v, _ := strings.Cut(kv, "=")
		if env[k] != v {
			t.Errorf("%s=%s; cloudidentity gives %q", k, v, env[k])
		}
	}
}

func TestStart(t *testing.T) {
	agent := func(t *testing.T) *os.File {
		t.Helper()
		f, err := os.CreateTemp(t.TempDir(), "agent")
		if err != nil {
			t.Fatal(err)
		}
		return f
	}
	old := newRoot
	newRoot = filepath.Join(t.TempDir(), "no-root")
	t.Cleanup(func() { newRoot = old })
	cfg := bootConfig{Profile: "sealed", AgentEnv: map[string]string{"SB_TOOLBOX_TOKEN": "t"}}
	f := &fakeSystem{}
	if err := start(f, nil, cfg, nil); err == nil || err.Error() != "no agent was written" || f.switched {
		t.Fatalf("start with no agent = %v (switched %v)", err, f.switched)
	}
	f = &fakeSystem{switchErr: errors.New("EINVAL")}
	if err := start(f, agent(t), cfg, nil); err == nil || !strings.Contains(err.Error(), "switch to the sandbox's root: EINVAL") || f.execd != nil {
		t.Fatalf("start = %v (exec %v)", err, f.execd)
	}
	// No root to read the saved config from: the agent alone, its own
	// environment, a line on the console saying why.
	f = &fakeSystem{execErr: errors.New("ENOENT")}
	a := agent(t)
	if err := start(f, a, cfg, nil); err == nil || err.Error() != "run /usr/local/bin/toolboxd: ENOENT" ||
		!slices.Equal(f.execEnv, cfg.agentEnv(imageConfig{}, execUser{})) || !slices.Equal(f.execd, []string{agentPath}) || f.execDir != "" {
		t.Fatalf("start = %v (argv %v, env %v, dir %q)", err, f.execd, f.execEnv, f.execDir)
	}
	if !strings.Contains(f.log.String(), "the sandbox's root: ") || !strings.Contains(f.log.String(), "; the program does not start") {
		t.Errorf("no console line for the missing config:\n%s", f.log.String())
	}
	// start closes the agent's file once exec has failed: the init ends.
	if err := a.Close(); !errors.Is(err, os.ErrClosed) {
		t.Errorf("the agent's file is still open after a failed start: %v", err)
	}
}

// The hand-off: start extends PCR20 with handoffRun before anything else
// it does, checks the value is that one extend from zeros, and locks it,
// all before the root switch, the first point where the image's own code
// could run. If an NSM call fails, or the value is another (PCR20 extended
// before, or locked), the root never switches and the agent never runs.
func TestStartHandsOffBeforeTheAgent(t *testing.T) {
	old := newRoot
	newRoot = filepath.Join(t.TempDir(), "no-root")
	t.Cleanup(func() { newRoot = old })
	cfg := bootConfig{Profile: "sealed", AgentEnv: map[string]string{"SB_TOOLBOX_TOKEN": "t"}}
	booted := func(f *fakeSystem) { f.pcrs, f.locked = map[int][]byte{}, map[int]bool{} }
	for _, c := range []struct {
		name  string
		setup func(f *fakeSystem)
		err   string // "" for an agent that runs
	}{
		{"handed off", booted, ""},
		{"extend fails", func(f *fakeSystem) {
			booted(f)
			f.nsmFn = nsmFailPCR(f, "ExtendPCR", handoffPCR, nil, errors.New("EIO"))
		}, "the hand-off: extend PCR20: nsm: EIO"},
		{"extend refused", func(f *fakeSystem) {
			booted(f)
			f.nsmFn = nsmFailPCR(f, "ExtendPCR", handoffPCR, cborText([]byte{0xA1, 0x65, 'E', 'r', 'r', 'o', 'r'}, "ReadOnlyIndex"), nil)
		}, "the hand-off: extend PCR20: "},
		{"no value", func(f *fakeSystem) {
			booted(f)
			f.nsmFn = nsmFailPCR(f, "ExtendPCR", handoffPCR, cborBytes(cborText([]byte{0xA1, 0x69, 'E', 'x', 't', 'e', 'n', 'd', 'P', 'C', 'R', 0xA1}, "data"), []byte{1}), nil)
		}, "the hand-off: extend PCR20: the NSM answered no 48-byte value"},
		{"lock fails", func(f *fakeSystem) {
			booted(f)
			f.nsmFn = nsmFailPCR(f, "LockPCR", handoffPCR, nil, errors.New("EIO"))
		}, "the hand-off: lock PCR20: EIO"},
		{"already locked", func(f *fakeSystem) { booted(f); f.locked[handoffPCR] = true }, "the hand-off: extend PCR20: "},
		{"extended before", func(f *fakeSystem) {
			booted(f)
			f.pcrs[handoffPCR] = handoffValue(handoffRun)
		}, `the hand-off: extend PCR20: the NSM answered `},
	} {
		t.Run(c.name, func(t *testing.T) {
			f := &fakeSystem{execErr: errors.New("ENOENT")}
			c.setup(f)
			a, err := os.CreateTemp(t.TempDir(), "agent")
			if err != nil {
				t.Fatal(err)
			}
			env := []byte(`{"K":"v"}`)
			envAtSwitch := ""
			f.onSwitch = func() { envAtSwitch = string(env) }
			err = start(f, a, cfg, env)
			if c.err != "" {
				if err == nil || !strings.HasPrefix(err.Error(), c.err) || f.execd != nil || f.switched || f.envFiled != nil {
					t.Fatalf("start = %v, exec %v, switched %v, env file %q; want %q, and no root switch, env or agent",
						err, f.execd, f.switched, f.envFiled, c.err)
				}
				return
			}
			want := handoffValue(handoffRun)
			if f.execd == nil || !bytes.Equal(f.execHandoff, want) || !f.execHandoffLocked {
				t.Fatalf("exec %v with PCR20 %x (locked %v), want %x locked", f.execd, f.execHandoff, f.execHandoffLocked, want)
			}
			// The hand-off comes first, then the env's memfd, then the
			// root switch, then the agent.
			if got := strings.Join(f.handoff, ", "); got != "extend "+handoffRun+", lock, env file, switch root, exec" {
				t.Fatalf("steps: %s", got)
			}
			// The opened env is in the memfd; the init's own copy is
			// wiped before the switch.
			if string(f.envFiled) != `{"K":"v"}` || envAtSwitch != string(make([]byte, len(env))) {
				t.Fatalf("memfd %q, the init's env at the switch %q: want it in the memfd and wiped", f.envFiled, envAtSwitch)
			}
		})
	}
}

// The fake NSM lists only locked PCRs in a document, as the real one
// does: an extended PCR that is still open is left out until its lock. A
// fake that listed open PCRs hid the first live run's NO GO.
func TestFakeNSMListsOnlyLockedPCRs(t *testing.T) {
	f := &fakeSystem{}
	listed := func() map[int][]byte {
		t.Helper()
		_, doc, err := attestDocument(f.fakeNSM, []byte("n"), []byte("pub"))
		if err != nil {
			t.Fatal(err)
		}
		pcrs, err := docPCRs(doc)
		if err != nil {
			t.Fatal(err)
		}
		return pcrs
	}
	if got := slices.Sorted(maps.Keys(listed())); len(got) != 16 || got[0] != 0 || got[15] != 15 {
		t.Fatalf("a fresh NSM's document lists PCRs %v, want 0-15", got)
	}
	value, err := extendPCR(f, handoffPCR, handoffRun)
	if err != nil {
		t.Fatal(err)
	}
	if _, ok := listed()[handoffPCR]; ok {
		t.Fatal("the document lists PCR20 while it is open")
	}
	if err := lockPCR(f, handoffPCR); err != nil {
		t.Fatal(err)
	}
	if got := listed()[handoffPCR]; !bytes.Equal(got, value) {
		t.Fatalf("after the lock the document lists PCR20 %x, want %x", got, value)
	}
}

// The fake KMS answers as the customer's key policies do (docs
// confidential-sandboxes.mdx): a document the init makes for DISK lists
// PCR0-19 and no PCR20, and gets the key; a document that lists PCR20 was
// made after the hand-off and meets the explicit deny; one without PCR19
// matches no Allow; no document at all is refused.
func TestFakeKMSKeyPolicy(t *testing.T) {
	zeros := func(last int) map[int][]byte {
		pcrs := map[int][]byte{}
		for i := 0; i <= last; i++ {
			pcrs[i] = make([]byte, 48)
		}
		return pcrs
	}
	rec := func(doc []byte) map[string]any {
		return map[string]any{"AttestationDocument": base64.StdEncoding.EncodeToString(doc)}
	}
	for _, c := range []struct {
		name string
		rec  map[string]any
		want string
	}{
		{"DISK's document", rec(initDoc()), ""},
		{"after the hand-off", rec(coseDoc(time.Now(), []byte("pub"), zeros(handoffPCR))), "with an explicit deny"},
		{"no PCR19", rec(coseDoc(time.Now(), []byte("pub"), zeros(18))), "because no resource-based policy allows it"},
		{"no document", map[string]any{}, "no attestation document"},
	} {
		if got := keyPolicyRefuses(c.rec); (c.want == "") != (got == "") || !strings.HasPrefix(got, c.want) {
			t.Errorf("%s: %q, want %q", c.name, got, c.want)
		}
	}
}

// The whole hand-off, BOOT to exec, with KMS and a sealed env: nothing
// touches PCR20 before start, so every document DISK makes for KMS (the
// disk key, the env) leaves it out, as the key policies require; start
// extends it once and locks it just before exec, and a document after
// that lists it, which the key policies deny.
func TestHandoffOrder(t *testing.T) {
	k := newTestEnvKey(t)
	box := k.sealFor(t, map[string]string{"K": "v"}, nil)
	f, cfg, b, sealed, aws := sealedEnvGuest(t, k, box, "")
	g := &guest{sys: f, measured: true, measuring: true, measure: b, cfg: cfg}
	if got := g.answer("DISK " + base64.StdEncoding.EncodeToString(sealed)); !strings.HasPrefix(got, "READY ") {
		t.Fatalf("DISK = %q", got)
	}
	if err := start(f, g.agent, g.cfg, g.env); err == nil || f.execd == nil {
		t.Fatalf("start = %v, exec %v", err, f.execd)
	}
	if len(aws.kmsCalls) != 2 {
		t.Fatalf("%d KMS calls, want the disk key's and the env's", len(aws.kmsCalls))
	}
	// DISK makes a document for each KMS call and one for the NSM's clock.
	var want []string
	for range len(aws.kmsCalls) + 1 {
		want = append(want, "document without PCR20")
	}
	want = append(want, "extend "+handoffRun, "lock", "env file", "switch root", "exec")
	if got := strings.Join(f.handoff, ", "); got != strings.Join(want, ", ") {
		t.Fatalf("PCR20 steps:\n got %s\nwant %s", got, strings.Join(want, ", "))
	}
	for _, call := range aws.kmsCalls {
		if rec, _ := call["Recipient"].(map[string]any); rec["AttestationDocument"] == nil {
			t.Fatalf("a KMS call without a document: %v", call)
		}
	}
	// Every KMS call's document lists the PCRs the key policies pin
	// (PCR0, PCR17, PCR19) and not PCR20.
	for _, call := range aws.kmsCalls {
		raw, _ := base64.StdEncoding.DecodeString(call["Recipient"].(map[string]any)["AttestationDocument"].(string))
		pcrs, err := docPCRs(raw)
		_, has20 := pcrs[handoffPCR]
		if err != nil || pcrs[0] == nil || pcrs[17] == nil || pcrs[19] == nil || has20 {
			t.Fatalf("a KMS call's document lists PCRs %v (%v), want 0, 17 and 19 and no PCR20", slices.Sorted(maps.Keys(pcrs)), err)
		}
	}
	// A document made after the hand-off lists PCR20 at the value
	// pkg/confidential names, and KMS refuses it.
	got := g.answer("ATTEST 01")
	if !strings.HasPrefix(got, "DOC ") || f.handoff[len(f.handoff)-1] != "document with PCR20 run" {
		t.Fatalf("ATTEST after the hand-off = %q, steps %v", got, f.handoff)
	}
	if hex.EncodeToString(handoffValue(handoffRun)) != confidential.HandoffAfterHex() {
		t.Fatal("the init's hand-off value is not pkg/confidential's")
	}
	// The sandbox's own program asks the NSM for a document with a key of
	// its own, as the init's DISK did, to send KMS.
	answer, err := f.nsm(attestationRequest(nil, []byte("the program's own key")))
	if err != nil {
		t.Fatal(err)
	}
	fields, err := nsmAnswer(answer, "Attestation")
	doc, _ := fields["document"].([]byte)
	if err != nil || len(doc) == 0 {
		t.Fatalf("the NSM gave the program no document: %v", err)
	}
	pcrs, err := docPCRs(doc)
	if err != nil || hex.EncodeToString(pcrs[handoffPCR]) != confidential.HandoffAfterHex() {
		t.Fatalf("the document after the hand-off lists PCR20 %x (%v), want %s", pcrs[handoffPCR], err, confidential.HandoffAfterHex())
	}
	rec := map[string]any{"AttestationDocument": base64.StdEncoding.EncodeToString(doc)}
	if why := keyPolicyRefuses(rec); !strings.HasPrefix(why, "with an explicit deny") {
		t.Fatalf("the key policy on the document after the hand-off: %q, want the hand-off's explicit deny", why)
	}
}
