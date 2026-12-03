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
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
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
			if got := attestationRequest(tc.nonce); !bytes.Equal(got, tc.want) {
				t.Errorf("attestationRequest(%q)\n got % x\nwant % x", tc.nonce, got, tc.want)
			}
		})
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
	rest, ok := bytes.CutPrefix(req, []byte("\xA1\x6BAttestation\xA3\x69user_data\xF6\x65nonce"))
	if !ok || len(rest) == 0 {
		t.Fatalf("not an attestation request: % x", req)
	}
	var n, skip int
	switch b := rest[0]; {
	case b == 0xF6:
		return nil
	case b>>5 == 2 && b&31 < 24:
		n, skip = int(b&31), 1
	case b == 0x58:
		n, skip = int(rest[1]), 2
	case b == 0x59:
		n, skip = int(rest[1])<<8|int(rest[2]), 3
	default:
		t.Fatalf("nonce head %#x", b)
	}
	if !bytes.Equal(rest[skip+n:], []byte("\x6Apublic_key\xF6")) {
		t.Fatalf("request does not end with a null public_key: % x", req)
	}
	return rest[skip : skip+n]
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
	execErr    error
	execd      []string
	execEnv    []string
	execBody   []byte // the bytes of the file exec ran
}

func (f *fakeSystem) pid() int           { return f.pidVal }
func (f *fakeSystem) mount() error       { return f.mountErr }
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

// fakeNSM answers as the NSM does: Attestation with a document, ExtendPCR
// with SHA-384(old || data) (refused once locked), LockPCR with its name,
// GetRandom with 256 bytes.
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
	if _, ok := m["Attestation"]; ok {
		return attestationAnswer([]byte{1}), nil
	}
	if e, ok := m["ExtendPCR"].(map[string]any); ok {
		i := int(e["index"].(uint64))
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
		f.locked[int(l["index"].(uint64))] = true
		return cborText(nil, "LockPCR"), nil
	}
	return nil, fmt.Errorf("fake NSM: unknown request %v", m)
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

func (f *fakeSystem) switchRoot() error { f.switched = true; return f.switchErr }

func (f *fakeSystem) exec(agent *os.File, argv, env []string) error {
	body, err := io.ReadAll(io.NewSectionReader(agent, 0, maxAgent))
	if err != nil {
		return err
	}
	f.execBody, f.execd, f.execEnv = body, argv, env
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
			if !strings.HasPrefix(c.out.String(), "AEROLVM-GUEST-INIT 3 6.18.62\n"+fakeDocLine+"\nBYE\n") {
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
	t.Run("BOOT, ATTEST, DONE: the sandbox starts", func(t *testing.T) {
		f := bootSystem(t)
		f.pidVal, f.dials, f.host = 1, []error{nil}, "BOOT "+bootArg(t, goodConfig())+"\nATTEST 01\nDONE\n"
		err := run(f, 1)
		if err == nil || !strings.Contains(err.Error(), "run /usr/local/bin/toolboxd: fake exec returned") {
			t.Fatalf("run = %v, want the start's exec", err)
		}
		out := f.conns[0].out.String()
		want := fmt.Sprintf("AEROLVM-GUEST-INIT 3 6.18.62\nMEASURED %s\n"+fakeDocLine+"\nBYE\n", wantPCRs(goodConfig()))
		if out != want {
			t.Errorf("guest wrote %q, want %q", out, want)
		}
		wantEnv := "HOME=/ TERM=linux " + agentPATH + " SB_TOOLBOX_PORT=2280 SB_TOOLBOX_TOKEN=t"
		if !f.switched || strings.Join(f.execd, " ") != agentPath || strings.Join(f.execEnv, " ") != wantEnv ||
			!bytes.Equal(f.execBody, fixtureAgent) {
			t.Errorf("start: switched %v, exec %q (argv %v) with %v", f.switched, f.execBody, f.execd, f.execEnv)
		}
		if !strings.Contains(f.log.String(), "starting the sandbox (/usr/local/bin/toolboxd)") {
			t.Errorf("no start line:\n%s", f.log.String())
		}
	})
	t.Run("a connection lost after BOOT, before DONE: nothing starts, BOOT is not taken again", func(t *testing.T) {
		f := bootSystem(t)
		f.pidVal, f.dials, f.host = 1, []error{nil, nil}, "BOOT "+bootArg(t, goodConfig())+"\n"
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
	t.Run("a failed BOOT powers the guest off: it takes no other", func(t *testing.T) {
		f := bootSystem(t)
		f.drives["vdb"] = []byte("not a tar")
		f.pidVal, f.dials, f.host = 1, []error{nil, nil}, "BOOT "+bootArg(t, goodConfig())+"\n"
		if err := run(f, 2); !errors.Is(err, errBootFailed) {
			t.Fatalf("run = %v, want errBootFailed", err)
		}
		if len(f.conns) != 1 || !strings.Contains(f.conns[0].out.String(), "ERR the image: ") {
			t.Fatalf("connections %d, out %q", len(f.conns), f.conns[0].out.String())
		}
		if !strings.Contains(f.log.String(), "aerolvm-guest-init: boot: the image: ") {
			t.Errorf("the boot's error is not on the console:\n%s", f.log.String())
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
	for _, k := range []string{"sandbox_id", "owner", "image", "profile", "network", "disk", "image_drive", "agent_env", "resolv_conf", "extra"} {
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
		"sandbox_id": "sb-7Kq_x", "owner": "team:acme", "image": fixtureImage, "profile": "open",
		"network": map[string]string{"mac": "02:00:00:00:00:03", "address": "172.16.0.2/30", "gateway": "172.16.0.1"},
		"disk":    "vda", "image_drive": "vdb", "agent_env": map[string]string{"SB_TOOLBOX_TOKEN": "t", "SB_TOOLBOX_PORT": "2280"},
		"resolv_conf": "nameserver 169.254.169.253\n",
	}
}

// wantPCRs is what MEASURED says for cfg: SHA-384(48 zero bytes ||
// SHA-384(text)) for each text, the recipe a verifier uses.
func wantPCRs(cfg map[string]any) string {
	var out []string
	for _, text := range []string{
		"aerolvm-image/2 disk=guest-verified digest=" + cfg["image"].(string) + " agent=" + digestOf(fixtureAgent),
		"aerolvm-profile/1 name=" + cfg["profile"].(string),
		"aerolvm-sandbox/1 id=" + cfg["sandbox_id"].(string) + " owner=" + cfg["owner"].(string),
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
		measure bool // the boot began: the PCRs or the disk were touched
	}{
		{name: "a good config", cfg: goodConfig(), want: "MEASURED " + wantPCRs(goodConfig()), measure: true},
		{name: "an operator's sandbox", cfg: operator, want: "MEASURED " + wantPCRs(operator), measure: true},
		{name: "not base64", raw: "!!", want: "ERR boot config: not base64"},
		{name: "not JSON", raw: base64.StdEncoding.EncodeToString([]byte("{")), want: "ERR boot config: not the JSON this init reads"},
		{name: "two JSON values", raw: base64.StdEncoding.EncodeToString([]byte("{} {}")), want: "ERR boot config: more than one JSON value"},
		{name: "too long", raw: base64.StdEncoding.EncodeToString(make([]byte, maxBootConfig+1)), want: "ERR boot config: 40961 bytes, over 40960"},
		{name: "an unknown field", cfg: with("extra", "x"), want: `ERR boot config: not the JSON this init reads: json: unknown field "extra"`},
		{name: "protocol 2's root field", cfg: with("extra", nil), raw: base64.StdEncoding.EncodeToString([]byte(`{"root":"vda"}`)),
			want: `ERR boot config: not the JSON this init reads: json: unknown field "root"`},
		{name: "no sandbox", cfg: with("sandbox_id", ""), want: `ERR boot config: sandbox_id ""`},
		{name: "a sandbox ID with a space", cfg: with("sandbox_id", "sb 1"), want: `ERR boot config: sandbox_id "sb 1"`},
		{name: "a sandbox ID too long", cfg: with("sandbox_id", strings.Repeat("a", 129)), want: "ERR boot config: sandbox_id"},
		{name: "an owner with a space", cfg: with("owner", "a b"), want: "ERR boot config: owner: at most 256"},
		{name: "no image digest", cfg: with("image", ""), want: `ERR boot config: image "": a confidential sandbox's image is named by sha256`},
		{name: "an image that is a tag", cfg: with("image", "alpine:3.20"), want: `ERR boot config: image "alpine:3.20"`},
		{name: "a profile nothing keeps", cfg: with("profile", "sealed"), want: `ERR boot config: profile "sealed": this guest keeps only the open profile`},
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
		{name: "the image drive holds another image", cfg: with("image", digestOf([]byte("x"))), want: "ERR the image: manifest: digest", measure: true},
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
			if began := f.crypted != ""; began != tc.measure || g.measuring != tc.measure {
				t.Errorf("disk touched %v; measuring %v; want %v", began, g.measuring, tc.measure)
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

func TestPrepare(t *testing.T) {
	cfg := func(t *testing.T) bootConfig {
		t.Helper()
		c, err := parseBootConfig(bootArg(t, goodConfig()))
		if err != nil {
			t.Fatal(err)
		}
		return c
	}
	t.Run("disk, image, measure, lock, network, resolv.conf: in that order", func(t *testing.T) {
		f := bootSystem(t)
		pcrs, agent, err := prepare(f, cfg(t))
		if err != nil {
			t.Fatal(err)
		}
		// The agent comes back open: the file written, to run by its fd.
		body, err := io.ReadAll(agent)
		if err != nil || !bytes.Equal(body, fixtureAgent) {
			t.Errorf("the agent file holds %q (%v), want the drive's agent", body, err)
		}
		_ = agent.Close()
		if got := fmt.Sprintf("%x %x %x", pcrs[0], pcrs[1], pcrs[2]); got != wantPCRs(goodConfig()) {
			t.Errorf("PCRs %s, want %s", got, wantPCRs(goodConfig()))
		}
		if got := strings.Join(f.nsmLog, ","); got != "GetRandom,ExtendPCR,ExtendPCR,ExtendPCR,LockPCR,LockPCR,LockPCR" {
			t.Errorf("NSM requests %s", got)
		}
		for i := 16; i <= 18; i++ {
			if !f.locked[i] {
				t.Errorf("PCR%d not locked", i)
			}
		}
		// After the lock, no one changes them.
		if raw, _ := f.nsm(extendPCRRequest(17, make([]byte, 48))); !bytes.Contains(raw, []byte("ReadOnlyIndex")) {
			t.Error("a locked PCR took an extend")
		}
		// The disk: encrypted with the NSM's bytes, formatted and mounted
		// through the mapping, never the raw drive.
		if f.crypted != "vda" || !bytes.Equal(f.cryptKey, bytes.Repeat([]byte{0x5A}, 64)) || f.mkfsd != "dm-0" || f.mounted != "dm-0" {
			t.Errorf("crypt %q key %x, mkfs %q, mounted %q", f.crypted, f.cryptKey, f.mkfsd, f.mounted)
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
		if got := readIn(t, newRoot, "etc/os-release"); got != "ID=test\n" {
			t.Errorf("the image's file %q", got)
		}
		if got := readIn(t, newRoot, "usr/local/bin/toolboxd"); got != string(fixtureAgent) {
			t.Errorf("the agent %q", got)
		}
		if got := readIn(t, newRoot, "etc/resolv.conf"); got != "nameserver 169.254.169.253\n" {
			t.Errorf("resolv.conf %q", got)
		}
		if log := f.log.String(); !strings.Contains(log, "disk /dev/vda encrypted (aes-xts-plain64)") ||
			!strings.Contains(log, "image "+fixtureImage+" checked and unpacked, agent "+digestOf(fixtureAgent)) {
			t.Errorf("console:\n%s", log)
		}
	})
	nsmFail := func(variant string, answer []byte, err error) func([]byte) ([]byte, error) {
		return func(req []byte) ([]byte, error) {
			v, _, _ := cborDecode(req, 0)
			if m, ok := v.(map[string]any); ok {
				if _, ok := m[variant]; ok {
					return answer, err
				}
			} else if v == variant {
				return answer, err
			}
			return (&fakeSystem{}).fakeNSM(req)
		}
	}
	for _, tc := range []struct {
		name string
		edit func(f *fakeSystem)
		want string
	}{
		{"no disk", func(f *fakeSystem) { delete(f.drives, "vda") }, "the drive /dev/vda: file does not exist"},
		{"the disk cannot be opened", func(f *fakeSystem) { f.driveErrs["vda"] = []error{errors.New("EIO")} }, "the drive /dev/vda: EIO"},
		{"its size cannot be read", func(f *fakeSystem) { f.sectorsErr = errors.New("ENOENT") }, "the disk /dev/vda: ENOENT"},
		{"the NSM gives no key", func(f *fakeSystem) { f.nsmFn = nsmFail("GetRandom", nil, errors.New("EIO")) }, "the disk's key: nsm: EIO"},
		{"dm-crypt refuses", func(f *fakeSystem) { f.cryptErr = errors.New("EINVAL") }, "encrypt the disk /dev/vda: EINVAL"},
		{"mkfs fails", func(f *fakeSystem) { f.mkfsErr = errors.New("exit status 1") }, "format the encrypted disk: exit status 1"},
		{"the disk does not mount", func(f *fakeSystem) { f.rootErr = errors.New("EINVAL") }, "mount the encrypted disk: EINVAL"},
		{"no image drive", func(f *fakeSystem) { delete(f.drives, "vdb") }, "the drive /dev/vdb: file does not exist"},
		{"the image drive fails to open after it appeared", func(f *fakeSystem) { f.driveErrs["vdb"] = []error{nil, errors.New("EIO")} },
			"the image drive /dev/vdb: EIO"},
		{"the image is not the create's", func(f *fakeSystem) { f.drives["vdb"] = fixtureDrive[:len(fixtureDrive)/2] }, "the image: "},
		{"the NSM refuses an extend", func(f *fakeSystem) { f.nsmFn = nsmFail("ExtendPCR", nil, errors.New("ioctl: EIO")) }, "extend PCR16: nsm: ioctl: EIO"},
		{"the NSM answers an extend with an error", func(f *fakeSystem) {
			f.nsmFn = nsmFail("ExtendPCR", cborText([]byte{0xA1, 0x65, 'E', 'r', 'r', 'o', 'r'}, "InvalidIndex"), nil)
		}, "extend PCR16: the NSM answered error InvalidIndex"},
		{"an extend's value is not 48 bytes", func(f *fakeSystem) {
			f.nsmFn = nsmFail("ExtendPCR", cborBytes(cborText([]byte{0xA1, 0x69, 'E', 'x', 't', 'e', 'n', 'd', 'P', 'C', 'R', 0xA1}, "data"), []byte{1}), nil)
		}, "extend PCR16: the NSM answered no 48-byte value"},
		{"a lock fails", func(f *fakeSystem) { f.nsmFn = nsmFail("LockPCR", nil, errors.New("EIO")) }, "lock PCR16: EIO"},
		{"a lock answers something else", func(f *fakeSystem) { f.nsmFn = nsmFail("LockPCR", cborText(nil, "LockPCRs"), nil) }, "lock PCR16: the NSM did not answer LockPCR"},
		{"no interface with the MAC", func(f *fakeSystem) {
			f.linksFn = func() ([]link, error) { return []link{{name: "lo", index: 1}}, nil }
		}, "network: no loopback or no interface with MAC 02:00:00:00:00:03"},
		{"the interfaces cannot be listed", func(f *fakeSystem) { f.linksFn = func() ([]link, error) { return nil, errors.New("EPERM") } },
			"network: no loopback or no interface with MAC 02:00:00:00:00:03 (list: EPERM)"},
		{"netlink fails", func(f *fakeSystem) { f.netlinkFn = func([]byte) ([]byte, error) { return nil, errors.New("ENOBUFS") } }, "network: loopback up: ENOBUFS"},
		{"the kernel refuses the route", func(f *fakeSystem) {
			f.netlinkFn = func(req []byte) ([]byte, error) {
				if binary.NativeEndian.Uint16(req[4:]) == rtmNewRoute {
					return ackFor(req, 101), nil
				}
				return ackFor(req, 0), nil
			}
		}, "network: default route via 172.16.0.1: "},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := bootSystem(t)
			tc.edit(f)
			_, agent, err := prepare(f, cfg(t))
			if err == nil || !strings.HasPrefix(err.Error(), tc.want) {
				t.Fatalf("prepare = %v, want %q", err, tc.want)
			}
			if agent != nil {
				t.Error("a failed prepare handed back the agent")
			}
		})
	}
	t.Run("no root to write resolv.conf in", func(t *testing.T) {
		f := bootSystem(t)
		c := cfg(t)
		f.linksFn = func() ([]link, error) {
			newRoot = filepath.Join(newRoot, "gone") // the root goes before resolv.conf
			return []link{{name: "lo", index: 1}, {name: "eth0", index: 2, mac: "02:00:00:00:00:03"}}, nil
		}
		if _, agent, err := prepare(f, c); err == nil || !strings.Contains(err.Error(), "write /etc/resolv.conf") || agent != nil {
			t.Fatalf("prepare = %v, agent %v", err, agent)
		}
	})
	t.Run("waits for the drives and the interface", func(t *testing.T) {
		calls := 0
		f := bootSystem(t)
		f.linksFn = func() ([]link, error) {
			calls++
			if calls < 3 {
				return []link{{name: "lo", index: 1}}, nil
			}
			return []link{{name: "lo", index: 1}, {name: "eth0", index: 7, mac: "02:00:00:00:00:03"}}, nil
		}
		f.driveErrs["vda"] = []error{fs.ErrNotExist}
		f.driveErrs["vdb"] = []error{fs.ErrNotExist}
		_, agent, err := prepare(f, cfg(t))
		if err != nil {
			t.Fatal(err)
		}
		_ = agent.Close()
		if len(f.sleeps) != 4 || f.sleeps[0] != waitStep {
			t.Errorf("slept %v, want four waits of %s", f.sleeps, waitStep)
		}
	})
}

// The largest config the init takes fits in one request line.
func TestBootConfigFitsALine(t *testing.T) {
	if n := len("BOOT ") + base64.StdEncoding.EncodedLen(maxBootConfig); n > maxLine {
		t.Fatalf("a BOOT line of the largest config is %d bytes, over the %d-byte line", n, maxLine)
	}
	if 2*maxBootFile >= maxBootConfig {
		t.Fatalf("resolv.conf and the env (%d bytes each) do not fit a %d-byte config", maxBootFile, maxBootConfig)
	}
}

// The agent's environment: the fixed three first, then the host's sorted.
func TestAgentEnv(t *testing.T) {
	c := bootConfig{AgentEnv: map[string]string{"SB_TOOLBOX_TOKEN": "t", "SB_TOOLBOX_PORT": "2280"}}
	if got := strings.Join(c.agentEnv(), " "); got != "HOME=/ TERM=linux "+agentPATH+" SB_TOOLBOX_PORT=2280 SB_TOOLBOX_TOKEN=t" {
		t.Fatalf("agentEnv = %s", got)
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
	f := &fakeSystem{}
	if err := start(f, nil, nil); err == nil || err.Error() != "no agent was written" || f.switched {
		t.Fatalf("start with no agent = %v (switched %v)", err, f.switched)
	}
	f = &fakeSystem{switchErr: errors.New("EINVAL")}
	if err := start(f, agent(t), nil); err == nil || !strings.Contains(err.Error(), "switch to the sandbox's root: EINVAL") || f.execd != nil {
		t.Fatalf("start = %v (exec %v)", err, f.execd)
	}
	f = &fakeSystem{execErr: errors.New("ENOENT")}
	a := agent(t)
	if err := start(f, a, []string{"A=1"}); err == nil || err.Error() != "run /usr/local/bin/toolboxd: ENOENT" || strings.Join(f.execEnv, " ") != "A=1" {
		t.Fatalf("start = %v (env %v)", err, f.execEnv)
	}
	// start closes the agent's file once exec has failed: the init ends.
	if err := a.Close(); !errors.Is(err, os.ErrClosed) {
		t.Errorf("the agent's file is still open after a failed start: %v", err)
	}
}
