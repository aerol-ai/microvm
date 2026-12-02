package main

import (
	"bytes"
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
	mountErrs   []error // one per mountRoot call; past the end, nil
	mounted     string
	writeErr    error
	files       map[string]string
	perms       map[string]os.FileMode
	switchErr   error
	switched    bool
	execErr     error
	execd       []string
	execEnv     []string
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
	}
	if f.nsmFn != nil {
		return f.nsmFn(req)
	}
	return f.fakeNSM(req)
}

// fakeNSM answers as the NSM does: Attestation with a document, ExtendPCR
// with SHA-384(old || data) (refused once locked), LockPCR with its name.
func (f *fakeSystem) fakeNSM(req []byte) ([]byte, error) {
	if f.pcrs == nil {
		f.pcrs, f.locked = map[int][]byte{}, map[int]bool{}
	}
	v, _, err := cborDecode(req, 0)
	if err != nil {
		return nil, err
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

func (f *fakeSystem) mountRoot(device string) error {
	if len(f.mountErrs) > 0 {
		err := f.mountErrs[0]
		f.mountErrs = f.mountErrs[1:]
		if err != nil {
			return err
		}
	}
	f.mounted = device
	return nil
}

func (f *fakeSystem) writeFile(path string, data []byte, perm os.FileMode) error {
	if f.writeErr != nil {
		return f.writeErr
	}
	if f.files == nil {
		f.files, f.perms = map[string]string{}, map[string]os.FileMode{}
	}
	f.files[path], f.perms[path] = string(data), perm
	return nil
}

func (f *fakeSystem) switchRoot() error { f.switched = true; return f.switchErr }

func (f *fakeSystem) exec(path string, argv, env []string) error {
	f.execd = append([]string{path}, argv...)
	f.execEnv = env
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
			if !strings.HasPrefix(c.out.String(), "AEROLVM-GUEST-INIT 2 6.18.62\n"+fakeDocLine+"\nBYE\n") {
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
		f := &fakeSystem{pidVal: 1, dials: []error{nil}, host: "BOOT " + bootArg(t, goodConfig()) + "\nATTEST 01\nDONE\n"}
		err := run(f, 1)
		if err == nil || !strings.Contains(err.Error(), "run /usr/local/bin/toolboxd-init: fake exec returned") {
			t.Fatalf("run = %v, want the start's exec", err)
		}
		out := f.conns[0].out.String()
		want := fmt.Sprintf("AEROLVM-GUEST-INIT 2 6.18.62\nMEASURED %s\n"+fakeDocLine+"\nBYE\n", wantPCRs(goodConfig()))
		if out != want {
			t.Errorf("guest wrote %q, want %q", out, want)
		}
		if !f.switched || strings.Join(f.execd, " ") != "/usr/local/bin/toolboxd-init /usr/local/bin/toolboxd-init" ||
			strings.Join(f.execEnv, " ") != "HOME=/ TERM=linux" {
			t.Errorf("start: switched %v, exec %v with %v", f.switched, f.execd, f.execEnv)
		}
		if !strings.Contains(f.log.String(), "starting the sandbox (/usr/local/bin/toolboxd-init)") {
			t.Errorf("no start line:\n%s", f.log.String())
		}
	})
	t.Run("a connection lost after BOOT, before DONE: nothing starts, BOOT is not taken again", func(t *testing.T) {
		f := &fakeSystem{pidVal: 1, dials: []error{nil, nil}, host: "BOOT " + bootArg(t, goodConfig()) + "\n"}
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
}

// bootArg is a BOOT line's argument for cfg.
func bootArg(t *testing.T, cfg map[string]any) string {
	t.Helper()
	var b strings.Builder
	b.WriteString("{")
	first := true
	for _, k := range []string{"sandbox_id", "owner", "image", "profile", "network", "root", "toolbox_env", "resolv_conf", "extra"} {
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
		"sandbox_id": "sb-7Kq_x", "owner": "team:acme", "image": "sha256:" + strings.Repeat("ab", 32), "profile": "open",
		"network": map[string]string{"mac": "02:00:00:00:00:03", "address": "172.16.0.2/30", "gateway": "172.16.0.1"},
		"root":    "vda", "toolbox_env": "SB_TOOLBOX_TOKEN='t'\n", "resolv_conf": "nameserver 169.254.169.253\n",
	}
}

// wantPCRs is what MEASURED says for cfg: SHA-384(48 zero bytes ||
// SHA-384(text)) for each text, the recipe a verifier uses.
func wantPCRs(cfg map[string]any) string {
	digest := cfg["image"].(string)
	if digest == "" {
		digest = "none"
	}
	var out []string
	for _, text := range []string{
		"aerolvm-image/1 disk=host-built digest=" + digest,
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
	unpinned := with("owner", "")
	unpinned["image"] = ""
	for _, tc := range []struct {
		name    string
		cfg     map[string]any
		raw     string // instead of cfg
		want    string
		measure bool // the PCRs were touched
	}{
		{name: "a good config", cfg: goodConfig(), want: "MEASURED " + wantPCRs(goodConfig()), measure: true},
		{name: "an operator's sandbox of an unpinned image", cfg: unpinned, want: "MEASURED " + wantPCRs(unpinned), measure: true},
		{name: "not base64", raw: "!!", want: "ERR boot config: not base64"},
		{name: "not JSON", raw: base64.StdEncoding.EncodeToString([]byte("{")), want: "ERR boot config: not the JSON this init reads"},
		{name: "two JSON values", raw: base64.StdEncoding.EncodeToString([]byte("{} {}")), want: "ERR boot config: more than one JSON value"},
		{name: "too long", raw: base64.StdEncoding.EncodeToString(make([]byte, maxBootConfig+1)), want: "ERR boot config: 40961 bytes, over 40960"},
		{name: "an unknown field", cfg: with("extra", "x"), want: `ERR boot config: not the JSON this init reads: json: unknown field "extra"`},
		{name: "no sandbox", cfg: with("sandbox_id", ""), want: `ERR boot config: sandbox_id ""`},
		{name: "a sandbox ID with a space", cfg: with("sandbox_id", "sb 1"), want: `ERR boot config: sandbox_id "sb 1"`},
		{name: "a sandbox ID too long", cfg: with("sandbox_id", strings.Repeat("a", 129)), want: "ERR boot config: sandbox_id"},
		{name: "an owner with a space", cfg: with("owner", "a b"), want: "ERR boot config: owner: at most 256"},
		{name: "an image that is a tag", cfg: with("image", "alpine:3.20"), want: `ERR boot config: image "alpine:3.20"`},
		{name: "a profile nothing keeps", cfg: with("profile", "sealed"), want: `ERR boot config: profile "sealed": this guest keeps only the open profile`},
		{name: "a root that is not a virtio disk", cfg: with("root", "sda"), want: `ERR boot config: root "sda"`},
		{name: "an env file too big", cfg: with("toolbox_env", strings.Repeat("x", maxBootFile+1)), want: "ERR boot config: toolbox_env and resolv_conf: at most"},
		{name: "a NUL in a file", cfg: with("resolv_conf", "a\x00b"), want: "ERR boot config: toolbox_env and resolv_conf: no NUL bytes"},
		{name: "a bad MAC", cfg: with("network", map[string]string{"mac": "zz", "address": "172.16.0.2/30", "gateway": "172.16.0.1"}), want: `ERR boot config: network.mac "zz"`},
		{name: "an 8-byte MAC", cfg: with("network", map[string]string{"mac": "02:00:00:00:00:00:00:03", "address": "172.16.0.2/30", "gateway": "172.16.0.1"}), want: "ERR boot config: network.mac"},
		{name: "IPv6", cfg: with("network", map[string]string{"mac": "02:00:00:00:00:03", "address": "fd00::2/64", "gateway": "fd00::1"}), want: `ERR boot config: network.address "fd00::2/64"`},
		{name: "a gateway in another network", cfg: with("network", map[string]string{"mac": "02:00:00:00:00:03", "address": "172.16.0.2/30", "gateway": "10.0.0.1"}), want: `ERR boot config: network.gateway "10.0.0.1"`},
		{name: "the gateway is the guest", cfg: with("network", map[string]string{"mac": "02:00:00:00:00:03", "address": "172.16.0.2/30", "gateway": "172.16.0.2"}), want: "ERR boot config: network.gateway"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := &fakeSystem{}
			g := &guest{sys: f}
			arg := tc.raw
			if arg == "" {
				arg = bootArg(t, tc.cfg)
			}
			got := g.answer("BOOT " + arg)
			if !strings.HasPrefix(got, tc.want) {
				t.Fatalf("answer = %q, want %q", got, tc.want)
			}
			if touched := len(f.nsmLog) > 0; touched != tc.measure || g.measuring != tc.measure || g.booted != tc.measure {
				t.Errorf("NSM asked %v; measuring %v, booted %v; want %v", f.nsmLog, g.measuring, g.booted, tc.measure)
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
	t.Run("measures, locks, then network, disk and files, in that order", func(t *testing.T) {
		f := &fakeSystem{}
		pcrs, err := prepare(f, cfg(t))
		if err != nil {
			t.Fatal(err)
		}
		if got := fmt.Sprintf("%x %x %x", pcrs[0], pcrs[1], pcrs[2]); got != wantPCRs(goodConfig()) {
			t.Errorf("PCRs %s, want %s", got, wantPCRs(goodConfig()))
		}
		if got := strings.Join(f.nsmLog, ","); got != "ExtendPCR,ExtendPCR,ExtendPCR,LockPCR,LockPCR,LockPCR" {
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
		want := [][]byte{linkUpRequest(1, 1), linkUpRequest(2, 2), addrRequest(2, []byte{172, 16, 0, 2}, 30, 3), defaultRouteRequest(2, []byte{172, 16, 0, 1}, 4)}
		if len(f.netlinkReqs) != len(want) {
			t.Fatalf("sent %d netlink requests, want %d", len(f.netlinkReqs), len(want))
		}
		for i := range want {
			if !bytes.Equal(f.netlinkReqs[i], want[i]) {
				t.Errorf("netlink request %d\n got % x\nwant % x", i, f.netlinkReqs[i], want[i])
			}
		}
		if f.mounted != "vda" {
			t.Errorf("mounted %q", f.mounted)
		}
		if f.files[toolboxEnvPath] != "SB_TOOLBOX_TOKEN='t'\n" || f.perms[toolboxEnvPath] != 0o600 ||
			f.files[toolboxResolv] != "nameserver 169.254.169.253\n" || f.perms[toolboxResolv] != 0o644 {
			t.Errorf("files %v %v", f.files, f.perms)
		}
	})
	nsmFail := func(variant string, answer []byte, err error) func([]byte) ([]byte, error) {
		return func(req []byte) ([]byte, error) {
			v, _, _ := cborDecode(req, 0)
			if _, ok := v.(map[string]any)[variant]; ok {
				return answer, err
			}
			return (&fakeSystem{}).fakeNSM(req)
		}
	}
	for _, tc := range []struct {
		name string
		f    *fakeSystem
		want string
	}{
		{"the NSM refuses an extend", &fakeSystem{nsmFn: nsmFail("ExtendPCR", nil, errors.New("ioctl: EIO"))}, "extend PCR16: nsm: ioctl: EIO"},
		{"the NSM answers an extend with an error", &fakeSystem{nsmFn: nsmFail("ExtendPCR", cborText([]byte{0xA1, 0x65, 'E', 'r', 'r', 'o', 'r'}, "InvalidIndex"), nil)},
			"extend PCR16: the NSM answered error InvalidIndex"},
		{"an extend's value is not 48 bytes", &fakeSystem{nsmFn: nsmFail("ExtendPCR", cborBytes(cborText([]byte{0xA1, 0x69, 'E', 'x', 't', 'e', 'n', 'd', 'P', 'C', 'R', 0xA1}, "data"), []byte{1}), nil)},
			"extend PCR16: the NSM answered no 48-byte value"},
		{"a lock fails", &fakeSystem{nsmFn: nsmFail("LockPCR", nil, errors.New("EIO"))}, "lock PCR16: EIO"},
		{"a lock answers something else", &fakeSystem{nsmFn: nsmFail("LockPCR", cborText(nil, "LockPCRs"), nil)}, "lock PCR16: the NSM did not answer LockPCR"},
		{"no interface with the MAC", &fakeSystem{linksFn: func() ([]link, error) { return []link{{name: "lo", index: 1}}, nil }},
			"network: no loopback or no interface with MAC 02:00:00:00:00:03"},
		{"the interfaces cannot be listed", &fakeSystem{linksFn: func() ([]link, error) { return nil, errors.New("EPERM") }},
			"network: no loopback or no interface with MAC 02:00:00:00:00:03 (list: EPERM)"},
		{"netlink fails", &fakeSystem{netlinkFn: func([]byte) ([]byte, error) { return nil, errors.New("ENOBUFS") }}, "network: loopback up: ENOBUFS"},
		{"the kernel refuses the route", &fakeSystem{netlinkFn: func(req []byte) ([]byte, error) {
			if binary.NativeEndian.Uint16(req[4:]) == rtmNewRoute {
				return ackFor(req, 101), nil
			}
			return ackFor(req, 0), nil
		}}, "network: default route via 172.16.0.1: "},
		{"no root disk", &fakeSystem{mountErrs: repeatErr(fs.ErrNotExist, waitTries+1)}, "mount the root disk /dev/vda: file does not exist"},
		{"the root disk is not ext4", &fakeSystem{mountErrs: []error{errors.New("EINVAL")}}, "mount the root disk /dev/vda: EINVAL"},
		{"the files cannot be written", &fakeSystem{writeErr: errors.New("EROFS")}, "write /etc/toolboxd.env: EROFS"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			_, err := prepare(tc.f, cfg(t))
			if err == nil || !strings.HasPrefix(err.Error(), tc.want) {
				t.Fatalf("prepare = %v, want %q", err, tc.want)
			}
		})
	}
	t.Run("waits for the interface and the disk", func(t *testing.T) {
		calls := 0
		f := &fakeSystem{
			linksFn: func() ([]link, error) {
				calls++
				if calls < 3 {
					return []link{{name: "lo", index: 1}}, nil
				}
				return []link{{name: "lo", index: 1}, {name: "eth0", index: 7, mac: "02:00:00:00:00:03"}}, nil
			},
			mountErrs: []error{fs.ErrNotExist, fs.ErrNotExist},
		}
		if _, err := prepare(f, cfg(t)); err != nil {
			t.Fatal(err)
		}
		if len(f.sleeps) != 4 || f.sleeps[0] != waitStep {
			t.Errorf("slept %v, want four waits of %s", f.sleeps, waitStep)
		}
	})
	t.Run("the second write fails", func(t *testing.T) {
		f := &failSecondWrite{fakeSystem: &fakeSystem{}}
		if _, err := prepare(f, cfg(t)); err == nil || !strings.Contains(err.Error(), "write /etc/toolboxd.resolv.conf") {
			t.Fatalf("prepare = %v", err)
		}
	})
}

type failSecondWrite struct {
	*fakeSystem
	n int
}

func (f *failSecondWrite) writeFile(path string, data []byte, perm os.FileMode) error {
	f.n++
	if f.n == 2 {
		return errors.New("ENOSPC")
	}
	return f.fakeSystem.writeFile(path, data, perm)
}

func repeatErr(err error, n int) []error {
	out := make([]error, n)
	for i := range out {
		out[i] = err
	}
	return out
}

// The largest config the init takes fits in one request line.
func TestBootConfigFitsALine(t *testing.T) {
	if n := len("BOOT ") + base64.StdEncoding.EncodedLen(maxBootConfig); n > maxLine {
		t.Fatalf("a BOOT line of the largest config is %d bytes, over the %d-byte line", n, maxLine)
	}
	if 2*maxBootFile >= maxBootConfig {
		t.Fatalf("two files of %d bytes do not fit a %d-byte config", maxBootFile, maxBootConfig)
	}
}

func TestStart(t *testing.T) {
	f := &fakeSystem{switchErr: errors.New("EINVAL")}
	if err := start(f); err == nil || !strings.Contains(err.Error(), "switch to the sandbox's root: EINVAL") || f.execd != nil {
		t.Fatalf("start = %v (exec %v)", err, f.execd)
	}
	f = &fakeSystem{execErr: errors.New("ENOENT")}
	if err := start(f); err == nil || err.Error() != "run /usr/local/bin/toolboxd-init: ENOENT" {
		t.Fatalf("start = %v", err)
	}
}
