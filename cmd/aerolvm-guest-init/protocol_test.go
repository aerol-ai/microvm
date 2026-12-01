package main

import (
	"bytes"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"io"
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

// conn is a fake connection: the host's lines in, the guest's lines out.
type conn struct {
	in       io.Reader
	out      bytes.Buffer
	failAt   int // fail the Nth write (1-based); 0 never
	writes   int
	closed   bool
	closeErr error
}

func (c *conn) Read(p []byte) (int, error) { return c.in.Read(p) }

func (c *conn) Write(p []byte) (int, error) {
	c.writes++
	if c.writes == c.failAt {
		return 0, errors.New("broken pipe")
	}
	return c.out.Write(p)
}

func (c *conn) Close() error { c.closed = true; return c.closeErr }

func TestServe(t *testing.T) {
	doc := []byte{0xA1, 0x6B, 'A', 't', 't'}
	docLine := "DOC " + base64.StdEncoding.EncodeToString(doc)
	nonce := bytes.Repeat([]byte{0xAB}, maxNonce)
	for _, tc := range []struct {
		name      string
		host      string
		failAt    int
		nsmErr    error
		wantOut   string
		wantErr   string
		wantNonce [][]byte // the nonces /dev/nsm was asked for
	}{
		{name: "one document, then the parent closes", host: "ATTEST 0a0b\n",
			wantOut: "HELLO\n" + docLine + "\n", wantNonce: [][]byte{{0x0a, 0x0b}}},
		{name: "no nonce", host: "ATTEST\nATTEST \n",
			wantOut: "HELLO\n" + docLine + "\n" + docLine + "\n", wantNonce: [][]byte{nil, nil}},
		{name: "the longest nonce", host: "ATTEST " + hex.EncodeToString(nonce) + "\n",
			wantOut: "HELLO\n" + docLine + "\n", wantNonce: [][]byte{nonce}},
		// 513 bytes do not fit in a line: the line limit ends the connection
		// before the nonce is read.
		{name: "a nonce of 513 bytes", host: "ATTEST " + hex.EncodeToString(append(nonce, 1)) + "\n",
			wantOut: "HELLO\n", wantErr: "longer than"},
		{name: "not hex", host: "ATTEST zz\n", wantOut: "HELLO\nERR the nonce is not hex\n"},
		{name: "the NSM fails", host: "ATTEST 01\n", nsmErr: errors.New("ioctl: no such device"),
			wantOut: "HELLO\nERR nsm: ioctl: no such device\n", wantNonce: [][]byte{{1}}},
		{name: "an unknown request, then CRLF lines", host: "HELLO\r\nATTEST 01\r\n",
			wantOut: "HELLO\nERR unknown request\n" + docLine + "\n", wantNonce: [][]byte{{1}}},
		{name: "DONE ends the connection", host: "DONE\nATTEST 01\n", wantOut: "HELLO\nBYE\n"},
		{name: "a last line without a newline is not a request", host: "ATTEST 01",
			wantOut: "HELLO\n"},
		{name: "a line too long", host: strings.Repeat("A", maxLine+1) + "\n",
			wantOut: "HELLO\n", wantErr: "longer than"},
		{name: "the hello cannot be sent", host: "ATTEST\n", failAt: 1, wantErr: "broken pipe"},
		{name: "an answer cannot be sent", host: "ATTEST\n", failAt: 2, wantOut: "HELLO\n",
			wantErr: "broken pipe", wantNonce: [][]byte{nil}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			c := &conn{in: strings.NewReader(tc.host), failAt: tc.failAt}
			var got [][]byte
			err := serve(c, "HELLO", func(req []byte) ([]byte, error) {
				got = append(got, nonceOf(t, req))
				return doc, tc.nsmErr
			})
			if (err != nil) != (tc.wantErr != "") || (err != nil && !strings.Contains(err.Error(), tc.wantErr)) {
				t.Fatalf("serve error = %v, want %q", err, tc.wantErr)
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
		})
	}
}

// answer checks the nonce's length itself too, not only through the line
// limit, so a larger maxLine can never hand the NSM a nonce it refuses.
func TestAnswerRefusesALongNonce(t *testing.T) {
	called := false
	got := answer("ATTEST "+hex.EncodeToString(make([]byte, maxNonce+1)), func([]byte) ([]byte, error) {
		called = true
		return nil, nil
	})
	if got != "ERR the nonce is longer than 512 bytes" || called {
		t.Errorf("answer = %q (NSM asked: %v)", got, called)
	}
}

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

// fakeSystem plays the machine for run.
type fakeSystem struct {
	pidVal    int
	mountErr  error
	log       bytes.Buffer
	dials     []error // one entry per dial: nil connects
	conns     []*conn
	host      string // what the parent sends on each connection
	sleeps    []time.Duration
	nsmCalls  int
	closeErrs error
}

func (f *fakeSystem) pid() int           { return f.pidVal }
func (f *fakeSystem) mount() error       { return f.mountErr }
func (f *fakeSystem) console() io.Writer { return &f.log }
func (f *fakeSystem) release() string    { return "6.18.62" }
func (f *fakeSystem) dial() (io.ReadWriteCloser, error) {
	err := f.dials[0]
	f.dials = f.dials[1:]
	if err != nil {
		return nil, err
	}
	c := &conn{in: strings.NewReader(f.host), closeErr: f.closeErrs}
	f.conns = append(f.conns, c)
	return c, nil
}
func (f *fakeSystem) nsm([]byte) ([]byte, error) { f.nsmCalls++; return []byte{1}, nil }
func (f *fakeSystem) sleep(d time.Duration)      { f.sleeps = append(f.sleeps, d) }
func (f *fakeSystem) powerOff() error            { return nil }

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
		if len(f.conns) != 2 || f.nsmCalls != 2 {
			t.Fatalf("served %d connections and %d requests, want 2 and 2", len(f.conns), f.nsmCalls)
		}
		for i, c := range f.conns {
			if !c.closed {
				t.Errorf("connection %d left open", i)
			}
			if !strings.HasPrefix(c.out.String(), "AEROLVM-GUEST-INIT 1 6.18.62\nDOC AQ==\nBYE\n") {
				t.Errorf("connection %d got %q", i, c.out.String())
			}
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
}
