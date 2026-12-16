package egress

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"net"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestDarwinStubs(t *testing.T) {
	if err := UnixPeerCheck(nil, "")(nil); err != nil {
		t.Fatal(err)
	}
	if NewProbeNet() != nil {
		t.Fatal("NewProbeNet is nil off Linux")
	}
}

func TestSaveAndLoadSnapshotRefusals(t *testing.T) {
	dir := t.TempDir()
	notDir := filepath.Join(dir, "file")
	if err := os.WriteFile(notDir, []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := SaveSnapshot(filepath.Join(notDir, "snap"), Snapshot{}); err == nil {
		t.Fatal("saved a snapshot under a file")
	}

	target := filepath.Join(dir, "dirsnap")
	if err := os.Mkdir(target, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := SaveSnapshot(target, Snapshot{}); err == nil {
		t.Fatal("renamed a snapshot onto a directory")
	}

	if os.Geteuid() != 0 {
		ro := filepath.Join(dir, "ro")
		if err := os.Mkdir(ro, 0o500); err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = os.Chmod(ro, 0o700) })
		if err := SaveSnapshot(filepath.Join(ro, "snap"), Snapshot{}); err == nil {
			t.Fatal("created a snapshot in a directory that cannot be written")
		}

		unreadable := filepath.Join(dir, "unreadable")
		if err := os.WriteFile(unreadable, []byte(`{"version":1}`), 0); err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = os.Chmod(unreadable, 0o600) })
		if _, _, err := LoadSnapshot(unreadable); err == nil {
			t.Fatal("read a snapshot the process cannot open")
		}
	}
}

type acceptFailure struct{ err error }

func (a acceptFailure) Accept() (net.Conn, error) { return nil, a.err }
func (a acceptFailure) Close() error              { return nil }
func (a acceptFailure) Addr() net.Addr            { return &net.UnixAddr{Net: "unix", Name: "x"} }

func TestServeReturnsAnAcceptError(t *testing.T) {
	g, _, _ := newTestGateway(t)
	err := NewServer(g, ServerHooks{}, nil, nil, nil).Serve(acceptFailure{err: errors.New("accept failed")})
	if err == nil || !strings.Contains(err.Error(), "accept failed") {
		t.Fatalf("Serve = %v", err)
	}
}

func TestServerDoneCloseAndVersionRefusal(t *testing.T) {
	g, _, _ := newTestGateway(t)
	path := shortSocket(t)
	ln, err := net.Listen("unix", path)
	if err != nil {
		t.Fatal(err)
	}
	srv := NewServer(g, ServerHooks{}, nil, nil, nil)
	serveErr := make(chan error, 1)
	go func() { serveErr <- srv.Serve(ln) }()

	conn, err := net.Dial("unix", path)
	if err != nil {
		t.Fatal(err)
	}
	if err := writeFrame(conn, request{ID: 1, Op: opHello, Versions: []int{99}}); err != nil {
		t.Fatal(err)
	}
	var resp response
	if err := newFrameReader(conn).read(&resp); err != nil || resp.Code != codeVersion {
		t.Fatalf("hello refusal = %+v, %v", resp, err)
	}
	_ = conn.Close()

	held, err := net.Dial("unix", path)
	if err != nil {
		t.Fatal(err)
	}
	deadline := time.Now().Add(2 * time.Second)
	for {
		srv.mu.Lock()
		n := len(srv.conns)
		srv.mu.Unlock()
		if n > 0 {
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("accepted connection was not tracked")
		}
		time.Sleep(time.Millisecond)
	}
	srv.Close()
	_ = held.Close()

	late, err := net.Dial("unix", path)
	if err != nil {
		t.Fatal(err)
	}
	_ = late.SetReadDeadline(time.Now().Add(2 * time.Second))
	buf := make([]byte, 1)
	if _, err := late.Read(buf); err == nil {
		t.Fatal("a connection accepted after Close stayed open")
	}
	_ = late.Close()
	_ = ln.Close()
	select {
	case err := <-serveErr:
		if err != nil {
			t.Fatal(err)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("Serve did not return after the listener closed")
	}
}

func TestSyncNotifiesTheHooksThatWatchedIt(t *testing.T) {
	g, _, _ := newTestGateway(t)
	var got uint64
	s := NewServer(g, ServerHooks{
		LossGen: func() uint64 { return 7 },
		Synced:  func(gen uint64) { got = gen },
	}, nil, nil, nil)
	tok := g.SyncToken()
	body, err := json.Marshal(syncPayload{Token: &tok})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := s.dispatch(request{Op: opSync, Payload: body}); err != nil {
		t.Fatal(err)
	}
	if got != 7 {
		t.Fatalf("synced gen = %d, want the loss generation read as the sync started", got)
	}
}

func TestDispatchRejectsBadPayloadsAndMissingHooks(t *testing.T) {
	g, _, _ := newTestGateway(t)
	s := NewServer(g, ServerHooks{}, nil, nil, nil)
	bad := json.RawMessage(`{`)
	cases := []struct {
		op      string
		payload json.RawMessage
		unavail bool
	}{
		{opAttach, bad, false},
		{opDetach, bad, false},
		{opSetBlocked, bad, false},
		{opSync, bad, false},
		{opSync, json.RawMessage(`{}`), false},
		{opBridges, bad, false},
		{opProbe, bad, false},
		{opLearned, bad, false},
		{opForget, bad, false},
		{opRetain, bad, false},
		{opNodeCtl, bad, false},
		{opNodeCtl, json.RawMessage(`[]`), true},
		{opInspectCA, bad, false},
		{opInspectCA, json.RawMessage(`{}`), true},
	}
	for _, tc := range cases {
		_, err := s.dispatch(request{Op: tc.op, Payload: tc.payload})
		if err == nil {
			t.Errorf("%s %s: want an error", tc.op, tc.payload)
			continue
		}
		if tc.unavail && !errors.Is(err, ErrUnavailable) {
			t.Errorf("%s err = %v, want ErrUnavailable", tc.op, err)
		}
	}
}

// writeFailConn accepts the subscribe ack and refuses the next frame, so
// the stream puts the event back instead of dropping it.
type writeFailConn struct{ writes int }

func (c *writeFailConn) Write(p []byte) (int, error) {
	c.writes++
	if c.writes > 1 {
		return 0, errors.New("peer gone")
	}
	return len(p), nil
}
func (c *writeFailConn) Read([]byte) (int, error)         { return 0, io.EOF }
func (c *writeFailConn) Close() error                     { return nil }
func (c *writeFailConn) LocalAddr() net.Addr              { return &net.UnixAddr{Net: "unix", Name: "a"} }
func (c *writeFailConn) RemoteAddr() net.Addr             { return &net.UnixAddr{Net: "unix", Name: "b"} }
func (c *writeFailConn) SetDeadline(time.Time) error      { return nil }
func (c *writeFailConn) SetReadDeadline(time.Time) error  { return nil }
func (c *writeFailConn) SetWriteDeadline(time.Time) error { return nil }

func TestStreamRequeuesWhenTheClientStopsReading(t *testing.T) {
	g, _, _ := newTestGateway(t)
	s := NewServer(g, ServerHooks{}, nil, nil, nil)
	s.events.Publish(Event{Kind: "audit", Reason: "kept"})
	s.stream(&writeFailConn{}, 1)
	if s.events.Len() != 1 {
		t.Fatalf("queued events = %d, want the frame put back", s.events.Len())
	}
}

func TestStreamAckWriteFailure(t *testing.T) {
	g, _, _ := newTestGateway(t)
	s := NewServer(g, ServerHooks{}, nil, nil, nil)
	c1, c2 := net.Pipe()
	_ = c2.Close()
	s.stream(c1, 1)
	_ = c1.Close()
}

func TestProbeHelloWriteFailure(t *testing.T) {
	// The peer resets the socket before the hello is written. A read of
	// nothing is a different error; this one is the write itself.
	path := shortSocket(t)
	ln, err := net.Listen("unix", path)
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	go func() {
		c, err := ln.Accept()
		if err != nil {
			return
		}
		_ = c.Close()
	}()
	ctx, cancel := context.WithTimeout(context.Background(), time.Second)
	defer cancel()
	if _, err := ProbeGatewayProtocol(ctx, path); err == nil {
		t.Fatal("probe succeeded against a peer that closed")
	}
}
