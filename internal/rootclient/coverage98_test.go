package rootclient

import (
	"bytes"
	"context"
	"errors"
	"io"
	"net"
	"os"
	"testing"
	"time"

	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"

	"github.com/aerol-ai/microvm/internal/network/hostport"
	"github.com/aerol-ai/microvm/internal/rootd/rootdpb"
)

func shortClient(t *testing.T, sock string) *Client {
	t.Helper()
	c := New(Config{Socket: sock, Timeout: 300 * time.Millisecond, HelperUID: uint32(os.Getuid())})
	t.Cleanup(func() { _ = c.Close() })
	return c
}

// These arms are decisions on an error the caller already has. They do
// not need a helper: a status of OK is a nil error, a plain error is not
// a gRPC status, and an error that is already ErrUnavailable is not wrapped again.
func TestLocalErrorTranslations(t *testing.T) {
	c := shortClient(t, sockPath(t))
	if err := c.noSession(); !errors.Is(err, ErrUnavailable) {
		t.Fatalf("noSession = %v", err)
	}
	if err := c.unavailable(ErrUnavailable); err != ErrUnavailable {
		t.Fatalf("unavailable = %v", err)
	}
	if err := c.callErr(context.Background(), &session{}, "f", nil); err != nil {
		t.Fatalf("callErr(nil) = %v", err)
	}
	plain := errors.New("plain")
	if err := c.markFailure(context.Background(), "m", plain, nil, nil); err != plain {
		t.Fatalf("markFailure = %v", err)
	}
}

// A ready client, or one whose session was replaced while this caller
// waited, has nothing to handshake.
func TestHandshakeAlreadySettled(t *testing.T) {
	c := shortClient(t, sockPath(t))
	// Close closes whatever session is installed. This one has no connection.
	t.Cleanup(func() { c.sess.Store(nil) })
	c.ready.Store(true)
	if err := c.handshake(context.Background(), nil); err != nil {
		t.Fatal(err)
	}
	current := &session{}
	c.sess.Store(current)
	if err := c.handshake(context.Background(), &session{}); err != nil {
		t.Fatal(err)
	}
}

// Ensure can succeed (the latch is set) and still leave no session, when
// a failed refresh cleared it. The next call must say so, not panic.
func TestRequireWithNoSession(t *testing.T) {
	c := shortClient(t, sockPath(t))
	c.ready.Store(true)
	if _, err := c.require(context.Background(), rootdpb.FeatureEnsureHost); !errors.Is(err, ErrUnavailable) {
		t.Fatalf("require = %v", err)
	}
}

// The wait is cancelled by the caller, not by the window ending. The
// wait is the maximum so a slow machine still cancels first.
func TestRetryCallStopsWhenTheCallerDoes(t *testing.T) {
	c := shortClient(t, sockPath(t))
	c.timeout = time.Hour
	ctx, cancel := context.WithCancel(context.Background())
	time.AfterFunc(10*time.Millisecond, cancel)
	var first time.Time
	if c.retryCall(ctx, rootdpb.FeatureEnsureHost, &first, 8, true) {
		t.Fatal("a cancelled caller must not retry")
	}
}

// The peer check is what keeps a socket another user bound from being
// treated as the helper. Off Linux the real check allows anyone, so the
// test supplies the refusal.
func TestDialRejectsAPeerThatIsNotTheHelper(t *testing.T) {
	sock := sockPath(t)
	ln, err := net.Listen("unix", sock)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = ln.Close() })
	go func() {
		for {
			conn, err := ln.Accept()
			if err != nil {
				return
			}
			_, _ = io.Copy(io.Discard, conn)
			_ = conn.Close()
		}
	}()
	c := shortClient(t, sock)
	c.peer = func(net.Conn) error { return errors.New("uid not allowed") }
	if _, err := c.dial(context.Background()); !errors.Is(err, ErrUnavailable) {
		t.Fatalf("dial = %v", err)
	}
}

func TestCallsWithNoHelper(t *testing.T) {
	c := shortClient(t, sockPath(t))
	ctx := context.Background()
	if _, err := c.HasHost(ctx, rootdpb.HostKind_HOST_KIND_WORKERD); err == nil {
		t.Fatal("HasHost with no helper")
	}
	if err := c.SetHostLimits(ctx, rootdpb.HostKind_HOST_KIND_WORKERD, "sb", nil); err == nil {
		t.Fatal("SetHostLimits with no helper")
	}
	if _, err := c.Parts(ctx); err == nil {
		t.Fatal("Parts with no helper")
	}
	if _, err := c.PrepareSandbox(ctx, &rootdpb.PrepareSandboxRequest{Parts: []string{rootdpb.PartNetns}}); err == nil {
		t.Fatal("PrepareSandbox with no helper")
	}
	if err := c.ReclaimVolume(ctx, "nfs://vol"); err == nil {
		t.Fatal("ReclaimVolume with no helper")
	}
}

type reclaimHelper struct {
	rootdpb.UnimplementedRootHelperServer
	source string
}

func (reclaimHelper) Version(context.Context, *rootdpb.VersionRequest) (*rootdpb.VersionResponse, error) {
	return &rootdpb.VersionResponse{HelperVersion: "n", Api: rootdpb.APIVersion, Features: []string{rootdpb.FeatureReclaimVolume}}, nil
}

func (h *reclaimHelper) ReclaimVolume(_ context.Context, req *rootdpb.ReclaimVolumeRequest) (*rootdpb.ReclaimVolumeResponse, error) {
	h.source = req.GetSource()
	return &rootdpb.ReclaimVolumeResponse{}, nil
}

func TestReclaimVolume(t *testing.T) {
	h := &reclaimHelper{}
	sock := newOwnedSocket(t)
	sock.serve(t, h)
	c := shortClient(t, sock.path)
	if err := c.ReclaimVolume(ctxT(t), "nfs://vol"); err != nil || h.source != "nfs://vol" {
		t.Fatalf("ReclaimVolume source=%q err=%v", h.source, err)
	}
}

// A port the helper cannot forward fails before any call, including when
// the forwarder has no client yet.
func TestReconcileInvalidPort(t *testing.T) {
	f := NewHostPortForwarder(nil, nil)
	if err := f.Reconcile(map[int]hostport.Target{0: {}}); err == nil {
		t.Fatal("port 0 must be rejected")
	}
}

// A dial since the handshake may reach a newer helper. The kind was
// missing; the next Version lists it, so the call is sent.
func TestRequireHostAsksAgainAfterADial(t *testing.T) {
	h := newHostsHelper("workerd")
	c := hostsClient(t, h)
	ctx := ctxT(t)
	if err := c.Ensure(ctx); err != nil {
		t.Fatal(err)
	}
	c.dials.Add(1)
	h.kinds = append(h.kinds, "wasm_worker")
	if err := c.SetHostLimits(ctx, rootdpb.HostKind_HOST_KIND_WASM_WORKER, "sb-1", nil); err != nil {
		t.Fatal(err)
	}
	if got := h.seen(); len(got) != 1 || got[0] != "limits sb-1" {
		t.Fatalf("calls %v", got)
	}
}

// The re-ask itself fails when the helper is gone. The kind is still refused
// as unavailable, not as unsupported: we never learned the new answer.
func TestRequireHostReaskFailsWhenHelperIsGone(t *testing.T) {
	h := newHostsHelper("workerd")
	sock := newOwnedSocket(t)
	srv := sock.serve(t, h)
	c := New(Config{Socket: sock.path, HelperUID: uint32(os.Getuid()), Timeout: 300 * time.Millisecond})
	t.Cleanup(func() { _ = c.Close() })
	ctx := ctxT(t)
	if err := c.Ensure(ctx); err != nil {
		t.Fatal(err)
	}
	c.dials.Add(1)
	srv.Stop()
	err := c.SetHostLimits(ctx, rootdpb.HostKind_HOST_KIND_WASM_WORKER, "sb-1", nil)
	if err == nil || errors.Is(err, ErrUnsupported) {
		t.Fatalf("re-ask = %v", err)
	}
}

// Same window for a PrepareSandbox part: the second handshake lists it.
func TestRequirePartsAsksAgainAfterADial(t *testing.T) {
	h := &partsHelper{parts: []string{rootdpb.PartNetns}}
	sock := newOwnedSocket(t)
	sock.serve(t, h)
	c := shortClient(t, sock.path)
	ctx := ctxT(t)
	if err := c.Ensure(ctx); err != nil {
		t.Fatal(err)
	}
	c.dials.Add(1)
	h.parts = append(h.parts, rootdpb.PartFirewall)
	_, err := c.PrepareSandbox(ctx, &rootdpb.PrepareSandboxRequest{NetnsName: "sb-1", Parts: []string{rootdpb.PartFirewall}})
	if err != nil || h.prepares.Load() != 1 {
		t.Fatalf("PrepareSandbox = %v, sent %d", err, h.prepares.Load())
	}
}

func TestMoveStreamsFailToOpen(t *testing.T) {
	h := &moveHelper{features: rootdpb.Features()}
	c, _ := newMoveClient(t, h)
	if err := c.Ensure(ctxT(t)); err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if err := c.ExportMove(ctx, "sb-1", io.Discard); err == nil {
		t.Fatal("export on a cancelled context")
	}
	if _, err := c.ImportMove(ctx, "sb-1", bytes.NewReader([]byte("x"))); err == nil {
		t.Fatal("import on a cancelled context")
	}
}

// sendMore waits until the helper has closed the import, then yields
// another chunk so the client's next Send sees the closed stream.
type sendMore struct {
	left int
	wait <-chan struct{}
	rest bool
}

func (s *sendMore) Read(p []byte) (int, error) {
	if s.left > 0 {
		n := len(p)
		if n > s.left {
			n = s.left
		}
		s.left -= n
		return n, nil
	}
	if !s.rest {
		<-s.wait
		s.rest = true
		if len(p) == 0 {
			return 0, nil
		}
		p[0] = 'z'
		return 1, nil
	}
	return 0, io.EOF
}

type closeAfterOne struct {
	rootdpb.UnimplementedRootHelperServer
	closed chan struct{}
}

func (closeAfterOne) Version(context.Context, *rootdpb.VersionRequest) (*rootdpb.VersionResponse, error) {
	return &rootdpb.VersionResponse{HelperVersion: "n", Api: rootdpb.APIVersion, Features: rootdpb.Features()}, nil
}

func (h closeAfterOne) ImportMove(s grpc.ClientStreamingServer[rootdpb.ImportMoveRequest, rootdpb.ImportMoveResponse]) error {
	if _, err := s.Recv(); err != nil {
		return err
	}
	err := s.SendAndClose(&rootdpb.ImportMoveResponse{RestorePath: "/moves/in/early"})
	close(h.closed)
	return err
}

func TestImportSendSeesAClosedStream(t *testing.T) {
	h := &closeAfterOne{closed: make(chan struct{})}
	sock := newOwnedSocket(t)
	sock.serve(t, h)
	c := shortClient(t, sock.path)
	path, err := c.ImportMove(ctxT(t), "sb-1", &sendMore{left: moveChunk, wait: h.closed})
	if err != nil || path != "/moves/in/early" {
		t.Fatalf("ImportMove = %q, %v", path, err)
	}
}

// A cancelled call is the caller's, so it is returned as the status rather
// than rewritten as unavailable. codes.OK is covered with a nil error; this
// is the other side of that switch, kept here so a status the helper did
// answer is not mistaken for a dropped call.
func TestCallErrResourceExhausted(t *testing.T) {
	c := shortClient(t, sockPath(t))
	err := c.callErr(context.Background(), &session{}, "f", status.Error(codes.ResourceExhausted, "busy"))
	if !errors.Is(err, ErrBusy) {
		t.Fatalf("callErr = %v", err)
	}
}
