package gatewayd

import (
	"context"
	"errors"
	"io"
	"log/slog"
	"net"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/aerol-ai/microvm/internal/egress"
)

// brokenListener's Accept fails with an error that does not pass (EINVAL:
// the socket is not listening), as a listener the kernel took away would.
type brokenListener struct{ net.Listener }

func (brokenListener) Accept() (net.Conn, error) {
	return nil, &net.OpError{Op: "accept", Net: "tcp", Err: os.NewSyscallError("accept", syscall.EINVAL)}
}

// A proxy listener that stops accepting for good stops the gateway: Serve
// returns the error, so the process exits and is started again. Before,
// the error was dropped and the gateway ran on with no proxy listener.
func TestProxyListenerFailureStopsTheGateway(t *testing.T) {
	sockDir, _ := os.MkdirTemp("", "egx")
	t.Cleanup(func() { _ = os.RemoveAll(sockDir) })
	proxyPort := freePort(t)
	cfg := Config{
		SocketPath: filepath.Join(sockDir, "gw.sock"), StateDir: t.TempDir(),
		DNSPort: freePort(t), ProxyPort: proxyPort, DNSQPS: 1000,
		HeartbeatInterval: time.Hour, FlowReadInterval: time.Hour, SnapshotDebounce: time.Hour,
		AuditBuffer: 10, LearnMax: 8, Explicit: true, ListenAddr: lo,
	}
	listen := func(network, addr string) (net.Listener, net.PacketConn, error) {
		ln, pc, err := listenFreebind(network, addr)
		if err == nil && network == "tcp" && strings.HasSuffix(addr, ":"+strconv.Itoa(int(proxyPort))) {
			return brokenListener{ln}, nil, nil
		}
		return ln, pc, err
	}
	d, err := New(cfg, Deps{Backend: egress.NewMemBackend(), Listen: listen}, slog.New(slog.NewTextHandler(io.Discard, nil)))
	if err != nil {
		t.Fatal(err)
	}
	ln, err := socketListener(cfg.SocketPath)
	if err != nil {
		t.Fatal(err)
	}
	done := make(chan error, 1)
	go func() { done <- d.Serve(context.Background(), ln) }()
	select {
	case err := <-done:
		if !errors.Is(err, syscall.EINVAL) || !strings.Contains(err.Error(), "proxy listener") {
			t.Fatalf("Serve = %v, want the proxy listener's EINVAL", err)
		}
	case <-time.After(10 * time.Second):
		t.Fatal("the gateway ran on after its proxy listener failed")
	}
}

// Both serve wrappers report a lasting failure, and a listener closed on
// purpose (a bridge removed, shutdown) reports nothing. Only the first
// failure is kept; a second one does not block.
func TestProxyEndedReportsOnlyFailures(t *testing.T) {
	d, err := New(Config{AuditBuffer: 10, LearnMax: 8, StateDir: t.TempDir()}, Deps{Backend: egress.NewMemBackend()}, nil)
	if err != nil {
		t.Fatal(err)
	}
	closed, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	_ = closed.Close()
	d.serveProxy(closed)
	d.serveExplicitProxy(closed)
	select {
	case err := <-d.proxyFailed:
		t.Fatalf("a closed listener reported %v", err)
	default:
	}
	live, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer live.Close()
	d.serveProxy(brokenListener{live})
	d.serveExplicitProxy(brokenListener{live})
	select {
	case err := <-d.proxyFailed:
		if !errors.Is(err, syscall.EINVAL) {
			t.Fatalf("reported %v, want the EINVAL", err)
		}
	default:
		t.Fatal("a broken listener reported nothing")
	}
}
