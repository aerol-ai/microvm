package firecracker

import (
	"bufio"
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/aerol-ai/microvm/internal/config"
	"github.com/aerol-ai/microvm/pkg/models"
)

// handshakeSetting is the name a timed-out handshake must give, so an
// operator knows what to raise (issue #1499).
const handshakeSetting = "SB_FIRECRACKER_HANDSHAKE_TIMEOUT"

// bootingGuestDialer is a guest whose agent starts to listen upAfter its
// first dial. Before that a dial fails the way Firecracker's vsock proxy
// fails it when nothing in the guest listens on the port: it closes the
// connection, so the connect ack reads EOF. From then on each dial gets one
// end of a net.Pipe that carries the dial context's deadline, as the
// production dialer's conn does, and the guest answers a ping answerAfter
// it reads it.
type bootingGuestDialer struct {
	upAfter     time.Duration
	answerAfter time.Duration

	mu    sync.Mutex
	upAt  time.Time
	first time.Time // the first dial context's deadline
}

func (g *bootingGuestDialer) Dial(ctx context.Context, _ string, cid, port uint32) (io.ReadWriteCloser, error) {
	g.mu.Lock()
	if g.upAt.IsZero() {
		g.upAt = time.Now().Add(g.upAfter)
		g.first, _ = ctx.Deadline()
	}
	up := !time.Now().Before(g.upAt)
	g.mu.Unlock()
	if !up {
		return nil, fmt.Errorf("vsock dial cid=%d port=%d: read connect ack: %w", cid, port, io.EOF)
	}
	host, guest := net.Pipe()
	if dl, ok := ctx.Deadline(); ok {
		_ = host.SetDeadline(dl)
	}
	go func() {
		defer guest.Close()
		if _, err := bufio.NewReader(guest).ReadString('\n'); err != nil {
			return
		}
		time.Sleep(g.answerAfter)
		_, _ = guest.Write([]byte(`{"ok":true}` + "\n"))
	}()
	return host, nil
}

// The handshake waits as long as HandshakeTimeout says: a guest slower than
// a short setting fails, and the same guest passes under a longer one.
// Before, the bound was a fixed 5 s, so a nested-KVM guest that needed a
// little more failed every cold boot whatever the operator did.
func TestVsockHandshakeWaitsTheConfiguredTimeout(t *testing.T) {
	const slow = 600 * time.Millisecond
	for _, tc := range []struct {
		name    string
		limit   time.Duration
		ctxWait time.Duration // the caller's own deadline; 0 is none
		// The guest: its agent listens upAfter the first dial, and
		// answers a ping answerAfter it reads it.
		upAfter, answerAfter time.Duration
		// wantErr is a part of the error; "" wants the handshake to pass.
		wantErr  string
		wantIs   error
		wantHint bool
	}{
		{
			name:  "a guest slower than a short setting fails",
			limit: 150 * time.Millisecond, upAfter: slow,
			wantErr: "vsock dial cid=3 port=1024: context deadline exceeded", wantIs: context.DeadlineExceeded, wantHint: true,
		},
		{
			name:  "the same guest passes under a longer setting",
			limit: 10 * time.Second, upAfter: slow,
		},
		{
			name:  "an agent that takes the connection and answers late fails a short setting",
			limit: 150 * time.Millisecond, answerAfter: slow,
			wantErr: "vsock read", wantIs: os.ErrDeadlineExceeded, wantHint: true,
		},
		{
			name:  "and passes a longer one",
			limit: 10 * time.Second, answerAfter: slow,
		},
		{
			// The caller's deadline comes first: raising the setting would
			// not help, so the error does not tell the operator to.
			name:  "the caller's sooner deadline wins and names no setting",
			limit: 10 * time.Second, ctxWait: 150 * time.Millisecond, upAfter: slow,
			wantErr: "context deadline exceeded", wantIs: context.DeadlineExceeded,
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			g := &bootingGuestDialer{upAfter: tc.upAfter, answerAfter: tc.answerAfter}
			d := &Driver{cfg: Config{HandshakeTimeout: tc.limit}, vsockDial: g}
			ctx := context.Background()
			if tc.ctxWait > 0 {
				var cancel context.CancelFunc
				ctx, cancel = context.WithTimeout(ctx, tc.ctxWait)
				defer cancel()
			}
			err := d.vsockHandshake(ctx, "/tmp/vsock.sock", 3)
			if tc.wantErr == "" {
				if err != nil {
					t.Fatalf("handshake = %v, want it to pass", err)
				}
				return
			}
			if err == nil || !strings.Contains(err.Error(), tc.wantErr) {
				t.Fatalf("handshake = %v, want an error with %q", err, tc.wantErr)
			}
			if !errors.Is(err, tc.wantIs) {
				t.Fatalf("handshake = %v, want it to wrap %v", err, tc.wantIs)
			}
			if got := strings.Contains(err.Error(), handshakeSetting); got != tc.wantHint {
				t.Fatalf("handshake = %v; names %s: %v, want %v", err, handshakeSetting, got, tc.wantHint)
			}
			// Only an error that names the setting gets the API's 504 with it.
			if got := errors.Is(err, models.ErrGuestAgentTimeout); got != tc.wantHint {
				t.Fatalf("handshake = %v; is models.ErrGuestAgentTimeout: %v, want %v", err, got, tc.wantHint)
			}
		})
	}
}

// Unset, the handshake keeps the fixed 5 s it always had: the first dial's
// deadline is 5 s out. Checked from the deadline, so the test does not wait.
func TestVsockHandshakeDefaultsToFiveSeconds(t *testing.T) {
	for _, tc := range []struct {
		name string
		cfg  Config
	}{
		{name: "a Config built by hand", cfg: Config{}},
		{name: "the daemon's default", cfg: FromDaemonConfig(config.Config{FirecrackerHandshakeTimeout: config.DefaultFirecrackerHandshakeTimeout})},
	} {
		t.Run(tc.name, func(t *testing.T) {
			g := &bootingGuestDialer{}
			d := &Driver{cfg: tc.cfg, vsockDial: g}
			const want = 5 * time.Second
			start := time.Now()
			if err := d.vsockHandshake(context.Background(), "/tmp/vsock.sock", 3); err != nil {
				t.Fatalf("handshake: %v", err)
			}
			end := time.Now()
			// The deadline is set somewhere between start and end.
			if g.first.Before(start.Add(want)) || g.first.After(end.Add(want)) {
				t.Fatalf("first dial deadline %v after the start (the call took %v), want %v", g.first.Sub(start), end.Sub(start), want)
			}
		})
	}
}

// A timeout names the setting only when the setting's own deadline ran
// out while the caller still waited. An agent whose read hits a deadline
// at once makes this exact, with no race between timers.
func TestHandshakeTimeoutNamesTheSettingOnlyForItsOwnDeadline(t *testing.T) {
	canceled, cancel := context.WithCancel(context.Background())
	cancel()
	sooner, cancelSooner := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancelSooner()
	for _, tc := range []struct {
		name     string
		ctx      context.Context
		wantHint bool
	}{
		{name: "its own deadline, caller waiting", ctx: context.Background(), wantHint: true},
		{name: "the caller's deadline is the sooner one", ctx: sooner},
		{name: "the caller gave up", ctx: canceled},
	} {
		t.Run(tc.name, func(t *testing.T) {
			d := &Driver{
				cfg:       Config{HandshakeTimeout: 10 * time.Second},
				vsockDial: &stubVsockDialer{conns: []*errVsockConn{{readErr: os.ErrDeadlineExceeded}}},
			}
			err := d.vsockHandshake(tc.ctx, "/tmp/vsock.sock", 3)
			if !errors.Is(err, os.ErrDeadlineExceeded) || !strings.Contains(err.Error(), "vsock read") {
				t.Fatalf("handshake = %v, want the read's deadline error", err)
			}
			if got := strings.Contains(err.Error(), handshakeSetting); got != tc.wantHint {
				t.Fatalf("handshake = %v; names %s: %v, want %v", err, handshakeSetting, got, tc.wantHint)
			}
			if got := errors.Is(err, models.ErrGuestAgentTimeout); got != tc.wantHint {
				t.Fatalf("handshake = %v; is models.ErrGuestAgentTimeout: %v, want %v", err, got, tc.wantHint)
			}
			if tc.wantHint && !strings.Contains(err.Error(), "within 10s") {
				t.Fatalf("handshake = %v, want it to say how long it waited", err)
			}
		})
	}
}

// The issue's own path: a cold boot whose guest never answers fails Create
// with the error it always had, now naming the setting to raise, and still
// a context.DeadlineExceeded for the callers that count timeouts.
func TestCreateHandshakeTimeoutNamesTheSetting(t *testing.T) {
	f := newDriverFixture(t)
	f.driver.cfg.HandshakeTimeout = 50 * time.Millisecond
	f.vsock.err = errors.New("vsock dial: read connect ack: EOF (fake)")
	_, err := f.driver.Create(context.Background(), models.CreateSandboxRequest{
		Image: "alpine:3.20", CPU: 1, MemoryMB: 128,
	}, "sb-handshake-timeout", "tok", nil)
	if err == nil || !strings.Contains(err.Error(), "firecracker runtime: vsock handshake: vsock dial cid=3 port=1024: context deadline exceeded") {
		t.Fatalf("Create = %v, want the handshake's deadline error", err)
	}
	if !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("Create = %v, want it to wrap context.DeadlineExceeded", err)
	}
	if !strings.Contains(err.Error(), handshakeSetting) || !strings.Contains(err.Error(), "within 50ms") {
		t.Fatalf("Create = %v, want it to name %s and the time it waited", err, handshakeSetting)
	}
	// The API answers this type with a 504 whose message is the hint
	// (apihttp.Classify); a plain error would fall to the 400 catch-all,
	// cut before the hint.
	if got, ok := errors.AsType[*models.GuestAgentTimeoutError](err); !ok || got.Limit != 50*time.Millisecond {
		t.Fatalf("Create = %v, want a models.GuestAgentTimeoutError with Limit 50ms", err)
	}
}
