package docker

import (
	"context"
	"errors"
	"net/http"
	"strconv"
	"testing"
	"time"
)

// A ready-socket wait ends when its context is cancelled. Accept does not
// watch ctx, so before, a create whose caller went away still waited on the
// socket until the context's deadline (SB_TOOLBOX_WAIT_TIMEOUT for docker,
// the create timeout for containerd), and with no deadline until the end of
// its 30 s step.
func TestReadyListenerWaitEndsOnCancel(t *testing.T) {
	requireLinuxUnix(t)
	for _, tc := range []struct {
		name string
		ctx  func() (context.Context, context.CancelFunc)
	}{
		{"deadline far away", func() (context.Context, context.CancelFunc) {
			return context.WithTimeout(context.Background(), time.Minute)
		}},
		{"no deadline", func() (context.Context, context.CancelFunc) {
			return context.WithCancel(context.Background())
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			ln, err := NewReadyListener(shortReadyDir(t), "sb", "token", "nonce")
			if err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() { _ = ln.Close() })
			ctx, cancel := tc.ctx()
			defer cancel()
			done := make(chan error, 1)
			go func() { done <- ln.Wait(ctx) }()
			time.Sleep(50 * time.Millisecond) // let Wait block in Accept
			cancel()
			select {
			case err := <-done:
				if !errors.Is(err, context.Canceled) {
					t.Fatalf("Wait after cancel = %v, want context.Canceled", err)
				}
			case <-time.After(5 * time.Second):
				t.Fatal("Wait still blocked 5s after its context was cancelled")
			}
		})
	}
}

// A Close that runs while Wait is starting must not crash it. On Docker,
// when the health check wins, the caller cancels and closes the listener
// while the socket goroutine may only be starting Wait. Wait read
// l.listener twice with no lock (a nil check, then a type assertion), so a
// Close between the two made the assertion panic. Run under -race, which
// also reports that unlocked read.
func TestReadyListenerWaitRacesClose(t *testing.T) {
	requireLinuxUnix(t)
	dir := shortReadyDir(t)
	for i := range 300 {
		ln, err := NewReadyListener(dir, "sb", "token", "n"+strconv.Itoa(i))
		if err != nil {
			t.Fatal(err)
		}
		ctx, cancel := context.WithTimeout(context.Background(), time.Minute)
		done := make(chan any, 1)
		go func() {
			defer func() { done <- recover() }()
			_ = ln.Wait(ctx)
		}()
		cancel()
		_ = ln.Close()
		select {
		case p := <-done:
			if p != nil {
				t.Fatalf("round %d: Wait panicked: %v", i, p)
			}
		case <-time.After(5 * time.Second):
			t.Fatalf("round %d: Wait still blocked 5s after cancel and Close", i)
		}
	}
}

// TestWaitForToolboxReady_ParentCancelEndsTheWait: when the create's caller
// goes away, the docker readiness wait ends at once with the cancel (the
// v1 handler's 503), not at SB_TOOLBOX_WAIT_TIMEOUT. Both arms must end:
// the wait returns only when both have failed.
func TestWaitForToolboxReady_ParentCancelEndsTheWait(t *testing.T) {
	requireLinuxUnix(t)
	ip, port, closeFn := toolboxServer(t, func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusServiceUnavailable)
	})
	t.Cleanup(closeFn)
	c := newCreateClient(t, fakeCreateDaemon(t), false, func(c *Client) {
		c.toolboxPort = port
		c.toolboxWaitTimeout = time.Minute
	})
	nonce, err := MintReadyNonce()
	if err != nil {
		t.Fatal(err)
	}
	l, err := NewReadyListener(shortReadyDir(t), "sb-cancel", "tok", nonce)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = l.Close() })
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	time.AfterFunc(100*time.Millisecond, cancel)
	done := make(chan error, 1)
	go func() {
		_, err := c.waitForToolboxReady(ctx, ip, l)
		done <- err
	}()
	select {
	case err := <-done:
		if !errors.Is(err, context.Canceled) {
			t.Fatalf("wait after the caller went away = %v, want context.Canceled", err)
		}
	case <-time.After(10 * time.Second):
		t.Fatal("readiness wait still running 10s after the caller went away (wait timeout 1m)")
	}
}

// pastDeadlineCtx is a context whose deadline has passed but whose timer
// has not run yet, so Err is still nil: what the health arm can see when
// the scheduler stalls the context's timer goroutine at the deadline.
type pastDeadlineCtx struct{ context.Context }

func (pastDeadlineCtx) Deadline() (time.Time, bool) { return time.Now().Add(-time.Millisecond), true }
func (pastDeadlineCtx) Err() error                  { return nil }

func TestRaceOverErr(t *testing.T) {
	cancelled, cancel := context.WithCancel(context.Background())
	cancel()
	future, cancelFuture := context.WithTimeout(context.Background(), time.Minute)
	defer cancelFuture()
	for _, tc := range []struct {
		name string
		ctx  context.Context
		want error
	}{
		{"no deadline", context.Background(), nil},
		{"deadline ahead", future, nil},
		{"cancelled", cancelled, context.Canceled},
		{"deadline passed, timer not run yet", pastDeadlineCtx{context.Background()}, context.DeadlineExceeded},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if got := raceOverErr(tc.ctx); !errors.Is(got, tc.want) || (tc.want == nil) != (got == nil) {
				t.Fatalf("raceOverErr = %v, want %v", got, tc.want)
			}
		})
	}
}
