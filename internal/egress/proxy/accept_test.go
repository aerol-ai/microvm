package proxy

import (
	"bufio"
	"errors"
	"io"
	"net"
	"net/http"
	"net/netip"
	"os"
	"sync"
	"syscall"
	"testing"
	"time"

	"github.com/aerol-ai/microvm/internal/egress"
)

// noSources knows no sandbox: every connection is from an unknown source.
type noSources struct{}

func (noSources) Source(netip.Addr) (egress.Source, bool) { return egress.Source{}, false }
func (noSources) Track(string, string, uint16, net.Conn) *egress.TrackedConn {
	return nil
}
func (noSources) BinName(string, netip.AddrPort) (string, bool) { return "", false }

func acceptErr(errno syscall.Errno) error {
	return &net.OpError{Op: "accept", Net: "tcp", Err: os.NewSyscallError("accept", errno)}
}

// failingListener returns errs from Accept, one per call, before it
// accepts for real; with stuck set, it returns the last error forever.
type failingListener struct {
	net.Listener

	mu    sync.Mutex
	errs  []error
	stuck bool
	calls int
	at    []time.Time
}

func (l *failingListener) Accept() (net.Conn, error) {
	l.mu.Lock()
	l.calls++
	l.at = append(l.at, time.Now())
	if len(l.errs) > 0 {
		err := l.errs[0]
		if !l.stuck || len(l.errs) > 1 {
			l.errs = l.errs[1:]
		}
		l.mu.Unlock()
		return nil, err
	}
	l.mu.Unlock()
	return l.Listener.Accept()
}

func TestAcceptRetryable(t *testing.T) {
	for _, tc := range []struct {
		name string
		err  error
		want bool
	}{
		{"out of file descriptors", acceptErr(syscall.EMFILE), true},
		{"system file table full", acceptErr(syscall.ENFILE), true},
		{"no buffer space", acceptErr(syscall.ENOBUFS), true},
		{"connection aborted", acceptErr(syscall.ECONNABORTED), true},
		{"a pending network error of the new connection", acceptErr(syscall.EHOSTUNREACH), true},
		{"a firewall rule refused one connection", acceptErr(syscall.EPERM), true},
		{"a timeout", &net.OpError{Op: "accept", Err: os.ErrDeadlineExceeded}, true},
		{"not listening", acceptErr(syscall.EINVAL), false},
		{"a closed descriptor", acceptErr(syscall.EBADF), false},
		{"not a socket", acceptErr(syscall.ENOTSOCK), false},
		{"an error of no known kind", errors.New("listener broke"), false},
	} {
		if got := acceptRetryable(tc.err); got != tc.want {
			t.Errorf("%s: acceptRetryable(%v) = %v, want %v", tc.name, tc.err, got, tc.want)
		}
	}
}

// listen serves p on lo through a failingListener with errs, and returns
// the address, the listener and Serve's result.
func listen(t *testing.T, explicit bool, errs []error, stuck bool) (string, *failingListener, chan error) {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = ln.Close() })
	fl := &failingListener{Listener: ln, errs: errs, stuck: stuck}
	p := New(noSources{}, nil, Config{})
	done := make(chan error, 1)
	go func() {
		if explicit {
			done <- p.ServeExplicit(fl)
		} else {
			done <- p.Serve(fl)
		}
	}()
	return ln.Addr().String(), fl, done
}

// After accept errors that pass (out of file descriptors, three times),
// both listeners still accept and serve. Before, one such error ended
// the accept loop for good while the process ran on.
func TestServeOutlivesAcceptErrorsThatPass(t *testing.T) {
	for _, explicit := range []bool{true, false} {
		name := "redirected (Serve)"
		if explicit {
			name = "explicit (ServeExplicit)"
		}
		t.Run(name, func(t *testing.T) {
			emfile := acceptErr(syscall.EMFILE)
			addr, fl, done := listen(t, explicit, []error{emfile, emfile, emfile}, false)
			c, err := net.Dial("tcp", addr)
			if err != nil {
				t.Fatal(err)
			}
			defer c.Close()
			_ = c.SetDeadline(time.Now().Add(5 * time.Second))
			if explicit {
				// An unknown source is answered 403.
				_, _ = io.WriteString(c, "CONNECT pypi.org:443 HTTP/1.1\r\nHost: pypi.org:443\r\n\r\n")
				resp, err := http.ReadResponse(bufio.NewReader(c), &http.Request{Method: http.MethodConnect})
				if err != nil || resp.StatusCode != http.StatusForbidden {
					t.Fatalf("after the accept errors: %v %v, want a 403", resp, err)
				}
			} else {
				// An unknown source is closed with no answer; a connection
				// never accepted would wait out the deadline instead.
				if _, err := c.Read(make([]byte, 1)); errors.Is(err, os.ErrDeadlineExceeded) {
					t.Fatal("the connection was never accepted after the accept errors")
				}
			}
			select {
			case err := <-done:
				t.Fatalf("Serve ended: %v", err)
			default:
			}
			fl.mu.Lock()
			calls := fl.calls
			fl.mu.Unlock()
			if calls < 4 {
				t.Fatalf("%d accepts, want the 3 failed ones and more", calls)
			}
		})
	}
}

// An accept error that does not pass ends Serve with that error, so the
// gateway can stop instead of running on with no listener.
func TestServeEndsOnALastingAcceptError(t *testing.T) {
	for _, explicit := range []bool{true, false} {
		_, _, done := listen(t, explicit, []error{acceptErr(syscall.EINVAL)}, true)
		select {
		case err := <-done:
			if !errors.Is(err, syscall.EINVAL) {
				t.Fatalf("explicit=%v: Serve = %v, want the EINVAL", explicit, err)
			}
		case <-time.After(5 * time.Second):
			t.Fatalf("explicit=%v: Serve kept going on a broken listener", explicit)
		}
	}
}

func TestNextAcceptDelay(t *testing.T) {
	var got []time.Duration
	d := time.Duration(0)
	for range 10 {
		d = nextAcceptDelay(d)
		got = append(got, d)
	}
	want := []time.Duration{5, 10, 20, 40, 80, 160, 320, 640, 1000, 1000}
	for i := range want {
		if got[i] != want[i]*time.Millisecond {
			t.Fatalf("waits = %v, want 5 ms doubling up to 1 s", got)
		}
	}
}

// With an accept error that keeps coming, each retry waits at least its
// planned time (5, 10, 20, 40 ms: a busy machine only makes the gaps
// longer), and a closed listener ends Serve with no error even mid-retry.
func TestServeRetryBacksOffAndStopsOnClose(t *testing.T) {
	_, fl, done := listen(t, true, []error{acceptErr(syscall.EMFILE)}, true)
	deadline := time.Now().Add(10 * time.Second)
	var at []time.Time
	for {
		fl.mu.Lock()
		at = append(at[:0], fl.at...)
		fl.mu.Unlock()
		if len(at) >= 5 {
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("%d accepts in 10 s with a lasting EMFILE", len(at))
		}
		time.Sleep(5 * time.Millisecond)
	}
	wait := time.Duration(0)
	for i := 1; i < 5; i++ {
		wait = nextAcceptDelay(wait)
		if gap := at[i].Sub(at[i-1]); gap < wait {
			t.Fatalf("retry %d came %v after the last, want at least %v", i, gap, wait)
		}
	}
	fl.mu.Lock()
	fl.errs, fl.stuck = nil, false
	fl.mu.Unlock()
	_ = fl.Close()
	select {
	case err := <-done:
		if err != nil {
			t.Fatalf("Serve on a closed listener = %v, want nil", err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("Serve did not end after the listener closed")
	}
}
