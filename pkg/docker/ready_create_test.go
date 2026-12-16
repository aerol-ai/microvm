package docker

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/aerol-ai/microvm/pkg/models"
	"github.com/aerol-ai/microvm/pkg/readyproto"
)

func requireLinuxUnix(t *testing.T) {
	t.Helper()
	if runtime.GOOS != "linux" {
		t.Skip("unix ready socket tests require linux")
	}
}

func fakeCreateDaemon(t *testing.T) *fakeDaemon {
	t.Helper()
	return &fakeDaemon{
		t: t,
		imageInspect: func() *http.Response {
			return jsonResponse(http.StatusOK, map[string]any{
				"Config": map[string]any{"WorkingDir": "/", "Entrypoint": []string{}, "Cmd": []string{}},
			})
		},
		create: func() *http.Response { return jsonResponse(http.StatusCreated, map[string]string{"Id": "cid"}) },
		start:  func() *http.Response { return textResponse(http.StatusNoContent, "") },
	}
}

func shortReadyDir(t *testing.T) string {
	t.Helper()
	dir, err := os.MkdirTemp("", "rd")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(dir) })
	return dir
}

func TestCreate_WiresReadySocketWhenEnabled(t *testing.T) {
	requireLinuxUnix(t)
	readyDir := shortReadyDir(t)
	var captured map[string]any
	d := fakeCreateDaemon(t)
	base := d.transport()
	wrapped := roundTripFunc(func(r *http.Request) (*http.Response, error) {
		if r.Method == http.MethodPost && r.URL.Path == "/containers/create" && r.Body != nil {
			body, _ := io.ReadAll(r.Body)
			_ = json.Unmarshal(body, &captured)
			r.Body = io.NopCloser(bytes.NewReader(body))
		}
		return base(r)
	})

	c := newCreateClient(t, d, true, func(c *Client) {
		c.readyEnabled = true
		c.readyDir = readyDir
		c.httpClient = &http.Client{Transport: wrapped, Timeout: c.httpClient.Timeout}
		c.streamClient = &http.Client{Transport: wrapped}
	})

	_, err := c.Create(context.Background(), models.CreateSandboxRequest{Image: "img"}, "sb-create", "tok", nil)
	if err != nil {
		t.Fatalf("create: %v", err)
	}
	hostCfg, _ := captured["HostConfig"].(map[string]any)
	binds, _ := hostCfg["Binds"].([]any)
	foundBind := false
	for _, b := range binds {
		s, _ := b.(string)
		if strings.Contains(s, GuestReadySocketPath) {
			foundBind = true
		}
	}
	if !foundBind {
		t.Fatalf("binds missing ready socket: %v", binds)
	}
	envs, _ := captured["Env"].([]any)
	var hasSocket, hasNonce, hasSandboxID, clearsParked bool
	for _, e := range envs {
		s, _ := e.(string)
		// A snapshot of a warm-pool container carries SB_POOL_PARKED=1 in
		// its image config; the create must override it or this sandbox
		// boots parked and is never adopted (UC-228 live).
		if s == poolParkedEnv+"=" {
			clearsParked = true
		}
		if strings.HasPrefix(s, readySocketEnv+"=") {
			hasSocket = true
		}
		if strings.HasPrefix(s, readyNonceEnv+"=") {
			hasNonce = true
		}
		if s == "SB_SANDBOX_ID=sb-create" {
			hasSandboxID = true
		}
	}
	if !hasSocket || !hasNonce {
		t.Fatalf("env missing ready vars: socket=%v nonce=%v env=%v", hasSocket, hasNonce, envs)
	}
	if !hasSandboxID {
		t.Fatalf("env missing SB_SANDBOX_ID: %v", envs)
	}
	if !clearsParked {
		t.Fatalf("env does not clear an inherited %s: %v", poolParkedEnv, envs)
	}
}

func TestCreate_RetainsReadySocketBindSourceForRestart(t *testing.T) {
	requireLinuxUnix(t)
	readyDir := shortReadyDir(t)
	d := fakeCreateDaemon(t)
	c := newCreateClient(t, d, true, func(c *Client) {
		c.readyEnabled = true
		c.readyDir = readyDir
	})

	if _, err := c.Create(context.Background(), models.CreateSandboxRequest{Image: "img"}, "sb-restart", "tok", nil); err != nil {
		t.Fatalf("create: %v", err)
	}
	matches, err := filepath.Glob(filepath.Join(readyDir, "sb-restart.*.sock"))
	if err != nil {
		t.Fatalf("glob ready socket: %v", err)
	}
	if len(matches) != 1 {
		t.Fatalf("ready socket bind source count = %d, want 1 (%v)", len(matches), matches)
	}
	RemoveReadySocketsForSandbox(readyDir, "sb-restart")
	if _, err := os.Stat(matches[0]); !os.IsNotExist(err) {
		t.Fatalf("ready socket survived sandbox cleanup: %v", err)
	}
}

func TestCreate_RemovesReadySocketOnStartFailure(t *testing.T) {
	requireLinuxUnix(t)
	readyDir := shortReadyDir(t)
	d := fakeCreateDaemon(t)
	d.start = func() *http.Response { return textResponse(http.StatusInternalServerError, "boom") }
	c := newCreateClient(t, d, true, func(c *Client) {
		c.readyEnabled = true
		c.readyDir = readyDir
	})

	if _, err := c.Create(context.Background(), models.CreateSandboxRequest{Image: "img"}, "sb-fail", "tok", nil); err == nil {
		t.Fatal("create expected start failure")
	}
	matches, err := filepath.Glob(filepath.Join(readyDir, "sb-fail.*.sock"))
	if err != nil {
		t.Fatalf("glob ready socket: %v", err)
	}
	if len(matches) != 0 {
		t.Fatalf("failed create leaked ready socket bind source: %v", matches)
	}
}

func TestCreate_SocketPushWinsOverHealthPoll(t *testing.T) {
	requireLinuxUnix(t)
	readyDir := t.TempDir()
	var healthHits atomic.Int64
	ip, port, closeFn := toolboxServer(t, func(w http.ResponseWriter, r *http.Request) {
		healthHits.Add(1)
		w.WriteHeader(http.StatusServiceUnavailable)
	})
	t.Cleanup(closeFn)

	var (
		capturedMu sync.RWMutex
		captured   map[string]any
	)
	d := fakeCreateDaemon(t)
	base := d.transport()
	wrapped := roundTripFunc(func(r *http.Request) (*http.Response, error) {
		if r.Method == http.MethodPost && r.URL.Path == "/containers/create" && r.Body != nil {
			body, _ := io.ReadAll(r.Body)
			var decoded map[string]any
			_ = json.Unmarshal(body, &decoded)
			capturedMu.Lock()
			captured = decoded
			capturedMu.Unlock()
			r.Body = io.NopCloser(bytes.NewReader(body))
		}
		return base(r)
	})

	c := newCreateClient(t, d, false, func(c *Client) {
		c.readyEnabled = true
		c.readyDir = readyDir
		c.toolboxPort = port
		c.readinessPollInit = 5 * time.Millisecond
		c.readinessPollMax = 10 * time.Millisecond
		// Generous, because this test asserts WHICH arm of the race wins,
		// not how fast it wins. Under -race the create path is several times
		// slower and 2s was not enough for create + inspect + socket
		// creation + the push — both arms then hit the deadline and the
		// health arm's bare "context deadline exceeded" surfaced, which
		// looks like a product timeout. The socket push ends the wait
		// immediately, so a larger bound costs nothing when it works.
		c.toolboxWaitTimeout = 30 * time.Second
		c.httpClient = &http.Client{Transport: wrapped, Timeout: c.httpClient.Timeout}
		c.streamClient = &http.Client{Transport: wrapped}
	})
	d.containerGet = func() *http.Response {
		return textResponse(http.StatusOK, inspectBody("cid", "/sb-race", ip, true, "running", 7))
	}

	var wg sync.WaitGroup
	wg.Add(1)
	go func() {
		defer wg.Done()
		// The pusher must outlive the consumer. Create waits
		// toolboxWaitTimeout (2s) for the socket; this loop used to give up
		// after 1s, so on a loaded runner it quit BEFORE the socket existed,
		// nobody pushed, and the create failed with "ready socket wait:
		// context deadline exceeded" — a test-harness race reported as a
		// product timeout. It returns the moment it pushes, so a generous
		// budget costs nothing in the happy path.
		deadline := time.Now().Add(15 * time.Second)
		for time.Now().Before(deadline) {
			matches, _ := filepath.Glob(filepath.Join(readyDir, "sb-race.*.sock"))
			if len(matches) == 0 {
				time.Sleep(5 * time.Millisecond)
				continue
			}
			// Retry, never give up early: the socket file appears at bind(),
			// before listen(), so a first dial can be refused, and giving up
			// then left nobody to push (the create then waited out its 30s).
			base := filepath.Base(matches[0])
			parts := strings.Split(strings.TrimSuffix(base, ".sock"), ".")
			capturedMu.RLock()
			pushID := envValueFromCreate(captured, "SB_SANDBOX_ID")
			capturedMu.RUnlock()
			if len(parts) < 2 || pushID == "" {
				time.Sleep(5 * time.Millisecond)
				continue
			}
			conn, err := net.Dial("unix", matches[0])
			if err != nil {
				time.Sleep(5 * time.Millisecond)
				continue
			}
			err = readyproto.Encode(conn, readyproto.ReadySignal{
				Event: readyproto.EventReady, SandboxID: pushID, Token: "tok", Nonce: parts[1],
			})
			_ = conn.Close()
			if err == nil {
				return
			}
			time.Sleep(5 * time.Millisecond)
		}
	}()

	ctx, timing := WithCreateTiming(context.Background())
	_, err := c.Create(ctx, models.CreateSandboxRequest{Image: "img"}, "sb-race", "tok", nil)
	wg.Wait()
	if err != nil {
		t.Fatalf("create: %v", err)
	}
	if timing.Source != "socket" {
		t.Fatalf("source = %q, want socket", timing.Source)
	}
	// The health arm runs concurrently and may poll before the push lands,
	// more so under -race; it cannot win (the toolbox answers 503), which is
	// what Source == "socket" already asserts. Counting its polls was the
	// flake ("health poll ran 2 times on socket win").
	_ = healthHits.Load()
}

func TestCreate_HostnameStyleIDPushFallsBack(t *testing.T) {
	requireLinuxUnix(t)
	readyDir := t.TempDir()
	before := readySocketInvalidAttempts.Value()
	// The toolbox turns healthy only once the listener has rejected the
	// push. It used to answer 200 at once, so the two arms raced: on a
	// loaded runner the health poll won before the listener read the push,
	// the create closed the listener with the push unread, and the invalid
	// count never moved ("invalid attempts = 1, want > 1").
	ip, port, closeFn := toolboxServer(t, func(w http.ResponseWriter, r *http.Request) {
		if readySocketInvalidAttempts.Value() > before {
			w.WriteHeader(http.StatusOK)
			return
		}
		w.WriteHeader(http.StatusServiceUnavailable)
	})
	t.Cleanup(closeFn)

	d := fakeCreateDaemon(t)
	c := newCreateClient(t, d, false, func(c *Client) {
		c.readyEnabled = true
		c.readyDir = readyDir
		c.toolboxPort = port
		c.readinessPollInit = 5 * time.Millisecond
		c.readinessPollMax = 10 * time.Millisecond
		c.toolboxWaitTimeout = 2 * time.Second
	})
	d.containerGet = func() *http.Response {
		return textResponse(http.StatusOK, inspectBody("cid", "/sb-fb-id", ip, true, "running", 7))
	}

	// The health arm now waits for the push, so the pusher must not give up
	// before it lands: it runs until it pushes or the create returns. A
	// fixed 1s budget could run out on a loaded runner, and a refused dial
	// (the socket file exists from bind(), before listen()) used to end it
	// with nothing pushed.
	createDone := make(chan struct{})
	var wg sync.WaitGroup
	wg.Add(1)
	go func() {
		defer wg.Done()
		for {
			select {
			case <-createDone:
				return
			case <-time.After(5 * time.Millisecond):
			}
			matches, _ := filepath.Glob(filepath.Join(readyDir, "sb-fb-id.*.sock"))
			if len(matches) == 0 {
				continue
			}
			parts := strings.Split(strings.TrimSuffix(filepath.Base(matches[0]), ".sock"), ".")
			if len(parts) < 2 {
				continue
			}
			conn, err := net.Dial("unix", matches[0])
			if err != nil {
				continue
			}
			// Pre-fix toolboxd behavior: push container-hostname ID, not API sandbox ID.
			err = readyproto.Encode(conn, readyproto.ReadySignal{
				Event: readyproto.EventReady, SandboxID: "deadbeef1234", Token: "tok", Nonce: parts[1],
			})
			_ = conn.Close()
			if err == nil {
				return
			}
		}
	}()

	ctx, timing := WithCreateTiming(context.Background())
	_, err := c.Create(ctx, models.CreateSandboxRequest{Image: "img"}, "sb-fb-id", "tok", nil)
	close(createDone)
	wg.Wait()
	if err != nil {
		t.Fatalf("create: %v", err)
	}
	if timing.Source != "health" {
		t.Fatalf("source = %q, want health", timing.Source)
	}
	if readySocketInvalidAttempts.Value() <= before {
		t.Fatalf("invalid attempts = %d, want > %d", readySocketInvalidAttempts.Value(), before)
	}
}

// TestCreate_SocketErrorFallsBackToHealth: a process in the sandbox that
// sends bad pushes until the listener gives up makes the socket arm return
// an error. That error must not fail the create of a healthy sandbox; the
// health arm still decides. Before the fix the first result won, error or
// not, and this create failed with "ready socket: too many invalid attempts".
func TestCreate_SocketErrorFallsBackToHealth(t *testing.T) {
	requireLinuxUnix(t)
	readyDir := shortReadyDir(t)
	before := readySocketInvalidAttempts.Value()
	// After this many bad pushes Wait gives up on its next loop turn. Key on
	// the pushes, not on the extra count Wait also records as it gives up,
	// so the test does not depend on that detail.
	tripped := before + maxInvalidReadyAttempts
	// The toolbox turns healthy only 50 ms after the last bad push is
	// counted, so the socket error is always the FIRST result: the case
	// the old code got wrong.
	var trippedAt atomic.Int64
	ip, port, closeFn := toolboxServer(t, func(w http.ResponseWriter, r *http.Request) {
		if readySocketInvalidAttempts.Value() >= tripped {
			trippedAt.CompareAndSwap(0, time.Now().UnixNano())
			if time.Since(time.Unix(0, trippedAt.Load())) >= 50*time.Millisecond {
				w.WriteHeader(http.StatusOK)
				return
			}
		}
		w.WriteHeader(http.StatusServiceUnavailable)
	})
	t.Cleanup(closeFn)

	d := fakeCreateDaemon(t)
	c := newCreateClient(t, d, false, func(c *Client) {
		c.readyEnabled = true
		c.readyDir = readyDir
		c.toolboxPort = port
		c.readinessPollInit = 5 * time.Millisecond
		c.readinessPollMax = 10 * time.Millisecond
		// Generous: the test asserts which arm decides, not how fast.
		c.toolboxWaitTimeout = 30 * time.Second
	})
	d.containerGet = func() *http.Response {
		return textResponse(http.StatusOK, inspectBody("cid", "/sb-err", ip, true, "running", 7))
	}

	// One bad push (wrong nonce) per connection, until the listener's cap.
	// Retry refused dials: the socket file exists from bind(), before listen().
	createDone := make(chan struct{})
	var wg sync.WaitGroup
	wg.Add(1)
	go func() {
		defer wg.Done()
		for sent := 0; sent < maxInvalidReadyAttempts; {
			select {
			case <-createDone:
				return
			case <-time.After(2 * time.Millisecond):
			}
			matches, _ := filepath.Glob(filepath.Join(readyDir, "sb-err.*.sock"))
			if len(matches) == 0 {
				continue
			}
			conn, err := net.Dial("unix", matches[0])
			if err != nil {
				continue
			}
			err = readyproto.Encode(conn, readyproto.ReadySignal{
				Event: readyproto.EventReady, SandboxID: "sb-err", Token: "tok", Nonce: "wrong-nonce",
			})
			_ = conn.Close()
			if err == nil {
				sent++
			}
		}
	}()

	ctx, timing := WithCreateTiming(context.Background())
	_, err := c.Create(ctx, models.CreateSandboxRequest{Image: "img"}, "sb-err", "tok", nil)
	close(createDone)
	wg.Wait()
	if err != nil {
		t.Fatalf("a socket error must not fail a healthy create: %v", err)
	}
	if timing.Source != "health" {
		t.Fatalf("source = %q, want health", timing.Source)
	}
	if got := readySocketInvalidAttempts.Value(); got < tripped {
		t.Fatalf("invalid attempts = %d, want >= %d (the socket arm never gave up)", got, tripped)
	}
}

// TestWaitForToolboxReady_BothArmsFailNeverHangs: when neither arm succeeds
// before the deadline, the wait must return an error. Each arm used to pick
// at random between sending its result and raceCtx.Done(); when both picked
// Done (1 in 4), nothing was sent and the create blocked forever. Twenty
// rounds make an old-code pass about 0.3% likely.
func TestWaitForToolboxReady_BothArmsFailNeverHangs(t *testing.T) {
	requireLinuxUnix(t)
	ip, port, closeFn := toolboxServer(t, func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusServiceUnavailable)
	})
	t.Cleanup(closeFn)
	c := newCreateClient(t, fakeCreateDaemon(t), false, func(c *Client) {
		c.toolboxPort = port
		c.readinessPollInit = 5 * time.Millisecond
		c.readinessPollMax = 10 * time.Millisecond
		c.toolboxWaitTimeout = 80 * time.Millisecond
	})
	dir := shortReadyDir(t)

	done := make(chan error, 1)
	go func() {
		for range 20 {
			nonce, err := MintReadyNonce()
			if err != nil {
				done <- err
				return
			}
			l, err := NewReadyListener(dir, "sb-hang", "tok", nonce)
			if err != nil {
				done <- err
				return
			}
			_, err = c.waitForToolboxReady(context.Background(), ip, l)
			_ = l.Close()
			if err == nil {
				done <- errors.New("wait succeeded with no push and an unhealthy toolbox")
				return
			}
			// Both causes stay in the error, and the deadline stays matchable.
			if !strings.Contains(err.Error(), "toolbox not ready within") ||
				!strings.Contains(err.Error(), "ready socket:") ||
				!errors.Is(err, context.DeadlineExceeded) {
				done <- fmt.Errorf("unhelpful error: %v", err)
				return
			}
		}
		done <- nil
	}()
	select {
	case err := <-done:
		if err != nil {
			t.Fatal(err)
		}
	case <-time.After(30 * time.Second):
		t.Fatal("wait hung after both arms failed")
	}
}

// TestWaitForToolboxReady_BothArmsFailIsADeadline: a toolbox that never
// comes up fails the create as a deadline, so the v1 handler answers 504,
// not 400. It runs the production poll backoff (20 ms up to 300 ms): its
// last sleep can end past the poll's own deadline, which is 50 ms later
// than the race's, and the poll then returns its plain "did not become
// healthy" error instead of the context's.
func TestWaitForToolboxReady_BothArmsFailIsADeadline(t *testing.T) {
	requireLinuxUnix(t)
	ip, port, closeFn := toolboxServer(t, func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusServiceUnavailable)
	})
	t.Cleanup(closeFn)
	c := newCreateClient(t, fakeCreateDaemon(t), false, func(c *Client) {
		c.toolboxPort = port
		c.readinessPollInit = 20 * time.Millisecond
		c.readinessPollMax = 300 * time.Millisecond
		c.toolboxWaitTimeout = 500 * time.Millisecond
	})
	dir := shortReadyDir(t)
	for range 3 {
		nonce, err := MintReadyNonce()
		if err != nil {
			t.Fatal(err)
		}
		l, err := NewReadyListener(dir, "sb-dl", "tok", nonce)
		if err != nil {
			t.Fatal(err)
		}
		_, err = c.waitForToolboxReady(context.Background(), ip, l)
		_ = l.Close()
		if !errors.Is(err, context.DeadlineExceeded) {
			t.Fatalf("both arms failed: err = %v, want it to match context.DeadlineExceeded (504)", err)
		}
	}
}

func envValueFromCreate(captured map[string]any, key string) string {
	envs, _ := captured["Env"].([]any)
	prefix := key + "="
	for _, e := range envs {
		s, _ := e.(string)
		if strings.HasPrefix(s, prefix) {
			return strings.TrimPrefix(s, prefix)
		}
	}
	return ""
}

func TestCreate_FallbackWhenPushDisabled(t *testing.T) {
	var captured map[string]any
	d := fakeCreateDaemon(t)
	base := d.transport()
	wrapped := roundTripFunc(func(r *http.Request) (*http.Response, error) {
		if r.Method == http.MethodPost && r.URL.Path == "/containers/create" && r.Body != nil {
			body, _ := io.ReadAll(r.Body)
			_ = json.Unmarshal(body, &captured)
			r.Body = io.NopCloser(bytes.NewReader(body))
		}
		return base(r)
	})
	c := newCreateClient(t, d, true, func(c *Client) {
		c.readyEnabled = false
		c.httpClient = &http.Client{Transport: wrapped, Timeout: c.httpClient.Timeout}
		c.streamClient = &http.Client{Transport: wrapped}
	})
	ctx, timing := WithCreateTiming(context.Background())
	_, err := c.Create(ctx, models.CreateSandboxRequest{Image: "img"}, "sb-fb", "tok", nil)
	if err != nil {
		t.Fatalf("create: %v", err)
	}
	if timing.Source != "health" {
		t.Fatalf("source = %q, want health", timing.Source)
	}
	if got := envValueFromCreate(captured, "SB_SANDBOX_ID"); got != "sb-fb" {
		t.Fatalf("SB_SANDBOX_ID = %q, want sb-fb", got)
	}
}

func TestPollToolboxHealth_SlowReadyStillSucceeds(t *testing.T) {
	var hits int
	var mu sync.Mutex
	_, port, closeFn := toolboxServer(t, func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		hits++
		n := hits
		mu.Unlock()
		if n >= 3 {
			w.WriteHeader(http.StatusOK)
		} else {
			w.WriteHeader(http.StatusServiceUnavailable)
		}
	})
	t.Cleanup(closeFn)

	c := newCreateClient(t, &fakeDaemon{t: t}, true, func(c *Client) {
		c.readyEnabled = false
		c.toolboxPort = port
		c.readinessPollInit = 10 * time.Millisecond
		c.readinessPollMax = 20 * time.Millisecond
		c.toolboxWaitTimeout = 2 * time.Second
	})

	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	if err := c.pollToolboxHealth(ctx, "127.0.0.1"); err != nil {
		t.Fatalf("poll: %v", err)
	}
}
