package main

import (
	"bytes"
	"crypto/tls"
	"encoding/json"
	"errors"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"testing"
	"time"

	"github.com/aerol-ai/microvm/internal/podtrust"
	"github.com/aerol-ai/microvm/internal/testport"
	"github.com/aerol-ai/microvm/pkg/readyproto"
)

// fakeLeaseClock is a lease clock a test moves by hand.
type fakeLeaseClock struct {
	mu  sync.Mutex
	at  time.Duration
	bad bool
}

func (c *fakeLeaseClock) now() (time.Duration, bool) {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.at, !c.bad
}

func (c *fakeLeaseClock) set(at time.Duration, bad bool) {
	c.mu.Lock()
	c.at, c.bad = at, bad
	c.mu.Unlock()
}

// newTestLease is a lease with renewals of at most limit, on a clock the
// test moves, that counts its ends.
func newTestLease(limit time.Duration) (*podLease, *fakeLeaseClock, *atomic.Int32) {
	clock := &fakeLeaseClock{at: 1000 * time.Second}
	var ends atomic.Int32
	l := newPodLease(limit, slog.New(slog.NewTextHandler(io.Discard, nil)), func(string) { ends.Add(1) })
	l.now = clock.now
	return l, clock, &ends
}

func ms(d time.Duration) int64 { return d.Milliseconds() }

func TestPodLeaseGrant(t *testing.T) {
	const limit = 15 * time.Second
	start := 1000 * time.Second
	cases := []struct {
		name string
		// grants are applied in order; want is the end after the last.
		grants   func(boot string) []podtrust.LeaseGrant
		want     time.Duration
		wantLive bool
	}{
		{"a reading only (no boot) grants nothing", func(string) []podtrust.LeaseGrant {
			return []podtrust.LeaseGrant{{}}
		}, 0, false},
		{"another toolboxd's grant is not applied", func(string) []podtrust.LeaseGrant {
			return []podtrust.LeaseGrant{{Boot: "another-boot", UntilMs: ms(start + 5*time.Second)}}
		}, 0, false},
		{"an end already past grants nothing", func(b string) []podtrust.LeaseGrant {
			return []podtrust.LeaseGrant{{Boot: b, UntilMs: ms(start)}}
		}, 0, false},
		{"a grant moves the end", func(b string) []podtrust.LeaseGrant {
			return []podtrust.LeaseGrant{{Boot: b, UntilMs: ms(start + 5*time.Second)}}
		}, start + 5*time.Second, true},
		{"never past now plus the most one renewal gives", func(b string) []podtrust.LeaseGrant {
			return []podtrust.LeaseGrant{{Boot: b, UntilMs: ms(start + time.Hour)}}
		}, start + limit, true},
		{"an older or repeated grant never moves the end back", func(b string) []podtrust.LeaseGrant {
			return []podtrust.LeaseGrant{
				{Boot: b, UntilMs: ms(start + 9*time.Second)},
				{Boot: b, UntilMs: ms(start + 2*time.Second)},
				{Boot: b, UntilMs: ms(start + 9*time.Second)},
			}
		}, start + 9*time.Second, true},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			l, _, ends := newTestLease(limit)
			if l.boot == "" {
				t.Fatal("no boot id")
			}
			var st podtrust.LeaseState
			for _, g := range tc.grants(l.boot) {
				var err error
				if st, err = l.grant(g); err != nil {
					t.Fatal(err)
				}
			}
			if st.Boot != l.boot || st.NowMs != ms(start) || st.UntilMs != ms(tc.want) {
				t.Fatalf("state = %+v, want boot %s now %d until %d", st, l.boot, ms(start), ms(tc.want))
			}
			if l.live() != tc.wantLive {
				t.Fatalf("live = %v, want %v", l.live(), tc.wantLive)
			}
			l.check()
			if ends.Load() != 0 {
				t.Fatal("a lease that has not run out ended the sandbox")
			}
		})
	}
	t.Run("two toolboxd processes get two boot ids", func(t *testing.T) {
		a, _, _ := newTestLease(limit)
		b, _, _ := newTestLease(limit)
		if a.boot == b.boot {
			t.Fatal("boot ids repeat")
		}
	})
}

func TestPodLeaseRunsOut(t *testing.T) {
	const limit = 15 * time.Second
	t.Run("before the first grant nothing runs out", func(t *testing.T) {
		l, clock, ends := newTestLease(limit)
		clock.set(10*time.Hour, false)
		l.check()
		clock.set(0, true)
		l.check()
		if ends.Load() != 0 || l.live() {
			t.Fatal("a lease never granted ended the sandbox or is live")
		}
	})
	t.Run("the end lands once, and no grant revives it", func(t *testing.T) {
		l, clock, ends := newTestLease(limit)
		if _, err := l.grant(podtrust.LeaseGrant{Boot: l.boot, UntilMs: ms(1005 * time.Second)}); err != nil {
			t.Fatal(err)
		}
		clock.set(1004*time.Second, false)
		l.check()
		if ends.Load() != 0 || !l.live() {
			t.Fatal("ended before its end")
		}
		clock.set(1005*time.Second, false)
		if l.live() {
			t.Fatal("live at its end")
		}
		// A renewal that comes after the end, however generous, is too
		// late: the sandbox ends, it does not run on.
		if _, err := l.grant(podtrust.LeaseGrant{Boot: l.boot, UntilMs: ms(1010 * time.Second)}); !errors.Is(err, errLeaseEnded) {
			t.Fatalf("grant after the end = %v, want errLeaseEnded", err)
		}
		l.check()
		if _, err := l.grant(podtrust.LeaseGrant{Boot: l.boot, UntilMs: ms(1010 * time.Second)}); !errors.Is(err, errLeaseEnded) {
			t.Fatal("an ended lease took a grant")
		}
		if ends.Load() != 1 || l.live() {
			t.Fatalf("ends = %d, live = %v; want one end, not live", ends.Load(), l.live())
		}
	})
	t.Run("a clock that cannot be read counts as run out", func(t *testing.T) {
		l, clock, ends := newTestLease(limit)
		if _, err := l.grant(podtrust.LeaseGrant{Boot: l.boot, UntilMs: ms(1005 * time.Second)}); err != nil {
			t.Fatal(err)
		}
		clock.set(1001*time.Second, true)
		if l.live() {
			t.Fatal("live on a clock that cannot be read")
		}
		l.check()
		if ends.Load() != 1 {
			t.Fatal("the sandbox did not end on an unreadable clock")
		}
	})
	t.Run("run checks until stopped", func(t *testing.T) {
		l, clock, ends := newTestLease(limit)
		if _, err := l.grant(podtrust.LeaseGrant{Boot: l.boot, UntilMs: ms(1001 * time.Second)}); err != nil {
			t.Fatal(err)
		}
		stop := make(chan struct{})
		done := make(chan struct{})
		go func() { defer close(done); l.run(stop, time.Millisecond) }()
		clock.set(1002*time.Second, false)
		deadline := time.Now().Add(5 * time.Second)
		for ends.Load() == 0 && time.Now().Before(deadline) {
			time.Sleep(time.Millisecond)
		}
		close(stop)
		<-done
		if ends.Load() != 1 {
			t.Fatalf("ends = %d", ends.Load())
		}
	})
}

func TestLeaseCheckEvery(t *testing.T) {
	for _, tc := range []struct{ limit, want time.Duration }{
		{15 * time.Second, 500 * time.Millisecond},
		{3 * time.Second, 100 * time.Millisecond},
		{50 * time.Millisecond, 10 * time.Millisecond},
	} {
		if got := leaseCheckEvery(tc.limit); got != tc.want {
			t.Errorf("leaseCheckEvery(%s) = %s, want %s", tc.limit, got, tc.want)
		}
	}
}

func TestPodLeaseServeHTTP(t *testing.T) {
	l, clock, ends := newTestLease(15 * time.Second)
	post := func(path, method, body string) *httptest.ResponseRecorder {
		rec := httptest.NewRecorder()
		l.ServeHTTP(rec, httptest.NewRequest(method, path, strings.NewReader(body)))
		return rec
	}
	cases := []struct {
		name, path, method, body string
		code                     int
	}{
		{"another path", "/v1/pod/other", http.MethodPost, "{}", http.StatusNotFound},
		{"not POST", podtrust.LeasePath, http.MethodGet, "", http.StatusMethodNotAllowed},
		{"not JSON", podtrust.LeasePath, http.MethodPost, "{", http.StatusBadRequest},
		{"too big", podtrust.LeasePath, http.MethodPost, `{"boot":"` + strings.Repeat("x", maxLeaseBody) + `"}`, http.StatusBadRequest},
		{"a reading", podtrust.LeasePath, http.MethodPost, "{}", http.StatusOK},
	}
	for _, tc := range cases {
		if rec := post(tc.path, tc.method, tc.body); rec.Code != tc.code {
			t.Errorf("%s: %d %s, want %d", tc.name, rec.Code, rec.Body, tc.code)
		}
	}
	body, _ := json.Marshal(podtrust.LeaseGrant{Boot: l.boot, UntilMs: ms(1003 * time.Second)})
	rec := post(podtrust.LeasePath, http.MethodPost, string(body))
	var st podtrust.LeaseState
	if rec.Code != http.StatusOK || json.Unmarshal(rec.Body.Bytes(), &st) != nil || st.UntilMs != ms(1003*time.Second) || st.Boot != l.boot {
		t.Fatalf("grant = %d %s", rec.Code, rec.Body)
	}
	if rec.Header().Get("Cache-Control") != "no-store" {
		t.Error("a lease answer may be cached")
	}
	clock.set(1004*time.Second, false)
	if rec := post(podtrust.LeasePath, http.MethodPost, string(body)); rec.Code != http.StatusGone || ends.Load() != 1 {
		t.Fatalf("renewal after the end = %d (ends %d), want 410 and the sandbox ended", rec.Code, ends.Load())
	}
}

func TestPodLeaseGuard(t *testing.T) {
	l, clock, ends := newTestLease(15 * time.Second)
	reached := 0
	h := l.guard(http.HandlerFunc(func(http.ResponseWriter, *http.Request) { reached++ }))
	call := func() int {
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/files", nil))
		return rec.Code
	}
	if call() != http.StatusOK || reached != 1 {
		t.Fatal("the API is closed before any grant (the adopt gates it then)")
	}
	if _, err := l.grant(podtrust.LeaseGrant{Boot: l.boot, UntilMs: ms(1002 * time.Second)}); err != nil {
		t.Fatal(err)
	}
	if call() != http.StatusOK || reached != 2 {
		t.Fatal("the API is closed under a live lease")
	}
	clock.set(1002*time.Second, false)
	if code := call(); code != http.StatusServiceUnavailable || reached != 2 || ends.Load() != 1 {
		t.Fatalf("after the end: %d, reached %d, ends %d; want 503, not reached, ended", code, reached, ends.Load())
	}
}

// With a lease fence the adopt needs a live grant: the image's command and
// the toolbox API never start on a sandbox its worker has not leased.
func TestPodAdoptNeedsALiveLease(t *testing.T) {
	a, srv, starts := newAdopter(t, "sb-pod")
	l, clock, _ := newTestLease(15 * time.Second)
	a.lease = l
	frame := readyproto.AdoptFrame{SandboxID: "sb-pod", Token: "tok", Nonce: "n"}
	if rec := postAdopt(t, a, frame); rec.Code != http.StatusPreconditionFailed {
		t.Fatalf("adopt with no grant = %d %s, want 412", rec.Code, rec.Body)
	}
	if srv.servingRequests() || starts.Load() != 0 {
		t.Fatal("an adopt with no lease changed the agent")
	}
	if _, err := l.grant(podtrust.LeaseGrant{Boot: l.boot, UntilMs: ms(1005 * time.Second)}); err != nil {
		t.Fatal(err)
	}
	if rec := postAdopt(t, a, frame); rec.Code != http.StatusOK || !srv.servingRequests() || starts.Load() != 1 {
		t.Fatalf("adopt under a live lease = %d, serving %v, starts %d", rec.Code, srv.servingRequests(), starts.Load())
	}
	clock.set(1006*time.Second, false)
	if rec := postAdopt(t, a, frame); rec.Code != http.StatusPreconditionFailed {
		t.Fatalf("adopt after the lease ran out = %d, want 412", rec.Code)
	}
}

func TestLoadPodModeLease(t *testing.T) {
	caPEM, _ := testCell(t)
	read := func(string) ([]byte, error) { return caPEM, nil }
	env := func(lease string) func(string) string {
		m := map[string]string{"SB_POD_MODE": "1", "SB_POD_WORKER": "w", podtrust.LeaseEnv: lease}
		return func(k string) string { return m[k] }
	}
	for _, tc := range []struct {
		value string
		want  time.Duration
		bad   bool
	}{
		{"", 0, false},
		{"15000", 15 * time.Second, false},
		{" 250 ", 250 * time.Millisecond, false},
		{"0", 0, true},
		{"-5", 0, true},
		{"soon", 0, true},
		{strconv.FormatInt(podtrust.MaxLease.Milliseconds()+1, 10), 0, true},
	} {
		cfg, err := loadPodMode(env(tc.value), read)
		switch {
		case tc.bad && (err == nil || !strings.Contains(err.Error(), podtrust.LeaseEnv)):
			t.Errorf("%q: %v, want an error naming %s", tc.value, err, podtrust.LeaseEnv)
		case !tc.bad && (err != nil || cfg.lease != tc.want):
			t.Errorf("%q: %+v, %v; want lease %s", tc.value, cfg, err, tc.want)
		}
	}
}

func TestEndPodSandbox(t *testing.T) {
	logger := slog.New(slog.NewTextHandler(io.Discard, nil))
	type kill struct {
		pid int
		sig syscall.Signal
	}
	run := func(t *testing.T, pid int, userPID int64) ([]kill, int, string) {
		t.Helper()
		var kills []kill
		exit := -1
		oldKill, oldPid, oldLog := killFn, getpidFn, terminationLogPath
		t.Cleanup(func() { killFn, getpidFn, terminationLogPath = oldKill, oldPid, oldLog })
		killFn = func(p int, s syscall.Signal) error { kills = append(kills, kill{p, s}); return nil }
		getpidFn = func() int { return pid }
		terminationLogPath = t.TempDir() + "/termination-log"
		oldUser := userCommandPID.Load()
		userCommandPID.Store(userPID)
		t.Cleanup(func() { userCommandPID.Store(oldUser) })
		endPodSandbox(logger, podtrust.LeaseEndReason, func(code int) { exit = code })
		msg, _ := os.ReadFile(terminationLogPath)
		return kills, exit, string(msg)
	}
	kills, exit, msg := run(t, 1, 0)
	if len(kills) != 1 || kills[0] != (kill{-1, syscall.SIGKILL}) || exit != podLeaseExitCode || !strings.Contains(msg, "lease ran out") {
		t.Fatalf("as PID 1: kills %v, exit %d, message %q; want kill -1, exit %d, the reason", kills, exit, msg, podLeaseExitCode)
	}
	// The worker tells a lease end from the sandbox's own exit by exactly
	// these two (kubepod endedByLease), and starts only a lease end again
	// once the leader proves it still owns the sandbox (#2241).
	if exit != podtrust.LeaseEndExitCode || msg != podtrust.LeaseEndMessage {
		t.Fatalf("lease end: exit %d message %q, want %d %q", exit, msg, podtrust.LeaseEndExitCode, podtrust.LeaseEndMessage)
	}
	if kills, exit, _ := run(t, 4242, 777); len(kills) != 1 || kills[0] != (kill{-777, syscall.SIGKILL}) || exit != podLeaseExitCode {
		t.Fatalf("not PID 1: kills %v, exit %d; want only the command's group", kills, exit)
	}
	if kills, exit, _ := run(t, 4242, 0); len(kills) != 0 || exit != podLeaseExitCode {
		t.Fatalf("not PID 1, no command: kills %v, exit %d", kills, exit)
	}
}

func TestLeaseClock(t *testing.T) {
	a, ok := leaseClock()
	time.Sleep(2 * time.Millisecond)
	b, ok2 := leaseClock()
	if !ok || !ok2 || b <= a {
		t.Fatalf("leaseClock = %s, %s (%v, %v); want a readable clock that moves on", a, b, ok, ok2)
	}
}

// The whole fence in a real toolboxd process: the worker's renewal over
// mTLS, then the adopt; when renewals stop, toolboxd ends the image's
// command and exits by itself with podLeaseExitCode, and says why.
func TestMainPodLeaseEndsTheSandbox(t *testing.T) {
	if _, err := exec.LookPath("sh"); err != nil {
		t.Skip("no sh")
	}
	caPEM, sign := testCell(t)
	dir := t.TempDir()
	caPath, pidFile, termLog := dir+"/ca.crt", dir+"/command.pid", dir+"/termination-log"
	if err := os.WriteFile(caPath, caPEM, 0o600); err != nil {
		t.Fatal(err)
	}
	toolboxPort := testport.Reserve(t, false)
	adoptPort := testport.Reserve(t, false)
	cmd := exec.Command(os.Args[0], "-test.run=TestHelperProcessMainPodLease")
	cmd.Env = append(os.Environ(),
		"GO_WANT_HELPER_PROCESS_POD_LEASE=1",
		"POD_LEASE_PIDFILE="+pidFile,
		"POD_LEASE_TERMLOG="+termLog,
		"POD_HOLD_CA="+caPath,
		"SB_POD_MODE=1",
		"SB_POD_WORKER=worker-0",
		podtrust.LeaseEnv+"=600",
		"SB_POD_ADOPT_PORT="+strconv.Itoa(adoptPort),
		"SB_TOOLBOX_PORT="+strconv.Itoa(toolboxPort),
		"SB_SANDBOX_ID=sb-pod",
		"SB_RECORDING_DIR="+dir+"/recordings",
		"SB_CLONE_GEN_PATH="+dir+"/clonegen",
	)
	var out bytes.Buffer
	cmd.Stdout, cmd.Stderr = &out, &out
	cmd.WaitDelay = time.Second
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	exited := make(chan error, 1)
	go func() { exited <- cmd.Wait() }()
	t.Cleanup(func() {
		_ = cmd.Process.Kill()
		<-exited
	})

	cert := sign("worker-0")
	client := &http.Client{Timeout: 5 * time.Second, Transport: &http.Transport{TLSClientConfig: &tls.Config{
		InsecureSkipVerify: true, // the worker pins this key (kubepod); not what this test checks
		Certificates:       []tls.Certificate{cert},
	}}}
	base := "https://127.0.0.1:" + strconv.Itoa(adoptPort)
	lease := func(g podtrust.LeaseGrant) (podtrust.LeaseState, int, error) {
		body, _ := json.Marshal(g)
		resp, err := client.Post(base+podtrust.LeasePath, "application/json", bytes.NewReader(body))
		if err != nil {
			return podtrust.LeaseState{}, 0, err
		}
		defer resp.Body.Close()
		var st podtrust.LeaseState
		_ = json.NewDecoder(resp.Body).Decode(&st)
		return st, resp.StatusCode, nil
	}
	var reading podtrust.LeaseState
	deadline := time.Now().Add(20 * time.Second)
	for {
		st, code, err := lease(podtrust.LeaseGrant{})
		if err == nil && code == http.StatusOK {
			reading = st
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("toolboxd never came up: %v %d\n%s", err, code, out.String())
		}
		time.Sleep(20 * time.Millisecond)
	}
	adopt := func() int {
		body, _ := json.Marshal(readyproto.AdoptFrame{SandboxID: "sb-pod", Token: "tok", Nonce: "n"})
		resp, err := client.Post(base+podtrust.AdoptPath, "application/json", bytes.NewReader(body))
		if err != nil {
			t.Fatalf("adopt: %v\n%s", err, out.String())
		}
		resp.Body.Close()
		return resp.StatusCode
	}
	if code := adopt(); code != http.StatusPreconditionFailed {
		t.Fatalf("adopt before any grant = %d, want 412", code)
	}
	if st, code, err := lease(podtrust.LeaseGrant{Boot: reading.Boot, UntilMs: reading.NowMs + 600}); err != nil || code != http.StatusOK || st.UntilMs <= reading.NowMs {
		t.Fatalf("grant = %+v %d %v", st, code, err)
	}
	if code := adopt(); code != http.StatusOK {
		t.Fatalf("adopt under a live lease = %d\n%s", code, out.String())
	}
	var commandPID int
	for commandPID == 0 {
		if raw, err := os.ReadFile(pidFile); err == nil {
			commandPID, _ = strconv.Atoi(strings.TrimSpace(string(raw)))
		}
		if time.Now().After(deadline) {
			t.Fatalf("the image's command did not start\n%s", out.String())
		}
		time.Sleep(10 * time.Millisecond)
	}
	// No more renewals: the worker is gone. toolboxd ends by itself.
	select {
	case err := <-exited:
		exited <- err // for the cleanup
		var exit *exec.ExitError
		if !errors.As(err, &exit) || exit.ExitCode() != podLeaseExitCode {
			t.Fatalf("toolboxd ended with %v, want exit %d\n%s", err, podLeaseExitCode, out.String())
		}
	case <-time.After(15 * time.Second):
		t.Fatalf("toolboxd still runs long after its lease ran out\n%s", out.String())
	}
	if msg, _ := os.ReadFile(termLog); !strings.Contains(string(msg), "lease ran out") {
		t.Fatalf("termination message = %q", msg)
	}
	// main's logger is asynchronous: the line is written only because the
	// exit waits for it (exitAfterLogs).
	if !strings.Contains(out.String(), "ending the sandbox") {
		t.Fatalf("toolboxd exited without writing why\n%s", out.String())
	}
	// The image's command ended with it (it was signalled, then reaped by
	// whoever took it over).
	for syscall.Kill(commandPID, 0) == nil {
		if time.Now().After(deadline) {
			t.Fatalf("the image's command (pid %d) outlived the lease", commandPID)
		}
		time.Sleep(10 * time.Millisecond)
	}
}

func TestHelperProcessMainPodLease(t *testing.T) {
	if os.Getenv("GO_WANT_HELPER_PROCESS_POD_LEASE") != "1" {
		return
	}
	podWorkerCAPath = os.Getenv("POD_HOLD_CA")
	terminationLogPath = os.Getenv("POD_LEASE_TERMLOG")
	os.Args = []string{"toolboxd", "sh", "-c", "echo $$ > " + os.Getenv("POD_LEASE_PIDFILE") + "; exec sleep 60"}
	main()
	os.Exit(0)
}
