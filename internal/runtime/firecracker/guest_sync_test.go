package firecracker

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"io/fs"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/aerol-ai/microvm/internal/runtime"
	"github.com/aerol-ai/microvm/internal/toolboxwire"
	"github.com/aerol-ai/microvm/pkg/models"
)

// A guest that cannot freeze its disk (a template's overlay root, an agent
// from before freeze_fs) syncs it before Stop pauses it, so a start that
// has to boot it fresh from the kept disks finds its writes
// (guest_sync.go). An agent from this release says it synced; an older one
// gets `sync` over its exec API, with the token the service put on the
// Stop's context. A guest that froze, or tried to, gets neither.

// The agents' answers to freeze_fs, from the place toolboxd takes them
// (cmd/toolboxd errRootOverlayFreeze, errRootOverlaySynced), and an agent
// from before freeze_fs.
const (
	overlayRefusalOld    = toolboxwire.RootOverlayFreezeError
	overlayRefusalSynced = toolboxwire.RootOverlaySyncedError
	freezeUnknownOp      = `unknown op \"freeze_fs\"`
)

// syncTokenCanary is the token the stop's context carries; it must turn up
// in no file and no log line.
const syncTokenCanary = "tok-sync-canary-5e7a1c"

// fakeGuestExec stands in for the exec route of the guest's agent. It
// records each request, whether the VM was paused when it came, and the
// guest address each call was meant for.
type fakeGuestExec struct {
	mu      sync.Mutex
	reqs    []map[string]any
	auths   []string
	paused  []bool
	targets []string
	answer  func(w http.ResponseWriter, r *http.Request)
	client  *fakeClient
	srv     *httptest.Server
}

func newFakeGuestExec(t *testing.T, client *fakeClient) *fakeGuestExec {
	t.Helper()
	e := &fakeGuestExec{client: client}
	e.srv = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost || r.URL.Path != guestExecPath {
			http.NotFound(w, r)
			return
		}
		raw, _ := io.ReadAll(r.Body)
		var body map[string]any
		_ = json.Unmarshal(raw, &body)
		e.client.mu.Lock()
		paused := slices.Contains(e.client.vmStates, "Paused")
		e.client.mu.Unlock()
		e.mu.Lock()
		e.reqs = append(e.reqs, body)
		e.auths = append(e.auths, r.Header.Get("Authorization"))
		e.paused = append(e.paused, paused)
		answer := e.answer
		e.mu.Unlock()
		if answer == nil {
			writeExecResult(w, models.ExecResult{})
			return
		}
		answer(w, r)
	}))
	t.Cleanup(e.srv.Close)
	return e
}

func writeExecResult(w http.ResponseWriter, res models.ExecResult) {
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(res)
}

// wire sends the driver's calls to the guest's agent here, and records
// which guest address each was for.
func (e *fakeGuestExec) wire(d *Driver) {
	addr := strings.TrimPrefix(e.srv.URL, "http://")
	d.toolboxAddr = func(ip string) string {
		e.mu.Lock()
		e.targets = append(e.targets, ip)
		e.mu.Unlock()
		return addr
	}
}

func (e *fakeGuestExec) calls() int {
	e.mu.Lock()
	defer e.mu.Unlock()
	return len(e.reqs)
}

// guestSyncFixture makes a running KVM sandbox whose agent answers
// freeze_fs with freezeAnswer ("" acks it: the guest froze), wires the
// fake exec route and captures the driver's log.
func guestSyncFixture(t *testing.T, id, freezeAnswer string) (*driverFixture, string, *fakeGuestExec, *lockedBuffer) {
	t.Helper()
	f := newDriverFixture(t)
	logs := &lockedBuffer{}
	f.driver.logger = slog.New(slog.NewTextHandler(logs, &slog.HandlerOptions{Level: slog.LevelDebug}))
	ip := kvmCreate(t, f, id)
	exec := newFakeGuestExec(t, f.client)
	exec.wire(f.driver)
	f.vsock.mu.Lock()
	f.vsock.replyFor = func(op string) (bool, string) {
		if op == "freeze_fs" && freezeAnswer != "" {
			return false, freezeAnswer
		}
		return true, ""
	}
	f.vsock.mu.Unlock()
	return f, ip, exec, logs
}

// assertTokenNowhere fails if the token is in any file the driver wrote
// (the stop folder and its manifest, the run folder, the VM's record) or
// in its log.
func assertTokenNowhere(t *testing.T, f *driverFixture, logs *lockedBuffer) {
	t.Helper()
	root := filepath.Dir(f.runDir)
	err := filepath.WalkDir(root, func(path string, d fs.DirEntry, err error) error {
		if err != nil || d.IsDir() {
			return err
		}
		raw, err := os.ReadFile(path)
		if err != nil {
			return err
		}
		if strings.Contains(string(raw), syncTokenCanary) {
			t.Errorf("the token is in %s", path)
		}
		return nil
	})
	if err != nil {
		t.Fatalf("walk %s: %v", root, err)
	}
	if strings.Contains(logs.String(), syncTokenCanary) {
		t.Errorf("the token is in the log:\n%s", logs.String())
	}
}

// stopSyncCase is one Stop of a guest and what its manifest and its agent
// must show afterwards.
type stopSyncCase struct {
	wantFlush  guestFlush
	wantSync   guestSync
	wantReason guestSyncReason
	wantExecs  int
	// wantTimeout is the exec's timeout_seconds; 0 checks nothing.
	wantTimeout int
}

// checkStopSync runs the checks every Stop here must pass: the manifest's
// record, keys left out when empty, the number of execs, and each exec's
// body, token, target and timing; and the token nowhere on disk or in the
// log.
func checkStopSync(t *testing.T, f *driverFixture, id, ip string, exec *fakeGuestExec, logs *lockedBuffer, tc stopSyncCase) {
	t.Helper()
	manifest, err := f.driver.readSandboxSnapshotManifest(id)
	if err != nil {
		t.Fatal(err)
	}
	if manifest.GuestFlush != tc.wantFlush || manifest.GuestSync != tc.wantSync || manifest.GuestSyncReason != tc.wantReason {
		t.Fatalf("manifest guest_flush=%q guest_sync=%q guest_sync_reason=%q, want %q, %q and %q",
			manifest.GuestFlush, manifest.GuestSync, manifest.GuestSyncReason, tc.wantFlush, tc.wantSync, tc.wantReason)
	}
	// An empty record leaves its key out, as the manifests of guests that
	// froze always have.
	_, _, _, _, _, manifestPath := f.driver.sandboxSnapshotPaths(id)
	raw, err := os.ReadFile(manifestPath)
	if err != nil {
		t.Fatal(err)
	}
	for key, want := range map[string]bool{`"guest_sync"`: tc.wantSync != "", `"guest_sync_reason"`: tc.wantReason != ""} {
		if got := strings.Contains(string(raw), key); got != want {
			t.Fatalf("manifest has %s = %v, want %v:\n%s", key, got, want, raw)
		}
	}
	if got := exec.calls(); got != tc.wantExecs {
		t.Fatalf("execs sent = %d, want %d", got, tc.wantExecs)
	}
	exec.mu.Lock()
	defer exec.mu.Unlock()
	for _, target := range exec.targets {
		if target != ip {
			t.Fatalf("a call to the agent went to %q, want the VM's own %q", target, ip)
		}
	}
	for i, body := range exec.reqs {
		// The one constant command, nothing taken from the sandbox or
		// the request.
		if body["command"] != guestSyncCommand || body["argv"] != nil || body["env"] != nil || body["workdir"] != nil {
			t.Fatalf("exec body = %v, want only the sync command", body)
		}
		// Without timeout_seconds the agent would let sync run for its
		// own default, long after the stop gave up on it.
		if got, _ := body["timeout_seconds"].(float64); tc.wantTimeout > 0 && int(got) != tc.wantTimeout {
			t.Fatalf("exec timeout_seconds = %v, want %d", body["timeout_seconds"], tc.wantTimeout)
		}
		if exec.auths[i] != "Bearer "+syncTokenCanary {
			t.Fatalf("exec Authorization = %q, want the stop's token", exec.auths[i])
		}
		if exec.paused[i] {
			t.Fatal("the exec reached the guest after the VM was paused")
		}
	}
	assertTokenNowhere(t, f, logs)
}

func TestStopSyncsAGuestThatCannotFreeze(t *testing.T) {
	const otherIP = "172.16.99.99"
	execAnswer := func(status int, body string) func(http.ResponseWriter, *http.Request) {
		return func(w http.ResponseWriter, _ *http.Request) {
			w.WriteHeader(status)
			_, _ = io.WriteString(w, body)
		}
	}
	for _, tc := range []struct {
		name   string
		freeze string
		// agent builds the stop context's agent from the VM's address;
		// nil puts none on the context (a rollback stop).
		agent     func(ip string) *runtime.GuestAgent
		answer    func(http.ResponseWriter, *http.Request)
		shortWait bool
		want      stopSyncCase
	}{
		{
			name: "a new agent synced by itself", freeze: overlayRefusalSynced,
			want: stopSyncCase{wantFlush: guestFlushRootOverlay, wantSync: guestSyncDone},
		},
		{
			name: "an older agent on an overlay root gets the exec", freeze: overlayRefusalOld,
			want: stopSyncCase{wantFlush: guestFlushRootOverlay, wantSync: guestSyncDone, wantExecs: 1, wantTimeout: 60},
		},
		{
			name: "an agent from before freeze_fs gets the exec", freeze: freezeUnknownOp,
			want: stopSyncCase{wantFlush: guestFlushUnsupported, wantSync: guestSyncDone, wantExecs: 1, wantTimeout: 60},
		},
		{
			name: "the guest froze", freeze: "",
			want: stopSyncCase{wantFlush: guestFlushDone},
		},
		{
			name: "the freeze failed", freeze: "freeze root filesystem: device busy",
			want: stopSyncCase{wantFlush: guestFlushFailed},
		},
		{
			name: "no shell in the guest", freeze: overlayRefusalOld,
			answer: execAnswer(http.StatusInternalServerError, `{"error":"no shell found in the sandbox"}`),
			want:   stopSyncCase{wantFlush: guestFlushRootOverlay, wantSync: guestSyncFailed, wantExecs: 1, wantTimeout: 60},
		},
		{
			name: "sync exits with an error", freeze: freezeUnknownOp,
			answer: func(w http.ResponseWriter, _ *http.Request) {
				// A long first line is cut for the log; later lines dropped.
				writeExecResult(w, models.ExecResult{ExitCode: 127, Stderr: "sh: sync: not found " + strings.Repeat("x", 300) + "\nmore"})
			},
			want: stopSyncCase{wantFlush: guestFlushUnsupported, wantSync: guestSyncFailed, wantExecs: 1, wantTimeout: 60},
		},
		{
			name: "sync times out in the guest", freeze: overlayRefusalOld,
			answer: func(w http.ResponseWriter, _ *http.Request) {
				writeExecResult(w, models.ExecResult{ExitCode: -1, TimedOut: true})
			},
			want: stopSyncCase{wantFlush: guestFlushRootOverlay, wantSync: guestSyncFailed, wantExecs: 1, wantTimeout: 60},
		},
		{
			name: "sync outlasts the bound", freeze: overlayRefusalOld, shortWait: true,
			answer: func(w http.ResponseWriter, r *http.Request) {
				<-r.Context().Done()
			},
			want: stopSyncCase{wantFlush: guestFlushRootOverlay, wantSync: guestSyncFailed, wantExecs: 1, wantTimeout: 1},
		},
		{
			name: "the agent refuses the token", freeze: overlayRefusalOld,
			answer: execAnswer(http.StatusUnauthorized, `{"error":"unauthorized"}`),
			want:   stopSyncCase{wantFlush: guestFlushRootOverlay, wantSync: guestSyncFailed, wantExecs: 1, wantTimeout: 60},
		},
		{
			name: "the answer is not JSON", freeze: overlayRefusalOld,
			answer: execAnswer(http.StatusOK, "<html>"),
			want:   stopSyncCase{wantFlush: guestFlushRootOverlay, wantSync: guestSyncFailed, wantExecs: 1, wantTimeout: 60},
		},
		{
			name: "the answer is cut short", freeze: overlayRefusalOld,
			answer: func(w http.ResponseWriter, _ *http.Request) {
				w.Header().Set("Content-Length", "100")
				_, _ = io.WriteString(w, `{"exit_code":`)
			},
			want: stopSyncCase{wantFlush: guestFlushRootOverlay, wantSync: guestSyncFailed, wantExecs: 1, wantTimeout: 60},
		},
		{
			name: "no address", freeze: overlayRefusalOld,
			agent: func(string) *runtime.GuestAgent { return &runtime.GuestAgent{Token: syncTokenCanary} },
			want:  stopSyncCase{wantFlush: guestFlushRootOverlay, wantSync: guestSyncSkipped, wantReason: guestSyncNoAgent},
		},
		{
			name: "no token", freeze: freezeUnknownOp,
			agent: func(ip string) *runtime.GuestAgent { return &runtime.GuestAgent{Address: ip} },
			want:  stopSyncCase{wantFlush: guestFlushUnsupported, wantSync: guestSyncSkipped, wantReason: guestSyncNoAgent},
		},
		{
			name: "a rollback stop carries no agent", freeze: overlayRefusalOld,
			agent: func(string) *runtime.GuestAgent { return nil },
			want:  stopSyncCase{wantFlush: guestFlushRootOverlay, wantSync: guestSyncSkipped, wantReason: guestSyncNoAgent},
		},
		{
			name: "the recorded address is not the VM's", freeze: overlayRefusalOld,
			agent: func(string) *runtime.GuestAgent {
				return &runtime.GuestAgent{Address: otherIP, Token: syncTokenCanary}
			},
			want: stopSyncCase{wantFlush: guestFlushRootOverlay, wantSync: guestSyncSkipped, wantReason: guestSyncNotTheVM},
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if tc.shortWait {
				oldCap, oldFloor := guestSyncExecTimeout, guestWaitFloor
				guestSyncExecTimeout, guestWaitFloor = 50*time.Millisecond, 10*time.Millisecond
				t.Cleanup(func() { guestSyncExecTimeout, guestWaitFloor = oldCap, oldFloor })
			}
			id := "sb-sync-" + strings.ReplaceAll(strings.ReplaceAll(tc.name, " ", "-"), "'", "")
			f, ip, exec, logs := guestSyncFixture(t, id, tc.freeze)
			exec.answer = tc.answer
			ctx := context.Background()
			agent := &runtime.GuestAgent{Address: ip, Token: syncTokenCanary}
			if tc.agent != nil {
				agent = tc.agent(ip)
			}
			if agent != nil {
				ctx = runtime.WithGuestAgent(ctx, *agent)
			}

			// A sync that fails or is skipped never fails the stop.
			if err := f.driver.Stop(ctx, id); err != nil {
				t.Fatalf("Stop: %v", err)
			}
			checkStopSync(t, f, id, ip, exec, logs, tc.want)
		})
	}
}

// slowFreezeDialer is the guest's vsock with an agent slow to answer
// freeze_fs (a flush with a lot to write): it answers after delay, or never
// when delay is 0. A read waits no longer than the connection's deadline,
// as a real one does (vsock_dial_linux.go sets the dial context's deadline
// on it; openVsockOpWithin may move it). Every other op is the inner
// fake's.
type slowFreezeDialer struct {
	inner *fakeVsockDialer
	delay time.Duration
}

func (s slowFreezeDialer) Dial(ctx context.Context, path string, cid, port uint32) (io.ReadWriteCloser, error) {
	conn, err := s.inner.Dial(ctx, path, cid, port)
	if err != nil {
		return nil, err
	}
	c := &slowConn{fakeVsockConn: conn.(*fakeVsockConn), delay: s.delay}
	c.deadline, _ = ctx.Deadline()
	return c, nil
}

type slowConn struct {
	*fakeVsockConn
	delay    time.Duration
	deadline time.Time
	waited   bool
}

func (c *slowConn) SetDeadline(t time.Time) error { c.deadline = t; return nil }

func (c *slowConn) Read(p []byte) (int, error) {
	if c.op != "freeze_fs" || c.waited {
		return c.fakeVsockConn.Read(p)
	}
	if c.deadline.IsZero() {
		return 0, errors.New("slow fake: a read with no deadline would hang")
	}
	c.waited = true
	if left := time.Until(c.deadline); c.delay == 0 || c.delay >= left {
		time.Sleep(left)
		return 0, os.ErrDeadlineExceeded
	}
	time.Sleep(c.delay)
	return c.fakeVsockConn.Read(p)
}

// A wait on the guest takes at most half of the time the stop's caller
// left (guestWaitBudget), so a slow freeze or sync can never make the
// pause run out of time: the stop then fails, and the sandbox runs on. The
// fake pause, like the real one, fails on a context that has ended.
func TestStopKeepsTimeForThePause(t *testing.T) {
	hang := func(w http.ResponseWriter, r *http.Request) { <-r.Context().Done() }
	for _, tc := range []struct {
		name     string
		deadline time.Duration // 0: the stop's context has none
		freeze   string        // the agent's answer to freeze_fs ("" acks it)
		// slow makes the agent slow to answer freeze_fs: it answers after
		// slowBy, or never when slowBy is 0.
		slow    bool
		slowBy  time.Duration
		answer  func(http.ResponseWriter, *http.Request)
		wantOps []string
		want    stopSyncCase
	}{
		{
			name: "no deadline: the sync gets its whole minute", freeze: overlayRefusalOld,
			want: stopSyncCase{wantFlush: guestFlushRootOverlay, wantSync: guestSyncDone, wantExecs: 1, wantTimeout: 60},
		},
		{
			name: "a long deadline: still the whole minute", deadline: 10 * time.Minute, freeze: overlayRefusalOld,
			want: stopSyncCase{wantFlush: guestFlushRootOverlay, wantSync: guestSyncDone, wantExecs: 1, wantTimeout: 60},
		},
		{
			// A snapshot move's release step: 30 s (internal/cluster
			// moveStepTimeout). The sync may take 15 of them.
			name: "a 30 s deadline: the sync gets half", deadline: 30 * time.Second, freeze: overlayRefusalOld,
			want: stopSyncCase{wantFlush: guestFlushRootOverlay, wantSync: guestSyncDone, wantExecs: 1, wantTimeout: 14},
		},
		{
			name: "a short deadline: the sync is cut and the pause still runs", deadline: 4 * time.Second,
			freeze: overlayRefusalOld, answer: hang,
			want: stopSyncCase{wantFlush: guestFlushRootOverlay, wantSync: guestSyncFailed, wantExecs: 1, wantTimeout: 1},
		},
		{
			// The freeze's answer takes 0.8 s of 2.4: the freeze had 1.2 s,
			// the sync would have 0.8, under the floor.
			name: "too little time left after the freeze: no sync", deadline: 2400 * time.Millisecond,
			freeze: freezeUnknownOp, slow: true, slowBy: 800 * time.Millisecond,
			wantOps: []string{"pre_snapshot", "freeze_fs"},
			want:    stopSyncCase{wantFlush: guestFlushUnsupported, wantSync: guestSyncSkipped, wantReason: guestSyncNoTime},
		},
		{
			name: "a long deadline: the guest freezes", deadline: 10 * time.Minute,
			wantOps: []string{"pre_snapshot", "freeze_fs"},
			want:    stopSyncCase{wantFlush: guestFlushDone},
		},
		{
			name: "a short deadline: the freeze is cut and the pause still runs", deadline: 4 * time.Second, slow: true,
			wantOps: []string{"pre_snapshot", "freeze_fs", "thaw_fs"},
			want:    stopSyncCase{wantFlush: guestFlushFailed},
		},
		{
			name: "too little time: no freeze", deadline: 1500 * time.Millisecond,
			wantOps: []string{"pre_snapshot"},
			want:    stopSyncCase{wantFlush: guestFlushFailed},
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			id := "sb-budget-" + strings.NewReplacer(" ", "-", ":", "", ".", "").Replace(tc.name)
			f, ip, exec, logs := guestSyncFixture(t, id, tc.freeze)
			if tc.slow {
				f.driver.vsockDial = slowFreezeDialer{inner: f.vsock, delay: tc.slowBy}
			}
			exec.answer = tc.answer
			before := len(vsockOps(t, f.vsock))
			ctx := runtime.WithGuestAgent(context.Background(), runtime.GuestAgent{Address: ip, Token: syncTokenCanary})
			if tc.deadline > 0 {
				var cancel context.CancelFunc
				ctx, cancel = context.WithTimeout(ctx, tc.deadline)
				defer cancel()
			}

			if err := f.driver.Stop(ctx, id); err != nil {
				t.Fatalf("Stop: %v", err)
			}
			checkStopSync(t, f, id, ip, exec, logs, tc.want)
			if tc.wantOps != nil {
				if ops := vsockOps(t, f.vsock)[before:]; !slices.Equal(ops, tc.wantOps) {
					t.Fatalf("ops = %v, want %v", ops, tc.wantOps)
				}
			}
		})
	}
}

func TestGuestWaitBudget(t *testing.T) {
	ctxIn := func(d time.Duration) context.Context {
		ctx, cancel := context.WithTimeout(context.Background(), d)
		t.Cleanup(cancel)
		return ctx
	}
	for _, tc := range []struct {
		name     string
		ctx      context.Context
		min, max time.Duration
		ok       bool
	}{
		{"no deadline", context.Background(), time.Minute, time.Minute, true},
		{"a far deadline", ctxIn(time.Hour), time.Minute, time.Minute, true},
		{"half of a nearer one", ctxIn(30 * time.Second), 14 * time.Second, 15 * time.Second, true},
		{"under the floor", ctxIn(1500 * time.Millisecond), 0, guestWaitFloor, false},
		{"past", ctxIn(-time.Second), -time.Hour, 0, false},
	} {
		got, ok := guestWaitBudget(tc.ctx, time.Minute)
		if ok != tc.ok || got < tc.min || got > tc.max {
			t.Errorf("%s: guestWaitBudget = %v, %v; want %v..%v, %v", tc.name, got, ok, tc.min, tc.max, tc.ok)
		}
	}
}

// The agent's answer counts as synced only when it is the overlay
// refusal and says so.
func TestIsRootOverlaySynced(t *testing.T) {
	for _, tc := range []struct {
		err  error
		want bool
	}{
		{&guestRejectedError{msg: overlayRefusalSynced}, true},
		{&guestRejectedError{msg: overlayRefusalOld}, false},
		{&guestRejectedError{msg: "freeze root filesystem: " + rootOverlaySynced}, false},
		{io.EOF, false},
	} {
		if got := isRootOverlaySynced(tc.err); got != tc.want {
			t.Errorf("isRootOverlaySynced(%v) = %v, want %v", tc.err, got, tc.want)
		}
	}
}

func TestExecGuestSyncRefusesABadAddress(t *testing.T) {
	if err := execGuestSync(context.Background(), "bad host", syncTokenCanary, time.Second); err == nil {
		t.Fatal("exec to an address with a space succeeded")
	} else if strings.Contains(err.Error(), syncTokenCanary) {
		t.Fatalf("the error names the token: %v", err)
	}
}

// The guest writes the words the host logs when a sync fails. They are
// quoted and cut: a guest can start no line of its own in the host's log,
// send no terminal codes to whoever reads it, and not fill it.
func TestExecGuestSyncQuotesTheGuestsWords(t *testing.T) {
	const words = "boom\x1b[2J\r" + "\u2028"
	long := words + strings.Repeat("x", 4000) + "\nsecond line"
	for _, tc := range []struct {
		name   string
		answer func(http.ResponseWriter, *http.Request)
	}{
		{"an error status", func(w http.ResponseWriter, _ *http.Request) {
			w.WriteHeader(http.StatusInternalServerError)
			_, _ = io.WriteString(w, long)
		}},
		{"a failed sync", func(w http.ResponseWriter, _ *http.Request) {
			writeExecResult(w, models.ExecResult{ExitCode: 1, Stderr: long})
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			srv := httptest.NewServer(http.HandlerFunc(tc.answer))
			defer srv.Close()
			err := execGuestSync(context.Background(), strings.TrimPrefix(srv.URL, "http://"), syncTokenCanary, time.Second)
			if err == nil {
				t.Fatal("a failed sync was taken as done")
			}
			msg := err.Error()
			for _, r := range msg {
				if r < 0x20 || r == 0x7f || r == '\u2028' {
					t.Fatalf("the error carries the guest's control character %q: %q", r, msg)
				}
			}
			if strings.Contains(msg, "second line") || len(msg) > 4*guestTextLimit {
				t.Fatalf("the error is not cut to the guest's first %d bytes: %d bytes", guestTextLimit, len(msg))
			}
			if !strings.Contains(msg, `boom\x1b[2J\r`) {
				t.Fatalf("the error lost the guest's quoted words: %q", msg)
			}
		})
	}
}
