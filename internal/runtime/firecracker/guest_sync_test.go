package firecracker

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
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
// records each exec the driver sends, whether the VM was paused when the
// driver sent it, and the guest address each call was meant for. Each is
// recorded in the exec client's transport (sentExecs), on the driver's
// own goroutine, before its call can return: the agent's handler can run
// late on a loaded host, after the driver gave up on the exec and paused
// the VM, and a pause sampled there would blame the driver for the
// host's scheduling.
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
		// Read as the agent reads it: the server notices a caller that
		// gave up (and ends r.Context()) only once the body is read.
		_, _ = io.Copy(io.Discard, r.Body)
		e.mu.Lock()
		answer := e.answer
		e.mu.Unlock()
		if answer == nil {
			writeExecResult(w, models.ExecResult{})
			return
		}
		answer(w, r)
	}))
	t.Cleanup(e.srv.Close)
	old := guestExecClient
	guestExecClient = &http.Client{Transport: sentExecs{e: e, next: old.Transport}}
	t.Cleanup(func() { guestExecClient = old })
	return e
}

// sentExecs records each exec as the driver sends it (fakeGuestExec), and
// then sends it on.
type sentExecs struct {
	e    *fakeGuestExec
	next http.RoundTripper
}

func (s sentExecs) RoundTrip(req *http.Request) (*http.Response, error) {
	var raw []byte
	if req.Body != nil {
		raw, _ = io.ReadAll(req.Body)
		_ = req.Body.Close()
	}
	var body map[string]any
	_ = json.Unmarshal(raw, &body)
	s.e.client.mu.Lock()
	paused := slices.Contains(s.e.client.vmStates, "Paused")
	s.e.client.mu.Unlock()
	s.e.mu.Lock()
	s.e.reqs = append(s.e.reqs, body)
	s.e.auths = append(s.e.auths, req.Header.Get("Authorization"))
	s.e.paused = append(s.e.paused, paused)
	s.e.mu.Unlock()
	out := req.Clone(req.Context())
	out.Body, out.ContentLength = io.NopCloser(bytes.NewReader(raw)), int64(len(raw))
	return s.next.RoundTrip(out)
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
// in its log. Those folders hold the VM's 1 GiB overlay, all hole, and the
// stop's copy of it: os.ReadFile read both whole, and the test peaked at
// 3 GiB on Linux. fileHolds reads only their data ranges.
func assertTokenNowhere(t *testing.T, f *driverFixture, logs *lockedBuffer) {
	t.Helper()
	root := filepath.Dir(f.runDir)
	err := filepath.WalkDir(root, func(path string, d fs.DirEntry, err error) error {
		if err != nil || d.IsDir() {
			return err
		}
		holds, err := fileHolds(path, []byte(syncTokenCanary))
		if err != nil {
			return err
		}
		if holds {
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
	// wantThawOwed: the stop gave up on a freeze it could not take back.
	wantThawOwed bool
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
	if manifest.ThawOwed != tc.wantThawOwed {
		t.Fatalf("manifest thaw_owed=%v, want %v", manifest.ThawOwed, tc.wantThawOwed)
	}
	// An empty record leaves its key out, as the manifests of guests that
	// froze always have.
	_, _, _, _, _, manifestPath := f.driver.sandboxSnapshotPaths(id)
	raw, err := os.ReadFile(manifestPath)
	if err != nil {
		t.Fatal(err)
	}
	for key, want := range map[string]bool{
		`"guest_sync"`: tc.wantSync != "", `"guest_sync_reason"`: tc.wantReason != "", `"thaw_owed"`: tc.wantThawOwed,
	} {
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
			t.Fatal("the driver sent the exec after the VM was paused")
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

// guestModel is the guest's vsock end as toolboxd serves it, with time in
// it. OnFreezeFS holds the agent's freeze lock (freeze.mu) while it flushes
// and freezes; OnThawFS and post_resume's thawAfterResume take the same
// lock. So a thaw answers only once the freeze before it has landed, and an
// op the host gave up on still runs in the guest when the lock frees. An
// overlay root syncs before it takes the lock, and an agent without
// freeze_fs takes none. A read waits no longer than the connection's
// deadline, as a real one does: vsock_dial_linux.go puts the dial
// context's deadline on it, and openVsockOpWithin may move it. What the
// agent answers is the inner fake's.
type guestModel struct {
	inner *fakeVsockDialer
	// freezeTakes is how long the agent works on freeze_fs before it
	// answers; time.Hour outlasts any test.
	freezeTakes time.Duration
	// locks: the agent holds its freeze lock while it works on freeze_fs,
	// as for a root that can freeze.
	locks bool
	// preTakes is how long pre_snapshot takes to answer.
	preTakes time.Duration
	// dialTakes is how long the guest takes to accept a connection.
	dialTakes time.Duration
	// thawRefusal, when set, is the agent's error answer to thaw_fs (as
	// when ThawRoot fails); such a thaw lifts nothing. attach wires it.
	thawRefusal string

	mu sync.Mutex
	// losePostResume: post_resume never reaches the agent.
	losePostResume bool
	lockFree       time.Time   // the flush ends and the freeze lands
	freezes        int         // freezes that landed, or will
	lifts          int         // thaws that reached the agent after a freeze
	liftedAt       time.Time   // when the first of them took effect
	waits          []guestWait // each op the host read an answer for
	trace          []string    // each op: its deadline, answer and end, for a failure
}

// guestWait is one op as the host waited on it: from the start of its
// connect to the deadline its read ended by.
type guestWait struct {
	op              string
	start, deadline time.Time
}

// attach makes g the guest of f's driver.
func (g *guestModel) attach(f *driverFixture) {
	g.inner = f.vsock
	f.driver.vsockDial = g
	if g.thawRefusal == "" {
		return
	}
	f.vsock.mu.Lock()
	defer f.vsock.mu.Unlock()
	reply := f.vsock.replyFor
	f.vsock.replyFor = func(op string) (bool, string) {
		if op == "thaw_fs" {
			return false, g.thawRefusal
		}
		return reply(op)
	}
}

// waited is every op the host read an answer for, in order.
func (g *guestModel) waited() []guestWait {
	g.mu.Lock()
	defer g.mu.Unlock()
	return slices.Clone(g.waits)
}

// thawedAt is when the first thaw that reached the agent after a freeze
// took effect: once the freeze's flush had ended. Zero if none did.
func (g *guestModel) thawedAt() time.Time {
	g.mu.Lock()
	defer g.mu.Unlock()
	return g.liftedAt
}

// flushEnds is when the freeze's flush ends, as the agent's lock frees.
func (g *guestModel) flushEnds() time.Time {
	g.mu.Lock()
	defer g.mu.Unlock()
	return g.lockFree
}

// stillFrozen: a freeze landed, or will, and nothing that reached the agent
// lifts it. Only the guest's own safety timer would, minutes later.
func (g *guestModel) stillFrozen() bool {
	g.mu.Lock()
	defer g.mu.Unlock()
	return g.freezes > 0 && g.lifts == 0
}

// note records an op's read as it ended.
func (g *guestModel) note(c *guestModelConn) {
	const at = "15:04:05.000"
	g.mu.Lock()
	defer g.mu.Unlock()
	g.waits = append(g.waits, guestWait{op: c.op, start: c.start, deadline: c.deadline})
	g.trace = append(g.trace, fmt.Sprintf("%s: connect %s, deadline %s, answer %s, lost %v, ended %s",
		c.op, c.start.Format(at), c.deadline.Format(at), c.answerAt.Format(at), c.lost, time.Now().Format(at)))
}

// traced is the ops' trace, one per line.
func (g *guestModel) traced() string {
	if g == nil {
		return ""
	}
	g.mu.Lock()
	defer g.mu.Unlock()
	return strings.Join(g.trace, "\n")
}

func (g *guestModel) setLosePostResume(lose bool) {
	g.mu.Lock()
	g.losePostResume = lose
	g.mu.Unlock()
}

// receive is the agent taking op: when it answers, or lost when it never
// gets it.
func (g *guestModel) receive(op string) (answerAt time.Time, lost bool) {
	g.mu.Lock()
	defer g.mu.Unlock()
	now := time.Now()
	switch op {
	case "pre_snapshot":
		return now.Add(g.preTakes), false
	case "freeze_fs":
		if !g.locks {
			return now.Add(g.freezeTakes), false
		}
		if !now.Before(g.lockFree) {
			g.lockFree = now.Add(g.freezeTakes)
		}
		g.freezes++
		return g.lockFree, false
	case "thaw_fs", "post_resume":
		if op == "post_resume" && g.losePostResume {
			return time.Time{}, true
		}
		answerAt = now
		if g.lockFree.After(now) {
			answerAt = g.lockFree
		}
		if g.freezes > 0 && (op != "thaw_fs" || g.thawRefusal == "") {
			if g.lifts == 0 {
				g.liftedAt = answerAt
			}
			g.lifts++
		}
		return answerAt, false
	}
	return now, false
}

func (g *guestModel) Dial(ctx context.Context, path string, cid, port uint32) (io.ReadWriteCloser, error) {
	start := time.Now()
	// The real dialer connects within ctx, so an op whose time is already
	// up never reaches the agent.
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	if g.dialTakes > 0 {
		select {
		case <-time.After(g.dialTakes):
		case <-ctx.Done():
			return nil, ctx.Err()
		}
	}
	conn, err := g.inner.Dial(ctx, path, cid, port)
	if err != nil {
		return nil, err
	}
	c := &guestModelConn{fakeVsockConn: conn.(*fakeVsockConn), g: g, start: start}
	c.deadline, _ = ctx.Deadline()
	return c, nil
}

type guestModelConn struct {
	*fakeVsockConn
	g        *guestModel
	start    time.Time // the connect began
	deadline time.Time
	answerAt time.Time
	lost     bool
	waited   bool
}

func (c *guestModelConn) SetDeadline(t time.Time) error { c.deadline = t; return nil }

func (c *guestModelConn) Write(p []byte) (int, error) {
	n, err := c.fakeVsockConn.Write(p)
	if err == nil {
		c.answerAt, c.lost = c.g.receive(c.op)
	}
	return n, err
}

func (c *guestModelConn) Read(p []byte) (int, error) {
	if !c.waited {
		c.waited = true
		if c.deadline.IsZero() {
			return 0, errors.New("guest model: a read with no deadline would hang")
		}
		if c.lost || c.answerAt.After(c.deadline) {
			time.Sleep(time.Until(c.deadline))
			c.g.note(c)
			return 0, os.ErrDeadlineExceeded
		}
		time.Sleep(time.Until(c.answerAt))
		c.g.note(c)
	}
	return c.fakeVsockConn.Read(p)
}

// Every wait on the guest at a KVM stop takes its time from guestWaitBudget
// when it starts: at most half of what is left at that moment, and nothing
// under the floor. Each stop here must succeed: the fake pause, like the real
// one, fails on a context that has ended, so a wait that ate the pause's
// time would fail the stop. The guest is guestModel, so a thaw waits for
// the flush the freeze was cut on, as toolboxd's lock makes it, and each
// op's bound, from the start of its connect, is checked against its cap
// and half of what was left. The cases wait out real time and run one at
// a time: ten stops side by side on a busy machine stalled for seconds and
// missed their budgets.
func TestStopKeepsTimeForThePause(t *testing.T) {
	hang := func(w http.ResponseWriter, r *http.Request) { <-r.Context().Done() }
	const never = time.Hour
	// Each op's own cap (guestWaitBudget's table).
	caps := map[string]time.Duration{
		"pre_snapshot": defaultVsockOpTimeout,
		"freeze_fs":    guestSyncTimeout,
		"thaw_fs":      guestThawTimeout,
	}
	// What a bound may be over its limit: the few microseconds between
	// guestWaitBudget's clock read and the connect's.
	const slack = 100 * time.Millisecond
	for _, tc := range []struct {
		name     string
		deadline time.Duration // 0: the stop's context has none
		freeze   string        // the agent's answer to freeze_fs ("" acks it)
		guest    *guestModel   // nil: every op answers at once
		answer   func(http.ResponseWriter, *http.Request)
		wantOps  []string
		// wantFrozen: the guest ends with a freeze nothing has lifted.
		wantFrozen bool
		// within: when set, the stop must end this soon.
		within time.Duration
		want   stopSyncCase
	}{
		// The sync exec of an older agent on an overlay root.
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
			freeze: freezeUnknownOp, guest: &guestModel{freezeTakes: 800 * time.Millisecond},
			wantOps: []string{"pre_snapshot", "freeze_fs"},
			want:    stopSyncCase{wantFlush: guestFlushUnsupported, wantSync: guestSyncSkipped, wantReason: guestSyncNoTime},
		},
		// pre_snapshot.
		{
			// Its own cap, 2 s, bounds it even with no deadline.
			name:    "no deadline: a pre_snapshot that never answers is cut at 2 s; the guest still freezes",
			guest:   &guestModel{preTakes: never, locks: true},
			wantOps: []string{"pre_snapshot", "freeze_fs"}, wantFrozen: true, within: 4 * time.Second,
			want: stopSyncCase{wantFlush: guestFlushDone},
		},
		{
			// 1.5 s left: 0.75 s for pre_snapshot, and as little for the
			// freeze.
			name: "too little time: nothing is sent to the guest", deadline: 1500 * time.Millisecond,
			guest:   &guestModel{preTakes: never, locks: true},
			wantOps: []string{},
			want:    stopSyncCase{wantFlush: guestFlushFailed},
		},
		{
			// pre_snapshot answers after 0.5 s of 2.4, which leaves 0.95 s
			// for the freeze.
			name: "a slow pre_snapshot leaves too little for the freeze", deadline: 2400 * time.Millisecond,
			guest:   &guestModel{preTakes: 500 * time.Millisecond, locks: true},
			wantOps: []string{"pre_snapshot"},
			want:    stopSyncCase{wantFlush: guestFlushFailed},
		},
		// The freeze, and the thaw after a freeze the stop cut.
		{
			name: "no deadline: a 1.5 s flush is waited for", guest: &guestModel{locks: true, freezeTakes: 1500 * time.Millisecond},
			wantOps: []string{"pre_snapshot", "freeze_fs"}, wantFrozen: true,
			want: stopSyncCase{wantFlush: guestFlushDone},
		},
		{
			name: "a long deadline: the guest freezes", deadline: 10 * time.Minute,
			wantOps: []string{"pre_snapshot", "freeze_fs"},
			want:    stopSyncCase{wantFlush: guestFlushDone},
		},
		{
			// The freeze is cut at 3 s; the thaw has 1.5 s and answers when
			// the flush ends, at 3.5 s.
			name: "6 s and a 3.5 s flush: the freeze is cut, the thaw waits for the flush", deadline: 6 * time.Second,
			guest:   &guestModel{locks: true, freezeTakes: 3500 * time.Millisecond},
			wantOps: []string{"pre_snapshot", "freeze_fs", "thaw_fs"},
			want:    stopSyncCase{wantFlush: guestFlushFailed},
		},
		{
			// Each connect takes 0.5 s, out of its op's budget. pre_snapshot
			// answers at 0.5 s; the freeze has 2.25 s from then and is cut at
			// 2.75 s; the thaw has 1.125 s and is cut at 3.875 s. The thaw
			// reached the agent, so it runs when the flush ends; the manifest
			// still says a thaw is owed.
			name: "5 s, a guest slow to connect and a flush that outlasts the stop: a thaw is owed", deadline: 5 * time.Second,
			guest:   &guestModel{locks: true, freezeTakes: never, dialTakes: 500 * time.Millisecond},
			wantOps: []string{"pre_snapshot", "freeze_fs", "thaw_fs"},
			want:    stopSyncCase{wantFlush: guestFlushFailed, wantThawOwed: true},
		},
		{
			// The freeze is cut at 2.5 s; the thaw has 1.25 s, and the agent
			// answers it with an error when the flush ends, at 3 s: the
			// freeze landed and nothing lifted it.
			name: "5 s and a thaw the agent refuses: a thaw is owed", deadline: 5 * time.Second,
			guest:   &guestModel{locks: true, freezeTakes: 3 * time.Second, thawRefusal: "thaw root filesystem: device or resource busy"},
			wantOps: []string{"pre_snapshot", "freeze_fs", "thaw_fs"}, wantFrozen: true,
			want: stopSyncCase{wantFlush: guestFlushFailed, wantThawOwed: true},
		},
		{
			// The freeze's error comes at once; the thaw after it has its own
			// cap, 10 s, with no deadline.
			name: "no deadline: a freeze the agent fails is thawed", freeze: "freeze root filesystem: device or resource busy",
			guest:   &guestModel{locks: true},
			wantOps: []string{"pre_snapshot", "freeze_fs", "thaw_fs"},
			want:    stopSyncCase{wantFlush: guestFlushFailed},
		},
		{
			// The freeze is cut at 1.5 s, and 0.75 s is left for the thaw:
			// none is sent. The freeze lands at 2 s and stays until Start
			// (TestStartLiftsAFreezeTheStopOwes).
			name: "3 s and a 2 s flush: no time to thaw, a thaw is owed", deadline: 3 * time.Second,
			guest:   &guestModel{locks: true, freezeTakes: 2 * time.Second},
			wantOps: []string{"pre_snapshot", "freeze_fs"}, wantFrozen: true,
			want: stopSyncCase{wantFlush: guestFlushFailed, wantThawOwed: true},
		},
		{
			// toolboxd syncs an overlay root before it takes its freeze
			// lock, so the thaw after the cut answers at once.
			name: "6 s and an overlay root whose sync takes 4 s: the freeze is cut, the thaw answers", deadline: 6 * time.Second,
			freeze: overlayRefusalSynced, guest: &guestModel{freezeTakes: 4 * time.Second},
			wantOps: []string{"pre_snapshot", "freeze_fs", "thaw_fs"},
			want:    stopSyncCase{wantFlush: guestFlushFailed},
		},
		{
			name: "no deadline: an overlay root whose sync takes 1.5 s is waited for", freeze: overlayRefusalSynced,
			guest:   &guestModel{freezeTakes: 1500 * time.Millisecond},
			wantOps: []string{"pre_snapshot", "freeze_fs"},
			want:    stopSyncCase{wantFlush: guestFlushRootOverlay, wantSync: guestSyncDone},
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			id := "sb-budget-" + strings.NewReplacer(" ", "-", ":", "", ".", "", ";", "", ",", "").Replace(tc.name)
			f, ip, exec, logs := guestSyncFixture(t, id, tc.freeze)
			if tc.guest != nil {
				tc.guest.attach(f)
			}
			exec.answer = tc.answer
			before := len(vsockOps(t, f.vsock))
			ctx := runtime.WithGuestAgent(context.Background(), runtime.GuestAgent{Address: ip, Token: syncTokenCanary})
			if tc.deadline > 0 {
				var cancel context.CancelFunc
				ctx, cancel = context.WithTimeout(ctx, tc.deadline)
				defer cancel()
			}

			began := time.Now()
			if err := f.driver.Stop(ctx, id); err != nil {
				t.Fatalf("Stop: %v\n%s\n%s", err, tc.guest.traced(), logs.String())
			}
			if took := time.Since(began); tc.within > 0 && took > tc.within {
				t.Fatalf("the stop took %v, want at most %v\n%s", took, tc.within, tc.guest.traced())
			}
			checkStopSync(t, f, id, ip, exec, logs, tc.want)
			if tc.guest != nil {
				stopBy, hasDeadline := ctx.Deadline()
				for _, w := range tc.guest.waited() {
					limit := caps[w.op]
					if hasDeadline {
						limit = min(limit, stopBy.Sub(w.start)/2)
					}
					if got := w.deadline.Sub(w.start); got > limit+slack {
						t.Fatalf("%s had %v from the start of its connect, want at most %v: its cap, or half of what was left\n%s",
							w.op, got, limit, tc.guest.traced())
					}
				}
			}
			if tc.wantOps != nil {
				if ops := vsockOps(t, f.vsock)[before:]; !slices.Equal(ops, tc.wantOps) {
					t.Fatalf("ops = %v, want %v", ops, tc.wantOps)
				}
			}
			if tc.guest != nil && tc.guest.stillFrozen() != tc.wantFrozen {
				t.Fatalf("the guest is left frozen = %v, want %v", tc.guest.stillFrozen(), tc.wantFrozen)
			}
		})
	}
}

// A stop that ends owing a thaw saved a guest whose freeze lands after the
// stop gave up on it. Start lifts it: the agent's post_resume thaws once
// the freeze has landed, and Start sends one thaw_fs for thaw_owed, in case
// post_resume was lost. That thaw waits for the flush the stop cut, which
// runs again in the restored memory, so it has Start's time and the
// post_resume bound, no more: what post_resume itself waits, the shorter of
// its setting and 2 s, and 2 s when the setting is unset. A Start with 5 s
// (a serverless wake has 15) ends in time while a 15 s flush still runs,
// and the thaw that reached the agent lifts the freeze when the flush ends.
func TestStartLiftsAFreezeTheStopOwes(t *testing.T) {
	const (
		slack = 100 * time.Millisecond
		unset = -1
	)
	for _, tc := range []struct {
		name           string
		flush          time.Duration
		losePostResume bool
		// postResume is the driver's post_resume bound at Start: 0 keeps
		// the fixture's 20 ms; unset leaves it at zero.
		postResume  time.Duration
		startWithin time.Duration // 0: Start's context has no deadline
		// afterTheFlush: Start comes once the flush has ended.
		afterTheFlush bool
		thawRefusal   string
		// thawWithin is the most the owed thaw may wait, from the start
		// of its connect; 0 skips the check.
		thawWithin time.Duration
		// wantErr: Start's time runs out during the thaw.
		wantErr bool
		wantLog string
	}{
		{name: "post_resume reaches the agent", flush: 2 * time.Second},
		{name: "post_resume is lost", flush: 2 * time.Second, losePostResume: true},
		{
			name: "a 5 s Start while a 15 s flush still runs", flush: 15 * time.Second, losePostResume: true,
			startWithin: 5 * time.Second, thawWithin: 20 * time.Millisecond,
			wantLog: "the thaw the stop owed did not finish in time",
		},
		{
			name: "the post_resume bound raised to 8 s: a 15 s Start's thaw still waits at most 2 s", flush: 15 * time.Second,
			postResume: 8 * time.Second, startWithin: 15 * time.Second, thawWithin: defaultVsockOpTimeout,
			wantLog: "the thaw the stop owed did not finish in time",
		},
		{
			name: "no post_resume bound set: a 15 s Start's thaw waits at most 2 s while a 15 s flush still runs", flush: 15 * time.Second,
			losePostResume: true, postResume: unset, startWithin: 15 * time.Second, thawWithin: defaultVsockOpTimeout,
			wantLog: "the thaw the stop owed did not finish in time",
		},
		{
			name: "a Start whose time runs out during the thaw ends at its deadline", flush: 15 * time.Second,
			losePostResume: true, postResume: 8 * time.Second, startWithin: 3 * time.Second, thawWithin: defaultVsockOpTimeout,
			wantErr: true,
		},
		{
			name: "a Start after the flush, with no post_resume bound set", flush: 2 * time.Second, losePostResume: true,
			postResume: unset, afterTheFlush: true, wantLog: "lifted the freeze the stop owed",
		},
		{
			name: "a Start after the flush, and a thaw the agent refuses", flush: 2 * time.Second,
			afterTheFlush: true, thawRefusal: "thaw root filesystem: invalid argument",
			wantLog: "the agent answered the thaw the stop owed with an error",
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			id := "sb-owed-" + strings.NewReplacer(" ", "-", ".", "", ",", "", ":", "", "'", "").Replace(tc.name)
			f, ip, _, logs := guestSyncFixture(t, id, "")
			// The freeze is cut at 1.5 s, with no time left to thaw.
			guest := &guestModel{locks: true, freezeTakes: tc.flush, thawRefusal: tc.thawRefusal}
			guest.attach(f)
			ctx := runtime.WithGuestAgent(context.Background(), runtime.GuestAgent{Address: ip, Token: syncTokenCanary})
			ctx, cancel := context.WithTimeout(ctx, 3*time.Second)
			defer cancel()
			if err := f.driver.Stop(ctx, id); err != nil {
				t.Fatalf("Stop: %v", err)
			}
			manifest, err := f.driver.readSandboxSnapshotManifest(id)
			if err != nil {
				t.Fatal(err)
			}
			if !manifest.ThawOwed || !guest.stillFrozen() {
				t.Fatalf("thaw_owed=%v, frozen=%v after a stop with no time to thaw; want both", manifest.ThawOwed, guest.stillFrozen())
			}
			guest.setLosePostResume(tc.losePostResume)
			if tc.afterTheFlush {
				time.Sleep(time.Until(guest.flushEnds()))
			}
			switch tc.postResume {
			case 0:
			case unset:
				f.driver.cfg.PostResumeTimeout = 0
			default:
				f.driver.cfg.PostResumeTimeout = tc.postResume
			}
			startCtx := context.Background()
			if tc.startWithin > 0 {
				var cancelStart context.CancelFunc
				startCtx, cancelStart = context.WithTimeout(startCtx, tc.startWithin)
				defer cancelStart()
			}
			startBy, _ := startCtx.Deadline()
			began := time.Now()
			_, err = f.driver.StartWithIdentity(startCtx, id, id, "tok")
			ended := time.Now()
			if (err != nil) != tc.wantErr {
				t.Fatalf("Start after %v: err = %v, want an error %v\n%s", ended.Sub(began), err, tc.wantErr, guest.traced())
			}
			// The owed thaw: one try, within its bound and Start's time.
			var thaws []guestWait
			for _, w := range guest.waited() {
				if w.op == "thaw_fs" && !w.start.Before(began) {
					thaws = append(thaws, w)
				}
			}
			if tc.thawWithin > 0 && len(thaws) != 1 {
				t.Fatalf("Start sent %d thaws the host waited on, want 1\n%s", len(thaws), guest.traced())
			}
			for _, w := range thaws {
				if got := w.deadline.Sub(w.start); tc.thawWithin > 0 && got > tc.thawWithin+slack {
					t.Fatalf("Start's thaw had %v from the start of its connect, want at most %v\n%s", got, tc.thawWithin, guest.traced())
				}
				if !startBy.IsZero() && w.deadline.After(startBy) {
					t.Fatalf("Start's thaw ran to %v, past Start's own deadline %v\n%s", w.deadline, startBy, guest.traced())
				}
			}
			if tc.wantErr {
				if took := ended.Sub(began); took > tc.startWithin+5*slack {
					t.Fatalf("Start took %v, past its %v", took, tc.startWithin)
				}
				return
			}
			if guest.stillFrozen() {
				t.Fatalf("the guest is still frozen after Start; ops %v", vsockOps(t, f.vsock))
			}
			if tc.wantLog != "" && !strings.Contains(logs.String(), tc.wantLog) {
				t.Fatalf("Start did not log %q:\n%s", tc.wantLog, logs.String())
			}
			if tc.startWithin == 0 {
				return
			}
			// Start did not wait for the flush, and the thaw it sent lifts
			// the freeze once the flush ends.
			if !ended.Before(guest.flushEnds()) {
				t.Fatalf("Start ended at %v, after the flush it should not wait for (%v)", ended, guest.flushEnds())
			}
			if lifted := guest.thawedAt(); lifted.Before(guest.flushEnds()) {
				t.Fatalf("the freeze was lifted at %v, before its flush ended (%v)", lifted, guest.flushEnds())
			}
		})
	}
}

// A stop that fails after it gave up on a freeze hands the sandbox back
// running, so it lifts that freeze too, as it lifts one that landed.
func TestAFailedStopLiftsAFreezeItOwes(t *testing.T) {
	for _, tc := range []struct {
		name   string
		break_ func(c *fakeClient)
	}{
		{"the pause fails", func(c *fakeClient) { c.patchVMErr = errors.New("pause refused") }},
		{"saving the VM fails", func(c *fakeClient) { c.snapshotCreateErr = errors.New("disk full") }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			id := "sb-owed-fail-" + strings.ReplaceAll(tc.name, " ", "-")
			f, ip, _, _ := guestSyncFixture(t, id, "")
			// The freeze is cut at 1.5 s with no time left to thaw (as in
			// TestStopKeepsTimeForThePause), and lands at 2 s.
			guest := &guestModel{inner: f.vsock, locks: true, freezeTakes: 2 * time.Second}
			f.driver.vsockDial = guest
			tc.break_(f.client)
			before := len(vsockOps(t, f.vsock))
			ctx := runtime.WithGuestAgent(context.Background(), runtime.GuestAgent{Address: ip, Token: syncTokenCanary})
			ctx, cancel := context.WithTimeout(ctx, 3*time.Second)
			defer cancel()
			if err := f.driver.Stop(ctx, id); err == nil {
				t.Fatal("Stop succeeded")
			}
			if ops := vsockOps(t, f.vsock)[before:]; !slices.Equal(ops, []string{"pre_snapshot", "freeze_fs", "thaw_fs"}) {
				t.Fatalf("ops = %v, want the owed thaw sent once the stop failed", ops)
			}
			if guest.stillFrozen() {
				t.Fatal("the sandbox runs on frozen")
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
