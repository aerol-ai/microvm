package firecracker

import (
	"context"
	"encoding/json"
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
	"github.com/aerol-ai/microvm/pkg/models"
)

// A guest that cannot freeze its disk (a template's overlay root, an agent
// from before freeze_fs) syncs it before Stop pauses it, so a start that
// has to boot it fresh from the kept disks finds its writes
// (guest_sync.go). An agent from this release says it synced; an older one
// gets `sync` over its exec API, with the token the service put on the
// Stop's context. A guest that froze, or tried to, gets neither.

// The agents' answers to freeze_fs (cmd/toolboxd errRootOverlayFreeze,
// errRootOverlaySynced; an agent from before freeze_fs).
const (
	overlayRefusalOld    = "freeze_fs: the root is a writable overlay; its changes are on the overlay disk"
	overlayRefusalSynced = overlayRefusalOld + "; the guest synced its disks"
	freezeUnknownOp      = `unknown op \"freeze_fs\"`
)

// syncTokenCanary is the token the stop's context carries; it must turn up
// in no file and no log line.
const syncTokenCanary = "tok-sync-canary-5e7a1c"

// fakeGuestExec stands in for the exec route of the guest's agent. It
// records each request, and whether the VM was paused when it came.
type fakeGuestExec struct {
	mu     sync.Mutex
	reqs   []map[string]any
	auths  []string
	paused []bool
	answer func(w http.ResponseWriter, r *http.Request)
	client *fakeClient
	srv    *httptest.Server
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

func (e *fakeGuestExec) wire(d *Driver) {
	addr := strings.TrimPrefix(e.srv.URL, "http://")
	d.toolboxAddr = func(string) string { return addr }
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
		wantFlush guestFlush
		wantSync  guestSync
		wantExecs int
	}{
		{
			name: "a new agent synced by itself", freeze: overlayRefusalSynced,
			wantFlush: guestFlushRootOverlay, wantSync: guestSyncDone, wantExecs: 0,
		},
		{
			name: "an older agent on an overlay root gets the exec", freeze: overlayRefusalOld,
			wantFlush: guestFlushRootOverlay, wantSync: guestSyncDone, wantExecs: 1,
		},
		{
			name: "an agent from before freeze_fs gets the exec", freeze: freezeUnknownOp,
			wantFlush: guestFlushUnsupported, wantSync: guestSyncDone, wantExecs: 1,
		},
		{
			name: "the guest froze", freeze: "",
			wantFlush: guestFlushDone, wantSync: "", wantExecs: 0,
		},
		{
			name: "the freeze failed", freeze: "freeze root filesystem: device busy",
			wantFlush: guestFlushFailed, wantSync: "", wantExecs: 0,
		},
		{
			name: "no shell in the guest", freeze: overlayRefusalOld,
			answer:    execAnswer(http.StatusInternalServerError, `{"error":"no shell found in the sandbox"}`),
			wantFlush: guestFlushRootOverlay, wantSync: guestSyncFailed, wantExecs: 1,
		},
		{
			name: "sync exits with an error", freeze: freezeUnknownOp,
			answer: func(w http.ResponseWriter, _ *http.Request) {
				// A long first line is cut for the log; later lines dropped.
				writeExecResult(w, models.ExecResult{ExitCode: 127, Stderr: "sh: sync: not found " + strings.Repeat("x", 300) + "\nmore"})
			},
			wantFlush: guestFlushUnsupported, wantSync: guestSyncFailed, wantExecs: 1,
		},
		{
			name: "sync times out in the guest", freeze: overlayRefusalOld,
			answer: func(w http.ResponseWriter, _ *http.Request) {
				writeExecResult(w, models.ExecResult{ExitCode: -1, TimedOut: true})
			},
			wantFlush: guestFlushRootOverlay, wantSync: guestSyncFailed, wantExecs: 1,
		},
		{
			name: "sync outlasts the bound", freeze: overlayRefusalOld, shortWait: true,
			answer: func(w http.ResponseWriter, r *http.Request) {
				<-r.Context().Done()
			},
			wantFlush: guestFlushRootOverlay, wantSync: guestSyncFailed, wantExecs: 1,
		},
		{
			name: "the agent refuses the token", freeze: overlayRefusalOld,
			answer:    execAnswer(http.StatusUnauthorized, `{"error":"unauthorized"}`),
			wantFlush: guestFlushRootOverlay, wantSync: guestSyncFailed, wantExecs: 1,
		},
		{
			name: "the answer is not JSON", freeze: overlayRefusalOld,
			answer:    execAnswer(http.StatusOK, "<html>"),
			wantFlush: guestFlushRootOverlay, wantSync: guestSyncFailed, wantExecs: 1,
		},
		{
			name: "the answer is cut short", freeze: overlayRefusalOld,
			answer: func(w http.ResponseWriter, _ *http.Request) {
				w.Header().Set("Content-Length", "100")
				_, _ = io.WriteString(w, `{"exit_code":`)
			},
			wantFlush: guestFlushRootOverlay, wantSync: guestSyncFailed, wantExecs: 1,
		},
		{
			name: "no address", freeze: overlayRefusalOld,
			agent:     func(string) *runtime.GuestAgent { return &runtime.GuestAgent{Token: syncTokenCanary} },
			wantFlush: guestFlushRootOverlay, wantSync: guestSyncSkipped, wantExecs: 0,
		},
		{
			name: "no token", freeze: freezeUnknownOp,
			agent:     func(ip string) *runtime.GuestAgent { return &runtime.GuestAgent{Address: ip} },
			wantFlush: guestFlushUnsupported, wantSync: guestSyncSkipped, wantExecs: 0,
		},
		{
			name: "a rollback stop carries no agent", freeze: overlayRefusalOld,
			agent:     func(string) *runtime.GuestAgent { return nil },
			wantFlush: guestFlushRootOverlay, wantSync: guestSyncSkipped, wantExecs: 0,
		},
		{
			name: "the recorded address is not the VM's", freeze: overlayRefusalOld,
			agent: func(string) *runtime.GuestAgent {
				return &runtime.GuestAgent{Address: otherIP, Token: syncTokenCanary}
			},
			wantFlush: guestFlushRootOverlay, wantSync: guestSyncSkipped, wantExecs: 0,
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if tc.shortWait {
				old := guestSyncExecTimeout
				guestSyncExecTimeout = 50 * time.Millisecond
				t.Cleanup(func() { guestSyncExecTimeout = old })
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
			manifest, err := f.driver.readSandboxSnapshotManifest(id)
			if err != nil {
				t.Fatal(err)
			}
			if manifest.GuestFlush != tc.wantFlush || manifest.GuestSync != tc.wantSync {
				t.Fatalf("manifest guest_flush=%q guest_sync=%q, want %q and %q",
					manifest.GuestFlush, manifest.GuestSync, tc.wantFlush, tc.wantSync)
			}
			if got := exec.calls(); got != tc.wantExecs {
				t.Fatalf("execs sent = %d, want %d", got, tc.wantExecs)
			}
			exec.mu.Lock()
			defer exec.mu.Unlock()
			for i, body := range exec.reqs {
				// The one constant command, nothing taken from the
				// sandbox or the request.
				if body["command"] != guestSyncCommand || body["argv"] != nil || body["env"] != nil || body["workdir"] != nil {
					t.Fatalf("exec body = %v, want only the sync command", body)
				}
				if exec.auths[i] != "Bearer "+syncTokenCanary {
					t.Fatalf("exec Authorization = %q, want the stop's token", exec.auths[i])
				}
				if exec.paused[i] {
					t.Fatal("the exec reached the guest after the VM was paused")
				}
			}
			assertTokenNowhere(t, f, logs)
		})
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
	if err := execGuestSync(context.Background(), "bad host", syncTokenCanary); err == nil {
		t.Fatal("exec to an address with a space succeeded")
	} else if strings.Contains(err.Error(), syncTokenCanary) {
		t.Fatalf("the error names the token: %v", err)
	}
}
