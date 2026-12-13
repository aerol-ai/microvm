package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/aerol-ai/microvm/internal/nodeupgrade"
	"github.com/aerol-ai/microvm/pkg/upgradewire"
)

// fakePrepareAPI is the running sandboxd's pre-step routes.
type fakePrepareAPI struct {
	mu       sync.Mutex
	startErr error
	start    upgradewire.UpgradePrepareStatus
	// statuses are what the reads return, one per read, the last
	// repeating; statusErrs fail the reads at the same place.
	statuses   []upgradewire.UpgradePrepareStatus
	statusErrs []error
	reqs       []upgradewire.UpgradePrepareRequest
	reads      int
	// order, when set, gets "prepare" at each start.
	order *[]string
}

func (f *fakePrepareAPI) StartPrepare(_ context.Context, req upgradewire.UpgradePrepareRequest) (upgradewire.UpgradePrepareStatus, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.reqs = append(f.reqs, req)
	if f.order != nil {
		*f.order = append(*f.order, "prepare")
	}
	return f.start, f.startErr
}

func (f *fakePrepareAPI) PrepareStatus(context.Context) (upgradewire.UpgradePrepareStatus, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	i := f.reads
	f.reads++
	var err error
	if i < len(f.statusErrs) {
		err = f.statusErrs[i]
	}
	if len(f.statuses) == 0 {
		return f.start, err
	}
	return f.statuses[min(i, len(f.statuses)-1)], err
}

func (f *fakePrepareAPI) calls() int {
	f.mu.Lock()
	defer f.mu.Unlock()
	return len(f.reqs)
}

// stubPrepareAPI points the pre-step at f and makes its waits short.
func stubPrepareAPI(t *testing.T, f prepareAPI) {
	t.Helper()
	old, poll, grace := newPrepareAPI, prepareWaitPoll, prepareWaitGrace
	t.Cleanup(func() { newPrepareAPI, prepareWaitPoll, prepareWaitGrace = old, poll, grace })
	newPrepareAPI = func(stopGuardEnv) prepareAPI { return f }
	prepareWaitPoll, prepareWaitGrace = time.Millisecond, 50*time.Millisecond
}

func donePrepare(op string) upgradewire.UpgradePrepareStatus {
	return upgradewire.UpgradePrepareStatus{Op: op, State: upgradewire.PrepareDone, Budget: "2m30s", Found: 2, Flushed: 1, Failed: 1,
		Failures: []upgradewire.UpgradePrepareFailure{{SandboxID: "sb-9", Error: "no memory"}}}
}

// orderGuardAPI is the quorum guard's daemon, noting when the guard ran.
type orderGuardAPI struct{ order *[]string }

func (g orderGuardAPI) ClusterMode(context.Context) (bool, error) {
	*g.order = append(*g.order, "guard")
	return false, nil
}
func (orderGuardAPI) Members(context.Context) (memberList, error) { return memberList{}, nil }
func (orderGuardAPI) TransferLeadership(context.Context) (upgradewire.LeaderTransferResponse, error) {
	return upgradewire.LeaderTransferResponse{}, nil
}

// orderHost notes when sandboxd is stopped.
type orderHost struct {
	*cliHost
	order  *[]string
	active bool
}

func (h orderHost) UnitActive(ctx context.Context, unit string) bool {
	return h.active && h.cliHost.UnitActive(ctx, unit)
}

func (h orderHost) StopUnit(ctx context.Context, unit string) error {
	*h.order = append(*h.order, "stop "+unit)
	return h.cliHost.StopUnit(ctx, unit)
}

// `sandboxd upgrade node` checks the new build against the active cluster
// version first (it only reads), then runs the pre-step, then the quorum
// guard right before the stop, with its own op and its --prepare-budget.
// The check and the guard both ask the local daemon, so both note "guard".
func TestUpgradeNodeRunsThePreStepBeforeTheGuard(t *testing.T) {
	n := newCLINode(t)
	var order []string
	n.prepare.startErr, n.prepare.start, n.prepare.order = nil, donePrepare("op-7"), &order
	if err := os.WriteFile(n.paths.EnvFile, []byte("SB_ENABLE_CLUSTER=true\nSB_NODE_ID=s1\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	oldGuard := newStopGuardAPI
	t.Cleanup(func() { newStopGuardAPI = oldGuard })
	newStopGuardAPI = func(stopGuardEnv) stopGuardAPI { return orderGuardAPI{order: &order} }
	newUpgradeHost = func() nodeupgrade.Host { return orderHost{cliHost: n.host, order: &order, active: true} }

	var stdout, stderr bytes.Buffer
	if code := runUpgradeCLI(n.args("v0.6.12", "--op", "op-7", "--prepare-budget", "90s"), &stdout, &stderr); code != 0 {
		t.Fatalf("exit %d\n%s", code, stderr.String())
	}
	if len(order) < 4 || order[0] != "guard" || order[1] != "prepare" || order[2] != "guard" || !strings.HasPrefix(order[3], "stop ") {
		t.Fatalf("order = %v, want the build check, the pre-step, the guard, then the stop", order)
	}
	if got := n.prepare.reqs; len(got) != 1 || got[0] != (upgradewire.UpgradePrepareRequest{Op: "op-7", Budget: "1m30s"}) {
		t.Fatalf("pre-step request = %+v", got)
	}
	out := stdout.String()
	if !strings.Contains(out, "2 stopped sandboxes needed a flush: 1 flushed") || !strings.Contains(out, "sb-9 (stopped as it was): no memory") {
		t.Fatalf("stdout does not account for the pre-step:\n%s", out)
	}
}

// The pre-step never ends an upgrade: a sandboxd from before the route, a
// refusal, a run still going after its wait, a read that fails once. Each
// is printed, and the node is upgraded.
func TestUpgradeNodeGoesOnWhateverThePreStepDoes(t *testing.T) {
	running := upgradewire.UpgradePrepareStatus{Op: "op-1", State: upgradewire.PrepareRunning, Budget: "1ms", Current: "sb-1"}
	for _, tc := range []struct {
		name string
		set  func(f *fakePrepareAPI)
		want string
	}{
		{"an older sandboxd", func(f *fakePrepareAPI) {}, "no upgrade pre-step (an older version)"},
		{"a refusal", func(f *fakePrepareAPI) { f.startErr = errors.New("503 stopping") }, "503 stopping"},
		{"a run that outlasts its wait", func(f *fakePrepareAPI) { f.startErr, f.start = nil, running }, "still running"},
		{"a read that fails once", func(f *fakePrepareAPI) {
			f.startErr, f.start = nil, running
			f.statuses = []upgradewire.UpgradePrepareStatus{running, donePrepare("op-1")}
			f.statusErrs = []error{errors.New("reset")}
		}, "status not read: reset"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			n := newCLINode(t)
			tc.set(n.prepare)
			var stdout, stderr bytes.Buffer
			if code := runUpgradeCLI(n.args("v0.6.12", "--prepare-budget", "1ms"), &stdout, &stderr); code != 0 {
				t.Fatalf("exit %d\n%s", code, stderr.String())
			}
			if !strings.Contains(stdout.String(), tc.want) || !strings.Contains(stdout.String(), "upgraded to v0.6.12") {
				t.Fatalf("stdout:\n%s\nwant %q and the upgrade", stdout.String(), tc.want)
			}
			if b, _ := os.ReadFile(n.paths.Sandboxd); string(b) != "new sandboxd\n" {
				t.Fatalf("sandboxd = %q", b)
			}
		})
	}
}

// No hook when sandboxd was not running: nothing could start a sandbox,
// and what is unflushed boots fresh after the swap (D13). Nor on a node
// that already runs the version.
func TestUpgradeNodeSkipsThePreStepWhenSandboxdIsDown(t *testing.T) {
	n := newCLINode(t)
	n.prepare.startErr, n.prepare.start = nil, donePrepare("op-1")
	var order []string
	newUpgradeHost = func() nodeupgrade.Host { return orderHost{cliHost: n.host, order: &order, active: false} }
	var stdout, stderr bytes.Buffer
	if code := runUpgradeCLI(n.args("v0.6.12"), &stdout, &stderr); code != 0 {
		t.Fatalf("exit %d\n%s", code, stderr.String())
	}
	if n.prepare.calls() != 0 {
		t.Fatalf("the pre-step ran with sandboxd down: %+v", n.prepare.reqs)
	}
	// Running again: already installed, so no hook either.
	newUpgradeHost = func() nodeupgrade.Host { return n.host }
	if code := runUpgradeCLI(n.args("v0.6.12"), &stdout, &stderr); code != 0 || n.prepare.calls() != 0 {
		t.Fatalf("noop: exit %d, %d pre-step calls", code, n.prepare.calls())
	}
}

// runPrepare joins a run already going and waits by its budget when that
// is the larger; a request it cannot send is refused before any call; a
// cancelled wait ends.
func TestRunPrepare(t *testing.T) {
	stubPrepareAPI(t, nil)
	prepareWaitGrace = 0
	f := &fakePrepareAPI{
		start:    upgradewire.UpgradePrepareStatus{Op: "theirs", State: upgradewire.PrepareRunning, Budget: "10s"},
		statuses: []upgradewire.UpgradePrepareStatus{{Op: "theirs", State: upgradewire.PrepareRunning}, donePrepare("theirs")},
	}
	var out bytes.Buffer
	st, err := runPrepare(context.Background(), f, upgradewire.UpgradePrepareRequest{Budget: "1ns"}, &out)
	if err != nil || st.Op != "theirs" || st.State != upgradewire.PrepareDone {
		t.Fatalf("join = %+v %v\n%s", st, err, out.String())
	}
	// The same failed read again is printed once, not at every poll.
	down := errors.New("connection refused")
	r := &fakePrepareAPI{
		start:      upgradewire.UpgradePrepareStatus{Op: "x", State: upgradewire.PrepareRunning, Budget: "10s"},
		statuses:   []upgradewire.UpgradePrepareStatus{{}, {}, {}, donePrepare("x")},
		statusErrs: []error{down, down, down},
	}
	out.Reset()
	if st, err := runPrepare(context.Background(), r, upgradewire.UpgradePrepareRequest{}, &out); err != nil || st.State != upgradewire.PrepareDone {
		t.Fatalf("reads that fail, then done = %+v %v", st, err)
	}
	if n := strings.Count(out.String(), "status not read"); n != 1 {
		t.Fatalf("a failed read printed %d times:\n%s", n, out.String())
	}
	if _, err := runPrepare(context.Background(), f, upgradewire.UpgradePrepareRequest{Budget: "soon"}, &out); !errors.Is(err, upgradewire.ErrBadUpgradePrepareRequest) {
		t.Fatalf("bad budget = %v", err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	prepareWaitGrace = time.Hour
	g := &fakePrepareAPI{start: upgradewire.UpgradePrepareStatus{Op: "x", State: upgradewire.PrepareRunning, Budget: "1m"}}
	if _, err := runPrepare(ctx, g, upgradewire.UpgradePrepareRequest{}, &out); !errors.Is(err, context.Canceled) {
		t.Fatalf("cancelled wait = %v", err)
	}
	// beforeStopSteps stops at the first error.
	ran := 0
	step := func(err error) func(context.Context, bool) error {
		return func(context.Context, bool) error { ran++; return err }
	}
	if err := beforeStopSteps(step(nil), step(errors.New("quorum")), step(nil))(context.Background(), false); err == nil || ran != 2 {
		t.Fatalf("steps = %v after %d", err, ran)
	}
}

// `sandboxd upgrade prepare`: help, usage errors (2), a run that ended
// (0, its account), one that could not run (1), and -o json.
func TestUpgradePrepareCLI(t *testing.T) {
	f := &fakePrepareAPI{start: donePrepare("op-cli")}
	stubPrepareAPI(t, f)
	var stdout, stderr bytes.Buffer
	if code := runUpgradeCLI([]string{"prepare", "--help"}, &stdout, &stderr); code != 0 || !strings.HasPrefix(stdout.String(), upgradePrepareMarker) {
		t.Fatalf("help: exit %d\n%s", code, stdout.String())
	}
	for _, args := range [][]string{
		{"prepare", "extra"}, {"prepare", "--budget", "-1s"}, {"prepare", "--op", "../x"},
		{"prepare", "-o", "yaml"}, {"prepare", "--nope"}, {"prepare", "--budget", "soon"},
	} {
		stderr.Reset()
		if code := runUpgradeCLI(args, &stdout, &stderr); code != 2 || !strings.Contains(stderr.String(), upgradePrepareMarker) {
			t.Fatalf("%v: exit %d\n%s", args, code, stderr.String())
		}
	}
	if f.calls() != 0 {
		t.Fatal("a usage error asked the daemon")
	}
	stdout.Reset()
	if code := runUpgradeCLI([]string{"prepare", "--budget", "45s", "--op", "op-cli"}, &stdout, &stderr); code != 0 {
		t.Fatalf("run: exit %d\n%s", code, stderr.String())
	}
	if f.reqs[0] != (upgradewire.UpgradePrepareRequest{Budget: "45s", Op: "op-cli"}) || !strings.Contains(stdout.String(), "1 flushed") {
		t.Fatalf("run: %+v\n%s", f.reqs, stdout.String())
	}
	stdout.Reset()
	if code := runUpgradeCLI([]string{"prepare", "-o", "json"}, &stdout, &stderr); code != 0 {
		t.Fatalf("json: exit %d", code)
	}
	var st upgradewire.UpgradePrepareStatus
	if err := json.Unmarshal(stdout.Bytes(), &st); err != nil || st.Op != "op-cli" || st.Flushed != 1 {
		t.Fatalf("json stdout = %s (%v)", stdout.String(), err)
	}
	f.startErr = errPrepareUnsupported
	stderr.Reset()
	if code := runUpgradeCLI([]string{"prepare"}, &stdout, &stderr); code != 1 || !strings.Contains(stderr.String(), "older version") {
		t.Fatalf("older daemon: exit %d\n%s", code, stderr.String())
	}
	// The command is listed where the upgrade commands are.
	if !strings.Contains(upgradeUsage, upgradePrepareMarker) {
		t.Fatal("sandboxd upgrade --help does not list prepare")
	}
	if _, _, _, err := parseUpgradeArgs([]string{"bogus"}); err == nil || !strings.Contains(err.Error(), "`prepare`") {
		t.Fatalf("unknown command error = %v", err)
	}
}

// The client of the local daemon: the node's token, POST then GET, and a
// 404 read as a sandboxd from before the route.
func TestLocalAPIPrepare(t *testing.T) {
	var auths []string
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		auths = append(auths, r.Header.Get("Authorization"))
		if r.URL.Path != upgradewire.NodeUpgradePreparePath {
			http.NotFound(w, r)
			return
		}
		switch r.Method {
		case http.MethodPost:
			var req upgradewire.UpgradePrepareRequest
			if err := json.NewDecoder(r.Body).Decode(&req); err != nil || req.Budget != "1m0s" {
				http.Error(w, "bad body", http.StatusBadRequest)
				return
			}
			w.WriteHeader(http.StatusAccepted)
			_ = json.NewEncoder(w).Encode(upgradewire.UpgradePrepareStatus{Op: "op-1", State: upgradewire.PrepareRunning})
		default:
			_ = json.NewEncoder(w).Encode(donePrepare("op-1"))
		}
	}))
	defer ts.Close()
	a := &localAPI{base: ts.URL, pat: "pat-3", http: ts.Client()}
	st, err := a.StartPrepare(context.Background(), upgradewire.UpgradePrepareRequest{Budget: "1m0s"})
	if err != nil || st.State != upgradewire.PrepareRunning {
		t.Fatalf("POST = %+v %v", st, err)
	}
	if st, err = a.PrepareStatus(context.Background()); err != nil || st.State != upgradewire.PrepareDone {
		t.Fatalf("GET = %+v %v", st, err)
	}
	if auths[0] != "Bearer pat-3" {
		t.Fatalf("auth = %v", auths)
	}
	old := &localAPI{base: ts.URL + "/older", http: ts.Client()}
	if _, err := old.StartPrepare(context.Background(), upgradewire.UpgradePrepareRequest{}); !errors.Is(err, errPrepareUnsupported) {
		t.Fatalf("older sandboxd = %v", err)
	}
	if _, err := a.StartPrepare(context.Background(), upgradewire.UpgradePrepareRequest{Budget: "x"}); err == nil || errors.Is(err, errPrepareUnsupported) {
		t.Fatalf("a 400 = %v", err)
	}
	// The default client is the local daemon's, at the env file's URL.
	if c, ok := newPrepareAPI(stopGuardEnv{apiURL: "http://127.0.0.1:1", pat: "p"}).(*localAPI); !ok || c.base != "http://127.0.0.1:1" || c.pat != "p" {
		t.Fatalf("default client = %#v", c)
	}
}
