package wasm

import (
	"bytes"
	"context"
	"errors"
	"log/slog"
	"os"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/aerol-ai/microvm/pkg/auditlog"
	"github.com/aerol-ai/microvm/pkg/models"
	wasmengine "github.com/aerol-ai/microvm/pkg/wasm"
	"github.com/aerol-ai/microvm/pkg/wasm/worker"
)

// auditFakeWorker is a worker for the refresh pass. mode: "capable" takes
// a new capability, "legacy" is a worker from before set_audit_binding,
// "refuse" refuses it, "stale" runs another incarnation.
type auditFakeWorker struct {
	recordingWorkerClient
	mu       sync.Mutex
	mode     string
	probeErr error
	pushes   []string
	probes   int
	onPush   func()
}

func (w *auditFakeWorker) SetAuditBinding(_ context.Context, _, capability, _ string) error {
	if w.onPush != nil {
		w.onPush()
	}
	w.mu.Lock()
	defer w.mu.Unlock()
	switch w.mode {
	case "legacy":
		return worker.ErrAuditBindingUnsupported
	case "refuse":
		return errors.New("set_audit_binding: no running sandbox here")
	case "stale":
		return worker.ErrAuditBindingStale
	}
	w.pushes = append(w.pushes, capability)
	return nil
}

func (w *auditFakeWorker) SupportsAuditBinding(context.Context) (bool, error) {
	w.mu.Lock()
	defer w.mu.Unlock()
	w.probes++
	if w.probeErr != nil {
		return false, w.probeErr
	}
	return w.mode != "legacy", nil
}

func (w *auditFakeWorker) pushed() []string {
	w.mu.Lock()
	defer w.mu.Unlock()
	return append([]string(nil), w.pushes...)
}

// auditRefreshLogs is the rig's log. RunAuditCapabilityRefresh logs from
// its own goroutine, so a test may read the log while a pass still writes
// it.
type auditRefreshLogs struct {
	mu sync.Mutex
	b  bytes.Buffer
}

func (l *auditRefreshLogs) Write(p []byte) (int, error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.b.Write(p)
}

func (l *auditRefreshLogs) String() string {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.b.String()
}

type auditRefreshRig struct {
	d       *Driver
	now     time.Time
	workers map[string]*auditFakeWorker
	logs    *auditRefreshLogs
	mu      sync.Mutex
	ttls    map[string][]time.Duration
}

func newAuditRefreshRig(t *testing.T) *auditRefreshRig {
	t.Helper()
	r := &auditRefreshRig{now: time.Date(2027, 1, 1, 0, 0, 0, 0, time.UTC), workers: map[string]*auditFakeWorker{}, logs: &auditRefreshLogs{}, ttls: map[string][]time.Duration{}}
	r.d = New(Config{ModulesDir: t.TempDir()}, slog.New(slog.NewTextHandler(r.logs, nil)))
	r.d.auditNow = func() time.Time { return r.now }
	r.d.SetWorkerClientFactory(func(socket string) WorkerClient {
		if w := r.workers[socket]; w != nil {
			return w
		}
		return &recordingWorkerClient{}
	})
	r.d.SetAuditCapabilityIssuer(func(id string, ttl time.Duration) (string, string, error) {
		if strings.HasPrefix(id, "sb-no-key") {
			return "", "", errors.New("audit ingest key unavailable")
		}
		r.mu.Lock()
		r.ttls[id] = append(r.ttls[id], ttl)
		r.mu.Unlock()
		capability, err := auditlog.MintEgressCapability("node-key", id, "inc-"+id, r.now.Add(ttl))
		return capability, "inc-" + id, err
	})
	return r
}

func (r *auditRefreshRig) run(id, socket string, mode string) *auditFakeWorker {
	w := r.workers[socket]
	if w == nil && mode != "" {
		w = &auditFakeWorker{mode: mode}
		r.workers[socket] = w
	}
	r.d.mu.Lock()
	r.d.byID[id] = &sandboxInstance{sandboxID: id, socketPath: socket, status: models.SandboxStatusStarted}
	r.d.mu.Unlock()
	return w
}

func (r *auditRefreshRig) expiry(id string) time.Time {
	r.d.auditMu.Lock()
	defer r.d.auditMu.Unlock()
	return r.d.auditCaps[id].expiry
}

func (r *auditRefreshRig) socketState(socket string) auditSocketState {
	r.d.auditMu.Lock()
	defer r.d.auditMu.Unlock()
	return r.d.auditSockets[socket]
}

// A worker this sandboxd started gets a 30-day capability; one adopted from
// the sandboxd before, until it is known to take a new one, or one known
// not to, gets the 365-day capability it always got.
func TestBindAuditCapabilityPicksTheLifetimeByWorker(t *testing.T) {
	r := newAuditRefreshRig(t)
	r.d.noteAdoptedWorker("/run/adopted.sock")
	r.d.noteAdoptedWorker("/run/legacy.sock")
	r.d.markAuditLegacy(auditTarget{sandboxID: "sb-l", socket: "/run/legacy.sock"})
	r.d.auditMu.Lock()
	r.d.auditSockets["/run/capable.sock"] = auditSocketCapable
	r.d.auditMu.Unlock()
	r.d.noteAdoptedWorker("") // no socket: nothing to mark
	r.d.noteAdoptedWorker("/run/capable.sock")
	for socket, want := range map[string]time.Duration{
		"/run/own.sock":     AuditCapabilityTTL,
		"/run/capable.sock": AuditCapabilityTTL,
		"/run/adopted.sock": AuditCapabilityLegacyTTL,
		"/run/legacy.sock":  AuditCapabilityLegacyTTL,
	} {
		caps := &wasmengine.Capabilities{}
		if err := r.d.bindAuditCapability("sb-bind", socket, caps); err != nil {
			t.Fatal(err)
		}
		if got := r.ttls["sb-bind"][len(r.ttls["sb-bind"])-1]; got != want {
			t.Errorf("%s: lifetime %v, want %v", socket, got, want)
		}
		if got := r.expiry("sb-bind"); !got.Equal(r.now.Add(want)) {
			t.Errorf("%s: remembered expiry %v, want %v", socket, got, r.now.Add(want))
		}
	}
	// A capability the driver cannot read is of unknown age: forgotten, so
	// the next pass hands one it can.
	r.d.noteAuditCapability("sb-bind", "/run/own.sock", "unreadable")
	r.d.auditMu.Lock()
	_, kept := r.d.auditCaps["sb-bind"]
	r.d.auditMu.Unlock()
	if kept {
		t.Fatal("an unreadable capability's expiry was kept")
	}
}

// #2059's boot pass: every adopted sandbox gets a capability of the current
// key and lifetime, without its guest being instantiated again; a worker
// from before set_audit_binding keeps its own and is logged once; a resident
// host with no sandbox is asked, so the next sandbox on it gets the right
// lifetime; a stopped sandbox is left alone.
func TestRefreshAuditCapabilitiesBootPass(t *testing.T) {
	r := newAuditRefreshRig(t)
	capable := r.run("sb-new", "/run/new.sock", "capable")
	legacy := r.run("sb-old", "/run/old.sock", "legacy")
	r.run("sb-plain", "/run/plain.sock", "") // a client with no set_audit_binding at all
	stopped := r.run("sb-stopped", "/run/stopped.sock", "capable")
	r.d.mu.Lock()
	r.d.byID["sb-stopped"].status = models.SandboxStatusStopped
	r.d.mu.Unlock()
	for _, s := range []string{"/run/new.sock", "/run/old.sock", "/run/plain.sock", "/run/stopped.sock"} {
		r.d.noteAdoptedWorker(s)
	}
	// Resident hosts adopted with no sandbox on them.
	r.d.residentMu.Lock()
	r.d.residentBuckets = map[string]*residentBucket{"b": {id: "b", hosts: []*residentHost{
		{socket: "/run/res-new.sock"}, {socket: "/run/res-old.sock"}, {socket: "/run/res-mute.sock"},
	}}}
	r.d.residentMu.Unlock()
	r.workers["/run/res-new.sock"] = &auditFakeWorker{mode: "capable"}
	r.workers["/run/res-old.sock"] = &auditFakeWorker{mode: "legacy"}
	r.workers["/run/res-mute.sock"] = &auditFakeWorker{mode: "capable", probeErr: errors.New("no answer")}
	for _, s := range []string{"/run/res-new.sock", "/run/res-old.sock", "/run/res-mute.sock", "/run/gone.sock"} {
		r.d.noteAdoptedWorker(s)
	}
	refreshed, failed := auditCapabilityRefreshed.Value(), auditCapabilityRefreshFailed.Value()

	report := r.d.RefreshAuditCapabilities(context.Background())
	if report != (AuditRefreshReport{Refreshed: 1, Legacy: 2}) {
		t.Fatalf("report = %+v, want 1 refreshed and 2 on older workers", report)
	}
	if got := auditCapabilityRefreshed.Value() - refreshed; got != 1 || auditCapabilityRefreshFailed.Value() != failed {
		t.Fatalf("metrics: refreshed +%d failed +%d, want +1 +0", got, auditCapabilityRefreshFailed.Value()-failed)
	}
	if p := capable.pushed(); len(p) != 1 {
		t.Fatalf("pushes to the adopted current worker = %d, want 1", len(p))
	}
	if got := r.ttls["sb-new"]; len(got) != 1 || got[0] != AuditCapabilityTTL {
		t.Fatalf("pushed lifetime = %v, want %v", got, AuditCapabilityTTL)
	}
	if !r.expiry("sb-new").Equal(r.now.Add(AuditCapabilityTTL)) {
		t.Fatalf("remembered expiry = %v", r.expiry("sb-new"))
	}
	if n := len(capable.instantiateCaps); n != 0 {
		t.Fatalf("the refresh instantiated a guest %d times, want 0", n)
	}
	if len(legacy.pushed()) != 0 || len(stopped.pushed()) != 0 {
		t.Fatal("an older worker or a stopped sandbox took a push")
	}
	for socket, want := range map[string]auditSocketState{
		"/run/new.sock": auditSocketCapable, "/run/old.sock": auditSocketLegacy, "/run/plain.sock": auditSocketLegacy,
		"/run/res-new.sock": auditSocketCapable, "/run/res-old.sock": auditSocketLegacy, "/run/res-mute.sock": auditSocketAdopted,
		"/run/stopped.sock": auditSocketCapable, "/run/gone.sock": 0,
	} {
		if got := r.socketState(socket); got != want {
			t.Errorf("%s: state %d, want %d", socket, got, want)
		}
	}
	if n := strings.Count(r.logs.String(), "cannot take a new egress audit capability"); n != 2 {
		t.Fatalf("older-worker lines = %d, want 2 (one each): %s", n, r.logs.String())
	}
	if expiring, legacyCount := r.d.AuditCapabilityCounts(); expiring != 0 || legacyCount != 2 {
		t.Fatalf("counts = %d expiring, %d legacy; want 0, 2", expiring, legacyCount)
	}

	// The next day: the current worker has 29 days left and is left alone;
	// the older workers are asked again (one may have been replaced), and
	// are not logged again.
	r.now = r.now.Add(24 * time.Hour)
	report = r.d.RefreshAuditCapabilities(context.Background())
	if report != (AuditRefreshReport{Legacy: 2}) || len(capable.pushed()) != 1 {
		t.Fatalf("second pass = %+v with %d pushes, want only the 2 older workers asked", report, len(capable.pushed()))
	}
	if n := strings.Count(r.logs.String(), "cannot take a new egress audit capability"); n != 2 {
		t.Fatalf("older-worker lines after a second pass = %d, want still 2", n)
	}
	// An older worker replaced by a current one at its socket takes the
	// next push.
	legacy.mu.Lock()
	legacy.mode = "capable"
	legacy.mu.Unlock()
	r.d.RefreshAuditCapabilities(context.Background())
	if r.socketState("/run/old.sock") != auditSocketCapable || len(legacy.pushed()) != 1 {
		t.Fatal("a replaced worker did not take its new capability")
	}

	// 15 days into a 30-day capability, it is renewed.
	r.now = r.now.Add(15 * 24 * time.Hour)
	if report := r.d.RefreshAuditCapabilities(context.Background()); report.Refreshed < 1 || len(capable.pushed()) != 2 {
		t.Fatalf("renewal pass = %+v with %d pushes, want a second push", report, len(capable.pushed()))
	}
}

// A failed push leaves the sandbox the capability it has (in the worker and
// in the driver's memory), and is counted and logged. A sandbox that stopped
// or moved while its push was out is no failure.
func TestRefreshAuditCapabilitiesFailureKeepsTheOldCapability(t *testing.T) {
	r := newAuditRefreshRig(t)
	refusing := r.run("sb-refuse", "/run/refuse.sock", "refuse")
	r.run("sb-no-key", "/run/nokey.sock", "capable")
	if err := r.d.bindAuditCapability("sb-refuse", "/run/refuse.sock", &wasmengine.Capabilities{}); err != nil {
		t.Fatal(err)
	}
	r.now = r.now.Add(20 * 24 * time.Hour) // 10 days left: due
	before := r.expiry("sb-refuse")
	failed := auditCapabilityRefreshFailed.Value()
	report := r.d.RefreshAuditCapabilities(context.Background())
	if report.Failed != 2 || report.Refreshed != 0 || report.Pending != 2 {
		t.Fatalf("report = %+v, want 2 failed, 2 pending", report)
	}
	if got := auditCapabilityRefreshFailed.Value() - failed; got != 2 {
		t.Fatalf("failed metric +%d, want +2", got)
	}
	if !r.expiry("sb-refuse").Equal(before) {
		t.Fatalf("expiry after a failed push = %v, want the old %v", r.expiry("sb-refuse"), before)
	}
	if len(refusing.pushed()) != 0 {
		t.Fatal("refused push recorded")
	}
	if !strings.Contains(r.logs.String(), "keeps the one it has") {
		t.Fatalf("no line for the failed push: %s", r.logs.String())
	}
	// sb-no-key never got a capability from this sandboxd: expiring from
	// the first pass on. sb-refuse has 10 days left: not yet.
	if expiring, _ := r.d.AuditCapabilityCounts(); expiring != 1 {
		t.Fatalf("expiring = %d with 10 days left, want 1 (the one with none)", expiring)
	}
	r.now = r.now.Add(4 * 24 * time.Hour) // 6 days left
	if expiring, _ := r.d.AuditCapabilityCounts(); expiring != 2 {
		t.Fatalf("expiring = %d with 6 days left, want 2", expiring)
	}

	// Stopped while the push was out: not a failure.
	refusing.onPush = func() {
		r.d.mu.Lock()
		r.d.byID["sb-refuse"].status = models.SandboxStatusStopped
		r.d.mu.Unlock()
	}
	r.d.mu.Lock()
	delete(r.d.byID, "sb-no-key")
	r.d.mu.Unlock()
	if report := r.d.RefreshAuditCapabilities(context.Background()); report != (AuditRefreshReport{}) {
		t.Fatalf("report for a sandbox that stopped mid-push = %+v, want nothing", report)
	}
}

// A capability handed while its worker was not yet known to take a new one
// is 365 days long; once the worker is known to, the pass shortens it.
// Sandboxes and workers the driver no longer holds are forgotten.
func TestRefreshAuditCapabilitiesShortensLongCapabilitiesAndForgets(t *testing.T) {
	r := newAuditRefreshRig(t)
	w := r.run("sb-long", "/run/long.sock", "capable")
	r.d.noteAdoptedWorker("/run/long.sock")
	if err := r.d.bindAuditCapability("sb-long", "/run/long.sock", &wasmengine.Capabilities{}); err != nil {
		t.Fatal(err)
	}
	if !r.expiry("sb-long").Equal(r.now.Add(AuditCapabilityLegacyTTL)) {
		t.Fatal("setup: not a long capability")
	}
	r.d.noteAuditCapability("sb-gone", "/run/gone.sock", "x|y|1|z")
	r.d.noteAdoptedWorker("/run/gone.sock")
	r.d.RefreshAuditCapabilities(context.Background())
	if len(w.pushed()) != 1 || !r.expiry("sb-long").Equal(r.now.Add(AuditCapabilityTTL)) {
		t.Fatalf("long capability not shortened: pushes %d, expiry %v", len(w.pushed()), r.expiry("sb-long"))
	}
	r.d.auditMu.Lock()
	_, capKept := r.d.auditCaps["sb-gone"]
	_, sockKept := r.d.auditSockets["/run/gone.sock"]
	r.d.auditMu.Unlock()
	if capKept || sockKept {
		t.Fatal("a sandbox or worker the driver no longer holds was kept")
	}
	// Moved to another worker: its capability is for the old one.
	r.run("sb-long", "/run/cold.sock", "capable")
	r.d.RefreshAuditCapabilities(context.Background())
	if len(r.workers["/run/cold.sock"].pushed()) != 1 {
		t.Fatal("a sandbox on a new worker did not get a capability for it")
	}
}

// Boot adoption marks every worker it takes over, resident host or a
// sandbox's own, as adopted: it may predate set_audit_binding, so a
// capability handed on it before it is asked is the 365-day one, and the
// boot pass asks it.
func TestAdoptionMarksWorkersForTheAuditRefresh(t *testing.T) {
	d, _, _, clients := adoptDriver(t, true)
	host := d.residentSocketPath(residentBucketID("", "dig", 128), 0)
	own := d.workerSocketPath("sb-w")
	clients[host] = &socketClient{loaded: map[string]bool{"": true}}
	clients[own] = &socketClient{loaded: map[string]bool{"sb-w": true}}
	withFound(t, []worker.FoundWorker{
		{PID: 2, Resident: true, Socket: host, Proc: &heldProc{pid: 2}},
		{PID: 3, Socket: own, Proc: &heldProc{pid: 3}},
	}, nil)
	if report := d.AdoptWorkers(context.Background()); report.ResidentHosts != 1 || report.Workers != 1 {
		t.Fatalf("setup: adopted %+v", report)
	}
	for _, sock := range []string{host, own} {
		if d.auditSockets[sock] != auditSocketAdopted {
			t.Errorf("%s: state %d after AdoptWorkers, want adopted", sock, d.auditSockets[sock])
		}
		if d.auditTTLFor(sock) != AuditCapabilityLegacyTTL {
			t.Errorf("%s: a capability handed before it is asked is not the 365-day one", sock)
		}
	}
	// AdoptSandbox marks its worker too.
	d.auditMu.Lock()
	d.auditSockets = nil
	d.auditMu.Unlock()
	if err := os.MkdirAll(d.sandboxDir("sb-w"), 0o700); err != nil {
		t.Fatal(err)
	}
	d.recordInstance(&sandboxInstance{sandboxID: "sb-w", socketPath: own, workerKey: "sb-w"})
	if _, err := d.AdoptSandbox(context.Background(), &models.Sandbox{ID: "sb-w"}, nil); err != nil {
		t.Fatal(err)
	}
	if d.auditSockets[own] != auditSocketAdopted {
		t.Fatalf("AdoptSandbox left its worker's state %d, want adopted", d.auditSockets[own])
	}
}

// A driver this sandboxd started fresh: no worker marked, no capability
// recorded, the real clock and the default daily interval. Its first pass
// hands each running sandbox a 30-day capability, skips a sandbox with no
// worker socket, and marks a worker with no set_audit_binding as legacy.
func TestRefreshAuditCapabilitiesOnAFreshDriver(t *testing.T) {
	d := New(Config{ModulesDir: t.TempDir()}, slog.New(slog.NewTextHandler(new(bytes.Buffer), nil)))
	current := &auditFakeWorker{mode: "capable"}
	d.SetWorkerClientFactory(func(socket string) WorkerClient {
		if socket == "/run/current.sock" {
			return current
		}
		return &recordingWorkerClient{}
	})
	var ttls []time.Duration
	var mu sync.Mutex
	d.SetAuditCapabilityIssuer(func(id string, ttl time.Duration) (string, string, error) {
		mu.Lock()
		ttls = append(ttls, ttl)
		mu.Unlock()
		capability, err := auditlog.MintEgressCapability("node-key", id, "inc-"+id, time.Now().Add(ttl))
		return capability, "inc-" + id, err
	})
	d.mu.Lock()
	d.byID["sb-current"] = &sandboxInstance{sandboxID: "sb-current", socketPath: "/run/current.sock", status: models.SandboxStatusStarted}
	d.byID["sb-no-socket"] = &sandboxInstance{sandboxID: "sb-no-socket", status: models.SandboxStatusStarted}
	d.byID["sb-nil"] = nil
	d.mu.Unlock()
	if report := d.RefreshAuditCapabilities(context.Background()); report != (AuditRefreshReport{Refreshed: 1}) {
		t.Fatalf("first pass = %+v, want 1 refreshed", report)
	}
	if len(current.pushed()) != 1 || len(ttls) != 1 || ttls[0] != AuditCapabilityTTL {
		t.Fatalf("pushes %d with lifetimes %v, want one of %v", len(current.pushed()), ttls, AuditCapabilityTTL)
	}
	// A sandbox on a worker with no set_audit_binding, on a driver that
	// has marked no worker yet. sb-current has 30 days left: not due.
	d.auditMu.Lock()
	d.auditSockets = nil
	d.auditMu.Unlock()
	d.mu.Lock()
	d.byID["sb-plain"] = &sandboxInstance{sandboxID: "sb-plain", socketPath: "/run/plain.sock", status: models.SandboxStatusStarted}
	d.mu.Unlock()
	if report := d.RefreshAuditCapabilities(context.Background()); report != (AuditRefreshReport{Legacy: 1}) || len(current.pushed()) != 1 {
		t.Fatalf("second pass = %+v with %d pushes, want 1 legacy and no new push", report, len(current.pushed()))
	}
	d.auditMu.Lock()
	d.auditSockets["/run/current.sock"] = auditSocketCapable
	d.auditMu.Unlock()
	if d.auditSockets["/run/current.sock"] != auditSocketCapable || d.auditSockets["/run/plain.sock"] != auditSocketLegacy {
		t.Fatalf("worker states = %v", d.auditSockets)
	}
	if expiring, legacy := d.AuditCapabilityCounts(); expiring != 0 || legacy != 1 {
		t.Fatalf("counts on the real clock = %d expiring, %d legacy; want 0, 1", expiring, legacy)
	}
	// The default interval: a pass now, then it waits a day, so a cancelled
	// context ends it after the first pass.
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	done := make(chan struct{})
	go func() { d.RunAuditCapabilityRefresh(ctx); close(done) }()
	select {
	case <-done:
	case <-time.After(10 * time.Second):
		t.Fatal("RunAuditCapabilityRefresh did not return on a cancelled context")
	}
}

func TestRefreshAuditCapabilitiesStopsWithItsContextAndRunsDaily(t *testing.T) {
	var nilDriver *Driver
	if report := nilDriver.RefreshAuditCapabilities(context.Background()); report != (AuditRefreshReport{}) {
		t.Fatal("nil driver refreshed")
	}
	if e, l := nilDriver.AuditCapabilityCounts(); e != 0 || l != 0 {
		t.Fatal("nil driver counts")
	}
	nilDriver.RunAuditCapabilityRefresh(context.Background())
	New(Config{ModulesDir: t.TempDir()}, nil).RunAuditCapabilityRefresh(context.Background()) // no issuer: returns

	r := newAuditRefreshRig(t)
	for _, id := range []string{"sb-1", "sb-2"} {
		r.run(id, "/run/"+id+".sock", "capable")
		r.d.noteAdoptedWorker("/run/" + id + ".sock")
	}
	r.d.residentMu.Lock()
	r.d.residentBuckets = map[string]*residentBucket{"b": {id: "b", hosts: []*residentHost{{socket: "/run/res.sock"}}}}
	r.d.residentMu.Unlock()
	r.workers["/run/res.sock"] = &auditFakeWorker{mode: "capable"}
	r.d.noteAdoptedWorker("/run/res.sock")
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if report := r.d.RefreshAuditCapabilities(ctx); report != (AuditRefreshReport{}) {
		t.Fatalf("a cancelled pass did %+v", report)
	}
	if r.workers["/run/res.sock"].probes != 0 {
		t.Fatal("a cancelled pass asked a worker")
	}

	r.d.auditRefreshEvery = 10 * time.Millisecond
	runCtx, stop := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() { r.d.RunAuditCapabilityRefresh(runCtx); close(done) }()
	deadline := time.Now().Add(10 * time.Second)
	for len(r.workers["/run/sb-1.sock"].pushed()) == 0 && time.Now().Before(deadline) {
		time.Sleep(5 * time.Millisecond)
	}
	r.d.auditRefreshMu.Lock()
	r.now = r.now.Add(16 * 24 * time.Hour)
	r.d.auditRefreshMu.Unlock()
	for len(r.workers["/run/sb-1.sock"].pushed()) < 2 && time.Now().Before(deadline) {
		time.Sleep(5 * time.Millisecond)
	}
	stop()
	<-done
	if n := len(r.workers["/run/sb-1.sock"].pushed()); n < 2 {
		t.Fatalf("pushes over two passes = %d, want 2", n)
	}
	if !strings.Contains(r.logs.String(), "egress audit capabilities refreshed") {
		t.Fatalf("no pass line: %s", r.logs.String())
	}
}

// #2059 P2-1: an adopted sandbox whose boot push fails does not wait a day.
// The pass runs again within minutes until the push lands, and until then
// the sandbox counts as expiring, so the alert sees it. A retry pass does
// not ask a worker known to be too old again; the daily pass does. Once no
// sandbox is pending, the retries stop.
func TestRunAuditCapabilityRefreshRetriesAFailedBootPushWithinMinutes(t *testing.T) {
	r := newAuditRefreshRig(t)
	adopted := r.run("sb-adopted", "/run/adopted.sock", "refuse")
	r.d.noteAdoptedWorker("/run/adopted.sock")
	var adoptedTries atomic.Int32
	adopted.onPush = func() { adoptedTries.Add(1) }
	old := r.run("sb-old", "/run/old.sock", "legacy")
	r.d.noteAdoptedWorker("/run/old.sock")
	var oldTries atomic.Int32
	old.onPush = func() { oldTries.Add(1) }
	// Before the first pass: an adopted sandbox is not yet counted.
	if expiring, _ := r.d.AuditCapabilityCounts(); expiring != 0 {
		t.Fatalf("expiring before the first pass = %d, want 0", expiring)
	}

	r.d.auditRefreshEvery = time.Hour
	r.d.auditRetryEvery = 5 * time.Millisecond
	ctx, stop := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() { r.d.RunAuditCapabilityRefresh(ctx); close(done) }()
	t.Cleanup(func() { stop(); <-done })
	waitFor := func(what string, ok func() bool) {
		t.Helper()
		deadline := time.Now().Add(10 * time.Second)
		for !ok() {
			if time.Now().After(deadline) {
				t.Fatalf("timed out waiting for %s", what)
			}
			time.Sleep(2 * time.Millisecond)
		}
	}
	waitFor("a retry of the failed push", func() bool { return adoptedTries.Load() >= 3 })
	if expiring, legacy := r.d.AuditCapabilityCounts(); expiring != 1 || legacy != 1 {
		t.Fatalf("counts while the push fails = %d expiring, %d legacy; want 1, 1", expiring, legacy)
	}
	if n := oldTries.Load(); n != 1 {
		t.Fatalf("the too-old worker was asked %d times, want once (retry passes leave it out)", n)
	}

	adopted.mu.Lock()
	adopted.mode = "capable"
	adopted.mu.Unlock()
	waitFor("the retried push to land", func() bool {
		expiring, _ := r.d.AuditCapabilityCounts()
		return len(adopted.pushed()) == 1 && expiring == 0
	})
	if got := r.socketState("/run/adopted.sock"); got != auditSocketCapable {
		t.Fatalf("adopted worker state = %v, want capable", got)
	}
	tries := adoptedTries.Load()
	time.Sleep(100 * time.Millisecond) // twenty retry waits
	if n := adoptedTries.Load(); n != tries {
		t.Fatalf("pushes went on after the last pending sandbox got its capability: %d, then %d", tries, n)
	}
	if !strings.Contains(r.logs.String(), "retry_pass=true") {
		t.Fatalf("no line for a retry pass: %s", r.logs.String())
	}
}

// The retry pass runs 5 to 10 minutes after a pass that left a sandbox
// pending (the runbook: "The pass runs again 5 to 10 minutes later"): not the
// daily pass's wait, and spread so nodes that booted together do not
// retry together.
func TestAuditRetryWaitIsFiveToTenMinutes(t *testing.T) {
	d := &Driver{}
	seen := map[time.Duration]bool{}
	for range 200 {
		w := d.auditRetryWait()
		if w < 5*time.Minute || w >= 10*time.Minute {
			t.Fatalf("retry wait %v, want 5 to 10 minutes", w)
		}
		seen[w] = true
	}
	if len(seen) < 2 {
		t.Fatalf("200 retry waits were all %v: no random part", d.auditRetryWait())
	}
	// A test's shorter wait stands in for the default, with the same spread.
	d.auditRetryEvery = time.Second
	if w := d.auditRetryWait(); w < time.Second || w >= 2*time.Second {
		t.Fatalf("retry wait with auditRetryEvery 1s = %v, want 1 to 2 s", w)
	}
}

// P3-1: a push for an incarnation the worker no longer runs is refused by
// the worker. A restore or recreate bound a new one with its own
// capability: the driver does not count the refusal as a failure.
func TestRefreshAuditCapabilitiesTreatsAStaleIncarnationAsGone(t *testing.T) {
	r := newAuditRefreshRig(t)
	w := r.run("sb-restored", "/run/restored.sock", "stale")
	r.d.noteAdoptedWorker("/run/restored.sock")
	failed := auditCapabilityRefreshFailed.Value()
	report := r.d.RefreshAuditCapabilities(context.Background())
	if report.Failed != 0 || report.Refreshed != 0 || auditCapabilityRefreshFailed.Value() != failed {
		t.Fatalf("report = %+v, failed metric +%d; want no failure", report, auditCapabilityRefreshFailed.Value()-failed)
	}
	if len(w.pushed()) != 0 || strings.Contains(r.logs.String(), "keeps the one it has") {
		t.Fatalf("a stale push was taken or logged as failed: %d pushes, log %s", len(w.pushed()), r.logs.String())
	}
	// The restore's own bind is the sandbox's capability from here on (on
	// a worker known to take a new one: 30 days).
	r.d.auditMu.Lock()
	r.d.auditSockets["/run/restored.sock"] = auditSocketCapable
	r.d.auditMu.Unlock()
	if err := r.d.bindAuditCapability("sb-restored", "/run/restored.sock", &wasmengine.Capabilities{}); err != nil {
		t.Fatal(err)
	}
	if expiring, _ := r.d.AuditCapabilityCounts(); expiring != 0 {
		t.Fatalf("expiring after the restore's bind = %d, want 0", expiring)
	}
	if report := r.d.RefreshAuditCapabilities(context.Background()); report != (AuditRefreshReport{}) {
		t.Fatalf("pass after the restore's bind = %+v, want nothing to do", report)
	}
}
