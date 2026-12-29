package wasm

import (
	"bytes"
	"context"
	"errors"
	"expvar"
	"fmt"
	"io/fs"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"syscall"
	"testing"
	"time"

	wasmpool "github.com/aerol-ai/microvm/internal/pool/wasm"
	"github.com/aerol-ai/microvm/internal/rootpolicy"
	"github.com/aerol-ai/microvm/pkg/auditlog"
	"github.com/aerol-ai/microvm/pkg/hostproc"
	"github.com/aerol-ai/microvm/pkg/models"
	"github.com/aerol-ai/microvm/pkg/mounts"
	"github.com/aerol-ai/microvm/pkg/wasm/worker"
)

// statusClient answers InstanceStatus with the sandbox it says it holds.
type statusClient struct {
	recordingWorkerClient
	holds string
}

func (c *statusClient) InstanceStatus(context.Context, string) (worker.InstanceStatus, error) {
	return worker.InstanceStatus{Loaded: c.holds != "", SandboxID: c.holds, Checked: true}, nil
}

// stopsKilling stands in stopProcess: every stop reports killed.
func stopsKilling(t *testing.T, killed bool) {
	t.Helper()
	prev := stopProcess
	stopProcess = func(p hostproc.Process) bool {
		if hp, ok := p.(*heldProc); ok {
			hp.markStopped()
		}
		return killed
	}
	t.Cleanup(func() { stopProcess = prev })
}

// TestAdoptionStopsMarkTheirEnds (#2382): the three places boot adoption
// stops a worker itself mark its end under the sandbox it served, as a
// Stop does: a kill is a mark, an exit by itself is none, and the stop
// file the worker left says more. FinishAdoption proves which sandbox a
// leftover worker served: its own socket, or the worker's answer when that
// sandbox's record names the socket, never the answer alone.
func TestAdoptionStopsMarkTheirEnds(t *testing.T) {
	type stop func(t *testing.T, d *Driver, clients map[string]*socketClient, factory *map[string]WorkerClient)
	for _, tc := range []struct {
		name   string
		killed bool
		// stopFile is put in the named spill folder before the stop.
		stopFile [2]string
		run      stop
		want     []string
		wantEnds int64 // ended_undrained{killed} added
	}{
		{
			name: "a /work worker retired, killed", killed: true,
			run: func(t *testing.T, d *Driver, _ map[string]*socketClient, _ *map[string]WorkerClient) {
				sock := filepath.Join(d.sandboxDir("sb-1"), "worker.sock")
				d.pendingWorkers = map[string]worker.FoundWorker{sock: {PID: 7, Socket: sock, Proc: &heldProc{pid: 7}}}
				d.retireWorkDirWorker("sb-1", instanceRecord{SandboxID: "sb-1", Socket: sock}, false)
			},
			want: []string{"sb-1:killed"}, wantEnds: 1,
		},
		{
			name: "a /work worker retired, exited by itself",
			run: func(t *testing.T, d *Driver, _ map[string]*socketClient, _ *map[string]WorkerClient) {
				sock := filepath.Join(d.sandboxDir("sb-1"), "worker.sock")
				d.pendingWorkers = map[string]worker.FoundWorker{sock: {PID: 7, Socket: sock, Proc: &heldProc{pid: 7}}}
				d.retireWorkDirWorker("sb-1", instanceRecord{SandboxID: "sb-1", Socket: sock}, false)
			},
		},
		{
			name: "a worker the supervisor will not take, killed after its last write", killed: true,
			stopFile: [2]string{"sb-sb-2", auditlog.WorkerStopDone},
			run: func(t *testing.T, d *Driver, _ map[string]*socketClient, _ *map[string]WorkerClient) {
				sock := d.workerSocketPath("sb-2")
				d.pendingWorkers = map[string]worker.FoundWorker{sock: {PID: 8, Socket: sock, Proc: &heldProc{pid: 8}}}
				d.supervisor.(*adoptingSupervisor).refuse = true
				if d.claimWorker(context.Background(), "sb-2", instanceRecord{SandboxID: "sb-2", Socket: sock, WorkerKey: "sb-2"}) {
					t.Fatal("a refused worker was claimed")
				}
			},
		},
		{
			name: "a worker the supervisor will not take, killed while writing", killed: true,
			stopFile: [2]string{"sb-sb-2", auditlog.WorkerStopWriting},
			run: func(t *testing.T, d *Driver, _ map[string]*socketClient, _ *map[string]WorkerClient) {
				sock := d.workerSocketPath("sb-2")
				d.pendingWorkers = map[string]worker.FoundWorker{sock: {PID: 8, Socket: sock, Proc: &heldProc{pid: 8}}}
				d.supervisor.(*adoptingSupervisor).refuse = true
				// Through the adoption of the sandbox's own worker, which asks it
				// first, then hands it to the supervisor.
				if d.adoptOwnWorker(context.Background(), context.Background(), "sb-2", instanceRecord{SandboxID: "sb-2", Socket: sock, WorkerKey: "sb-2"}) {
					t.Fatal("a refused worker was adopted")
				}
			},
			want: []string{"sb-2:killed_writing"},
		},
		{
			name: "a leftover on a sandbox's own socket", killed: true,
			run: func(t *testing.T, d *Driver, _ map[string]*socketClient, _ *map[string]WorkerClient) {
				sock := d.workerSocketPath("sb-3")
				d.pendingWorkers = map[string]worker.FoundWorker{sock: {PID: 9, Socket: sock, Proc: &heldProc{pid: 9}}}
				if n := d.FinishAdoption(); n != 1 {
					t.Fatalf("FinishAdoption stopped %d", n)
				}
			},
			want: []string{"sb-3:killed"}, wantEnds: 1,
		},
		{
			name: "a leftover warm slot whose sandbox's record names it", killed: true,
			run: func(t *testing.T, d *Driver, _ map[string]*socketClient, factory *map[string]WorkerClient) {
				sock := warmSlotSocket(d, "pool-00000000000000a1")
				d.recordInstance(&sandboxInstance{sandboxID: "sb-4", socketPath: sock, workerKey: "pool-00000000000000a1", fromWarmPool: true})
				(*factory)[sock] = &statusClient{holds: "sb-4"}
				d.pendingWorkers = map[string]worker.FoundWorker{sock: {PID: 10, Socket: sock, Proc: &heldProc{pid: 10}}}
				d.FinishAdoption()
			},
			want: []string{"sb-4:killed"}, wantEnds: 1,
		},
		{
			name: "a leftover warm slot naming a sandbox whose record names another socket", killed: true,
			run: func(t *testing.T, d *Driver, _ map[string]*socketClient, factory *map[string]WorkerClient) {
				sock := warmSlotSocket(d, "pool-00000000000000a1")
				d.recordInstance(&sandboxInstance{sandboxID: "sb-5", socketPath: d.workerSocketPath("sb-5"), workerKey: "sb-5"})
				(*factory)[sock] = &statusClient{holds: "sb-5"}
				d.pendingWorkers = map[string]worker.FoundWorker{sock: {PID: 11, Socket: sock, Proc: &heldProc{pid: 11}}}
				d.FinishAdoption()
			},
			wantEnds: 1,
		},
		{
			name: "a leftover warm slot that holds nothing", killed: true,
			run: func(t *testing.T, d *Driver, _ map[string]*socketClient, factory *map[string]WorkerClient) {
				sock := warmSlotSocket(d, "pool-00000000000000a2")
				(*factory)[sock] = &statusClient{}
				d.pendingWorkers = map[string]worker.FoundWorker{sock: {PID: 12, Socket: sock, Proc: &heldProc{pid: 12}}}
				d.FinishAdoption()
			},
			wantEnds: 1,
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			spill := t.TempDir()
			t.Setenv("SB_AUDIT_SPILL_DIR", spill)
			if tc.stopFile[0] != "" {
				dir := filepath.Join(spill, tc.stopFile[0])
				if err := os.Mkdir(dir, 0o700); err != nil {
					t.Fatal(err)
				}
				if err := os.WriteFile(filepath.Join(dir, tc.stopFile[1]), nil, 0o600); err != nil {
					t.Fatal(err)
				}
			}
			stopsKilling(t, tc.killed)
			d, _, _, clients := adoptDriver(t, false)
			factory := map[string]WorkerClient{}
			d.SetWorkerClientFactory(func(sock string) WorkerClient {
				if c, ok := factory[sock]; ok {
					return c
				}
				if c := clients[sock]; c != nil {
					return c
				}
				return &recordingWorkerClient{}
			})
			marks := &gapMarks{}
			d.SetWorkerGapRecorder(marks.note)
			before := workerEndedCount(worker.WorkerEndKilled)
			tc.run(t, d, clients, &factory)
			if got := marks.list(); !slices.Equal(got, tc.want) {
				t.Fatalf("marks %v, want %v", got, tc.want)
			}
			if got := workerEndedCount(worker.WorkerEndKilled) - before; got != tc.wantEnds {
				t.Fatalf("aerolvm_wasm_worker_ended_undrained_total{killed} +%d, want +%d", got, tc.wantEnds)
			}
		})
	}
}

// TestDestroyedResidentSandboxIsMarkedByItsHostsEnd (#2382): a sandbox
// Destroy took off a resident host is still marked when that host ends
// within residentServedFor, as its records may still be in the host's
// queue. After that, the host's end does not mark it.
func TestDestroyedResidentSandboxIsMarkedByItsHostsEnd(t *testing.T) {
	t0 := time.Date(2026, 12, 27, 10, 0, 0, 0, time.UTC)
	now := t0
	prev := workerGapClock
	workerGapClock = func() time.Time { return now }
	t.Cleanup(func() { workerGapClock = prev })
	d, sup, marks := gapDriver(t, new(bytes.Buffer))
	for _, id := range []string{"sb-r1", "sb-r2", "sb-live"} {
		d.byID[id] = &sandboxInstance{sandboxID: id, workerKey: "rh-a-0", fromResidentHost: true}
	}
	if err := d.Destroy(context.Background(), &models.Sandbox{ID: "sb-r1"}); err != nil {
		t.Fatal(err)
	}
	now = t0.Add(residentServedFor - time.Second)
	if err := d.Destroy(context.Background(), &models.Sandbox{ID: "sb-r2"}); err != nil {
		t.Fatal(err)
	}
	if got := marks.list(); len(got) != 0 {
		t.Fatalf("Destroy of a resident sandbox marked %v; the host did not end", got)
	}
	now = t0.Add(residentServedFor + time.Second)
	sup.end("rh-a-0", worker.WorkerEndCrashed)
	if got, want := marks.list(), []string{"sb-live:crashed", "sb-r2:crashed"}; !slices.Equal(got, want) {
		t.Fatalf("the host's end marked %v, want %v (sb-r1 left it over residentServedFor ago)", got, want)
	}
	d.mu.Lock()
	left := d.residentServed["rh-a-0"]
	d.mu.Unlock()
	if len(left) != 1 || left[0].sandboxID != "sb-r2" {
		t.Fatalf("the host still lists %v, want only sb-r2", left)
	}
}

// TestResidentServedIsBounded: entries go when they are past their time,
// on the host's next end, the next remember for it, or the sweep a window
// after the last one; a host that never ends again keeps none for long.
func TestResidentServedIsBounded(t *testing.T) {
	t0 := time.Date(2026, 12, 27, 10, 0, 0, 0, time.UTC)
	d := New(Config{RunDir: t.TempDir()}, nil)
	const hosts = 10_000
	d.mu.Lock()
	defer d.mu.Unlock()
	for i := range hosts {
		d.rememberResidentServed(fmt.Sprintf("rh-%d-0", i), fmt.Sprintf("sb-%d", i), t0)
	}
	if len(d.residentServed) != hosts {
		t.Fatalf("%d hosts listed, want %d", len(d.residentServed), hosts)
	}
	d.rememberResidentServed("rh-0-0", "sb-again", t0.Add(time.Second))
	if got := d.residentServedBy("rh-0-0", t0.Add(time.Second)); !slices.Equal(got, []string{"sb-0", "sb-again"}) {
		t.Fatalf("rh-0-0 serves %v", got)
	}
	d.rememberResidentServed("rh-new-0", "sb-new", t0.Add(residentServedFor))
	if len(d.residentServed) != 2 {
		t.Fatalf("%d hosts listed after the sweep, want 2 (rh-0-0's second entry and the new one)", len(d.residentServed))
	}
	if got := d.residentServedBy("rh-0-0", t0.Add(residentServedFor)); !slices.Equal(got, []string{"sb-again"}) {
		t.Fatalf("rh-0-0 serves %v after its first entry ended, want [sb-again]", got)
	}
	if got := d.residentServedBy("rh-0-0", t0.Add(2*residentServedFor)); len(got) != 0 {
		t.Fatalf("rh-0-0 serves %v past every entry", got)
	}
	if _, ok := d.residentServed["rh-0-0"]; ok {
		t.Fatal("a host with no entries left is still in the map")
	}
}

// workerEndedCount reads aerolvm_wasm_worker_ended_undrained_total{end}.
func workerEndedCount(end worker.WorkerEnd) int64 {
	m, _ := expvar.Get("aerolvm_wasm_worker_ended_undrained_total").(*expvar.Map)
	if m == nil {
		return 0
	}
	if v, ok := m.Get(string(end)).(*expvar.Int); ok {
		return v.Value()
	}
	return 0
}

// warmSlotSocket is the socket of warm-pool slot slotID, as the pool names
// it in the driver's run dir.
func warmSlotSocket(d *Driver, slotID string) string {
	return filepath.Join(wasmpool.SlotDirIn(d.cfg.RunDir, "dd", slotID), "worker.sock")
}

// The real stopProcess reports no kill for a process that is not there.
func TestStopProcessReportsTheKill(t *testing.T) {
	if stopProcess(nil) {
		t.Fatal("stopProcess(nil) says it killed")
	}
}

// TestAdoptedWorkerGetsTheSpecItStartedWith (#2382): boot adoption hands
// the supervisor the spec a worker was started with, so the supervisor's
// Stop reads its stop file where it wrote it and a crash respawns it the
// same way. A sandbox's own worker gets its spill folder, and root only
// for a legacy-root sandbox: one whose own mounts let only root in, with
// workers that drop. The worker answers the same in every case: nothing it
// says makes a respawn root. A warm slot a sandbox took keeps the pool's
// way: confined, in the folder named for its socket.
func TestAdoptedWorkerGetsTheSpecItStartedWith(t *testing.T) {
	rootOnly := []mounts.ContainerBind{{HostPath: "/h", ContainerPath: "/data", RootOnly: true}}
	plain := []mounts.ContainerBind{{HostPath: "/h", ContainerPath: "/data"}}
	for _, tc := range []struct {
		name   string
		owns   bool // workers drop to their own uid
		warm   bool
		mounts []mounts.ContainerBind
		root   bool
	}{
		{name: "a sandbox's own worker", owns: true, mounts: plain},
		{name: "a legacy-root sandbox's own worker", owns: true, mounts: rootOnly, root: true},
		{name: "root-only mounts, but workers do not drop", mounts: rootOnly},
		{name: "a warm slot the sandbox took", owns: true, warm: true, mounts: rootOnly},
	} {
		t.Run(tc.name, func(t *testing.T) {
			d, per, _, clients := adoptDriver(t, false)
			if tc.owns {
				d.cfg.Worker = worker.Confinement{UID: 1, GID: 1}
			}
			key, sock := "sb-a", d.workerSocketPath("sb-a")
			if tc.warm {
				key = "pool-00000000000000b1"
				sock = warmSlotSocket(d, key)
			}
			clients[sock] = &socketClient{loaded: map[string]bool{"sb-a": true}}
			withFound(t, []worker.FoundWorker{{PID: 5, Socket: sock, Proc: &heldProc{pid: 5}}}, nil)
			d.AdoptWorkers(context.Background())
			if err := os.MkdirAll(d.sandboxDir("sb-a"), 0o700); err != nil {
				t.Fatal(err)
			}
			d.recordInstance(&sandboxInstance{sandboxID: "sb-a", socketPath: sock, workerKey: key, fromWarmPool: tc.warm})
			if _, err := d.AdoptSandbox(context.Background(), &models.Sandbox{ID: "sb-a", OwnerRef: "acme"}, tc.mounts); err != nil {
				t.Fatalf("AdoptSandbox: %v", err)
			}
			start := per.starts[key]
			if start == nil {
				t.Fatalf("the supervisor adopted %v, not %s", per.adopted, key)
			}
			wantLabel := worker.SpillLabel(context.Background(), sock)
			if !tc.warm {
				wantLabel = "sb-sb-a"
			}
			if got := worker.SpillLabel(start, sock); got != wantLabel {
				t.Fatalf("spill folder %q, want %q", got, wantLabel)
			}
			if got := worker.KeepsRoot(start); got != tc.root {
				t.Fatalf("respawned as root: %v, want %v", got, tc.root)
			}
			// The instance's flag is the sandbox's (its next Start); only a warm
			// slot's adopted worker stays confined.
			if inst, _ := d.instance("sb-a"); !tc.warm && inst.legacyRoot != tc.root {
				t.Fatalf("instance legacyRoot %v, want %v", inst.legacyRoot, tc.root)
			}
		})
	}
}

// TestRefusedResidentHostIsANodeGap (#2382): a resident host boot adoption
// will not take back is stopped, and when it may have lost records (a
// kill, or its stop file) the node gets one mark with no sandbox: the
// sandboxes it served are only in their records, read later. A worker that
// ran no sandbox of this node's (no socket, or one outside the run dir)
// gets none, nor does a host whose last write landed. A process that names
// a socket it does not listen on is taken back as nothing, and its kill is
// the node's mark too.
func TestRefusedResidentHostIsANodeGap(t *testing.T) {
	for _, tc := range []struct {
		name       string
		killed     bool
		stopFile   string
		resident   bool
		outside    bool
		claimed    bool // found only as Claimed
		perSandbox bool
		want       []string
	}{
		{name: "a refused resident host, killed", resident: true, killed: true, want: []string{":killed"}},
		{name: "a refused resident host, killed in its last write", resident: true, killed: true, stopFile: auditlog.WorkerStopWriting, want: []string{":killed_writing"}},
		{name: "a refused resident host that left records unwritten", resident: true, stopFile: auditlog.WorkerStopDraining, want: []string{":unwritten"}},
		{name: "a refused resident host whose last write landed", resident: true, killed: true, stopFile: auditlog.WorkerStopDone},
		{name: "a refused resident host that exited by itself", resident: true},
		{name: "a worker outside the run dir, killed", outside: true, killed: true},
		// A process that names a socket it does not listen on
		// (worker.FoundWorker.Claimed) served sandboxes nothing says. Its
		// end is read from the kill alone: the stop file in the folder the
		// socket names is the real host's, and stays for its own stop.
		{name: "a process naming a resident host's socket it does not listen on, killed", claimed: true, killed: true, stopFile: auditlog.WorkerStopWriting, want: []string{":killed"}},
		{name: "a process naming a resident host's socket it does not listen on, exited by itself", claimed: true, stopFile: auditlog.WorkerStopDraining},
		{name: "a process naming a sandbox's socket it does not listen on, killed", claimed: true, perSandbox: true, killed: true, want: []string{":killed"}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			spill := t.TempDir()
			t.Setenv("SB_AUDIT_SPILL_DIR", spill)
			d, per, res, clients := adoptDriver(t, true)
			res.refuse = true
			sock := d.residentSocketPath(residentBucketID("", "dig", 128), 0)
			if tc.outside {
				sock = filepath.Join(t.TempDir(), "elsewhere.sock")
			}
			if tc.perSandbox {
				sock = d.workerSocketPath("sb-b")
			}
			clients[sock] = &socketClient{loaded: map[string]bool{"": true}}
			if tc.stopFile != "" {
				dir := filepath.Join(spill, worker.SpillLabel(context.Background(), sock))
				if err := os.Mkdir(dir, 0o700); err != nil {
					t.Fatal(err)
				}
				if err := os.WriteFile(filepath.Join(dir, tc.stopFile), nil, 0o600); err != nil {
					t.Fatal(err)
				}
			}
			f := worker.FoundWorker{PID: 9, Resident: tc.resident, Socket: sock, Proc: &heldProc{pid: 9}}
			if tc.claimed {
				f = worker.FoundWorker{PID: 9, Claimed: sock, Proc: &heldProc{pid: 9}}
			}
			withFound(t, []worker.FoundWorker{f}, nil)
			stopsKilling(t, tc.killed)
			marks := &gapMarks{}
			d.SetWorkerGapRecorder(marks.note)
			if r := d.AdoptWorkers(context.Background()); r.Stopped != 1 || r.ResidentHosts != 0 || r.Workers != 0 || len(res.adopted) != 0 || len(per.adopted) != 0 {
				t.Fatalf("AdoptWorkers = %+v (resident hosts taken %v, workers %v)", r, res.adopted, per.adopted)
			}
			if got := marks.list(); !slices.Equal(got, tc.want) {
				t.Fatalf("marks %v, want %v", got, tc.want)
			}
			if tc.claimed && tc.stopFile != "" {
				if _, err := os.Lstat(filepath.Join(spill, worker.SpillLabel(context.Background(), sock), tc.stopFile)); err != nil {
					t.Fatalf("the real host's stop file was read away: %v", err)
				}
			}
		})
	}
}

// crashProc is an adopted worker process a test ends by closing done.
type crashProc struct{ done chan struct{} }

func (p *crashProc) Pid() int                    { return 4242 }
func (p *crashProc) Signal(syscall.Signal) error { return nil }
func (p *crashProc) Done() <-chan struct{}       { return p.done }
func (p *crashProc) Close() error                { return nil }

// TestAdoptionMakesNoCacheUntilARespawn (#2382): boot adoption hands a
// sandbox's own worker, and a resident host, the compile cache it was
// started with, to be made only if the supervisor starts it again. So a
// node's restart does no cache work for the workers it takes over: a link
// pass per worker would slow every restart, for a crash that may never
// come. A respawn makes it, and starts the worker with it.
func TestAdoptionMakesNoCacheUntilARespawn(t *testing.T) {
	d, per, res, clients := adoptDriver(t, true)
	d.cfg.CompileCacheDir = t.TempDir()
	sock := d.workerSocketPath("sb-a")
	clients[sock] = &socketClient{loaded: map[string]bool{"sb-a": true}}
	bucket := residentBucketID("", "dig", 128)
	rsock := d.residentSocketPath(bucket, 0)
	clients[rsock] = &socketClient{loaded: map[string]bool{"": true}}
	withFound(t, []worker.FoundWorker{
		{PID: 5, Socket: sock, Proc: &heldProc{pid: 5}},
		{PID: 6, Resident: true, Socket: rsock, Proc: &heldProc{pid: 6}},
	}, nil)
	if r := d.AdoptWorkers(context.Background()); r.ResidentHosts != 1 || r.Workers != 1 {
		t.Fatalf("AdoptWorkers = %+v", r)
	}
	if err := os.MkdirAll(d.sandboxDir("sb-a"), 0o700); err != nil {
		t.Fatal(err)
	}
	d.recordInstance(&sandboxInstance{sandboxID: "sb-a", socketPath: sock, workerKey: "sb-a"})
	if _, err := d.AdoptSandbox(context.Background(), &models.Sandbox{ID: "sb-a", OwnerRef: "acme"}, nil); err != nil {
		t.Fatalf("AdoptSandbox: %v", err)
	}
	owners := filepath.Join(d.cfg.CompileCacheDir, "owners")
	if _, err := os.Lstat(owners); !errors.Is(err, fs.ErrNotExist) {
		t.Fatalf("boot adoption made compile caches (%s: %v)", owners, err)
	}
	for _, tc := range []struct {
		name  string
		start context.Context
		want  string
	}{
		{"the sandbox's own worker", per.starts["sb-a"], filepath.Join(owners, "owner-"+shortHash("acme"))},
		{"the resident host", res.starts[d.residentHostKey(bucket, 0)], filepath.Join(owners, residentCacheName(bucket))},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if tc.start == nil {
				t.Fatal("not adopted")
			}
			if got := worker.CompileCacheOf(tc.start); got != "" {
				t.Fatalf("adopted with the cache %q made already", got)
			}
			// A real supervisor takes the worker over with that spec, and
			// respawns it when it crashes.
			caches := make(chan string, 4)
			sup := worker.NewSupervisor(func(ctx context.Context, _ string) (*exec.Cmd, error) {
				caches <- worker.CompileCacheOf(ctx)
				return exec.CommandContext(ctx, "sleep", "10"), nil
			})
			proc := &crashProc{done: make(chan struct{})}
			if !sup.Adopt(tc.start, "k", filepath.Join(t.TempDir(), "w.sock"), proc) {
				t.Fatal("Adopt refused")
			}
			t.Cleanup(func() { _ = sup.Stop("k") })
			if _, err := os.Lstat(tc.want); !errors.Is(err, fs.ErrNotExist) {
				t.Fatalf("the cache was made before any respawn (%v)", err)
			}
			close(proc.done)
			select {
			case got := <-caches:
				if got != tc.want {
					t.Fatalf("respawned with the cache %q, want %q", got, tc.want)
				}
				if st, err := os.Stat(got); err != nil || !st.IsDir() {
					t.Fatalf("the respawn's cache was not made: %v", err)
				}
			case <-time.After(10 * time.Second):
				t.Fatal("the crash was never respawned")
			}
		})
	}
}

// TestAdoptionStopsRetireTheSocketFolder (#2422): a worker boot adoption
// stops itself, not through the supervisor, has the spill folder named for
// its socket retired after its stop file is read, as Supervisor.Stop does:
// removed when it holds no records, renamed for the drain when it does. A
// sandbox's own folder stays (the sandbox may start again), and so does
// the folder a process only names (it is the real host's).
func TestAdoptionStopsRetireTheSocketFolder(t *testing.T) {
	records := []byte(`{"kind":"egress"}` + "\n")
	slotSock := func(d *Driver) string { return warmSlotSocket(d, "pool-00000000000000a2") }
	hostSock := func(d *Driver) string { return d.residentSocketPath(residentBucketID("", "dig", 128), 0) }
	leftover := func(t *testing.T, d *Driver, _ *adoptingSupervisor, sock string) {
		d.pendingWorkers = map[string]worker.FoundWorker{sock: {PID: 12, Socket: sock, Proc: &heldProc{pid: 12}}}
		if n := d.FinishAdoption(); n != 1 {
			t.Fatalf("FinishAdoption stopped %d", n)
		}
	}
	for _, tc := range []struct {
		name string
		sock func(d *Driver) string
		// run stops the worker found on sock.
		run func(t *testing.T, d *Driver, res *adoptingSupervisor, sock string)
		// own is the folder of the run's sandbox, with records: "" for none.
		own string
		// withRecords puts a segment in the socket's folder.
		withRecords bool
		// kept: the socket's folder must stay as it was.
		kept bool
	}{
		{name: "a leftover warm slot with no records", sock: slotSock, run: leftover},
		{name: "a leftover warm slot with records left", sock: slotSock, run: leftover, withRecords: true},
		{name: "a leftover on a sandbox's own socket", sock: func(d *Driver) string { return d.workerSocketPath("sb-3") }, run: leftover, own: "sb-sb-3"},
		{
			name: "a warm slot the supervisor will not take", sock: slotSock, own: "sb-sb-2", withRecords: true,
			run: func(t *testing.T, d *Driver, _ *adoptingSupervisor, sock string) {
				d.pendingWorkers = map[string]worker.FoundWorker{sock: {PID: 8, Socket: sock, Proc: &heldProc{pid: 8}}}
				d.supervisor.(*adoptingSupervisor).refuse = true
				if d.claimWorker(context.Background(), "sb-2", instanceRecord{SandboxID: "sb-2", Socket: sock, WorkerKey: "pool-00000000000000a2", WarmPool: true}) {
					t.Fatal("a refused worker was claimed")
				}
			},
		},
		{
			name: "a refused resident host with records left", sock: hostSock, withRecords: true,
			run: func(t *testing.T, d *Driver, res *adoptingSupervisor, sock string) {
				res.refuse = true
				withFound(t, []worker.FoundWorker{{PID: 9, Resident: true, Socket: sock, Proc: &heldProc{pid: 9}}}, nil)
				if r := d.AdoptWorkers(context.Background()); r.Stopped != 1 {
					t.Fatalf("AdoptWorkers = %+v", r)
				}
			},
		},
		{
			name: "a process naming a resident host's socket it does not listen on", sock: hostSock, withRecords: true, kept: true,
			run: func(t *testing.T, d *Driver, _ *adoptingSupervisor, sock string) {
				withFound(t, []worker.FoundWorker{{PID: 9, Claimed: sock, Proc: &heldProc{pid: 9}}}, nil)
				if r := d.AdoptWorkers(context.Background()); r.Stopped != 1 {
					t.Fatalf("AdoptWorkers = %+v", r)
				}
			},
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			spill := t.TempDir()
			t.Setenv("SB_AUDIT_SPILL_DIR", spill)
			stopsKilling(t, true)
			d, _, res, _ := adoptDriver(t, true)
			write := func(label string, segment bool) {
				t.Helper()
				dir := filepath.Join(spill, label)
				if err := os.MkdirAll(dir, 0o700); err != nil {
					t.Fatal(err)
				}
				if err := os.WriteFile(filepath.Join(dir, auditlog.LockFileName), nil, 0o600); err != nil {
					t.Fatal(err)
				}
				if segment {
					if err := os.WriteFile(filepath.Join(dir, auditlog.SpillFileName), records, 0o600); err != nil {
						t.Fatal(err)
					}
				}
			}
			sock := tc.sock(d)
			label := worker.SpillLabel(context.Background(), sock)
			write(label, tc.withRecords)
			if tc.own != "" {
				write(tc.own, true)
			}
			tc.run(t, d, res, sock)
			dir, retired := filepath.Join(spill, label), filepath.Join(spill, auditlog.WorkerSpillRetiredPrefix+label)
			_, dirErr := os.Lstat(dir)
			_, retiredErr := os.Lstat(retired)
			switch {
			case tc.kept:
				if dirErr != nil || retiredErr == nil {
					t.Fatalf("the folder the process only names was touched: %v, retired %v", dirErr, retiredErr)
				}
			case tc.withRecords:
				got, err := os.ReadFile(filepath.Join(retired, auditlog.SpillFileName))
				if !errors.Is(dirErr, fs.ErrNotExist) || err != nil || !bytes.Equal(got, records) {
					t.Fatalf("the folder with records was not retired for the drain: folder %v, retired %q (%v)", dirErr, got, err)
				}
			default:
				if !errors.Is(dirErr, fs.ErrNotExist) || !errors.Is(retiredErr, fs.ErrNotExist) {
					t.Fatalf("the folder is still there: %v, retired %v", dirErr, retiredErr)
				}
			}
			if tc.own != "" {
				if got, err := os.ReadFile(filepath.Join(spill, tc.own, auditlog.SpillFileName)); err != nil || !bytes.Equal(got, records) {
					t.Fatalf("the sandbox's own folder %s was touched: %q (%v)", tc.own, got, err)
				}
			}
		})
	}
}

// TestAdoptedWarmSlotRespawnsWithItsSlotCache (#2422): a warm slot a
// sandbox took, adopted at boot, is respawned after a crash with the
// compile cache the pool gave it (SlotCompileCache, keyed by the slot's
// folder), in privilege mode single and split. In split the slot's socket
// is the helper's, not in its folder, so the folder comes from the record.
// Adoption makes no cache; the respawn does.
func TestAdoptedWarmSlotRespawnsWithItsSlotCache(t *testing.T) {
	const digest = "deadbeef00112233"
	for _, tc := range []struct {
		name  string
		split bool
	}{
		{name: "single"},
		{name: "split", split: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var d *Driver
			if tc.split {
				d, _, _, _ = splitDriver(t)
			} else {
				d, _, _, _ = adoptDriver(t, false)
			}
			d.cfg.CompileCacheDir = t.TempDir()
			slot := wasmpool.NewSlotID()
			slotDir := wasmpool.SlotDirIn(d.cfg.RunDir, digest, slot)
			if err := os.MkdirAll(slotDir, 0o700); err != nil {
				t.Fatal(err)
			}
			sock := filepath.Join(slotDir, "worker.sock")
			if tc.split {
				sock = d.helperSocket(rootpolicy.HostWasmWorker, slot)
			}
			rec := instanceRecord{SandboxID: "sb-a", Socket: sock, WorkerKey: slot, WarmPool: true, ModuleDigest: digest}
			if !d.recordRoutesValid("sb-a", rec, false) {
				t.Fatalf("the slot's record %+v does not route", rec)
			}
			start := d.adoptedStartCtx(context.Background(), &models.Sandbox{ID: "sb-a", OwnerRef: "acme"}, rec, false)
			slots := filepath.Join(d.cfg.CompileCacheDir, slotCachesName)
			if _, err := os.Lstat(slots); !errors.Is(err, fs.ErrNotExist) || worker.CompileCacheOf(start) != "" {
				t.Fatalf("adoption made the slot's cache (%v, %q)", err, worker.CompileCacheOf(start))
			}
			if got, want := worker.SpillLabel(start, sock), worker.SpillLabel(context.Background(), sock); got != want || worker.KeepsRoot(start) {
				t.Fatalf("spill folder %q root %v, want %q and confined", got, worker.KeepsRoot(start), want)
			}
			caches := make(chan string, 4)
			spawn := func(ctx context.Context, _ string) (*exec.Cmd, error) {
				caches <- worker.CompileCacheOf(ctx)
				return exec.CommandContext(ctx, "sleep", "10"), nil
			}
			sup := worker.NewSupervisor(spawn)
			proc := &crashProc{done: make(chan struct{})}
			if !sup.Adopt(start, "k", filepath.Join(t.TempDir(), "w.sock"), proc) {
				t.Fatal("Adopt refused")
			}
			t.Cleanup(func() { _ = sup.Stop("k") })
			close(proc.done)
			var respawned string
			select {
			case respawned = <-caches:
			case <-time.After(10 * time.Second):
				t.Fatal("the crash was never respawned")
			}
			// The cache the pool gives the slot when it warms it, asked of
			// the pool's own spawner.
			warm := wasmpool.NewSupervisorSpawner(worker.NewSupervisor(func(ctx context.Context, _ string) (*exec.Cmd, error) {
				caches <- worker.CompileCacheOf(ctx)
				return nil, errors.New("not started (test)")
			}))
			warm.CompileCache = d.SlotCompileCache
			if err := warm.Warm(wasmpool.WithSlotDir(context.Background(), slotDir), slot, sock, "m.wasm", 0); err == nil {
				t.Fatal("the warm started a worker")
			}
			warmed := <-caches
			if warmed == "" || respawned != warmed {
				t.Fatalf("respawned with the cache %q, the pool warmed the slot with %q", respawned, warmed)
			}
		})
	}
}
