package wasm

import (
	"bytes"
	"context"
	"expvar"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"testing"
	"time"

	wasmpool "github.com/aerol-ai/microvm/internal/pool/wasm"
	"github.com/aerol-ai/microvm/pkg/auditlog"
	"github.com/aerol-ai/microvm/pkg/hostproc"
	"github.com/aerol-ai/microvm/pkg/models"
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
				if d.claimWorker("sb-2", instanceRecord{SandboxID: "sb-2", Socket: sock, WorkerKey: "sb-2"}) {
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
				if d.adoptOwnWorker(context.Background(), "sb-2", instanceRecord{SandboxID: "sb-2", Socket: sock, WorkerKey: "sb-2"}) {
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
