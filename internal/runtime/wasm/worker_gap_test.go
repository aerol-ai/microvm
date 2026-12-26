package wasm

import (
	"bytes"
	"context"
	"log/slog"
	"slices"
	"strings"
	"sync"
	"testing"

	"github.com/aerol-ai/microvm/pkg/models"
	"github.com/aerol-ai/microvm/pkg/wasm/worker"
)

// endingSupervisor reports undrained ends as worker.Supervisor does: a
// Stop's before Stop returns (stopEnds), a crash's from its watch (end).
type endingSupervisor struct {
	fakeSupervisor
	obs      func(string, worker.WorkerEnd)
	stopEnds map[string]worker.WorkerEnd
}

func (s *endingSupervisor) SetEndObserver(obs func(string, worker.WorkerEnd)) { s.obs = obs }

func (s *endingSupervisor) Stop(key string) error {
	if end := s.stopEnds[key]; end != "" {
		s.obs(key, end)
	}
	return s.fakeSupervisor.Stop(key)
}

func (s *endingSupervisor) end(key string, end worker.WorkerEnd) { s.obs(key, end) }

// gapMarks records the marks the driver files, as "sandbox:cause".
type gapMarks struct {
	mu  sync.Mutex
	got []string
}

func (g *gapMarks) note(sandboxID, cause string) {
	g.mu.Lock()
	g.got = append(g.got, sandboxID+":"+cause)
	g.mu.Unlock()
}

func (g *gapMarks) list() []string {
	g.mu.Lock()
	defer g.mu.Unlock()
	out := append([]string(nil), g.got...)
	slices.Sort(out)
	return out
}

func gapDriver(t *testing.T, log *bytes.Buffer) (*Driver, *endingSupervisor, *gapMarks) {
	t.Helper()
	d := New(Config{RunDir: t.TempDir()}, slog.New(slog.NewTextHandler(log, nil)))
	sup := &endingSupervisor{stopEnds: map[string]worker.WorkerEnd{}}
	marks := &gapMarks{}
	d.SetWorkerGapRecorder(marks.note)
	d.SetWorkerSupervisor(sup)
	d.SetWorkerClientFactory(func(string) WorkerClient { return &recordingWorkerClient{} })
	return d, sup, marks
}

// TestWorkerEndMarksTheSandboxesItServed (#2335): a worker's undrained end
// is marked under each sandbox the driver runs on it, and under no other.
func TestWorkerEndMarksTheSandboxesItServed(t *testing.T) {
	for _, tc := range []struct {
		name string
		// insts: sandbox -> the worker key it runs on ("" for its own).
		insts map[string]string
		key   string
		want  []string
	}{
		{name: "a sandbox's own worker", insts: map[string]string{"sb-1": "", "sb-2": ""}, key: "sb-1", want: []string{"sb-1:crashed"}},
		{name: "a claimed warm slot", insts: map[string]string{"sb-2": "warm-7"}, key: "warm-7", want: []string{"sb-2:crashed"}},
		{name: "a warm slot no sandbox claimed", insts: map[string]string{"sb-2": "warm-7"}, key: "warm-8"},
		{name: "a resident host runs many", insts: map[string]string{"sb-3": "rh-a-0", "sb-4": "rh-a-0", "sb-5": "rh-b-0"}, key: "rh-a-0",
			want: []string{"sb-3:crashed", "sb-4:crashed"}},
		{name: "a resident host reaped idle", key: "rh-a-0"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var log bytes.Buffer
			d, sup, marks := gapDriver(t, &log)
			for id, key := range tc.insts {
				d.byID[id] = &sandboxInstance{sandboxID: id, workerKey: key}
			}
			sup.end(tc.key, worker.WorkerEndCrashed)
			if got := marks.list(); !slices.Equal(got, tc.want) {
				t.Fatalf("marks %v, want %v", got, tc.want)
			}
			if !strings.Contains(log.String(), "records may be missing") || !strings.Contains(log.String(), "worker="+tc.key) {
				t.Fatalf("no log line for the end of %s:\n%s", tc.key, log.String())
			}
		})
	}
}

// TestDestroyMarksItsWorkersEnd: Destroy takes the sandbox off the driver's
// list before it stops the worker, and the worker's end is still marked
// under it; a drained end and a resident host's sandbox leave none.
func TestDestroyMarksItsWorkersEnd(t *testing.T) {
	for _, tc := range []struct {
		name     string
		inst     *sandboxInstance
		stopEnds map[string]worker.WorkerEnd
		want     []string
	}{
		{name: "its own worker, killed", inst: &sandboxInstance{sandboxID: "sb-1"},
			stopEnds: map[string]worker.WorkerEnd{"sb-1": worker.WorkerEndKilled}, want: []string{"sb-1:killed"}},
		{name: "a warm slot it claimed, unwritten", inst: &sandboxInstance{sandboxID: "sb-1", workerKey: "warm-3", fromWarmPool: true},
			stopEnds: map[string]worker.WorkerEnd{"warm-3": worker.WorkerEndUnwritten}, want: []string{"sb-1:unwritten"}},
		{name: "a sandbox the driver does not list", stopEnds: map[string]worker.WorkerEnd{"sb-1": worker.WorkerEndKilled}, want: []string{"sb-1:killed"}},
		{name: "its own worker, drained", inst: &sandboxInstance{sandboxID: "sb-1"}},
		{name: "a resident host's sandbox", inst: &sandboxInstance{sandboxID: "sb-1", workerKey: "rh-a-0", fromResidentHost: true},
			stopEnds: map[string]worker.WorkerEnd{"rh-a-0": worker.WorkerEndKilled}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			d, sup, marks := gapDriver(t, new(bytes.Buffer))
			sup.stopEnds = tc.stopEnds
			if tc.inst != nil {
				d.byID["sb-1"] = tc.inst
			}
			if err := d.Destroy(context.Background(), &models.Sandbox{ID: "sb-1"}); err != nil {
				t.Fatalf("Destroy: %v", err)
			}
			if got := marks.list(); !slices.Equal(got, tc.want) {
				t.Fatalf("marks %v, want %v", got, tc.want)
			}
			d.mu.Lock()
			left := len(d.destroying)
			d.mu.Unlock()
			if left != 0 {
				t.Fatalf("Destroy left %d workers named for it", left)
			}
		})
	}
}

// TestWorkerEndWiring: both supervisors report to the driver; one that
// cannot (a test fake) is still taken; no recorder means the log alone.
func TestWorkerEndWiring(t *testing.T) {
	var log bytes.Buffer
	d := New(Config{RunDir: t.TempDir()}, slog.New(slog.NewTextHandler(&log, nil)))
	resident := &endingSupervisor{}
	d.SetResidentHostSupervisor(resident)
	d.SetWorkerSupervisor(&fakeSupervisor{})
	if resident.obs == nil {
		t.Fatal("the resident-host supervisor reports no ends to the driver")
	}
	d.byID["sb-9"] = &sandboxInstance{sandboxID: "sb-9", workerKey: "rh-a-0", fromResidentHost: true}
	resident.end("rh-a-0", worker.WorkerEndCrashed)
	if !strings.Contains(log.String(), "sandboxes=1") {
		t.Fatalf("log:\n%s", log.String())
	}
	marks := &gapMarks{}
	d.SetWorkerGapRecorder(marks.note)
	resident.end("rh-a-0", worker.WorkerEndQuarantined)
	if got := marks.list(); !slices.Equal(got, []string{"sb-9:quarantined"}) {
		t.Fatalf("marks %v", got)
	}
}
