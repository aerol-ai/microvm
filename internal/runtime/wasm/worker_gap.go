package wasm

import (
	"expvar"
	"slices"
	"time"

	"github.com/aerol-ai/microvm/pkg/wasm/worker"
)

// workerGapMarkEvery is the least time between two marks under one
// sandbox, and between two log lines for one worker. A mark is written
// past the sandbox's audit budget (the budget would refuse it when it
// matters most), so this bounds what a worker that serves and then
// crashes in a loop can write: the supervisor respawns it at once. One
// mark already says "records may be missing here"; more in the same
// minute add nothing a reviewer can use.
const workerGapMarkEvery = time.Minute

// workerGapMarksSkipped counts the marks not written because the sandbox
// had one within workerGapMarkEvery. Every end, marked or not, is also in
// aerolvm_wasm_worker_ended_undrained_total.
var workerGapMarksSkipped = expvar.NewInt("aerolvm_wasm_worker_gap_marks_skipped_total")

// workerGapClock is the mark limit's clock; tests set it.
var workerGapClock = time.Now

// workerGapPruneAt is how many sandboxes or workers the mark limit keeps
// before it drops the ones past workerGapMarkEvery.
const workerGapPruneAt = 1024

// workerEndObserver is the part of worker.Supervisor that reports a worker
// that ended without writing the egress records it held (#2335). Optional,
// so test fakes without it still work.
type workerEndObserver interface {
	SetEndObserver(func(key string, end worker.WorkerEnd))
}

// SetWorkerGapRecorder sets where the driver marks a possible gap in a
// sandbox's egress records: once under each sandbox a worker served, when
// that worker ended without writing the records it held (#2335). sandboxd
// wires the audit log's (service.Service.NoteWasmWorkerGap).
func (d *Driver) SetWorkerGapRecorder(note func(sandboxID, cause string)) {
	d.mu.Lock()
	d.workerGap = note
	d.mu.Unlock()
}

// observeWorkerEnds has s report its workers' undrained ends to the driver.
func (d *Driver) observeWorkerEnds(s WorkerSupervisor) {
	if o, ok := s.(workerEndObserver); ok {
		o.SetEndObserver(d.workerEnded)
	}
}

// workerEnded marks one worker's undrained end under each sandbox it
// served: the one Destroy is stopping it for (destroying), and every
// instance the driver runs on it (a resident host runs many). A warm slot
// no sandbox claimed, and a resident host reaped idle, served none and
// leave no mark, only the log line.
//
// It reads the instance map under d.mu: the supervisor calls it before
// Stop returns, and no driver path holds d.mu across a Stop.
func (d *Driver) workerEnded(key string, end worker.WorkerEnd) {
	now := workerGapClock()
	d.mu.Lock()
	note := d.workerGap
	var served []string
	if id := d.destroying[key]; id != "" {
		served = append(served, id)
	}
	for id, inst := range d.byID {
		if d.workerKeyForInstance(id, inst) == key {
			served = append(served, id)
		}
	}
	slices.Sort(served)
	served = slices.Compact(served)
	var mark []string
	skipped := 0
	if note != nil {
		for _, id := range served {
			if !d.gapMarks.take(id, now) {
				skipped++
				continue
			}
			mark = append(mark, id)
		}
	}
	logIt := d.gapLogs.take(key, now)
	var unlogged int
	if logIt {
		unlogged = d.gapUnlogged[key]
		delete(d.gapUnlogged, key)
	} else {
		if d.gapUnlogged == nil {
			d.gapUnlogged = make(map[string]int)
		}
		d.gapUnlogged[key]++
	}
	d.mu.Unlock()
	workerGapMarksSkipped.Add(int64(skipped))
	if logIt && d.logger != nil {
		d.logger.Warn("wasm worker ended without writing the egress records it held; records may be missing",
			"worker", key, "cause", string(end), "sandboxes", len(served), "marks_skipped", skipped,
			"ends_not_logged", unlogged)
	}
	for _, id := range mark {
		note(id, string(end))
	}
}

// gapLimit lets one event through per name per workerGapMarkEvery. Under
// the driver's mu.
type gapLimit map[string]time.Time

// take reports whether name may have an event at now, and if so counts
// it. Names past the window are dropped once the map grows, so it holds
// about as many names as had an event in the last minute.
func (l *gapLimit) take(name string, now time.Time) bool {
	if *l == nil {
		*l = make(gapLimit)
	}
	if last, ok := (*l)[name]; ok && now.Sub(last) < workerGapMarkEvery {
		return false
	}
	if len(*l) >= workerGapPruneAt {
		for n, last := range *l {
			if now.Sub(last) >= workerGapMarkEvery {
				delete(*l, n)
			}
		}
	}
	(*l)[name] = now
	return true
}

// beginDestroyStop keeps sandboxID as the sandbox the worker at key serves
// while Destroy stops it: Destroy takes the instance off byID first, and
// the worker's end is still that sandbox's to mark. Called under d.mu;
// the returned func, called after Stop, lets go.
func (d *Driver) beginDestroyStop(key, sandboxID string) (done func()) {
	if d.destroying == nil {
		d.destroying = make(map[string]string)
	}
	d.destroying[key] = sandboxID
	return func() {
		d.mu.Lock()
		if d.destroying[key] == sandboxID {
			delete(d.destroying, key)
		}
		d.mu.Unlock()
	}
}
