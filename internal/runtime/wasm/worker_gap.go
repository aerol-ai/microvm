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
// before it first drops the ones past workerGapMarkEvery.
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
	d.markWorkerEnd(key, nil, end)
}

// markWorkerEnd is workerEnded for a worker that also served the sandboxes
// in also: an adopted worker this driver stopped itself (#2382), whose
// sandbox it read from the worker's record, not from a key it runs.
func (d *Driver) markWorkerEnd(key string, also []string, end worker.WorkerEnd) {
	now := workerGapClock()
	d.mu.Lock()
	note := d.workerGap
	served := append([]string(nil), also...)
	if id := d.destroying[key]; id != "" {
		served = append(served, id)
	}
	for id, inst := range d.byID {
		if d.workerKeyForInstance(id, inst) == key {
			served = append(served, id)
		}
	}
	served = append(served, d.residentServedBy(key, now)...)
	slices.Sort(served)
	served = slices.Compact(served)
	type gapMark struct {
		id    string
		cause worker.WorkerEnd
	}
	var mark []gapMark
	skipped := 0
	if note != nil {
		for _, id := range served {
			if !d.gapMarks.take(id, now, nil) {
				skipped++
				d.oweTrailingMark(id, end)
				continue
			}
			// This mark covers an end the limit skipped before it, so it
			// says the worse of the two causes.
			cause := end
			if owed := d.dropTrailingMark(id); owed != nil {
				cause = worseEnd(owed.cause, end)
			}
			mark = append(mark, gapMark{id, cause})
		}
	}
	// A worker's count of ends not logged goes with its log entry, so a
	// node whose workers come and go keeps none for a worker that is gone.
	// Those ends are still in aerolvm_wasm_worker_ended_undrained_total.
	logIt := d.gapLogs.take(key, now, d.forgetUnlogged)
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
	for _, m := range mark {
		note(m.id, string(m.cause))
	}
}

// The trailing mark (#2057). The limit lets one mark through per sandbox a
// minute, and before this an end it skipped had none: a sandbox whose
// worker ended twice in a minute showed one mark, the second end's loss
// none if it came after a review began. Now a skipped end leaves the
// sandbox owed one mark, written when its minute is up. Later skipped ends
// in that minute fold into it. A mark that gets through in the meantime
// covers it.
//
// The cost: one timer per sandbox that is owed a mark, never more, and
// only while it is owed. A sandbox is owed one only after a mark in the
// last minute and another end since. Destroy writes a sandbox's owed mark
// at once and stops its timer, so a sandbox that is gone holds none, and
// TakeWorkerGapMarks does the same for all of them before the audit log
// closes. So the timers are bounded by the sandboxes that run, each at
// most one, and at 100,000 sandboxes whose workers all ended twice in one
// minute that is 100,000 short timers for at most a minute
// (TestTrailingGapMarksAreBoundedAt100kSandboxes).

// workerGapMarksTrailing counts the marks written for ends the limit had
// skipped.
var workerGapMarksTrailing = expvar.NewInt("aerolvm_wasm_worker_gap_marks_trailing_total")

// workerGapAfter arms a trailing mark's timer; tests stand it in.
var workerGapAfter = func(d time.Duration, f func()) gapTimer { return time.AfterFunc(d, f) }

// gapTimer is the part of *time.Timer a trailing mark uses.
type gapTimer interface{ Stop() bool }

// trailingGapMark is a mark a sandbox is owed: the cause it is written
// with, and the timer that writes it.
type trailingGapMark struct {
	cause worker.WorkerEnd
	timer gapTimer
}

// oweTrailingMark has the sandbox owed a mark for an end the limit
// skipped. Under d.mu.
func (d *Driver) oweTrailingMark(id string, end worker.WorkerEnd) {
	if m := d.gapTrailing[id]; m != nil {
		m.cause = worseEnd(m.cause, end)
		return
	}
	if d.gapTrailing == nil {
		d.gapTrailing = make(map[string]*trailingGapMark)
	}
	wait := workerGapMarkEvery
	if last, ok := d.gapMarks.last[id]; ok {
		wait = last.Add(workerGapMarkEvery).Sub(workerGapClock())
	}
	m := &trailingGapMark{cause: end}
	m.timer = workerGapAfter(wait, func() { d.writeTrailingMark(id, m) })
	d.gapTrailing[id] = m
}

// worseEnd is the cause a mark for two ends says.
// worker_killed_writing says some records may be in the spill file; any
// other cause says they are lost, so it is the worse, and of two such the
// first stands.
func worseEnd(a, b worker.WorkerEnd) worker.WorkerEnd {
	if a == worker.WorkerEndKilledWriting {
		return b
	}
	return a
}

// dropTrailingMark stops and forgets the sandbox's owed mark. Under d.mu.
func (d *Driver) dropTrailingMark(id string) *trailingGapMark {
	m := d.gapTrailing[id]
	if m == nil {
		return nil
	}
	m.timer.Stop()
	delete(d.gapTrailing, id)
	return m
}

// writeTrailingMark is a trailing mark's timer: it writes the mark, unless
// a mark or a flush got there first.
func (d *Driver) writeTrailingMark(id string, m *trailingGapMark) {
	d.mu.Lock()
	if d.gapTrailing[id] != m {
		d.mu.Unlock()
		return
	}
	delete(d.gapTrailing, id)
	note := d.trailingMarkTaken(id)
	d.mu.Unlock()
	d.noteTrailing(note, id, m.cause)
}

// trailingMarkTaken starts the sandbox's next minute at the trailing mark,
// as a mark the limit let through would. Under d.mu.
func (d *Driver) trailingMarkTaken(id string) func(sandboxID, cause string) {
	if d.gapMarks.last == nil {
		d.gapMarks.last = make(map[string]time.Time)
	}
	d.gapMarks.last[id] = workerGapClock()
	return d.workerGap
}

func (d *Driver) noteTrailing(note func(sandboxID, cause string), id string, cause worker.WorkerEnd) {
	if note == nil {
		return
	}
	workerGapMarksTrailing.Add(1)
	note(id, string(cause))
}

// flushTrailingMark writes the sandbox's owed mark now, if it has one:
// Destroy calls it once the sandbox's worker is stopped, so no timer
// outlives its sandbox and the mark is not lost with it.
func (d *Driver) flushTrailingMark(id string) {
	d.mu.Lock()
	m := d.dropTrailingMark(id)
	var note func(sandboxID, cause string)
	if m != nil {
		note = d.trailingMarkTaken(id)
	}
	d.mu.Unlock()
	if m != nil {
		d.noteTrailing(note, id, m.cause)
	}
}

// TakeWorkerGapMarks hands over every owed mark, sandbox to cause, and
// stops their timers. sandboxd takes them before its audit log closes
// (service.Service.BeforeAuditSinkClose) and writes them itself
// (service.Service.NoteWasmWorkerGaps): the workers' ends happened, a
// timer after the close would write into a closed log, and so many marks
// at once must not go one Emit each, where a burst past the log's queue
// is kept only as a count. Each sandbox's next minute starts at the take,
// as at a written mark.
func (d *Driver) TakeWorkerGapMarks() map[string]string {
	d.mu.Lock()
	defer d.mu.Unlock()
	if len(d.gapTrailing) == 0 {
		return nil
	}
	owed := make(map[string]string, len(d.gapTrailing))
	for id := range d.gapTrailing {
		owed[id] = string(d.dropTrailingMark(id).cause)
		d.trailingMarkTaken(id)
	}
	workerGapMarksTrailing.Add(int64(len(owed)))
	return owed
}

// forgetUnlogged drops a worker's count of ends not logged. Under d.mu.
func (d *Driver) forgetUnlogged(key string) {
	delete(d.gapUnlogged, key)
}

// gapLimit lets one event through per name per workerGapMarkEvery. Under
// the driver's mu.
type gapLimit struct {
	last map[string]time.Time
	// A prune scans the whole map under d.mu. Once a mass crash put more
	// fresh names in it than workerGapPruneAt, a prune on every take made
	// n takes cost O(n²). So take prunes when the map has doubled since the
	// last prune (pruneAt), which costs O(1) a take amortised, or when a
	// window has passed since it (lastPrune), so names past it do not stay
	// long once the crashes stop: at most one full scan a minute.
	pruneAt   int
	lastPrune time.Time
	// scanned counts the names prunes visited; a test bounds it.
	scanned int
}

// take reports whether name may have an event at now, and if so counts
// it. A prune drops the names past their window and calls dropped, when
// set, with each, so the caller can drop what it keeps under that name.
func (l *gapLimit) take(name string, now time.Time, dropped func(name string)) bool {
	if l.last == nil {
		l.last = make(map[string]time.Time)
	}
	if last, ok := l.last[name]; ok && now.Sub(last) < workerGapMarkEvery {
		return false
	}
	if len(l.last) >= workerGapPruneAt && (len(l.last) >= l.pruneAt || now.Sub(l.lastPrune) >= workerGapMarkEvery) {
		for n, last := range l.last {
			l.scanned++
			if now.Sub(last) >= workerGapMarkEvery {
				delete(l.last, n)
				if dropped != nil {
					dropped(n)
				}
			}
		}
		l.pruneAt, l.lastPrune = 2*len(l.last), now
	}
	l.last[name] = now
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

// residentServedFor is how long a resident host still counts as serving a
// sandbox Destroy took off it (#2382). Destroy only asks the host to drop
// the instance: records of that sandbox the host could not write yet stay
// in its queue, and it retries them with a backoff of at most 30 s
// (workerEgressSpillBackoffMax in pkg/wasm/worker). If the host ends in
// that time, those records may be lost, and the sandbox is no longer in
// byID to be marked. Two backoffs: the retry that was due, and one more.
const residentServedFor = 2 * 30 * time.Second

// servedUntil is one sandbox a resident host served, and until when its
// end still marks it.
type servedUntil struct {
	sandboxID string
	until     time.Time
}

// rememberResidentServed has the resident host key mark sandboxID too,
// for residentServedFor, when it ends. Under d.mu. Entries leave on the
// host's next end or the next remember past their time, and the whole map
// is swept at most once a window, so it holds only the sandboxes destroyed
// in about the last two windows.
func (d *Driver) rememberResidentServed(key, sandboxID string, now time.Time) {
	if d.residentServed == nil {
		d.residentServed = make(map[string][]servedUntil)
	}
	if now.Sub(d.residentServedSwept) >= residentServedFor {
		for k := range d.residentServed {
			d.liveResidentServed(k, now)
		}
		d.residentServedSwept = now
	}
	d.residentServed[key] = append(d.liveResidentServed(key, now), servedUntil{sandboxID: sandboxID, until: now.Add(residentServedFor)})
}

// residentServedBy lists the sandboxes Destroy took off the resident host
// key within residentServedFor. Under d.mu.
func (d *Driver) residentServedBy(key string, now time.Time) []string {
	list := d.liveResidentServed(key, now)
	ids := make([]string, 0, len(list))
	for _, s := range list {
		ids = append(ids, s.sandboxID)
	}
	return ids
}

// liveResidentServed drops key's entries past their time and returns the
// rest. Entries are in time order, so the past ones are a prefix. Under
// d.mu.
//
// The prefix goes by reslicing. A copy of the rest on every drop made a
// steady stream of deletes on one host cost each call the whole list, and
// the stream the square of it, under d.mu (#2449). The rest is copied only
// once it fills less than half of what is left of its array, so the
// dropped part's memory is given back after a burst, and each copy is paid
// for by at least as many drops as it copies.
func (d *Driver) liveResidentServed(key string, now time.Time) []servedUntil {
	list := d.residentServed[key]
	i := 0
	for i < len(list) && !now.Before(list[i].until) {
		i++
	}
	if i == len(list) {
		delete(d.residentServed, key)
		return nil
	}
	if i > 0 {
		// Cleared, so the array does not hold the dropped ids alive.
		clear(list[:i])
		list = list[i:]
		if len(list) < cap(list)/2 {
			list = slices.Clone(list)
		}
		d.residentServed[key] = list
	}
	return list
}
