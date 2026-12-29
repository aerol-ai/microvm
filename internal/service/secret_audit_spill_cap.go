package service

import (
	"expvar"
	"fmt"
	"log/slog"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/aerol-ai/microvm/pkg/auditlog"
	"github.com/aerol-ai/microvm/pkg/wasm/worker"
	"golang.org/x/sys/unix"
)

// The total cap on the WASM workers' audit spill folders (#2336).
//
// Each worker keeps its own spill file under auditlog.WorkerSpillMaxBytes,
// but nothing bounded how many folders there are, and the cap is the
// worker's own: a worker whose guest escaped the engine can write past it,
// write other files, or keep its lock so the drain never claims its file.
// So sandboxd sizes the folders itself, at start and every
// workerSpillCapEvery, and acts on two rules:
//
//   - A folder no worker that keeps the rules could leave is broken: a
//     spill file over the per-worker cap, or anything but the spill file
//     and its empty lock. Its worker is quarantined first
//     (worker.QuarantineSpillFolder): killed, so it writes no more and
//     frees what it holds open, and its sandbox fails closed until it is
//     started again. Then its spill file over the cap is removed unread
//     (one spill_too_large gap), and what else is in it is removed, a
//     bounded amount per pass. This happens whatever the total.
//   - Past the node's total cap (SB_AUDIT_WASM_SPILL_MAX_BYTES), the
//     largest spill files go unread, one spill_total_cap gap each, until
//     the total is under workerSpillCapLowPercent of the cap. These are
//     workers that kept the rules through a long outage of the ingest:
//     none is stopped. This rule waits until the drain has read what the
//     outage left (it once found nothing to read), or workerSpillCapGrace
//     after the start, and never acts on the start pass: the drain takes
//     one file a second when idle, and the files it would read soon are
//     not to be dropped. While it waits, each worker's own cap holds.
//
// The pass at start runs before the daemon takes the running workers
// over, so the worker of a folder it finds broken is often not known yet.
// Such a folder is kept and its worker sought again on each pass, until
// the daemon says the workers are taken over (one more pass then runs at
// once) or workerSpillCapGrace has passed. A broken folder is logged when
// it is found, worker or none.
//
// The walk sizes the folders with no lock held: on a node with thousands
// of workers it is thousands of directory reads, and the audit writer
// must not wait on them. The cut runs on the writer goroutine under
// spillMu (cutWorkerSpill), like a claim, so the two never race: it sizes
// each chosen spill file again and chains every gap, durably, before it
// removes any file. A crash between the two chains the gaps again on the
// next pass. The quarantine is a call to the root helper in privilege
// mode split, so it runs off the writer, at most one per folder.
//
// What it does not do: the pass runs only while sandboxd runs, and
// workers outlive sandboxd, so during an outage only each worker's own
// cap holds. The root folder, which every worker kept root shares, is cut
// but stops no worker: its file is no one worker's. A retired folder's
// worker is already stopped: it is cut only.

const (
	// workerSpillCapEvery is how often the cap pass sizes the folders. A
	// worker that keeps the rules adds at most its cap between passes.
	workerSpillCapEvery = 10 * time.Second
	// workerSpillCapLowPercent is where a cut at the total cap stops, so
	// the next pass, with the workers still spilling, does not cut again
	// at once.
	workerSpillCapLowPercent = 90
	// workerSpillQuarantineWait bounds how long a pass waits for one
	// quarantine. The call itself is bounded by the root helper client's
	// network timeout; a pass that stops waiting leaves it running and
	// starts no second one for that folder until it returns.
	workerSpillQuarantineWait = 5 * time.Second
	// secretAuditReasonSpillTotalCap marks the gap the cap chains for a
	// worker's spill file it removes unread because the node's folders
	// are over SB_AUDIT_WASM_SPILL_MAX_BYTES.
	secretAuditReasonSpillTotalCap = "spill_total_cap"
	// workerSpillCapGrace bounds two waits after the start: for the drain
	// to read what an outage left, before the total rule acts; and for the
	// daemon to take the running workers over, while a broken folder's
	// worker is sought again. At the drain's slowest, one file a second,
	// it reads about 600 full files in that time.
	workerSpillCapGrace = 10 * time.Minute
	// workerSpillRemoveBudget bounds the entries one pass removes from
	// broken folders, so a worker that keeps adding files cannot hold the
	// pass (and Close) in one folder.
	workerSpillRemoveBudget = 4096
	// workerSpillPendingMax bounds the broken folders kept for a worker
	// not found yet.
	workerSpillPendingMax = 4096
)

var (
	// auditWorkerSpillBytes is what the last pass found in the folders,
	// less what it removed.
	auditWorkerSpillBytes = expvar.NewInt("aerolvm_audit_worker_spill_bytes")
	// auditWorkerSpillCutTotal counts folders the cap pass cut, for either
	// rule, and auditWorkerSpillCutBytesTotal what it removed from them.
	// Each cut that dropped records is one gap in the chain and a warning.
	auditWorkerSpillCutTotal      = expvar.NewInt("aerolvm_audit_worker_spill_cut_total")
	auditWorkerSpillCutBytesTotal = expvar.NewInt("aerolvm_audit_worker_spill_cut_bytes_total")
	// auditWorkerSpillQuarantinedTotal counts workers quarantined for
	// their spill folder: each is a worker that broke the rules.
	auditWorkerSpillQuarantinedTotal = expvar.NewInt("aerolvm_audit_worker_spill_quarantined_total")
)

// quarantineSpillFolder is worker.QuarantineSpillFolder (a test swaps it).
var quarantineSpillFolder = worker.QuarantineSpillFolder

// spillFolder is one folder of the workers' spill root as a pass sized it.
type spillFolder struct {
	name  string // "" is the root folder
	bytes int64  // every entry, a link or folder counted as itself
	spill int64  // the spill file's size; 0 when it has none
	// foreign are the entries no worker writes, and foreignBytes their
	// size: anything but a plain spill file and an empty plain lock. The
	// root folder's own folders are the workers' and not among them.
	foreign      []string
	foreignBytes int64
}

// broken is why no worker that keeps the rules could leave f, "" when one
// could.
func (f spillFolder) broken() string {
	var why []string
	if f.spill > auditlog.WorkerSpillMaxBytes {
		why = append(why, spillOverCap(f.spill))
	}
	if len(f.foreign) > 0 {
		why = append(why, fmt.Sprintf("%d entries a worker never writes", len(f.foreign)))
	}
	return strings.Join(why, " and ")
}

// spillOverCap is the broken rule for a spill file of size bytes, over the
// per-worker cap. The pass and the drain (drainedOverCap) say it alike.
func spillOverCap(size int64) string {
	return fmt.Sprintf("a spill file of %d bytes, over the %d-byte cap", size, auditlog.WorkerSpillMaxBytes)
}

// spillQuarantineWhy is why the worker of a folder that holds broken is
// quarantined.
func spillQuarantineWhy(broken string) string {
	return "its audit spill folder holds " + broken
}

// spillFolderOwnWorker is whether label is a live worker's own folder, the
// only kind whose worker a break stops: the root folder, which every worker
// kept root shares, is no one worker's, and a retired folder's worker is
// already stopped.
func spillFolderOwnWorker(label string) bool {
	return label != "" && !strings.HasPrefix(label, auditlog.WorkerSpillRetiredPrefix)
}

// sizeWorkerSpill sizes every folder under root, with no link followed
// and no lock taken. A folder sandboxd may not read is left out: the
// drain says so (claimSpillFrom).
func sizeWorkerSpill(root string) ([]spillFolder, int64) {
	entries, err := os.ReadDir(root)
	if err != nil {
		return nil, 0
	}
	top := spillFolder{}
	folders := make([]spillFolder, 0, len(entries)+1)
	total := int64(0)
	for _, e := range entries {
		if e.IsDir() {
			f, ok := sizeSpillFolder(filepath.Join(root, e.Name()), e.Name())
			if ok {
				folders = append(folders, f)
				total += f.bytes
			}
			continue
		}
		sizeSpillEntry(&top, e, false)
	}
	total += top.bytes
	return append(folders, top), total
}

// sizeSpillFolder sizes one worker's folder.
func sizeSpillFolder(dir, name string) (spillFolder, bool) {
	entries, err := os.ReadDir(dir)
	if err != nil {
		return spillFolder{}, false
	}
	f := spillFolder{name: name}
	for _, e := range entries {
		sizeSpillEntry(&f, e, true)
	}
	return f, true
}

// sizeSpillEntry adds one entry of f. In a worker's folder anything but a
// plain spill file, an empty plain lock and an empty plain stop file is
// foreign. In the root folder, sandboxd's own, a file that is none of
// these is counted but left alone.
func sizeSpillEntry(f *spillFolder, e os.DirEntry, worker bool) {
	st, err := e.Info()
	if err != nil {
		return
	}
	f.bytes += st.Size()
	switch e.Name() {
	case auditlog.SpillFileName:
		if plainSpillFile(st) {
			f.spill = st.Size()
			return
		}
	case auditlog.LockFileName:
		if plainSpillFile(st) && st.Size() == 0 {
			return
		}
	default:
		// A stopping worker keeps one empty stop file here (#2057) until
		// Supervisor.Stop reads and removes it, after the worker exits.
		// Read as foreign, a pass in that window would quarantine the
		// worker in its last write and remove the file Stop reads. Only
		// the three names, and only empty: a stop file with bytes in it,
		// a link or a folder stays foreign.
		if auditlog.IsWorkerStopFile(e.Name()) && plainSpillFile(st) && st.Size() == 0 {
			return
		}
	}
	if worker {
		f.foreign = append(f.foreign, e.Name())
		f.foreignBytes += st.Size()
	}
}

// spillCut is one folder a pass cuts.
type spillCut struct {
	name string
	// reason is the gap chained for its spill file, which goes unread;
	// "" when the spill file stays (a folder broken only by what else is
	// in it: the drain still reads the file, line by line, as ever).
	reason string
	// spill is the spill file's size: what the pass saw, then what the
	// writer removed (0 when it removed none).
	spill int64
	// foreign is what else goes, and foreignBytes its size.
	foreign      []string
	foreignBytes int64
	// broken is why the folder's worker is quarantined, "" for none.
	broken string
}

// planSpillCuts picks the folders a pass cuts from what it sized: every
// broken one, then, while the rest are over max, the largest spill files
// first, down to workerSpillCapLowPercent of max. after is the total the
// cuts leave.
func planSpillCuts(folders []spillFolder, total, max int64) (cuts []spillCut, after int64) {
	after = total
	var kept []spillFolder
	for _, f := range folders {
		why := f.broken()
		if why == "" {
			if f.spill > 0 {
				kept = append(kept, f)
			}
			continue
		}
		c := spillCut{name: f.name, foreign: f.foreign, foreignBytes: f.foreignBytes, broken: why}
		after -= f.foreignBytes
		if f.spill > auditlog.WorkerSpillMaxBytes {
			c.reason, c.spill = secretAuditReasonSpillTooLarge, f.spill
			after -= f.spill
		} else if f.spill > 0 {
			kept = append(kept, f)
		}
		cuts = append(cuts, c)
	}
	if max <= 0 || after <= max {
		return cuts, after
	}
	low := max / 100 * workerSpillCapLowPercent
	sort.Slice(kept, func(i, j int) bool {
		if kept[i].spill != kept[j].spill {
			return kept[i].spill > kept[j].spill
		}
		return kept[i].name < kept[j].name
	})
	for _, f := range kept {
		if after <= low {
			break
		}
		cuts = append(cuts, spillCut{name: f.name, reason: secretAuditReasonSpillTotalCap, spill: f.spill})
		after -= f.spill
	}
	return cuts, after
}

// spillCapReq asks the writer goroutine to cut (cutWorkerSpill).
type spillCapReq struct {
	cuts []spillCut
	done chan []spillCut
}

// spillCap is the cap pass's state, the cap goroutine's alone but for
// quarantining, which the quarantine goroutines share.
type spillCap struct {
	root string
	max  int64
	// req carries a pass's cuts to the writer goroutine; stop ends the
	// cap goroutine, which closes done.
	req  chan spillCapReq
	stop chan struct{}
	done chan struct{}
	// stuck names the entries the pass could not remove, warned about
	// once each.
	stuck map[string]struct{}
	// quarantining names the folders whose quarantine is in flight.
	// pending holds the broken folders whose quarantine found no worker
	// yet (folder to why), sought again on each pass. settled holds the
	// folders whose quarantine is done, a worker stopped or none found
	// after adoption: no further call until the folder is clean again.
	mu           sync.Mutex
	quarantining map[string]bool
	pending      map[string]string
	settled      map[string]bool
	// said holds the folders found broken and logged, until they are
	// clean again (the cap goroutine's alone).
	said map[string]bool
	// adopted is closed once the daemon has taken the running workers
	// over (spillCapWorkersAdopted).
	adopted     chan struct{}
	adoptedOnce sync.Once
	// caughtUp is set once the drain finds nothing to read (drainSpill,
	// on the writer goroutine).
	caughtUp atomic.Bool
	// started is when the cap was built, passes how many passes ran (the
	// cap goroutine's alone).
	started time.Time
	passes  int
	// every, wait and grace are workerSpillCapEvery,
	// workerSpillQuarantineWait and workerSpillCapGrace (tests shorten
	// them).
	every, wait, grace time.Duration
}

// newSpillCap builds the cap for the workers' spill root; nil for no cap.
func newSpillCap(spillPath string, max int64, every time.Duration) *spillCap {
	if max <= 0 || spillPath == "" {
		return nil
	}
	if every <= 0 {
		every = workerSpillCapEvery
	}
	return &spillCap{
		root: filepath.Dir(spillPath), max: max,
		req: make(chan spillCapReq), stop: make(chan struct{}), done: make(chan struct{}),
		stuck: map[string]struct{}{}, quarantining: map[string]bool{},
		pending: map[string]string{}, settled: map[string]bool{}, said: map[string]bool{},
		adopted: make(chan struct{}), started: time.Now(),
		every: every, wait: workerSpillQuarantineWait, grace: workerSpillCapGrace,
	}
}

// spillCapWorkersAdopted tells the cap that the daemon has taken the
// running WASM workers over: a broken folder's worker not found by now
// is not running.
func (s *fileAuditSink) spillCapWorkersAdopted() {
	if s == nil || s.spillCap == nil {
		return
	}
	c := s.spillCap
	c.adoptedOnce.Do(func() { close(c.adopted) })
}

// spillCapWorkersAdopted is the sink's, for the Service's adoption.
func (s *Service) spillCapWorkersAdopted() {
	s.ensureSecretAuditSink()
	if fs, ok := s.secretAudit.(*fileAuditSink); ok {
		fs.spillCapWorkersAdopted()
	}
}

// isAdopted reports whether the daemon has taken the workers over.
func (c *spillCap) isAdopted() bool {
	if c.adopted == nil {
		return false
	}
	select {
	case <-c.adopted:
		return true
	default:
		return false
	}
}

// pastGrace reports whether workerSpillCapGrace has passed since start.
func (c *spillCap) pastGrace() bool {
	return time.Since(c.started) >= c.grace
}

// totalCapOn reports whether this pass may cut at the total: never the
// start pass, then once the drain has caught up or the grace has passed.
func (c *spillCap) totalCapOn() bool {
	return c.passes > 0 && (c.caughtUp.Load() || c.pastGrace())
}

// startSpillCap starts the cap goroutine, once the writer runs to take its
// cuts.
func (s *fileAuditSink) startSpillCap() {
	if s.spillCap != nil {
		go s.spillCap.run()
	}
}

// stopSpillCap ends the cap goroutine and waits for it. It does not wait
// for a quarantine in flight: that call ends on its own timeout.
func (s *fileAuditSink) stopSpillCap() {
	if s.spillCap == nil {
		return
	}
	close(s.spillCap.stop)
	<-s.spillCap.done
}

func (c *spillCap) run() {
	defer close(c.done)
	t := time.NewTicker(c.every)
	defer t.Stop()
	adopted := c.adopted
	for {
		c.pass()
		select {
		case <-t.C:
		case <-adopted:
			// The workers are taken over: seek a pending folder's worker
			// at once, not on the next tick.
			adopted = nil
		case <-c.stop:
			return
		}
	}
}

// pass sizes the folders and picks the cuts (planSpillCuts), stops the
// worker of each broken folder, has the writer cut, then removes what else
// a broken folder holds. It has no handle on the sink: it cannot take
// spillMu or write a record itself, only hand the writer its cuts on
// c.req.
func (c *spillCap) pass() {
	folders, total := sizeWorkerSpill(c.root)
	limit := int64(0)
	if c.totalCapOn() {
		limit = c.max
	}
	c.passes++
	cuts, _ := planSpillCuts(folders, total, limit)
	// The worker first: one that keeps writing must not keep the pass
	// busy in its folder, nor write on while its folder is cut.
	c.stopBroken(cuts)
	if len(cuts) == 0 {
		auditWorkerSpillBytes.Set(total)
		return
	}
	req := spillCapReq{cuts: cuts, done: make(chan []spillCut, 1)}
	select {
	case c.req <- req:
	case <-c.stop:
		return
	}
	select {
	case cuts = <-req.done:
	case <-c.stop:
		return
	}
	removed := int64(0)
	budget := removeBudget{left: workerSpillRemoveBudget, stop: c.stop}
	for _, cut := range cuts {
		if cut.broken == "" {
			removed += cut.spill
			continue
		}
		gone := c.removeForeign(cut, &budget)
		if cut.spill == 0 && gone > 0 {
			// Only its other entries went: still a cut folder.
			auditWorkerSpillCutTotal.Add(1)
		}
		removed += cut.spill + gone
	}
	auditWorkerSpillBytes.Set(max(total-removed, 0))
}

// stopBroken logs each folder found broken, and quarantines the worker of
// each one that is a live worker's own, with the folders still kept for a
// worker not found yet. The calls run together, at most one per folder,
// and the pass waits for them no longer than c.wait.
func (c *spillCap) stopBroken(cuts []spillCut) {
	why := map[string]string{}
	broken := map[string]bool{}
	for _, cut := range cuts {
		if cut.broken == "" {
			continue
		}
		broken[cut.name] = true
		if !c.said[cut.name] {
			slog.Warn("audit drain: a WASM worker spill folder breaks the spill rules",
				"folder", cut.name, "sandbox", labelSandbox(cut.name), "why", cut.broken)
		}
		if !spillFolderOwnWorker(cut.name) {
			continue
		}
		why[cut.name] = spillQuarantineWhy(cut.broken)
	}
	c.said = broken
	c.mu.Lock()
	for label := range c.settled {
		if !broken[label] {
			delete(c.settled, label)
		}
	}
	for label, w := range c.pending {
		if _, ok := why[label]; !ok {
			why[label] = w
		}
	}
	for label := range why {
		if c.settled[label] {
			delete(why, label)
		}
	}
	c.mu.Unlock()
	labels := make([]string, 0, len(why))
	for label := range why {
		labels = append(labels, label)
	}
	sort.Strings(labels)
	var calls []<-chan struct{}
	for _, label := range labels {
		if done := c.startQuarantine(label, why[label]); done != nil {
			calls = append(calls, done)
		}
	}
	c.waitQuarantines(calls)
}

// spillCapReq is the writer's cap request channel; nil (no cap) blocks.
func (s *fileAuditSink) spillCapReq() chan spillCapReq {
	if s.spillCap == nil {
		return nil
	}
	return s.spillCap.req
}

// removeForeign removes what else a broken folder holds, within budget
// (removeAt), and returns its size once all of it is gone. In privilege
// mode split sandboxd cannot empty a folder the worker made and shut:
// that is warned about once and tried again on the next pass. What the
// budget leaves is removed on the next passes.
func (c *spillCap) removeForeign(cut spillCut, budget *removeBudget) int64 {
	if len(cut.foreign) == 0 {
		return 0
	}
	dir := filepath.Join(c.root, cut.name)
	fd, err := unix.Open(dir, unix.O_RDONLY|unix.O_DIRECTORY|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0)
	if err != nil {
		c.sayStuck(dir, cut.name, "", err)
		return 0
	}
	defer func() { _ = unix.Close(fd) }()
	all := true
	for _, name := range cut.foreign {
		path := filepath.Join(dir, name)
		done, err := removeAt(fd, name, budget)
		switch {
		case err != nil:
			all = false
			c.sayStuck(path, cut.name, name, err)
		case !done:
			all = false
			if _, said := c.stuck[dir]; !said {
				c.stuck[dir] = struct{}{}
				slog.Warn("audit drain: removing what a broken WASM worker spill folder holds goes on next pass",
					"folder", cut.name, "sandbox", labelSandbox(cut.name), "per_pass", workerSpillRemoveBudget)
			}
		default:
			delete(c.stuck, path)
		}
	}
	if !all {
		return 0
	}
	delete(c.stuck, dir)
	auditWorkerSpillCutBytesTotal.Add(cut.foreignBytes)
	return cut.foreignBytes
}

// sayStuck warns once about an entry of a broken folder that will not go.
func (c *spillCap) sayStuck(path, folder, entry string, err error) {
	if _, said := c.stuck[path]; said {
		return
	}
	c.stuck[path] = struct{}{}
	auditWorkerSpillStuckTotal.Add(1)
	slog.Warn("audit drain: an entry in a broken WASM worker spill folder cannot be removed; tried again on later passes",
		"folder", folder, "sandbox", labelSandbox(folder), "entry", entry, "error", err)
}

// drainedOverCap hands the cap a worker folder whose segment the drain
// claimed over the per-worker cap and removed unread, with its gap chained
// (#2635). The drain lists the folders about once a second and the pass
// runs every 10 s, so the drain mostly takes such a file before any pass
// sizes it: the worker that wrote it was then never stopped. Its worker is
// quarantined as a pass would quarantine it, for the same reason, by the
// same call.
//
// The drain runs on the audit writer, holding spillMu (the audit file lock
// and the folder's lock are free by then). So it only starts the call,
// which takes c.mu for a moment, and never waits for it: a stop may take
// the root helper's whole timeout, and every audit write on the node would
// wait with it. A call in flight for the folder is not started again.
//
// A settled folder is not skipped: a pass settles a folder until it finds
// it clean, and the drain has just removed what broke it, so a worker
// started again in that folder would never be stopped. A second call for a
// worker stopped already stops none, as a pass's would.
//
// Nil (no cap): the drain's gap and warning are all, as before.
func (c *spillCap) drainedOverCap(label string, size int64) {
	if c == nil || !spillFolderOwnWorker(label) {
		return
	}
	_ = c.startQuarantine(label, spillQuarantineWhy(spillOverCap(size)))
}

// quarantine quarantines the worker of the folder label off the writer, at
// most one call per folder in flight, and waits for it no longer than
// c.wait, or until the cap goroutine stops.
func (c *spillCap) quarantine(label, why string) {
	if done := c.startQuarantine(label, why); done != nil {
		c.waitQuarantines([]<-chan struct{}{done})
	}
}

// startQuarantine starts the quarantine call for label, nil when one is in
// flight. A call that stops no worker keeps the folder pending, to be
// sought again, until the workers are taken over or the grace has passed;
// then the folder is settled with no worker stopped.
func (c *spillCap) startQuarantine(label, why string) <-chan struct{} {
	c.mu.Lock()
	if c.quarantining == nil {
		c.quarantining = map[string]bool{}
	}
	if c.quarantining[label] {
		c.mu.Unlock()
		return nil
	}
	c.quarantining[label] = true
	c.mu.Unlock()
	done := make(chan struct{})
	// Read here, not in the goroutine: the drain waits for no call it
	// starts, so only the caller's goroutine orders the read before a
	// test swaps the function back.
	call := quarantineSpillFolder
	go func() {
		defer close(done)
		// Taken before the call: a worker adopted after it started may
		// not be in the call's view.
		final := c.isAdopted() || c.pastGrace()
		n := call(label, labelSandbox(label), why)
		c.mu.Lock()
		delete(c.quarantining, label)
		if c.pending == nil {
			c.pending, c.settled = map[string]string{}, map[string]bool{}
		}
		_, wasPending := c.pending[label]
		switch {
		case n > 0:
			delete(c.pending, label)
			c.settled[label] = true
		case final:
			delete(c.pending, label)
			c.settled[label] = true
		case wasPending || len(c.pending) < workerSpillPendingMax:
			c.pending[label] = why
		}
		c.mu.Unlock()
		switch {
		case n > 0:
			auditWorkerSpillQuarantinedTotal.Add(int64(n))
			slog.Warn("audit drain: a WASM worker broke the spill rules; it is quarantined: stopped, and its sandbox fails closed until it is started again",
				"folder", label, "sandbox", labelSandbox(label), "why", why)
		case final:
			slog.Warn("audit drain: no running WASM worker has this broken spill folder; none stopped",
				"folder", label, "sandbox", labelSandbox(label), "why", why)
		}
	}()
	return done
}

// waitQuarantines waits for the calls together, no longer than c.wait, or
// until the cap goroutine stops.
func (c *spillCap) waitQuarantines(calls []<-chan struct{}) {
	if len(calls) == 0 {
		return
	}
	timeout := time.After(c.wait)
	for _, done := range calls {
		select {
		case <-done:
		case <-timeout:
			slog.Warn("audit drain: quarantining a WASM worker for its spill folder is taking long; the next pass starts no second one",
				"waited", c.wait)
			return
		case <-c.stop:
			return
		}
	}
}

// cutWorkerSpill is a pass's cut, on the writer goroutine under spillMu,
// so a claim cannot take a file between its size and its removal. It
// sizes each spill file to go again, skips one the drain took or that is
// no longer over the per-worker cap where that was the reason, chains a
// gap for every other one in one durable batch, and only then removes
// them. It returns the cuts with what was removed: a cut whose gap could
// not be written removes nothing. Nothing here waits on a worker: it
// takes no worker's lock, as one that escaped its engine could keep it.
func (s *fileAuditSink) cutWorkerSpill(cuts []spillCut) []spillCut {
	s.spillMu.Lock()
	defer s.spillMu.Unlock()
	root := filepath.Dir(s.workerSpillPath)
	var gaps []SecretAuditEvent
	var drop []int
	now := time.Now().UTC()
	for i := range cuts {
		c := &cuts[i]
		size := c.spill
		c.spill = 0
		if c.reason == "" {
			continue
		}
		st, err := os.Lstat(filepath.Join(root, c.name, auditlog.SpillFileName))
		if err != nil || !plainSpillFile(st) || st.Size() == 0 {
			continue
		}
		if c.reason == secretAuditReasonSpillTooLarge && st.Size() <= auditlog.WorkerSpillMaxBytes {
			continue
		}
		if c.reason == secretAuditReasonSpillTotalCap && st.Size() < size {
			// Not the file the pass sized: the drain took that one, and a
			// worker has begun another since. It is no longer the largest.
			continue
		}
		c.spill = st.Size()
		gaps = append(gaps, SecretAuditEvent{
			Time:    now,
			Result:  secretAuditResultGap,
			Reason:  c.reason,
			Kind:    secretAuditKindGap,
			Dropped: 1,
		})
		drop = append(drop, i)
	}
	if len(gaps) == 0 {
		return cuts
	}
	// The gaps name no sandbox: every sandbox's page shows a node gap, so
	// a name would show one tenant's sandbox to all. The log names it.
	if err := s.writeEventBatch(gaps, true, false); err != nil {
		slog.Warn("audit drain: the gaps for WASM spill files over a cap could not be written; nothing removed, tried again on the next pass", "error", err)
		for _, i := range drop {
			cuts[i].spill = 0
		}
		return cuts
	}
	for _, i := range drop {
		c := &cuts[i]
		path := filepath.Join(root, c.name, auditlog.SpillFileName)
		if err := os.Remove(path); err != nil && !os.IsNotExist(err) {
			slog.Warn("audit drain: a WASM spill file over a cap could not be removed after its gap; tried again on the next pass",
				"folder", c.name, "sandbox", labelSandbox(c.name), "error", err)
			c.spill = 0
			continue
		}
		auditWorkerSpillCutTotal.Add(1)
		auditWorkerSpillCutBytesTotal.Add(c.spill)
		if c.reason == secretAuditReasonSpillTooLarge {
			auditSpillTooLargeTotal.Add(1)
			auditSpillTooLargeBytesTotal.Add(c.spill)
		}
		slog.Warn("audit drain: a WASM worker's spill file removed unread, one gap chained",
			"reason", c.reason, "folder", c.name, "sandbox", labelSandbox(c.name), "bytes", c.spill,
			"max_bytes", s.spillCapMax(), "worker_max_bytes", auditlog.WorkerSpillMaxBytes)
	}
	return cuts
}

// spillCapMax is the total cap, 0 for none.
func (s *fileAuditSink) spillCapMax() int64 {
	if s.spillCap == nil {
		return 0
	}
	return s.spillCap.max
}
