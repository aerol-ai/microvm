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
	"time"

	"github.com/aerol-ai/microvm/pkg/auditlog"
	"github.com/aerol-ai/microvm/pkg/wasm/worker"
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
//     and its empty lock. Its spill file over the cap is removed unread
//     (one spill_too_large gap), what else is in it is removed, and its
//     worker is quarantined (worker.QuarantineSpillFolder): killed, so it
//     frees what it holds open, such as a file it unlinked and writes on,
//     and its sandbox fails closed until it is started again. This
//     happens whatever the total.
//   - Past the node's total cap (SB_AUDIT_WASM_SPILL_MAX_BYTES), the
//     largest spill files go unread, one spill_total_cap gap each, until
//     the total is under workerSpillCapLowPercent of the cap. These are
//     workers that kept the rules through a long outage of the ingest:
//     none is stopped.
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
		why = append(why, fmt.Sprintf("a spill file of %d bytes, over the %d-byte cap", f.spill, auditlog.WorkerSpillMaxBytes))
	}
	if len(f.foreign) > 0 {
		why = append(why, fmt.Sprintf("%d entries a worker never writes", len(f.foreign)))
	}
	return strings.Join(why, " and ")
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
// plain spill file and an empty plain lock is foreign. In the root folder,
// sandboxd's own, a file that is neither is counted but left alone.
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
	mu           sync.Mutex
	quarantining map[string]bool
	// every and wait are workerSpillCapEvery and workerSpillQuarantineWait
	// (tests shorten them).
	every, wait time.Duration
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
		every: every, wait: workerSpillQuarantineWait,
	}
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
	for {
		c.pass()
		select {
		case <-t.C:
		case <-c.stop:
			return
		}
	}
}

// pass sizes the folders, has the writer cut what planSpillCuts picks,
// then removes what else a broken folder holds and quarantines its worker.
// It has no handle on the sink: it cannot take spillMu or write a record
// itself, only hand the writer its cuts on c.req.
func (c *spillCap) pass() {
	folders, total := sizeWorkerSpill(c.root)
	cuts, _ := planSpillCuts(folders, total, c.max)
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
	for _, cut := range cuts {
		if cut.broken == "" {
			removed += cut.spill
			continue
		}
		gone := c.removeForeign(cut)
		if cut.spill == 0 && gone > 0 {
			// Only its other entries went: still a cut folder.
			auditWorkerSpillCutTotal.Add(1)
		}
		removed += cut.spill + gone
		label := cut.name
		if label == "" || strings.HasPrefix(label, auditlog.WorkerSpillRetiredPrefix) {
			continue
		}
		c.quarantine(label, "its audit spill folder holds "+cut.broken)
	}
	auditWorkerSpillBytes.Set(max(total-removed, 0))
}

// spillCapReq is the writer's cap request channel; nil (no cap) blocks.
func (s *fileAuditSink) spillCapReq() chan spillCapReq {
	if s.spillCap == nil {
		return nil
	}
	return s.spillCap.req
}

// removeForeign removes what else a broken folder holds and returns its
// size. os.RemoveAll follows no link and removes a link as a link. In
// privilege mode split sandboxd cannot empty a folder the worker made and
// shut: that is warned about once and tried again on the next pass.
func (c *spillCap) removeForeign(cut spillCut) int64 {
	if len(cut.foreign) == 0 {
		return 0
	}
	gone := cut.foreignBytes
	for _, name := range cut.foreign {
		path := filepath.Join(c.root, cut.name, name)
		if err := os.RemoveAll(path); err != nil {
			gone = 0
			if _, said := c.stuck[path]; !said {
				c.stuck[path] = struct{}{}
				auditWorkerSpillStuckTotal.Add(1)
				slog.Warn("audit drain: an entry in a broken WASM worker spill folder cannot be removed; tried again on later passes",
					"folder", cut.name, "sandbox", labelSandbox(cut.name), "entry", name, "error", err)
			}
			continue
		}
		delete(c.stuck, path)
	}
	if gone > 0 {
		auditWorkerSpillCutBytesTotal.Add(gone)
	}
	return gone
}

// quarantine quarantines the worker of the folder label off the writer, at
// most one call per folder in flight, and waits for it no longer than
// c.wait, or until the cap goroutine stops.
func (c *spillCap) quarantine(label, why string) {
	c.mu.Lock()
	if c.quarantining[label] {
		c.mu.Unlock()
		return
	}
	c.quarantining[label] = true
	c.mu.Unlock()
	done := make(chan struct{})
	go func() {
		defer close(done)
		n := quarantineSpillFolder(label, labelSandbox(label), why)
		c.mu.Lock()
		delete(c.quarantining, label)
		c.mu.Unlock()
		if n > 0 {
			auditWorkerSpillQuarantinedTotal.Add(int64(n))
			slog.Warn("audit drain: a WASM worker broke the spill rules; it is quarantined: stopped, and its sandbox fails closed until it is started again",
				"folder", label, "sandbox", labelSandbox(label), "why", why)
		}
	}()
	select {
	case <-done:
	case <-time.After(c.wait):
		slog.Warn("audit drain: quarantining a WASM worker for its spill folder is taking long; the next pass starts no second one",
			"folder", label, "sandbox", labelSandbox(label), "waited", c.wait)
	case <-c.stop:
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
