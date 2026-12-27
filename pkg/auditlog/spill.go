package auditlog

import (
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"time"
)

// The audit directory's durable overflow buffer. The daemon's audit writer
// and every WASM worker subprocess on the node append to the same
// secrets.spill.jsonl under the same flock; the daemon's writer drains it
// into secrets.jsonl. Keeping the writer here means there is exactly one
// implementation of "append evidence durably under the audit lock": one
// lock acquisition, one write, one fsync per batch, never per event, and
// never on a path a sandbox is waiting on.

const (
	// LockFileName is the stable flock sidecar for the whole audit
	// directory. It carries no data; every writer, reader, drain and
	// retention pass takes it, so the file must never be renamed.
	LockFileName = "secrets.jsonl.lock"
	// SpillFileName is the overflow buffer the daemon's writer drains.
	SpillFileName = "secrets.spill.jsonl"
	// WorkerSpillDirName is the folder in the audit directory where WASM
	// workers spill, never the audit directory itself, where the evidence
	// file lives. It is root's: a worker kept root spills into it (its own
	// SpillFileName and LockFileName), and each worker that runs as its own
	// uid gets a folder of its own inside it, the only place it may write.
	// The daemon's writer drains them like its own spill.
	WorkerSpillDirName = "wasm-spill"
	// WorkerSpillRetiredPrefix renames a worker's folder once the worker is
	// gone but its records are not drained yet: the drain removes the
	// folder when it has taken them, and no new worker gets that name.
	WorkerSpillRetiredPrefix = "gone-"
	// WorkerSpillMaxBytes caps one WASM worker's spill file. A worker spills
	// only while it cannot post to sandboxd's ingest, and nothing else bounds
	// the file on the data disk. The worker stops appending at the cap and
	// counts what it holds back as drops, owed as one gap marker once the
	// drain has taken the file (SpillFile.MaxBytes). The drain does not read
	// a worker segment over the cap, so a worker that ignores it gets one
	// gap, not its records chained. At a few hundred bytes a record this is
	// thousands of records, well past what the per-sandbox egress budget
	// keeps of one segment (it admits a burst, then the rate).
	WorkerSpillMaxBytes = 4 << 20
)

// ErrSpillFull: the batch would take the spill file past SpillFile.MaxBytes.
// Nothing of it was written.
var ErrSpillFull = errors.New("audit spill file is full")

// statSpill sizes the open spill file for the cap (a test makes it fail).
var statSpill = (*os.File).Stat

// syncSpill makes an append durable before it returns: a WASM worker's
// last write before its exit relies on it (#2315). A test counts it.
var syncSpill = (*os.File).Sync

// ErrNoSpillPath reports a SpillFile with no destination.
var ErrNoSpillPath = errors.New("audit spill path is unset")

// WithFileLock runs fn holding an exclusive flock on lockPath. The sidecar
// is opened read-only: it only needs a stable descriptor, and a read-only
// open cannot hide a buffered-write failure on close.
func WithFileLock(lockPath string, fn func() error) error {
	return withFileLockMode(lockPath, 0o600, fn)
}

// withFileLockMode is WithFileLock making a missing lock with mode.
func withFileLockMode(lockPath string, mode fs.FileMode, fn func() error) error {
	if lockPath == "" {
		return errors.New("audit lock path is unset")
	}
	lf, err := os.OpenFile(lockPath, os.O_CREATE|os.O_RDONLY, mode)
	if err != nil {
		return err
	}
	defer lf.Close()
	if err := lockExclusive(lf); err != nil {
		return err
	}
	defer func() { _ = unlock(lf) }()
	return fn()
}

// ErrLockBusy: someone else holds the lock, and the caller would not wait.
var ErrLockBusy = errors.New("audit lock is held by another process")

// WithExistingFileLock is WithFileLock for a lock in a folder someone less
// trusted writes (the WASM workers' spill folder): it never creates the
// lock, which would leave it root's and shut the workers out of it, and
// never follows a link to one. It never waits for the lock either: a held
// lock is ErrLockBusy, since the holder may be a worker that keeps it on
// purpose. ok is false when there is no lock to take.
func WithExistingFileLock(lockPath string, fn func() error) (ok bool, err error) {
	if lockPath == "" {
		return false, errors.New("audit lock path is unset")
	}
	lf, err := os.OpenFile(lockPath, os.O_RDONLY|openNoFollow, 0)
	if errors.Is(err, os.ErrNotExist) {
		return false, nil
	}
	if err != nil {
		return false, err
	}
	defer lf.Close()
	if st, err := lf.Stat(); err != nil || !st.Mode().IsRegular() {
		return false, fmt.Errorf("audit lock %s is not a regular file", lockPath)
	}
	if err := tryLockExclusive(lf); err != nil {
		return false, err
	}
	defer func() { _ = unlock(lf) }()
	return true, fn()
}

// SpillFile is one audit directory's overflow buffer.
type SpillFile struct {
	Path     string
	LockPath string
	// Mode is what a new spill file and lock are made with; zero is 0600.
	// A WASM worker in privilege mode split makes them 0640: the drain
	// runs as sandboxd, which is not the worker's user but is in its
	// group, and must read both (pkg/wasm/worker newWorkerEgressSpiller).
	Mode fs.FileMode
	// MaxBytes, when above zero, is how large the file may grow: a batch
	// that would take it past is refused whole with ErrSpillFull. Checked
	// under the lock the drain takes to move the file, so the size is the
	// file's, not a stale one. The daemon's own spill has no cap.
	MaxBytes int64
}

// mode is the mode new files get.
func (s SpillFile) mode() fs.FileMode {
	if s.Mode == 0 {
		return 0o600
	}
	return s.Mode.Perm()
}

// SpillFileIn names the spill buffer and lock of an audit directory.
func SpillFileIn(dir string) SpillFile {
	if dir == "" {
		return SpillFile{}
	}
	return SpillFile{Path: filepath.Join(dir, SpillFileName), LockPath: filepath.Join(dir, LockFileName)}
}

// SpillRecord is one spill line: the event plus the sandbox-scoped
// capability the worker would have sent on the ingest header. The spill file
// is written by worker subprocesses and drained by the daemon, so every
// identity field on the line is unauthenticated until the drain verifies the
// capability and rebinds them from it — exactly what the HTTP ingest does.
// The capability is a bearer credential and never reaches secrets.jsonl.
type SpillRecord struct {
	Event
	Capability string `json:"capability,omitempty"`
	// Posted marks a record whose post got no answer: it may have reached
	// the ingest anyway, so the drain keeps its id against that late copy
	// (#2290). Not part of the event, so not in its hash.
	Posted bool `json:"posted,omitempty"`
}

// Append durable-appends events with no capability (gap markers, daemon-side
// tests). Egress records need AppendRecords: an unauthenticated egress line
// is drained as a gap.
func (s SpillFile) Append(events []Event) error {
	records := make([]SpillRecord, len(events))
	for i := range events {
		records[i] = SpillRecord{Event: events[i]}
	}
	return s.AppendRecords(records)
}

// AppendRecords durable-appends records as one write and one fsync under the
// audit lock. Events get an id and a time if they lack one. Either every line
// lands or the error covers the whole batch: a torn spill line is repaired
// by the daemon's drain (which counts it as a gap), so a crash mid-write
// loses at most this batch and never corrupts what came before.
func (s SpillFile) AppendRecords(records []SpillRecord) error {
	if s.Path == "" || s.LockPath == "" {
		return ErrNoSpillPath
	}
	if len(records) == 0 {
		return nil
	}
	if err := os.MkdirAll(filepath.Dir(s.Path), 0o700); err != nil {
		return fmt.Errorf("audit spill mkdir: %w", err)
	}
	var buf []byte
	now := time.Now().UTC()
	for i := range records {
		ev := records[i]
		if ev.Time.IsZero() {
			ev.Time = now
		}
		EnsureEventID(&ev.Event)
		line, err := json.Marshal(ev)
		if err != nil {
			return fmt.Errorf("audit spill marshal: %w", err)
		}
		buf = append(buf, line...)
		buf = append(buf, '\n')
	}
	return withFileLockMode(s.LockPath, s.mode(), func() error {
		f, err := os.OpenFile(s.Path, os.O_APPEND|os.O_CREATE|os.O_WRONLY, s.mode())
		if err != nil {
			return err
		}
		if s.MaxBytes > 0 {
			// A file it cannot size is not written to: the cap would be a
			// guess.
			st, err := statSpill(f)
			if err != nil {
				_ = f.Close()
				return err
			}
			if st.Size()+int64(len(buf)) > s.MaxBytes {
				_ = f.Close()
				return ErrSpillFull
			}
		}
		if _, err := f.Write(buf); err != nil {
			_ = f.Close()
			return err
		}
		if err := syncSpill(f); err != nil {
			_ = f.Close()
			return err
		}
		return f.Close()
	})
}

// Why records were lost, on a gap marker. A reader of the chain sees one of
// these as the marker's reason.
const (
	// LossOverflow: a queue was full.
	LossOverflow = "overflow"
	// LossSpillWriteFailed: the spill file could not be written, or records
	// queued for it while it could not (#2290).
	LossSpillWriteFailed = "spill_write_failed"
	// LossWorkerStopped: records a stopping WASM worker could not hand to
	// its last write in time (#2315): a poster had taken them off its
	// queue but not handed them on when the drain stopped waiting. The
	// worker counts them in that last write, under no sandbox (it cannot
	// tell theirs), so the drain files the marker as a gap.
	LossWorkerStopped = "worker_stopped"
	// LossWorkerKilledWriting is never a worker's: it is sandboxd's mark
	// of a stopping WASM worker it had to kill in its last write (#2057).
	// The worker had begun to append what it held to its spill file: some
	// of those records may be in the file, the rest are lost, and nobody
	// knows how many. Like the worker_stopped mark, it has no count.
	LossWorkerKilledWriting = "worker_killed_writing"
)

// A stopping WASM worker's account of its last write, for sandboxd: one
// empty file in its own spill folder, renamed from step to step. The
// worker makes WorkerStopDraining when it takes SIGTERM, renames it
// WorkerStopWriting before the first append of its last write, and
// WorkerStopDone once every append of that write landed. sandboxd reads
// which one is there after the worker exits, then removes it: done needs
// no mark, writing gets worker_killed_writing when sandboxd had to kill
// the worker (#2057). A worker with no folder of its own (kept root) makes
// none.
const (
	WorkerStopDraining = "stop.draining"
	WorkerStopWriting  = "stop.writing"
	WorkerStopDone     = "stop.done"
)

// IsWorkerStopFile reports whether name is one of a worker's stop files.
func IsWorkerStopFile(name string) bool {
	switch name {
	case WorkerStopDraining, WorkerStopWriting, WorkerStopDone:
		return true
	}
	return false
}

// GapMarker is the record that stands in for dropped events: one marker
// per flush, carrying the count, so overflow costs the writer one line
// rather than one per drop and the stream stays honest about the loss.
func GapMarker(node string, dropped int64, now time.Time) Event {
	return Event{
		Time:    now,
		Actor:   node,
		Result:  "gap",
		Reason:  LossOverflow,
		NodeID:  node,
		Kind:    "gap",
		Dropped: dropped,
	}
}

// LossMarker is GapMarker with the reason, and the sandbox the lost records
// were for when they named one. On a spill line it goes with that
// sandbox's capability: the drain trusts the capability, not this name,
// and files the loss under the sandbox only when the capability verifies.
func LossMarker(node, sandboxID, reason string, dropped int64, now time.Time) Event {
	ev := GapMarker(node, dropped, now)
	ev.SandboxID = sandboxID
	if reason != "" {
		ev.Reason = reason
	}
	return ev
}
