package hostport

// Owed flushes (#2116). Removing a host port's rules and flushing its
// tracked connections are two steps. When the flush fails, the rules are
// already gone, so nothing in the kernel names the port any more, and a
// later Remove, Reconcile or Clear found nothing to do: the flush was lost,
// and a rollback that retried it succeeded and was recorded as done. Open
// flows then kept the destination they had, and host ports are reused.
//
// So a port whose rules go is owed a flush until one works. Every path
// that removes rules owes the port BEFORE it deletes them, writing the
// file first (write-ahead), and flushes what is owed after; a failure, or
// a crash in between, leaves it owed, and the next call, the retry loop
// (owed_retry.go) or the next boot flushes it again.
//
// A port that gets a target again before its flush works still owes one
// (#2137). Its old flows do not move to the new target: a conntrack entry
// keeps the DNAT it was made with, so they still reach the old one, and
// the unexpose that owed the flush did not cut them. A flush by original
// destination port would cut the new target's flows too. So the debt
// narrows: the flush cuts only the port's flows that reach none of the
// targets it has had since it got one again (owedKeep), told by their
// reply source, and runs at once (Ensure, Set) or at the end of the
// Reconcile. Every target since is kept, not only the last: a sandbox wake
// moves the port from Redirect to DNAT, and the connection that woke it
// stays (Ensure). When the port's rules go again the debt is the whole
// port once more. A forwarder with no StaleFlowFlusher drops the debt as
// it always did.
//
// The set outlives the process only through PersistOwed. The file exists
// only while something is owed: a removal writes it before the delete and
// removes it after a good flush. The gauge aerolvm_hostport_flush_owed
// counts owed ports across this process's forwarders, and a failed retry
// logs one line at most every owedLogEvery.

import (
	"errors"
	"expvar"
	"fmt"
	"io/fs"
	"log/slog"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"time"
)

// owedGauge is aerolvm_hostport_flush_owed: host ports whose rules are gone
// and whose tracked connections still wait for a flush.
var owedGauge = expvar.NewInt("aerolvm_hostport_flush_owed")

// owedLogEvery spaces the log lines of failed retries.
const owedLogEvery = time.Minute

// PersistOwed keeps the owed host ports in path for the next process (the
// next boot), and takes in what an earlier process left there. A line
// that is not a host port is dropped and named in the error; the ports
// that parse are still owed, and path is used from now on. A missing file
// owes nothing.
func (f *Forwarder) PersistOwed(path string) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.owedPath = path
	data, err := os.ReadFile(path)
	if errors.Is(err, fs.ErrNotExist) {
		return nil
	}
	if err != nil {
		// Left in place: removing what could not be read could remove
		// something that is not ours, and a later boot reads it again.
		return fmt.Errorf("hostport: read owed flushes %s: %w", path, err)
	}
	f.owedSaved, f.owedOnDisk = true, string(data) // there is a file to replace or remove
	var bad []string
	for _, field := range strings.Fields(string(data)) {
		hp, err := strconv.Atoi(field)
		if err != nil || hp <= 0 || hp > 65535 {
			bad = append(bad, field)
			continue
		}
		_ = f.oweLocked(hp)
	}
	f.settleOwedLocked()
	if len(bad) > 0 {
		return fmt.Errorf("hostport: owed flushes %s: dropped %q, not host ports", path, bad)
	}
	return nil
}

// SetLogger sets where failed retries are logged.
func (f *Forwarder) SetLogger(l *slog.Logger) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.log = l
}

// Owed returns the host ports owed a flush, in order.
func (f *Forwarder) Owed() []int {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.owedLocked()
}

func (f *Forwarder) owedLocked() []int {
	ports := make([]int, 0, len(f.owed))
	for hp := range f.owed {
		ports = append(ports, hp)
	}
	slices.Sort(ports)
	return ports
}

// oweLocked records that hp loses its rules and its flows wait for a
// flush, and reports whether it was not owed yet. With no flusher nothing
// is ever owed.
func (f *Forwarder) oweLocked(hp int) bool {
	if f.flush == nil {
		return false
	}
	delete(f.owedKeep, hp) // its rules go: every flow of the port is cut
	if f.owed[hp] {
		return false
	}
	f.owed[hp] = true
	return true
}

// oweAheadLocked owes ports BEFORE their rules are deleted, and writes the
// file at once (write-ahead): a crash between the delete and the flush
// then leaves the ports in the file, and the next boot flushes them. The
// file is written only when a port is newly owed, and removed again once
// the flush works.
func (f *Forwarder) oweAheadLocked(ports ...int) {
	added := false
	for _, hp := range ports {
		if f.oweLocked(hp) {
			added = true
		}
	}
	if added {
		f.settleOwedLocked()
	}
}

// flushOwedLocked flushes every owed host port in order and stops at the
// first failure: that port and the rest stay owed for the next call.
func (f *Forwarder) flushOwedLocked() error {
	defer f.settleOwedLocked()
	for _, hp := range f.owedLocked() {
		if err := f.flushOwedPortLocked(hp); err != nil {
			return err
		}
	}
	return nil
}

// flushOwedPortLocked runs hp's owed flush, the whole port or only its
// stale flows (owedKeep), and settles the debt. The caller settles the
// gauge and the file.
func (f *Forwarder) flushOwedPortLocked(hp int) error {
	var err error
	switch keep := f.owedKeep[hp]; {
	case len(keep) == 0:
		err = f.flush(hp)
	case f.flushStale != nil:
		err = f.flushStale(hp, keep)
	default:
		// The stale-flow flusher was taken away: a flush by port would cut
		// the targets' flows, so the debt goes as it did before #2137.
	}
	if err != nil {
		return f.flushFailedLocked(hp, err)
	}
	delete(f.owed, hp)
	delete(f.owedKeep, hp)
	return nil
}

// flushPort flushes one owed port outside f.mu, as Remove and Set always
// did (a flush walks the conntrack table), and settles the debt.
func (f *Forwarder) flushPort(hp int) error {
	err := f.flush(hp)
	f.mu.Lock()
	defer f.mu.Unlock()
	defer f.settleOwedLocked()
	if err != nil {
		return f.flushFailedLocked(hp, err)
	}
	delete(f.owed, hp)
	delete(f.owedKeep, hp)
	return nil
}

// flushFailedLocked is a flush of hp that failed: hp stays owed.
func (f *Forwarder) flushFailedLocked(hp int, err error) error {
	if f.log != nil && f.now().Sub(f.owedLogged) >= owedLogEvery {
		f.owedLogged = f.now()
		f.log.Warn("conntrack flush failed; the host port stays owed and is flushed again later",
			"host_port", hp, "owed", len(f.owed), "error", err)
	}
	return fmt.Errorf("hostport: flush conntrack hp=%d: %w", hp, err)
}

// keepOwedLocked: owed hp has target t again. With a StaleFlowFlusher its
// debt narrows to the flows that reach none of its targets since, t among
// them; without one it is dropped (see the file comment). It reports
// whether a narrowed flush is owed. The caller settles.
func (f *Forwarder) keepOwedLocked(hp int, t Target) bool {
	if !f.owed[hp] {
		return false
	}
	if f.flushStale == nil {
		delete(f.owed, hp)
		return false
	}
	if !slices.Contains(f.owedKeep[hp], t) {
		f.owedKeep[hp] = append(f.owedKeep[hp], t)
	}
	return true
}

// retargetOwedLocked is keepOwedLocked for Ensure and Set, which flush the
// narrowed debt at once: the old flows should have been cut when the port
// lost its rules. Only a port that owes a flush pays the conntrack dump.
// A failure is logged and left owed for the retry loop: the rules are
// right, so the call that set them does not fail.
func (f *Forwarder) retargetOwedLocked(hp int, t Target) {
	if !f.owed[hp] {
		return
	}
	if f.keepOwedLocked(hp, t) {
		_ = f.flushOwedPortLocked(hp)
	}
	f.settleOwedLocked()
}

// settleOwedLocked brings the gauge and the file in line with the set,
// after every change. It writes the file only while something is owed,
// and removes it once nothing is. A file error is logged, not returned:
// the rules are already right, and the worst a stale file does is flush
// a port once more on the next boot.
func (f *Forwarder) settleOwedLocked() {
	f.noteOwedLocked()
	if f.owedPath == "" {
		return
	}
	var err error
	switch {
	case len(f.owed) == 0 && f.owedSaved:
		if err = os.Remove(f.owedPath); err == nil || errors.Is(err, fs.ErrNotExist) {
			err, f.owedSaved = nil, false
			f.owedOnDisk = ""
		}
	case len(f.owed) > 0:
		var b strings.Builder
		for _, hp := range f.owedLocked() {
			b.WriteString(strconv.Itoa(hp))
			b.WriteByte('\n')
		}
		if f.owedSaved && b.String() == f.owedOnDisk {
			break // already on disk: a failed retry writes nothing
		}
		if err = writeFileAtomic(f.owedPath, []byte(b.String())); err == nil {
			f.owedSaved, f.owedOnDisk = true, b.String()
		}
	}
	if err != nil && f.log != nil {
		f.log.Warn("could not keep the owed conntrack flushes for the next boot", "path", f.owedPath, "owed", f.owedLocked(), "error", err)
	}
}

// noteOwedLocked moves the process-wide gauge by this forwarder's change.
func (f *Forwarder) noteOwedLocked() {
	owedGauge.Add(int64(len(f.owed) - f.owedNoted))
	f.owedNoted = len(f.owed)
}

// writeFileAtomic writes data to a temporary file next to path and renames
// it over path, so a process that dies mid-write leaves the old file or the
// new one, never half. There is no fsync: the file only has to outlive the
// process. A machine that goes down takes the conntrack table with it, so
// after a reboot there is no flow left to flush, and an unexpose pays no
// disk sync.
func writeFileAtomic(path string, data []byte) error {
	tmp, err := os.CreateTemp(filepath.Dir(path), filepath.Base(path)+".tmp-*")
	if err != nil {
		return err
	}
	name := tmp.Name()
	_, werr := tmp.Write(data)
	if cerr := tmp.Close(); werr == nil {
		werr = cerr
	}
	if werr == nil {
		werr = os.Rename(name, path)
	}
	if werr != nil {
		_ = os.Remove(name)
	}
	return werr
}
