package hostport

// Owed flushes (#2116). Removing a host port's rules and flushing its
// tracked connections are two steps. When the flush fails, the rules are
// already gone, so nothing in the kernel names the port any more, and a
// later Remove, Reconcile or Clear found nothing to do: the flush was lost,
// and a rollback that retried it succeeded and was recorded as done. Open
// flows then kept the destination they had, and host ports are reused.
//
// So a port whose rules go is owed a flush until one works. Every path
// that removes rules owes the port first and flushes what is owed after;
// a failure leaves it owed, and the next call flushes it again. A port
// that gets a target again leaves the set without a flush: its flows now
// belong to that target, and a port that is still wanted is never
// flushed (Reconcile never flushed one either).
//
// The set outlives the process only through PersistOwed: the file exists
// only while something is owed, so a flush that works costs no file I/O.
// The gauge aerolvm_hostport_flush_owed counts owed ports across this
// process's forwarders, and a failed retry logs one line at most every
// owedLogEvery.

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
	f.owedSaved = true // there is a file to replace or remove
	var bad []string
	for _, field := range strings.Fields(string(data)) {
		hp, err := strconv.Atoi(field)
		if err != nil || hp <= 0 || hp > 65535 {
			bad = append(bad, field)
			continue
		}
		f.oweLocked(hp)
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

// oweLocked records that hp lost its rules and its flows wait for a flush.
// With no flusher nothing is ever owed.
func (f *Forwarder) oweLocked(hp int) {
	if f.flush != nil {
		f.owed[hp] = true
	}
}

// flushOwedLocked flushes every owed host port in order and stops at the
// first failure: that port and the rest stay owed for the next call.
func (f *Forwarder) flushOwedLocked() error {
	defer f.settleOwedLocked()
	for _, hp := range f.owedLocked() {
		if err := f.flush(hp); err != nil {
			return f.flushFailedLocked(hp, err)
		}
		delete(f.owed, hp)
	}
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
	return nil
}

// flushFailedLocked is a flush of hp that failed: hp stays owed.
func (f *Forwarder) flushFailedLocked(hp int, err error) error {
	if f.log != nil && f.now().Sub(f.owedLogged) >= owedLogEvery {
		f.owedLogged = f.now()
		f.log.Warn("conntrack flush failed; the host port stays owed and the next removal or boot flushes it again",
			"host_port", hp, "owed", len(f.owed), "error", err)
	}
	return fmt.Errorf("hostport: flush conntrack hp=%d: %w", hp, err)
}

// unoweLocked: hp has a target again, so its flows are that target's.
func (f *Forwarder) unoweLocked(hp int) {
	if f.owed[hp] {
		delete(f.owed, hp)
		f.settleOwedLocked()
	}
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
		}
	case len(f.owed) > 0:
		var b strings.Builder
		for _, hp := range f.owedLocked() {
			b.WriteString(strconv.Itoa(hp))
			b.WriteByte('\n')
		}
		if err = writeFileAtomic(f.owedPath, []byte(b.String())); err == nil {
			f.owedSaved = true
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
// it over path, so a crash leaves the old file or the new one, never half.
func writeFileAtomic(path string, data []byte) error {
	tmp, err := os.CreateTemp(filepath.Dir(path), filepath.Base(path)+".tmp-*")
	if err != nil {
		return err
	}
	name := tmp.Name()
	_, werr := tmp.Write(data)
	if serr := tmp.Sync(); werr == nil {
		werr = serr
	}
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
