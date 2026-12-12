package firecracker

// The snapshot format: which Firecracker can load a stopped VM's snapshot
// (plans/firecracker-v1.18-kvm.md §4.1).
//
// A Firecracker binary writes one snapshot format and loads only the
// formats Firecracker's rule allows (firecracker.SnapshotFormat.CanLoad):
// v1.15.1 writes v9.0.0 and v1.18.0 writes v12.0.0, and neither loads the
// other's. So the driver records, for every VM it makes, the format its
// binary writes, and a Stop saves it in the manifest. Start compares that
// with the format of the binary it runs now. A manifest from before the
// record is asked about once, with `firecracker --describe-snapshot`.
//
// The binary is asked for its version and format once per sandboxd
// process, at daemon start (ProbeFirecracker), behind the lazy-bootstrap
// latch (atomic.Bool + sync.Mutex, as Service.EnsureLayer4Ready). A failed
// probe is not latched. The create path never runs it: it reads the latch
// before the VMM process starts and stats the binary once the VMM's API
// socket is up (startedSnapshotFormat), and with no answer it records the
// format as unknown and starts a background probe.

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"time"

	"github.com/aerol-ai/microvm/pkg/capacity"
	"github.com/aerol-ai/microvm/pkg/firecracker"
	"github.com/aerol-ai/microvm/pkg/models"
)

const (
	// firecrackerProbeRetryEvery spaces out the probes tried while nothing
	// is latched (the create path's background probe, and Start's), so a
	// broken binary costs one probe per interval, not one per create or
	// start.
	firecrackerProbeRetryEvery = 30 * time.Second
	// describeOutputLimit caps what the describe may print that sandboxd
	// keeps: one line on success, one error line otherwise.
	describeOutputLimit = 4 << 10
)

// Variables so the tests can bound a hung binary in milliseconds.
var (
	// firecrackerProbeTimeout bounds each of the probe's two execs. Both
	// print a line and exit; a binary that hangs must not hold up the
	// daemon start.
	firecrackerProbeTimeout = 10 * time.Second
	// describeSnapshotTimeout bounds `--describe-snapshot`, which reads
	// the whole state file (plan §4.1: 10 seconds).
	describeSnapshotTimeout = 10 * time.Second
)

var (
	// errSnapshotFormatUnchecked: Start could not learn whether this binary
	// can load the stop snapshot (the describe timed out, could not run, or
	// printed no format). Nothing was changed, so a retry asks again; it
	// reads as a capacity error ("retry shortly"), as errVMStuck does.
	errSnapshotFormatUnchecked = fmt.Errorf("could not tell whether this Firecracker can load the sandbox's stop snapshot; nothing was changed, retry shortly (%w)", capacity.ErrCapacityExceeded)
	// errSnapshotFormatMismatch: this binary cannot load the stop
	// snapshot. Start refuses before it spawns anything, so the stopped
	// folder stays as it was.
	errSnapshotFormatMismatch = errors.New("this Firecracker cannot load the sandbox's stop snapshot; nothing was changed")
	// errProbeNotNow: Start found no answer latched and did not probe: a
	// probe is running, or one was tried within firecrackerProbeRetryEvery.
	// It does not wait for one.
	errProbeNotNow = errors.New("no probe of the binary now: one is running or was tried recently")
)

// describeRefusedError: the binary ran and exited with an error for the
// state file. It cannot read that format (plan §3.1 fact 2: an older format
// fails to describe instead of printing one), or the file is not a state
// file at all.
type describeRefusedError struct {
	exitCode int
	// line is the first line the binary wrote to stderr.
	line string
}

func (e *describeRefusedError) Error() string {
	return fmt.Sprintf("the binary could not read the state file (exit %d: %s)", e.exitCode, e.line)
}

// describeOpenFailed is in the error line `--describe-snapshot` writes to
// stderr when it cannot open the file, in v1.15.1 and v1.18.0 alike:
// "Error: PrintSnapshotDataFormat(OpenSnapshot(Os { code: 13, ... }))". A
// file it opened and could not read says SnapshotVersion instead.
const describeOpenFailed = "(OpenSnapshot("

// describeEUID is sandboxd's effective uid; tests swap it to take the
// path a root sandboxd takes.
var describeEUID = os.Geteuid

// firecrackerProbe is what the binary said about itself.
type firecrackerProbe struct {
	major, minor, patch int
	// format is the snapshot format the binary writes.
	format firecracker.SnapshotFormat
	// file is the binary's file as it was when probed. A spawn compares
	// it with the file now (sameBinary): a binary replaced under a running
	// sandboxd would run new VMs under the old answer.
	file os.FileInfo
}

func (p *firecrackerProbe) version() string {
	return fmt.Sprintf("v%d.%d.%d", p.major, p.minor, p.patch)
}

// sameBinary reports whether fi is the file that was probed: the same
// file (device and inode), size, modification time and status-change
// time. One stat of the path gives fi; no exec.
//
// The ctime is what shows a file that was moved away and back: an
// installer's rollback renames the old binary back (*.prev), and that
// file returns with its inode, size and mtime, so a VM that started from
// the new file in between would record the old file's format. A rename,
// chmod or write sets the ctime, and nothing sets it back. Starting a VM
// does not: the binary is only exec'd, and the jailer copies it.
func (p *firecrackerProbe) sameBinary(fi os.FileInfo) bool {
	return os.SameFile(p.file, fi) && fi.Size() == p.file.Size() &&
		fi.ModTime().Equal(p.file.ModTime()) && changeTime(fi).Equal(changeTime(p.file))
}

// ProbeFirecracker asks the binary for its version and the snapshot format
// it writes, at daemon start, before any VM is made: every VM then records
// a format from its first create on, and the startup health check and the
// Nitro health check read the same answer (requireFirecrackerVersion). A
// failure is logged and not latched: VMs record no format, which costs
// their next start one describe, and the first create starts a background
// probe.
func (d *Driver) ProbeFirecracker(ctx context.Context) {
	p, err := d.firecrackerProbeNow(ctx)
	if err != nil {
		d.log().Warn("firecracker: could not read the binary's version and snapshot format; new VMs record no format until a later probe works",
			"binary", d.cfg.FirecrackerBinary, "error", err)
		return
	}
	d.log().Info("firecracker: binary probed",
		"binary", d.cfg.FirecrackerBinary, "version", p.version(), "snapshot_format", p.format)
}

// latchedProbe is the latched answer, or nil before a probe has worked.
// The value is stored before the latch is set, so a set latch always finds
// one.
func (d *Driver) latchedProbe() *firecrackerProbe {
	if !d.probeReady.Load() {
		return nil
	}
	return d.probe.Load()
}

// firecrackerProbeNow is the binary's answer for daemon start, the health
// checks and the background probe: the latched one while the binary's file
// is the one probed, else a probe now. Callers at once share one probe
// (probeMu). A failure leaves the latch as it was. Start does not wait
// here: it uses startProbe.
func (d *Driver) firecrackerProbeNow(ctx context.Context) (*firecrackerProbe, error) {
	if p := d.currentProbe(); p != nil {
		return p, nil
	}
	d.probeMu.Lock()
	defer d.probeMu.Unlock()
	// Another caller may have probed while this one waited.
	if p := d.currentProbe(); p != nil {
		return p, nil
	}
	return d.probeAndLatch(ctx)
}

// startProbe is the binary's answer for Start's format check. While
// nothing current is latched, one Start probes, at most once per
// firecrackerProbeRetryEvery (the same limit as the background probe's).
// A Start that finds a probe running, or one tried within the interval,
// does not queue behind it (a hung binary holds probeMu for up to two
// probe timeouts): it gets errProbeNotNow and tries the load as before.
func (d *Driver) startProbe(ctx context.Context) (*firecrackerProbe, error) {
	if p := d.currentProbe(); p != nil {
		return p, nil
	}
	if !d.probeMu.TryLock() {
		return nil, errProbeNotNow
	}
	defer d.probeMu.Unlock()
	if p := d.currentProbe(); p != nil {
		return p, nil
	}
	if !d.claimProbeAttempt() {
		return nil, errProbeNotNow
	}
	return d.probeAndLatch(ctx)
}

// probeAndLatch probes the binary and latches a success: the value first,
// then the latch, so a set latch always finds one. The caller holds
// probeMu.
func (d *Driver) probeAndLatch(ctx context.Context) (*firecrackerProbe, error) {
	p, err := probeFirecracker(ctx, d.cfg.FirecrackerBinary)
	if err != nil {
		return nil, err
	}
	d.probe.Store(p)
	d.probeReady.Store(true)
	return p, nil
}

// claimProbeAttempt reports whether the caller may try a probe now: at
// most one try per firecrackerProbeRetryEvery, shared by the background
// probe and Start's.
func (d *Driver) claimProbeAttempt() bool {
	now := time.Now().UnixNano()
	last := d.probeTriedAt.Load()
	if last != 0 && now-last < int64(firecrackerProbeRetryEvery) {
		return false
	}
	return d.probeTriedAt.CompareAndSwap(last, now)
}

// currentProbe is the latched answer when the binary's file is still the
// one probed; nil otherwise.
func (d *Driver) currentProbe() *firecrackerProbe {
	p := d.latchedProbe()
	if p == nil {
		return nil
	}
	fi, err := os.Stat(d.cfg.FirecrackerBinary)
	if err != nil || !p.sameBinary(fi) {
		return nil
	}
	return p
}

// startedSnapshotFormat is the format a VM records: p's, when the binary's
// file, stat'd once after the VMM's API socket is up, is still the file p
// read. p is the latch as it was before the VMM process started
// (latchedProbe). The binary is read between the two: exec'd at Start, or
// copied into the jail by the jailer after it. So a file swapped at any
// point in that window reads as changed, even when a new probe latched the
// new file meanwhile. This is the create path's whole cost: an atomic load
// and one stat, no exec. No probe, or a changed file, records unknown and
// starts a background probe; the VM's next start then asks the binary
// about its snapshot instead.
func (d *Driver) startedSnapshotFormat(p *firecrackerProbe) firecracker.SnapshotFormat {
	if p != nil {
		if fi, err := os.Stat(d.cfg.FirecrackerBinary); err == nil && p.sameBinary(fi) {
			return p.format
		}
	}
	d.kickFirecrackerProbe()
	return firecracker.SnapshotFormatUnknown
}

// kickFirecrackerProbe starts a background probe, at most one per
// firecrackerProbeRetryEvery. Never waited for.
func (d *Driver) kickFirecrackerProbe() {
	if d.cfg.FirecrackerBinary == "" || !d.claimProbeAttempt() {
		return
	}
	go func() {
		ctx, cancel := context.WithTimeout(context.Background(), 2*firecrackerProbeTimeout)
		defer cancel()
		p, err := d.firecrackerProbeNow(ctx)
		if err != nil {
			d.log().Warn("firecracker: background probe of the binary failed; new VMs record no snapshot format",
				"binary", d.cfg.FirecrackerBinary, "error", err)
			return
		}
		d.log().Info("firecracker: binary probed again",
			"binary", d.cfg.FirecrackerBinary, "version", p.version(), "snapshot_format", p.format)
	}()
}

// probeFirecracker runs `binary --version` and `binary --snapshot-version`.
// The file is stat'd before and after, so an answer always belongs to the
// file it names.
func probeFirecracker(ctx context.Context, binary string) (*firecrackerProbe, error) {
	before, err := os.Stat(binary)
	if err != nil {
		return nil, fmt.Errorf("failed to exec %q --version: %w", binary, err)
	}
	out, err := probeExec(ctx, binary, "--version")
	if err != nil {
		return nil, fmt.Errorf("failed to exec %q --version: %w", binary, err)
	}
	// Only the first line is the answer, as for the format
	// (firecracker.ParseSnapshotFormat): a version later in the output is
	// not the binary's.
	versionLine, _, _ := strings.Cut(out, "\n")
	m := firecrackerVersionRE.FindStringSubmatch(versionLine)
	if len(m) != 4 {
		return nil, fmt.Errorf("could not parse firecracker version from %q", strings.TrimSpace(out))
	}
	p := &firecrackerProbe{file: before}
	p.major, _ = strconv.Atoi(m[1])
	p.minor, _ = strconv.Atoi(m[2])
	p.patch, _ = strconv.Atoi(m[3])
	out, err = probeExec(ctx, binary, "--snapshot-version")
	if err != nil {
		return nil, fmt.Errorf("failed to exec %q --snapshot-version: %w", binary, err)
	}
	format, ok := firecracker.ParseSnapshotFormat(out)
	if !ok {
		return nil, fmt.Errorf("could not parse a snapshot format from %q --snapshot-version: %q", binary, strings.TrimSpace(out))
	}
	p.format = format
	after, err := os.Stat(binary)
	if err != nil || !p.sameBinary(after) {
		return nil, fmt.Errorf("%q changed while it was probed; not recorded", binary)
	}
	return p, nil
}

// probeExec runs binary arg and returns what it printed on stdout, where
// Firecracker prints both answers: a line it logs on stderr is never read
// as a version or a format.
func probeExec(ctx context.Context, binary, arg string) (string, error) {
	ctx, cancel := context.WithTimeout(ctx, firecrackerProbeTimeout)
	defer cancel()
	cmd := exec.CommandContext(ctx, binary, arg)
	cmd.WaitDelay = time.Second
	out, err := cmd.Output()
	return string(out), err
}

// stopSnapshotCheck is Start's answer for a stopped VM's snapshot: can the
// binary that runs now load it?
type stopSnapshotCheck struct {
	loadable bool
	// snapshot is the snapshot's format: the manifest's, or what the
	// binary described. Unknown when the binary could not read it.
	snapshot firecracker.SnapshotFormat
	// binary is the format the binary that runs now writes. Unknown when
	// no probe has worked: the load is then tried as before.
	binary firecracker.SnapshotFormat
	// refused is the binary's answer when it could not describe the
	// snapshot; nil otherwise.
	refused *describeRefusedError
}

// reason names both formats, for the error and the log line: "snapshot
// format v9.0.0, binary v12.0.0".
func (c stopSnapshotCheck) reason() string {
	snapshot := string(c.snapshot)
	if c.refused != nil {
		snapshot = "unknown (" + c.refused.Error() + ")"
	} else if c.snapshot == firecracker.SnapshotFormatUnknown {
		snapshot = "unknown"
	}
	binary := string(c.binary)
	if c.binary == firecracker.SnapshotFormatUnknown {
		binary = "unknown"
	}
	return "snapshot format " + snapshot + ", binary " + binary
}

// checkStopSnapshot decides whether the stop snapshot at statePath, which m
// describes, loads under the binary that runs now. It runs before Start
// spawns anything (plan §4.2). A manifest with a format costs a compare. A
// manifest from before the record is described once by the binary
// (describeSnapshotFormat), and only when the manifest holds the state
// file's digest (recordedStateDigest) and the bytes described match it
// (checkStateDigest): a format it can load restores as
// before; another format, or an error exit on a file it opened, cannot
// load. A describe that times out, cannot run, or cannot open the file is
// errSnapshotFormatUnchecked: Start fails, nothing changed, and a retry
// asks again.
func (d *Driver) checkStopSnapshot(ctx context.Context, sandboxID string, m *sandboxSnapshotManifest, statePath string) (stopSnapshotCheck, error) {
	p, err := d.startProbe(ctx)
	if err != nil {
		// No answer from the binary: try the load, as before the record.
		d.log().Warn("firecracker start: the binary's snapshot format is unknown; trying the load",
			"sandbox_id", sandboxID, "error", err)
		return stopSnapshotCheck{loadable: true, snapshot: m.SnapshotFormat}, nil
	}
	check := stopSnapshotCheck{snapshot: m.SnapshotFormat, binary: p.format}
	if check.snapshot == firecracker.SnapshotFormatUnknown {
		want, ok := recordedStateDigest(m.SnapshotChecksum)
		if !ok {
			// Nothing to check the file against, so it is not described:
			// the load reads it, as before the record.
			d.log().Warn("firecracker start: the stop recorded no usable state checksum, so its snapshot is not described; trying the load",
				"sandbox_id", sandboxID)
			return stopSnapshotCheck{loadable: true, binary: p.format}, nil
		}
		described, err := d.describeSnapshotFormat(ctx, statePath, want)
		var refused *describeRefusedError
		switch {
		case errors.As(err, &refused):
			check.refused = refused
			d.log().Info("firecracker start: the binary cannot read this stop snapshot",
				"sandbox_id", sandboxID, "binary_format", p.format, "error", err)
			return check, nil
		case err != nil:
			return stopSnapshotCheck{}, err
		}
		check.snapshot = described
		d.log().Info("firecracker start: described a stop snapshot that has no recorded format",
			"sandbox_id", sandboxID, "snapshot_format", described, "binary_format", p.format)
	}
	check.loadable = p.format.CanLoad(check.snapshot)
	return check, nil
}

// recordedStateDigest is the state half of the manifest's checksum
// (formatSnapshotChecksum): the SHA-256 the stop took of the state file it
// wrote. false when the manifest has none, or one that does not parse:
// there is then nothing to check the file against, so it is not described.
func recordedStateDigest(checksum string) (string, bool) {
	if checksum == "" {
		return "", false
	}
	_, want, err := parseSnapshotChecksum(checksum)
	return want, err == nil
}

// checkStateDigest reports whether the file at path holds the bytes the
// stop wrote: its SHA-256 is want (recordedStateDigest). The describe
// decodes the whole state, not just its header (get_format_version in
// Firecracker's src/vmm/src/snapshot/mod.rs deserializes the full
// MicrovmState, in v1.15.1 and v1.18.0 alike), so it only ever reads bytes
// sandboxd hashed when the stop wrote them. This holds whatever
// SnapshotVerifyOnLoad says: that setting is about the load.
//
// A different digest wraps models.ErrSnapshotCorrupt, as
// verifySnapshotChecksum's does. A file that cannot be read is
// errSnapshotFormatUnchecked, unless it is missing.
func checkStateDigest(path, want string) error {
	got, _, err := hashFile(path)
	switch {
	case errors.Is(err, os.ErrNotExist):
		return fmt.Errorf("the stop's state file is missing: %w", err)
	case err != nil:
		return fmt.Errorf("hash the state file before describing it: %w: %w", err, errSnapshotFormatUnchecked)
	case got != want:
		return fmt.Errorf("the state file is not the one the stop wrote (digest %s, recorded %s), so it is not described; nothing was changed: %w",
			got, want, models.ErrSnapshotCorrupt)
	}
	return nil
}

// describeSnapshotFormat asks the binary which format the state file at
// statePath is in: `firecracker --describe-snapshot`. The binary reads the
// whole state with its own types, so for a format it cannot load it fails
// rather than printing one (plan §3.1 fact 2). It describes only bytes
// whose SHA-256 is want, the digest the stop recorded (checkStateDigest),
// and the file it hashes is the file the binary reads.
//
// The state file was written by a VM, so the describe runs as the VMs do:
// as the jailer's user and group when sandboxd is root and uses the jailer
// (describeCredential), on a copy only that user can read, since the
// stopped folder is sandboxd's alone; the copy is what is hashed
// (stageStateForDescribe). Otherwise (privilege mode split, or no jailer)
// it runs as sandboxd on the file in place, hashed in place. Always with
// no environment, from /, bounded in time by describeSnapshotTimeout and
// in output by describeOutputLimit. Its memory has no limit of its own
// yet (TODOS.md, "The snapshot describe has no memory limit of its own").
//
// It returns the printed format; a *describeRefusedError for an error
// exit on a file it opened; models.ErrSnapshotCorrupt for a file that is
// not the stop's; errSnapshotFormatUnchecked for a file it could not hash
// or stage, a timeout, a binary that could not run or could not open the
// file, or one that printed no format.
func (d *Driver) describeSnapshotFormat(ctx context.Context, statePath, want string) (firecracker.SnapshotFormat, error) {
	ctx, cancel := context.WithTimeout(ctx, describeSnapshotTimeout)
	defer cancel()
	if _, err := os.Stat(statePath); err != nil {
		return firecracker.SnapshotFormatUnknown, fmt.Errorf("describe the stop snapshot: %w", err)
	}
	path := statePath
	cred := d.describeCredential()
	if cred != nil {
		copied, cleanup, err := stageStateForDescribe(statePath, want, int(cred.Uid), int(cred.Gid))
		if err != nil {
			return firecracker.SnapshotFormatUnknown, fmt.Errorf("describe the stop snapshot %s: %w", statePath, err)
		}
		defer cleanup()
		path = copied
	} else if err := checkStateDigest(statePath, want); err != nil {
		return firecracker.SnapshotFormatUnknown, fmt.Errorf("describe the stop snapshot %s: %w", statePath, err)
	}
	var stdout, stderr cappedBuffer
	stdout.max, stderr.max = describeOutputLimit, describeOutputLimit
	cmd := exec.CommandContext(ctx, d.cfg.FirecrackerBinary, "--describe-snapshot", path)
	cmd.Env = []string{}
	cmd.Dir = "/"
	cmd.Stdout, cmd.Stderr = &stdout, &stderr
	cmd.WaitDelay = time.Second
	if cred != nil {
		cmd.SysProcAttr = &syscall.SysProcAttr{Credential: cred}
	}
	runErr := cmd.Run()
	var exitErr *exec.ExitError
	switch {
	case ctx.Err() != nil:
		return firecracker.SnapshotFormatUnknown, fmt.Errorf("describe the stop snapshot: %w: %w", ctx.Err(), errSnapshotFormatUnchecked)
	case runErr == nil:
		format, ok := firecracker.ParseSnapshotFormat(stdout.String())
		if !ok {
			return firecracker.SnapshotFormatUnknown, fmt.Errorf("describe the stop snapshot: the binary printed no format (%q): %w",
				strings.TrimSpace(stdout.String()), errSnapshotFormatUnchecked)
		}
		return format, nil
	case errors.As(runErr, &exitErr) && exitErr.Exited() && exitErr.ExitCode() > 0:
		line := firstLine(stderr.String())
		if strings.Contains(line, describeOpenFailed) {
			// It could not open the file (as the jailer user, say), so it
			// said nothing about the format: no answer, not "cannot load".
			return firecracker.SnapshotFormatUnknown, fmt.Errorf("describe the stop snapshot: the binary could not open it (%s): %w",
				line, errSnapshotFormatUnchecked)
		}
		return firecracker.SnapshotFormatUnknown, &describeRefusedError{exitCode: exitErr.ExitCode(), line: line}
	default:
		// It never ran, or a signal ended it: no answer about the file.
		return firecracker.SnapshotFormatUnknown, fmt.Errorf("describe the stop snapshot: %w: %w", runErr, errSnapshotFormatUnchecked)
	}
}

// describeCredential is the user and group the describe runs as: the
// jailer's, when sandboxd is root and spawns its VMs through the jailer
// (config refuses a jailer user or group of 0 then). nil runs it as
// sandboxd: not root (privilege mode split), or root without the jailer,
// where the VMs run as root too. No supplementary groups: root's must not
// come along.
func (d *Driver) describeCredential() *syscall.Credential {
	if describeEUID() != 0 || !d.cfg.UseJailer || d.cfg.JailerUID <= 0 || d.cfg.JailerGID <= 0 {
		return nil
	}
	return &syscall.Credential{Uid: uint32(d.cfg.JailerUID), Gid: uint32(d.cfg.JailerGID), Groups: []uint32{}}
}

// stageStateForDescribe copies the state file into a new private folder
// owned by uid:gid, readable by that user alone, and checks that the copy
// holds the stop's bytes (checkStateDigest against want). cleanup removes
// it. The copy is hashed while it is still sandboxd's alone, so the bytes
// the binary reads are the bytes checked: a change to the original after
// the copy does not reach it. The copy is made 0400 before it is given
// away, and the folder (0700) is given away last, so the user can reach
// the file only once it is whole and theirs alone to read.
//
// A copy that is not the stop's wraps models.ErrSnapshotCorrupt; any other
// failure (a full disk, say) is errSnapshotFormatUnchecked: no answer, and
// a retry stages again.
func stageStateForDescribe(statePath, want string, uid, gid int) (string, func(), error) {
	dir, err := os.MkdirTemp("", "aerolvm-describe-")
	if err != nil {
		return "", nil, fmt.Errorf("stage a copy: %w: %w", err, errSnapshotFormatUnchecked)
	}
	cleanup := func() { _ = os.RemoveAll(dir) }
	copied := filepath.Join(dir, sandboxSnapshotStateFileName)
	if err := copyFile(statePath, copied); err != nil {
		cleanup()
		return "", nil, fmt.Errorf("stage a copy: %w: %w", err, errSnapshotFormatUnchecked)
	}
	describeStateCopied(statePath, copied)
	if err := checkStateDigest(copied, want); err != nil {
		cleanup()
		return "", nil, err
	}
	for _, step := range []func() error{
		func() error { return os.Chmod(copied, 0o400) },
		func() error { return os.Chown(copied, uid, gid) },
		func() error { return os.Chown(dir, uid, gid) },
	} {
		if err := step(); err != nil {
			cleanup()
			return "", nil, fmt.Errorf("stage a copy: %w: %w", err, errSnapshotFormatUnchecked)
		}
	}
	return copied, cleanup, nil
}

// describeStateCopied runs between the copy and its hash; tests change a
// file there.
var describeStateCopied = func(statePath, copied string) {}

func firstLine(s string) string {
	s = strings.TrimSpace(s)
	if i := strings.IndexByte(s, '\n'); i >= 0 {
		s = s[:i]
	}
	return s
}

// cappedBuffer keeps the first max bytes written to it and drops the rest,
// so a binary that prints a lot cannot grow sandboxd.
type cappedBuffer struct {
	buf bytes.Buffer
	max int
}

func (c *cappedBuffer) Write(p []byte) (int, error) {
	if room := c.max - c.buf.Len(); room > 0 {
		c.buf.Write(p[:min(len(p), room)])
	}
	return len(p), nil
}

func (c *cappedBuffer) String() string { return c.buf.String() }

// discardLogger stands in for a Driver built without a logger (a test's
// literal Driver{}), so the format checks can log unguarded.
var discardLogger = slog.New(slog.NewTextHandler(io.Discard, nil))

func (d *Driver) log() *slog.Logger {
	if d.logger == nil {
		return discardLogger
	}
	return d.logger
}
