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
// and stats the binary (spawnSnapshotFormat), and with no answer it records
// the format as unknown and starts a background probe.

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
)

const (
	// firecrackerProbeRetryEvery spaces out the background probes the
	// create path starts while nothing is latched, so a broken binary
	// costs one probe per interval, not one per create.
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
// file (device and inode), size and modification time. One stat of the
// path gives fi; no exec.
func (p *firecrackerProbe) sameBinary(fi os.FileInfo) bool {
	return os.SameFile(p.file, fi) && fi.Size() == p.file.Size() && fi.ModTime().Equal(p.file.ModTime())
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

// firecrackerProbeNow is the binary's answer for a caller off the create
// path (daemon start, the health checks, Start's format check): the latched
// one while the binary's file is the one probed, else a probe now. Callers
// at once share one probe (probeMu). A failure leaves the latch as it was.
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
	p, err := probeFirecracker(ctx, d.cfg.FirecrackerBinary)
	if err != nil {
		return nil, err
	}
	d.probe.Store(p)
	d.probeReady.Store(true)
	return p, nil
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

// spawnSnapshotFormat is the format a VM spawned now records: the latched
// one, when the binary's file is still the one probed. This is the create
// path's whole cost: an atomic load and one stat, no exec. Nothing latched,
// or a binary replaced since the probe (an installer that swapped it before
// the restart), records unknown and starts a background probe; the VM's
// next start then asks the binary about its snapshot instead.
func (d *Driver) spawnSnapshotFormat() firecracker.SnapshotFormat {
	if p := d.currentProbe(); p != nil {
		return p.format
	}
	d.kickFirecrackerProbe()
	return firecracker.SnapshotFormatUnknown
}

// kickFirecrackerProbe starts a background probe, at most one per
// firecrackerProbeRetryEvery. Never waited for.
func (d *Driver) kickFirecrackerProbe() {
	if d.cfg.FirecrackerBinary == "" {
		return
	}
	now := time.Now().UnixNano()
	last := d.probeKicked.Load()
	if last != 0 && now-last < int64(firecrackerProbeRetryEvery) {
		return
	}
	if !d.probeKicked.CompareAndSwap(last, now) {
		return // another caller just started one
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
	m := firecrackerVersionRE.FindStringSubmatch(out)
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
// (describeSnapshotFormat): a format it can load restores as before;
// another format, or an error exit on a file it opened, cannot load. A
// describe that times out, cannot run, or cannot open the file is
// errSnapshotFormatUnchecked: Start fails, nothing changed, and a retry
// asks again.
func (d *Driver) checkStopSnapshot(ctx context.Context, sandboxID string, m *sandboxSnapshotManifest, statePath string) (stopSnapshotCheck, error) {
	p, err := d.firecrackerProbeNow(ctx)
	if err != nil {
		// No answer from the binary: try the load, as before the record.
		d.log().Warn("firecracker start: the binary's snapshot format is unknown; trying the load",
			"sandbox_id", sandboxID, "error", err)
		return stopSnapshotCheck{loadable: true, snapshot: m.SnapshotFormat}, nil
	}
	check := stopSnapshotCheck{snapshot: m.SnapshotFormat, binary: p.format}
	if check.snapshot == firecracker.SnapshotFormatUnknown {
		described, err := d.describeSnapshotFormat(ctx, statePath)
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

// describeSnapshotFormat asks the binary which format the state file at
// statePath is in: `firecracker --describe-snapshot`. The binary reads the
// whole state with its own types, so for a format it cannot load it fails
// rather than printing one (plan §3.1 fact 2).
//
// The state file was written by a VM, so the describe runs as the VMs do:
// as the jailer's user and group when sandboxd is root and uses the jailer
// (describeCredential), on a copy only that user can read, since the
// stopped folder is sandboxd's alone. Otherwise (privilege mode split, or
// no jailer) it runs as sandboxd on the file in place. Always with no
// environment, from /, bounded by describeSnapshotTimeout.
//
// It returns the printed format; a *describeRefusedError for an error
// exit on a file it opened; errSnapshotFormatUnchecked for a timeout, a
// binary that could not run or could not open the file, or one that
// printed no format.
func (d *Driver) describeSnapshotFormat(ctx context.Context, statePath string) (firecracker.SnapshotFormat, error) {
	ctx, cancel := context.WithTimeout(ctx, describeSnapshotTimeout)
	defer cancel()
	path := statePath
	cred := d.describeCredential()
	if cred != nil {
		copied, cleanup, err := stageStateForDescribe(statePath, int(cred.Uid), int(cred.Gid))
		if err != nil {
			return firecracker.SnapshotFormatUnknown, fmt.Errorf("describe the stop snapshot: %w", err)
		}
		defer cleanup()
		path = copied
	} else if _, err := os.Stat(statePath); err != nil {
		return firecracker.SnapshotFormatUnknown, fmt.Errorf("describe the stop snapshot: %w", err)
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
// owned by uid:gid, readable by that user alone. cleanup removes it.
func stageStateForDescribe(statePath string, uid, gid int) (string, func(), error) {
	dir, err := os.MkdirTemp("", "aerolvm-describe-")
	if err != nil {
		return "", nil, err
	}
	cleanup := func() { _ = os.RemoveAll(dir) }
	copied := filepath.Join(dir, sandboxSnapshotStateFileName)
	if err := copyFile(statePath, copied); err != nil {
		cleanup()
		return "", nil, err
	}
	for _, p := range []string{copied, dir} {
		if err := os.Chown(p, uid, gid); err != nil {
			cleanup()
			return "", nil, err
		}
	}
	if err := os.Chmod(copied, 0o400); err != nil {
		cleanup()
		return "", nil, err
	}
	return copied, cleanup, nil
}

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
