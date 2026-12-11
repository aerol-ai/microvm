package firecracker

// vmm.go owns one Firecracker process's lifecycle on the host:
//
//   - layout per-sandbox runtime state under <RunDir>/<sandbox-id>/
//   - spawn the firecracker binary pointed at a per-sandbox API socket
//   - wait for the API socket to bind (the only signal that the VMM is
//     ready to take REST calls)
//   - shut down cleanly: SIGTERM to the process group, fall through to
//     SIGKILL after a grace period
//   - capture a bounded stderr/stdout tail for post-mortem logging
//
// What lives here vs. driver.go: driver.go owns the *runtime.Runtime*
// surface (Create/Start/Destroy/...). vmm.go is one layer below — it knows
// about exec.Cmd, sockets, and signals, but nothing about sandboxes,
// snapshots, models.*, or REST verbs. The driver wires vmm to
// pkg/firecracker.Client (the REST layer), pkg/network/tap (when that
// lands), and the store.
//
// The jailer wrap is intentionally not here yet. Phase 1 spawns
// firecracker directly so the process-management seam is testable on a
// dev box without root. When jailer lands (separate file: jailer.go), it
// will replace v.cfg.FirecrackerBinary with v.cfg.JailerBinary and prepend
// the jailer args; the rest of this file does not change.

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"syscall"
	"time"
)

// defaultSocketWait is the wall-clock deadline WaitSocket falls back to
// when the caller does not pass one. Firecracker binds its API socket
// well under 100 ms on a healthy host; the generous ceiling here accounts
// for jailer chroot setup (file copies into the jail) which lands in a
// follow-up.
const defaultSocketWait = 5 * time.Second

// stderrTailCap caps how many bytes of the firecracker process's combined
// stdout+stderr we hold in memory for post-mortem reporting. A few KiB
// covers the boot-time fault messages we actually need to surface; past
// that, the on-disk firecracker.log (when configured) is authoritative
// and we don't want to grow unboundedly on a chatty VMM.
const stderrTailCap = 16 << 10 // 16 KiB

// cgroupWarnOnce keeps a host without cgroup v2 to one warning.
var cgroupWarnOnce sync.Once

// vmm is a single Firecracker process's host-side handle. Unexported on
// purpose: only Driver creates one, and the driver mediates all access.
// Concurrency: Start is not safe to call twice; everything after Start
// (WaitSocket, Pid, Shutdown, Kill, Wait, StderrTail) is goroutine-safe.
type vmm struct {
	sandboxID string
	runDir    string // <Config.RunDir>/<sandbox-id>
	apiSocket string // <runDir>/api.sock
	logPath   string // <runDir>/firecracker.log (passed via PutLogger when set)

	cfg    Config
	logger *slog.Logger

	startMu sync.Mutex
	started bool

	cmd     *exec.Cmd
	stderr  *vmmOutput
	waitCh  chan struct{} // closed when cmd.Wait returns
	waitErr error         // populated before waitCh closes
}

// newVMM lays out the per-sandbox runtime directory and constructs the
// handle. The directory is created here so the caller can write artifacts
// (jailer chroot stub files, future overlay paths) before Start spawns the
// process. The handle is not started until Start is called.
//
// sandboxID is validated to avoid path-injection into RunDir — a malformed
// ID could otherwise be used to write outside the per-host run directory.
// We restrict to the same character set the rest of the daemon uses for
// sandbox IDs (alphanumeric + dash + underscore).
func newVMM(cfg Config, sandboxID string, logger *slog.Logger) (*vmm, error) {
	if cfg.FirecrackerBinary == "" {
		return nil, errors.New("vmm: FirecrackerBinary not configured")
	}
	// RunDir is only consulted in direct-spawn mode; jailer mode roots
	// the per-sandbox tree under JailerChrootBase instead (see jailer.go).
	// Requiring RunDir unconditionally would force operators on production
	// hosts to set a flag they never read.
	if !cfg.UseJailer && cfg.RunDir == "" {
		return nil, errors.New("vmm: RunDir not configured")
	}
	if err := validateSandboxID(sandboxID); err != nil {
		return nil, err
	}
	if logger == nil {
		logger = slog.Default()
	}
	runDir := filepath.Join(cfg.RunDir, sandboxID)
	v := &vmm{
		sandboxID: sandboxID,
		runDir:    runDir,
		apiSocket: filepath.Join(runDir, "api.sock"),
		logPath:   filepath.Join(runDir, "firecracker.log"),
		cfg:       cfg,
		logger:    logger,
	}
	if err := v.applyJailerLayout(); err != nil {
		return nil, err
	}
	return v, nil
}

// validateSandboxID enforces the same shape the rest of the daemon uses
// (alphanumeric, dash, underscore). The check exists because sandboxID
// flows into a filesystem path; a malformed value could escape RunDir.
// Mirror the regex used elsewhere with a hand-written loop to avoid the
// regexp import for a check this small.
func validateSandboxID(id string) error {
	if id == "" {
		return errors.New("vmm: sandbox ID is empty")
	}
	if len(id) > 128 {
		return fmt.Errorf("vmm: sandbox ID exceeds 128 chars (%d)", len(id))
	}
	for _, r := range id {
		switch {
		case r >= 'a' && r <= 'z':
		case r >= 'A' && r <= 'Z':
		case r >= '0' && r <= '9':
		case r == '-' || r == '_':
		default:
			return fmt.Errorf("vmm: invalid character %q in sandbox ID %q", r, id)
		}
	}
	return nil
}

// APISocket returns the host path of this VMM's API socket. Used by the
// driver to construct a *firecracker.Client.
func (v *vmm) APISocket() string { return v.apiSocket }

// RunDir returns the per-sandbox state directory.
func (v *vmm) RunDir() string { return v.runDir }

// Start spawns the firecracker process and returns once exec succeeds
// (it does not wait for the API socket — WaitSocket is the next step).
// Idempotent only in the sense that a second Start returns an error;
// recovery from a failed Start is via Cleanup + a fresh vmm.
func (v *vmm) Start(ctx context.Context) error {
	v.startMu.Lock()
	defer v.startMu.Unlock()
	if v.started {
		return errors.New("vmm: Start called twice")
	}

	if err := os.MkdirAll(v.runDir, 0o755); err != nil {
		return fmt.Errorf("vmm: mkdir %s: %w", v.runDir, err)
	}
	// Firecracker refuses to bind if the socket file already exists. A
	// stale socket from a crash-restart is the common case here; remove
	// best-effort and let the bind error speak if removal failed for any
	// other reason.
	_ = os.Remove(v.apiSocket)

	// Spawn directly or via jailer. The argv shape differs (jailer wraps
	// the firecracker invocation with chroot/cgroup/drop-priv flags) but
	// every later step — WaitSocket, Shutdown, capped stderr — is
	// identical because both spawns land an exec.Cmd we own.
	binary, args := v.cfg.FirecrackerBinary, v.buildArgs()
	if v.cfg.UseJailer {
		binary = v.cfg.JailerBinary
		args = v.jailerArgv()
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	// The VMM outlives the request that created it. Use ctx only as a
	// pre-spawn cancellation check; tying the child to CommandContext
	// would SIGKILL Firecracker as soon as the HTTP create request
	// completes.
	cmd := exec.Command(binary, args...)
	cmd.Dir = v.runDir
	// stdout and stderr go to one file in the run dir (vmmOutput): the
	// boot diagnostics on stderr, and the guest's serial console on stdout.
	// Not a pipe to sandboxd, which the VM outlives.
	out, err := createVMMOutput(v.runDir)
	if err != nil {
		return err
	}
	v.stderr = out
	cmd.Stdout, cmd.Stderr = out.file, out.file
	cmd.SysProcAttr = &syscall.SysProcAttr{Setpgid: true}

	err = cmd.Start()
	if err != nil {
		out.close()
		return fmt.Errorf("vmm: spawn %s: %w", v.cfg.FirecrackerBinary, err)
	}
	// Out of sandboxd's cgroup, so a sandboxd restart leaves the VM
	// running (vmm_adopt.go), and into a group of its own, so the
	// ownership lease can freeze this VM alone.
	if err := moveVMMToCgroup(cmd.Process.Pid, v.sandboxID); err != nil && !errors.Is(err, errVMMAdoptionUnsupported) {
		cgroupWarnOnce.Do(func() {
			logger := v.logger
			if logger == nil {
				logger = slog.Default()
			}
			logger.Warn("firecracker vmm: VMs stay in sandboxd's cgroup; a sandboxd restart stops them", "error", err)
		})
	}
	v.cmd = cmd
	v.waitCh = make(chan struct{})
	v.started = true
	go boundVMMOutput(out, v.waitCh)

	go func() {
		v.waitErr = cmd.Wait()
		// The VM has exited: its output is complete. Keep its head and
		// close the file, so a VM holds the descriptor only while it runs.
		v.stderr.close()
		attrs := []any{
			"sandbox_id", v.sandboxID,
			"pid", cmd.Process.Pid,
			"run_dir", v.runDir,
			"stderr_tail", v.stderr.String(),
		}
		if v.waitErr != nil {
			logger := v.logger
			if logger == nil {
				logger = slog.Default()
			}
			logger.Warn("firecracker vmm process exited", append(attrs, "error", v.waitErr)...)
		} else {
			logger := v.logger
			if logger == nil {
				logger = slog.Default()
			}
			logger.Info("firecracker vmm process exited", attrs...)
		}
		close(v.waitCh)
	}()
	return nil
}

// buildArgs returns the argv for the firecracker process. Kept separate
// so tests can assert the shape without spawning anything, and so the
// jailer wrap (when it lands) can rebuild the argv with the jailer
// prefix without duplicating socket-path logic.
func (v *vmm) buildArgs() []string {
	return []string{"--api-sock", v.apiSocket}
}

// WaitSocket polls for the API socket file to appear, returning as soon as
// it does. If the firecracker process exits before the socket appears,
// WaitSocket returns the captured stderr tail so the caller has something
// to surface to the operator. A zero timeout means defaultSocketWait.
//
// Why poll rather than inotify: the file appears within milliseconds on a
// healthy boot; capped backoff keeps the common case responsive without
// spinning if the process never binds.
func (v *vmm) WaitSocket(ctx context.Context, timeout time.Duration) error {
	if !v.started {
		return errors.New("vmm: WaitSocket called before Start")
	}
	if timeout <= 0 {
		timeout = defaultSocketWait
	}
	deadline := time.Now().Add(timeout)
	delay := socketPollInitial
	for {
		// Check process exit BEFORE the Stat. Under heavy parallelism
		// (lots of subprocess tests running concurrently) the goroutine
		// that closes waitCh can race the deadline check below; without
		// this non-blocking probe the select could fall through to the
		// 20 ms timer, the deadline could trip on the next iteration,
		// and we'd misreport a clean "process exited" as a timeout.
		select {
		case <-v.waitCh:
			return fmt.Errorf("vmm: firecracker exited before API socket bound: %w (stderr tail: %s)",
				v.waitErr, v.stderr.String())
		default:
		}
		if _, err := os.Stat(v.apiSocket); err == nil {
			return nil
		}
		select {
		case <-v.waitCh:
			return fmt.Errorf("vmm: firecracker exited before API socket bound: %w (stderr tail: %s)",
				v.waitErr, v.stderr.String())
		case <-ctx.Done():
			return ctx.Err()
		case <-time.After(delay):
		}
		delay = nextRetryDelay(delay, socketPollMax)
		if time.Now().After(deadline) {
			return fmt.Errorf("vmm: API socket %s did not appear within %s", v.apiSocket, timeout)
		}
	}
}

// Pid returns the firecracker process's PID, or 0 if it has not been
// started or has already exited.
func (v *vmm) Pid() int {
	if v.cmd == nil || v.cmd.Process == nil {
		return 0
	}
	return v.cmd.Process.Pid
}

// Exited reports whether the process has ended. The Nitro parked pool asks
// on each refill, so a parked VM that died is replaced, never handed out.
func (v *vmm) Exited() bool {
	if v.waitCh == nil {
		return false
	}
	select {
	case <-v.waitCh:
		return true
	default:
		return false
	}
}

// Wait blocks until the firecracker process exits and returns its exit
// error (nil for a clean exit). Safe to call from multiple goroutines.
func (v *vmm) Wait() error {
	if !v.started {
		return errors.New("vmm: Wait called before Start")
	}
	<-v.waitCh
	return v.waitErr
}

// Shutdown signals SIGTERM to the firecracker process group, waits up to
// grace for it to exit cleanly, then escalates to SIGKILL. Mirrors
// pkg/mounts.killMount for consistency with the rest of the daemon's
// process supervision. Idempotent: calling Shutdown on an already-exited
// VMM is a no-op.
func (v *vmm) Shutdown(ctx context.Context, grace time.Duration) error {
	if v.cmd == nil || v.cmd.Process == nil {
		return nil
	}
	// Already exited?
	select {
	case <-v.waitCh:
		return nil
	default:
	}

	pgid, err := syscall.Getpgid(v.cmd.Process.Pid)
	if err != nil {
		// Getpgid races with the child's exit on some kernels; fall back
		// to signaling the process directly. We swallow the signal error
		// because the only failure mode is "already exited", which is the
		// outcome we want anyway.
		pgid = v.cmd.Process.Pid
	}
	_ = syscall.Kill(-pgid, syscall.SIGTERM)

	if grace <= 0 {
		grace = 3 * time.Second
	}
	select {
	case <-v.waitCh:
		return nil
	case <-time.After(grace):
		_ = syscall.Kill(-pgid, syscall.SIGKILL)
		<-v.waitCh
		return nil
	case <-ctx.Done():
		return ctx.Err()
	}
}

// Kill is the no-grace SIGKILL path. Used by the driver's Destroy when the
// caller has already decided the VMM is unrecoverable. Idempotent.
func (v *vmm) Kill() error {
	if v.cmd == nil || v.cmd.Process == nil {
		return nil
	}
	select {
	case <-v.waitCh:
		return nil
	default:
	}
	pgid, err := syscall.Getpgid(v.cmd.Process.Pid)
	if err != nil {
		pgid = v.cmd.Process.Pid
	}
	_ = syscall.Kill(-pgid, syscall.SIGKILL)
	<-v.waitCh
	return nil
}

// StderrTail returns the head of the VM's stdout+stderr (vmmOutput). Safe
// to call at any time; before Start it returns the empty string. Useful for
// log lines that surface a "VMM died" condition.
func (v *vmm) StderrTail() string {
	if v.stderr == nil {
		return ""
	}
	return v.stderr.String()
}

// Cleanup removes the per-sandbox run directory. The driver calls this
// from Destroy after the VMM has exited and the per-sandbox TAP/IP/CID
// have been released. Best-effort: a stale directory does not impact
// correctness, only disk usage.
func (v *vmm) Cleanup() error {
	if v.runDir == "" {
		return nil
	}
	// Defense in depth: validateSandboxID should already prevent path
	// injection, but a bug elsewhere should never cause RemoveAll on a
	// path outside whichever configured root owns this VMM. The owning
	// root depends on jailer mode — direct mode roots at Config.RunDir,
	// jailer mode roots at Config.JailerChrootBase.
	root := v.cfg.RunDir
	if v.cfg.UseJailer {
		root = v.cfg.JailerChrootBase
	}
	if !strings.HasPrefix(v.runDir, root) {
		return fmt.Errorf("vmm: refusing to clean up path outside %q: %s", root, v.runDir)
	}
	if err := os.RemoveAll(v.runDir); err != nil {
		return err
	}
	removeJailDir(v.runDir, v.sandboxID)
	return nil
}

// removeJailDir removes the now empty <base>/firecracker/<id> a jailed VM's
// run dir (its chroot, <id>/root) lived in. Left behind, every destroyed
// sandbox and every snapshot's helper VM added one. Only an empty dir goes,
// and only one named for this VM, or for the parked VM a sandbox claimed
// (its jail keeps the parked ID, nitro_park.go).
func removeJailDir(runDir, id string) {
	jail := filepath.Base(filepath.Dir(runDir))
	if filepath.Base(runDir) != "root" || (jail != id && !isNitroParkedID(jail)) {
		return
	}
	_ = os.Remove(filepath.Dir(runDir))
}

// vmmOutputName is the file a VM's stdout and stderr go to, in its run dir.
// A file, not a pipe to sandboxd: the pipe's reader dies with sandboxd while
// the VM lives on (vmm_adopt.go), and Firecracker's next write would then get
// EPIPE, whose SIGPIPE handler logs from inside the signal handler and
// deadlocks the VMM: its API and vCPU threads wait forever on the logger, so
// the guest freezes and no call reaches it.
const vmmOutputName = "vmm.out"

// vmmOutputMax bounds the output file. The guest's console writes to it for
// as long as the VM runs; past this the file is cut back to its first
// stderrTailCap bytes, which hold what a failed boot printed. It is checked
// every vmmOutputCheckEvery.
const (
	vmmOutputMax        int64 = 256 << 10
	vmmOutputCheckEvery       = 30 * time.Second
)

// vmmOutput is a VM's output file. Its head is the "stderr tail" the driver
// reports: the most useful line from a Firecracker that fails to boot is the
// first error, not the last (later output is often noise from a flailing
// kernel).
//
// sandboxd holds the file open from the VM's start (or its adoption) until
// the VM exits, and reads and cuts it only through that one descriptor,
// never by its name again: under the jailer the run dir is the VM's chroot,
// whose names the jailer's user can change. One descriptor per running VM.
type vmmOutput struct {
	mu   sync.Mutex
	file *os.File // nil once the VM has exited
	head string   // the head, kept when the file is closed
}

// removeVMMOutputFn is createVMMOutput's remove of the name. A test swaps
// it, to put something at the name between the remove and the open.
var removeVMMOutputFn = os.Remove

// createVMMOutput makes a VM's output file at its start. Whatever has the
// name is removed first, and the file is made new (O_EXCL, O_NOFOLLOW), so
// nothing left in the run dir is written through.
func createVMMOutput(runDir string) (*vmmOutput, error) {
	path := filepath.Join(runDir, vmmOutputName)
	if err := removeVMMOutputFn(path); err != nil && !errors.Is(err, os.ErrNotExist) {
		return nil, fmt.Errorf("vmm: output file: %w", err)
	}
	// O_APPEND: a write after a cut lands at the file's new end, not past
	// it. O_RDWR: sandboxd reads the head through this descriptor too.
	f, err := os.OpenFile(path, os.O_CREATE|os.O_EXCL|os.O_RDWR|os.O_APPEND|syscall.O_NOFOLLOW, 0o600)
	if err != nil {
		return nil, fmt.Errorf("vmm: output file: %w", err)
	}
	return &vmmOutput{file: f}, nil
}

// openVMMOutput opens the output file of a VM a previous sandboxd started,
// once, as openNoFollow opens a chroot's file, but to read and cut it.
func openVMMOutput(runDir string) (*vmmOutput, error) {
	f, _, err := openNoFollowFlag(filepath.Join(runDir, vmmOutputName), os.O_RDWR)
	if err != nil {
		return nil, err
	}
	return &vmmOutput{file: f}, nil
}

// String is the first stderrTailCap bytes of the output, noting how much
// more there is.
func (o *vmmOutput) String() string {
	if o == nil {
		return ""
	}
	o.mu.Lock()
	defer o.mu.Unlock()
	if o.file == nil {
		return o.head
	}
	return outputHead(o.file)
}

func outputHead(f *os.File) string {
	head := make([]byte, stderrTailCap)
	n, _ := f.ReadAt(head, 0)
	info, err := f.Stat()
	if err != nil || info.Size() <= int64(n) {
		return string(head[:n])
	}
	return fmt.Sprintf("%s\n[... %d more bytes ...]", head[:n], info.Size()-int64(n))
}

// cut cuts the file back to its head once it is larger than max.
func (o *vmmOutput) cut(max int64) {
	o.mu.Lock()
	defer o.mu.Unlock()
	if o.file == nil {
		return
	}
	if info, err := o.file.Stat(); err == nil && info.Size() > max {
		_ = o.file.Truncate(stderrTailCap)
	}
}

// close keeps the head and closes the file, once the VM has exited.
// Safe to call more than once.
func (o *vmmOutput) close() {
	if o == nil {
		return
	}
	o.mu.Lock()
	defer o.mu.Unlock()
	if o.file == nil {
		return
	}
	o.head = outputHead(o.file)
	_ = o.file.Close()
	o.file = nil
}

// boundVMMOutput keeps a VM's output file under vmmOutputMax until done is
// closed (the VM exited), then closes it.
func boundVMMOutput(o *vmmOutput, done <-chan struct{}) {
	o.bound(done, vmmOutputMax, vmmOutputCheckEvery)
}

func (o *vmmOutput) bound(done <-chan struct{}, max int64, every time.Duration) {
	t := time.NewTicker(every)
	defer t.Stop()
	for {
		select {
		case <-done:
			o.close()
			return
		case <-t.C:
			o.cut(max)
		}
	}
}
