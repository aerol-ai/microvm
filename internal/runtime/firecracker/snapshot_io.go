package firecracker

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os/exec"
	"runtime"
	"slices"
	"strings"
	"syscall"
)

// Snapshot file work in a cgroup of its own (SB_FIRECRACKER_SNAPSHOT_IO_CGROUP,
// off by default).
//
// Linux charges a page of the page cache to the memory cgroup of the
// process that first reads or writes it. A stop copies the VM's memory and
// disks out of the jail and hashes the memory; a start verifies the memory
// and copies the disks back; a template build copies and hashes like a
// stop. Done by sandboxd, every page of those files is charged to
// sandboxd's own cgroup (on Kubernetes the agent container, 1 GiB), and the
// kernel evicts sandboxd's own files, its SQLite WAL first, to make room.
// With the setting on, sandboxd starts itself again as a helper
// (SnapshotIOFlag) straight into the cgroup aerolvm-snapshot-io beside the
// VMs' (clone3 with CLONE_INTO_CGROUP, so the helper is never in sandboxd's
// cgroup, not even before a move), and the helper does that work: the
// pages and the hashing CPU are charged there.
//
// One helper start per operation (a fileBatch): a stop's memory, state and
// disks, a start's verify and disks, a template build's memory and state.
// A start of sandboxd costs about 50 ms (most of it Go's package init), so
// a start per file would make a resume pay it three times (TODOS: "Snapshot
// I/O helper start cost").
//
// Off, nothing here runs: Driver.snapIO is nil, newFileBatch gives nil, and
// each caller takes the code it had before the setting. On, the work still
// runs in process when the helper cannot start in the cgroup (cgroup v1, a
// kernel before 5.7, no right to make the cgroup): the first such failure
// turns the helper off for the life of the process and says why, once.
// Privilege mode split never uses it (SetSplit): sandboxd may not make
// cgroups there (TODOS: "Snapshot file work in its own cgroup in privilege
// mode split").
//
// The create path does not use it: a create's disk copies and the
// once-per-template verify stay in process, so a create starts no process.

// SnapshotIOFlag is the argument that starts sandboxd as the snapshot I/O
// helper (cmd/sandboxd dispatches it to RunSnapshotIOHelper).
const SnapshotIOFlag = "--firecracker-snapshot-io"

// snapshotIOCgroupName is the helper's cgroup, beside the VMs'
// (vmmCgroupName), under the same parent.
const snapshotIOCgroupName = "aerolvm-snapshot-io"

// fileOp is one file job for the helper.
type fileOp struct {
	Op  string `json:"op"`
	Src string `json:"src"`
	Dst string `json:"dst,omitempty"`
}

const (
	opCopy       = "copy"        // copyFile(Src, Dst)
	opCopyChroot = "copy-chroot" // copyChrootFile(Src, Dst): a file in a VM's jailer chroot
	opCopyHash   = "copy-hash"   // copyFileHashed(Src, Dst)
	opHash       = "hash"        // hashFile(Src)
)

// runFileOp does op in this process: the helper's work, and what each
// caller does when the helper is off.
func runFileOp(op fileOp) (fileSum, error) {
	switch op.Op {
	case opCopy:
		return fileSum{}, copyFile(op.Src, op.Dst)
	case opCopyChroot:
		return fileSum{}, copyChrootFile(op.Src, op.Dst)
	case opCopyHash:
		return copyFileHashed(op.Src, op.Dst)
	case opHash:
		digest, size, err := hashFile(op.Src)
		return fileSum{digest: digest, size: size}, err
	}
	return fileSum{}, fmt.Errorf("unknown file op %q", op.Op)
}

// runFileOps does ops in this process, in order, and stops at the first
// that fails: its error is a fileOpError, after the sums of the ops before
// it. The helper runs it; so does a batch whose helper cannot start.
func runFileOps(ops []fileOp) ([]fileSum, error) {
	sums := make([]fileSum, 0, len(ops))
	for i, op := range ops {
		sum, err := runFileOp(op)
		if err != nil {
			return sums, &fileOpError{index: i, err: err}
		}
		sums = append(sums, sum)
	}
	return sums, nil
}

// helperRequestMax caps the request the helper reads: a few paths.
const helperRequestMax = 1 << 20

// helperReply is what the helper writes to its stdout, as JSON: a sum for
// each op that ran, in order. Ops run in order and stop at the first that
// fails; Failed is its index then, Error its error, and NotExist whether
// that error was a missing file (fs.ErrNotExist), which a caller may test.
type helperReply struct {
	Sums     []helperSum `json:"sums"`
	Failed   *int        `json:"failed,omitempty"`
	Error    string      `json:"error,omitempty"`
	NotExist bool        `json:"not_exist,omitempty"`
}

type helperSum struct {
	Digest string `json:"digest,omitempty"`
	Size   int64  `json:"size"`
}

// RunSnapshotIOHelper is the helper: it runs the ops (a JSON list of
// fileOp) on stdin and writes a helperReply to stdout. An op that fails is
// in the reply, not the returned error, which is for a request it could
// not read or a reply it could not write.
func RunSnapshotIOHelper(stdin io.Reader, stdout io.Writer) error {
	var ops []fileOp
	if err := json.NewDecoder(io.LimitReader(stdin, helperRequestMax)).Decode(&ops); err != nil {
		return fmt.Errorf("snapshot I/O helper: read the request: %w", err)
	}
	sums, err := runFileOps(ops)
	reply := helperReply{Sums: make([]helperSum, len(sums))}
	for i, sum := range sums {
		reply.Sums[i] = helperSum{Digest: sum.digest, Size: sum.size}
	}
	if opErr, ok := errors.AsType[*fileOpError](err); ok {
		reply.Failed, reply.Error, reply.NotExist = &opErr.index, opErr.err.Error(), errors.Is(opErr.err, fs.ErrNotExist)
	}
	if err := json.NewEncoder(stdout).Encode(reply); err != nil {
		return fmt.Errorf("snapshot I/O helper: write the reply: %w", err)
	}
	return nil
}

// fileOpError is the error of the op at index in a helper's request, so a
// caller names it as it would in process.
type fileOpError struct {
	index int
	err   error
}

func (e *fileOpError) Error() string { return e.err.Error() }
func (e *fileOpError) Unwrap() error { return e.err }

// opIndex is the index of the op err names, or -1 when it names none (the
// helper itself failed).
func opIndex(err error) int {
	if e, ok := errors.AsType[*fileOpError](err); ok {
		return e.index
	}
	return -1
}

// snapshotIOCgroup is the cgroup the helper starts in.
type snapshotIOCgroup interface {
	// fd is the cgroup's open directory, for the clone, or false when the
	// helper does not run (the cgroup could not be made, or it is off).
	fd() (int, bool)
	// disable turns the helper off for good and says why, once.
	disable(err error)
	// path names the cgroup in logs.
	path() string
}

// snapshotIO starts the helper. A nil *snapshotIO is the setting off.
type snapshotIO struct {
	cgroup snapshotIOCgroup
}

// Seams, so tests run the helper as the test binary and see each start.
var (
	// snapshotIOCgroupRoot is the cgroup v2 mount.
	snapshotIOCgroupRoot = "/sys/fs/cgroup"
	// snapshotIOCommand is the helper's command: sandboxd itself with
	// SnapshotIOFlag, and an empty environment, so no token, key or
	// credential of sandboxd's reaches it. The binary is the one this
	// process runs (/proc/self/exe), not the file at its path: an upgrade
	// may have put a new binary there before the restart. Linux only, as
	// the helper is (snapshot_io_other.go never starts it).
	snapshotIOCommand = func() (*exec.Cmd, error) {
		cmd := exec.Command(snapshotIOExe, SnapshotIOFlag)
		cmd.Env = []string{}
		cmd.Dir = "/"
		return cmd, nil
	}
	// snapshotIOStart starts the helper.
	snapshotIOStart = func(cmd *exec.Cmd) error { return cmd.Start() }
)

// snapshotIOExe is the binary the helper runs: this process's own.
const snapshotIOExe = "/proc/self/exe"

// snapshotIOStderrMax caps what the parent keeps of the helper's stderr:
// it writes one line when it cannot read its request.
const snapshotIOStderrMax = 4096

// do runs ops in the helper and returns their sums. ok is false when the
// helper did not run: s is nil (the setting is off), or the helper cannot
// start in its cgroup. The caller then does the ops in process, as without
// the setting. With ok true, err is the first op's error (a fileOpError,
// with the sums of the ops before it) or the helper's own, a start that
// failed for a reason that passes (snapshotIOStartMayPass) included.
//
// No context: a copy in process is not cut short either, and a stop or
// start that gave up halfway would leave the same files as one that failed.
func (s *snapshotIO) do(ops ...fileOp) (sums []fileSum, ok bool, err error) {
	if s == nil {
		return nil, false, nil
	}
	fd, on := s.cgroup.fd()
	if !on {
		return nil, false, nil
	}
	cmd, err := snapshotIOCommand()
	if err != nil {
		s.cgroup.disable(err)
		return nil, false, nil
	}
	req, err := json.Marshal(ops)
	if err != nil {
		return nil, true, fmt.Errorf("snapshot I/O helper: %w", err)
	}
	var stdout bytes.Buffer
	stderr := &cappedWriter{max: snapshotIOStderrMax}
	cmd.Stdin, cmd.Stdout, cmd.Stderr = bytes.NewReader(req), &stdout, stderr
	cmd.SysProcAttr = snapshotIOProcAttr(fd)
	// Pdeathsig fires when the thread that started the helper exits, not
	// the process, and the Go runtime ends a thread that a goroutine left
	// locked (as a netns change that cannot be undone does). Held here
	// until the helper is reaped, the thread cannot be handed to such a
	// goroutine meanwhile.
	runtime.LockOSThread()
	defer runtime.UnlockOSThread()
	if err := snapshotIOStart(cmd); err != nil {
		if snapshotIOStartMayPass(err) {
			return nil, true, fmt.Errorf("snapshot I/O helper: start: %w", err)
		}
		// The clone into the cgroup is what fails on an old kernel or
		// without the right to the cgroup. The work is done in process,
		// now and from here on.
		s.cgroup.disable(fmt.Errorf("start the snapshot I/O helper in %s: %w", s.cgroup.path(), err))
		return nil, false, nil
	}
	waitErr := cmd.Wait()
	var reply helperReply
	if jerr := json.Unmarshal(stdout.Bytes(), &reply); jerr != nil {
		// No reply: the helper died (killed, out of memory) or could not
		// read the request. The stop or start fails, as on an I/O error.
		cause := waitErr
		if cause == nil {
			cause = jerr
		}
		if msg := strings.TrimSpace(stderr.String()); msg != "" {
			return nil, true, fmt.Errorf("snapshot I/O helper: %s (%w)", msg, cause)
		}
		return nil, true, fmt.Errorf("snapshot I/O helper: %w", cause)
	}
	sums = make([]fileSum, len(reply.Sums))
	for i, h := range reply.Sums {
		sums[i] = fileSum{digest: h.Digest, size: h.Size}
	}
	if reply.Failed != nil {
		opErr := errors.New(reply.Error)
		if reply.NotExist {
			opErr = notExistError{msg: reply.Error}
		}
		return sums, true, &fileOpError{index: *reply.Failed, err: opErr}
	}
	if len(sums) != len(ops) {
		return nil, true, fmt.Errorf("snapshot I/O helper: %d sums for %d files", len(sums), len(ops))
	}
	return sums, true, nil
}

// snapshotIOStartMayPass reports whether a helper start failed for a reason
// that passes: the host is out of processes or memory for now (EAGAIN,
// ENOMEM). That one stop or start fails, as on an I/O error, and the next
// one starts the helper again. Doing its copy in sandboxd instead would
// put its page cache in sandboxd's cgroup just when memory is short. Any
// other start error turns the helper off for good, as before: a kernel
// without the clone (ENOSYS, EINVAL), no right to the cgroup (EPERM,
// EACCES, EBUSY), or one this code does not know, so that an error that
// stays never fails every stop and start.
func snapshotIOStartMayPass(err error) bool {
	return errors.Is(err, syscall.EAGAIN) || errors.Is(err, syscall.ENOMEM)
}

// notExistError is a helper op's error for a missing file: errors.Is finds
// fs.ErrNotExist in it, as in the error the op gives in process.
type notExistError struct{ msg string }

func (e notExistError) Error() string        { return e.msg }
func (e notExistError) Is(target error) bool { return target == fs.ErrNotExist }

// cappedWriter keeps the first max bytes written to it.
type cappedWriter struct {
	max int
	buf bytes.Buffer
}

func (w *cappedWriter) Write(p []byte) (int, error) {
	if room := w.max - w.buf.Len(); room > 0 {
		w.buf.Write(p[:min(len(p), room)])
	}
	return len(p), nil
}

func (w *cappedWriter) String() string { return w.buf.String() }

// fileBatch is one operation's file work for one helper start: a stop's,
// a start's or a template build's. names[i] is what op i's error is called
// in process ("copy rootfs"); "" leaves it bare, for a caller that names it
// itself (the verify's hashes, which verifySnapshotDigests names).
type fileBatch struct {
	ops   []fileOp
	names []string
	// last and lastNames are ops that run after every op add queued,
	// whenever they were queued: a stop queues its disks before its
	// snapshot step queues the memory and state, and copies them after,
	// as in process, so the same error wins when two files fail.
	last      []fileOp
	lastNames []string
	// ran is set once the batch has run, so a stop knows whether its
	// snapshot step ran it (writeStopDir).
	ran bool
}

// newFileBatch is a batch for one operation, or nil with the setting off:
// every caller then takes the code it had before the setting.
func (d *Driver) newFileBatch() *fileBatch {
	if d.snapIO == nil {
		return nil
	}
	return &fileBatch{}
}

// add queues op and returns its index: its sum's, once the batch has run.
func (b *fileBatch) add(name string, op fileOp) int {
	b.ops = append(b.ops, op)
	b.names = append(b.names, name)
	return len(b.ops) - 1
}

// addLast queues op to run after every op add queues. Its sum follows
// theirs.
func (b *fileBatch) addLast(name string, op fileOp) {
	b.last = append(b.last, op)
	b.lastNames = append(b.lastNames, name)
}

// runFileBatch does b's ops in one helper start, or in this process, in
// order, when the helper cannot start. The sums are those of the ops that
// ran. The error is the first op's, named as b names it (a fileOpError
// still, under the name), or the helper's own.
func (d *Driver) runFileBatch(b *fileBatch) ([]fileSum, error) {
	b.ran = true
	ops := append(slices.Clip(b.ops), b.last...)
	names := append(slices.Clip(b.names), b.lastNames...)
	sums, ok, err := d.snapIO.do(ops...)
	if !ok {
		sums, err = runFileOps(ops)
	}
	if i := opIndex(err); i >= 0 && names[i] != "" {
		err = fmt.Errorf("%s: %w", names[i], err)
	}
	return sums, err
}

// restoreFiles is a start's file work with the setting on, in one helper
// start: the memory and state hashed (verify), then the disks copied into
// the jail; overlayDst "" is no overlay, and rootfsDst "" is the verify
// alone (verifyFirst). In process (setting off) the verify runs before the
// VM's jail is made and the copies after; the helper does both after, so
// a corrupt snapshot now fails a start after its jail is made, which the
// start's cleanup removes. The errors read as in process, and the
// integrity check's still wins over a copy's.
func (d *Driver) restoreFiles(sandboxID, dir string, verify bool, checksum, memPath, statePath, rootfsSrc, rootfsDst, overlaySrc, overlayDst string) error {
	b := d.newFileBatch()
	if verify {
		b.add("", fileOp{Op: opHash, Src: memPath})
		b.add("", fileOp{Op: opHash, Src: statePath})
	}
	if rootfsDst != "" {
		b.add("stage rootfs from "+dir, fileOp{Op: opCopy, Src: rootfsSrc, Dst: rootfsDst})
	}
	if overlayDst != "" {
		b.add("stage overlay from "+dir, fileOp{Op: opCopy, Src: overlaySrc, Dst: overlayDst})
	}
	sums, err := d.runFileBatch(b)
	if err != nil && opIndex(err) < 0 {
		return fmt.Errorf("firecracker runtime: start %s: %w", sandboxID, err)
	}
	if verify {
		// The comparison, and which error wins, is verifySnapshotChecksum's
		// own, on the helper's digests; a hash that failed is the batch's
		// error, which stopped it there.
		next := 0
		if verr := verifySnapshotDigests(memPath, statePath, checksum, func(string) (string, int64, error) {
			i := next
			next++
			if i < len(sums) {
				return sums[i].digest, sums[i].size, nil
			}
			return "", 0, err
		}); verr != nil {
			return fmt.Errorf("firecracker runtime: start %s: snapshot integrity: %w", sandboxID, verr)
		}
	}
	if err != nil {
		return fmt.Errorf("firecracker runtime: start %s: %w", sandboxID, err)
	}
	return nil
}
