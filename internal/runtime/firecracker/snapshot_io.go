package firecracker

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"os/exec"
	"runtime"
	"strings"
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
// Off, nothing here runs: Driver.snapIO is nil, and each caller does the
// work in process exactly as before (snapshotIO.do is never ok). On, the
// work still runs in process when the helper cannot start in the cgroup
// (cgroup v1, a kernel before 5.7, no right to make the cgroup): the first
// such failure turns the helper off for the life of the process and says
// why, once. Privilege mode split never uses it (SetSplit): sandboxd may
// not make cgroups there (TODOS: "Snapshot file work in its own cgroup in
// privilege mode split").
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
	reply := helperReply{Sums: make([]helperSum, 0, len(ops))}
	for i, op := range ops {
		sum, err := runFileOp(op)
		if err != nil {
			reply.Failed, reply.Error, reply.NotExist = &i, err.Error(), errors.Is(err, fs.ErrNotExist)
			break
		}
		reply.Sums = append(reply.Sums, helperSum{Digest: sum.digest, Size: sum.size})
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
	// credential of sandboxd's reaches it.
	snapshotIOCommand = func() (*exec.Cmd, error) {
		exe, err := os.Executable()
		if err != nil {
			return nil, fmt.Errorf("find the sandboxd binary: %w", err)
		}
		cmd := exec.Command(exe, SnapshotIOFlag)
		cmd.Env = []string{}
		cmd.Dir = "/"
		return cmd, nil
	}
	// snapshotIOStart starts the helper.
	snapshotIOStart = func(cmd *exec.Cmd) error { return cmd.Start() }
)

// snapshotIOStderrMax caps what the parent keeps of the helper's stderr:
// it writes one line when it cannot read its request.
const snapshotIOStderrMax = 4096

// do runs ops in the helper and returns their sums. ok is false when the
// helper did not run: s is nil (the setting is off), or the helper cannot
// start in its cgroup. The caller then does the ops in process, as without
// the setting. With ok true, err is the first op's error (a fileOpError,
// with the sums of the ops before it) or the helper's own.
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

// copySnapshotFile is copyFile, in the snapshot I/O helper when it is on.
func (d *Driver) copySnapshotFile(src, dst string) error {
	if _, ok, err := d.snapIO.do(fileOp{Op: opCopy, Src: src, Dst: dst}); ok {
		return err
	}
	return copyFile(src, dst)
}

// copyChrootSnapshotFile is copyChrootFile, in the snapshot I/O helper
// when it is on.
func (d *Driver) copyChrootSnapshotFile(src, dst string) error {
	if _, ok, err := d.snapIO.do(fileOp{Op: opCopyChroot, Src: src, Dst: dst}); ok {
		return err
	}
	return copyChrootFile(src, dst)
}

// copySnapshotOut is the end of createSnapshotArtifacts under the jailer,
// in the helper: both files copied out of the chroot and hashed in one
// start. ok false: the helper is off, and the caller copies in process.
func (d *Driver) copySnapshotOut(memSrc, memDst, stateSrc, stateDst string) (snapshotSums, bool, error) {
	sums, ok, err := d.snapIO.do(fileOp{Op: opCopyHash, Src: memSrc, Dst: memDst},
		fileOp{Op: opCopyHash, Src: stateSrc, Dst: stateDst})
	if !ok {
		return snapshotSums{}, false, nil
	}
	switch {
	case err == nil:
		return snapshotSums{mem: sums[0], state: sums[1]}, true, nil
	case opIndex(err) == 0:
		return snapshotSums{}, true, fmt.Errorf("copy snapshot memory out of jailer chroot: %w", err)
	case opIndex(err) == 1:
		return snapshotSums{}, true, fmt.Errorf("copy snapshot state out of jailer chroot: %w", err)
	}
	return snapshotSums{}, true, fmt.Errorf("copy snapshot memory and state out of jailer chroot: %w", err)
}

// verifySnapshotFiles is verifySnapshotChecksum, with both files hashed in
// the snapshot I/O helper when it is on.
func (d *Driver) verifySnapshotFiles(memPath, statePath, expected string) error {
	sums, ok, err := d.snapIO.do(fileOp{Op: opHash, Src: memPath}, fileOp{Op: opHash, Src: statePath})
	if !ok {
		return verifySnapshotChecksum(memPath, statePath, expected)
	}
	// The helper hashed both before either is compared; the comparison,
	// and which error wins, is verifySnapshotChecksum's own.
	next := 0
	return verifySnapshotDigests(memPath, statePath, expected, func(string) (string, int64, error) {
		i := next
		next++
		if i < len(sums) {
			return sums[i].digest, sums[i].size, nil
		}
		return "", 0, err
	})
}
