//go:build linux

package firecracker

import (
	"errors"
	"fmt"
	"io/fs"
	"log/slog"
	"os"
	"path/filepath"
	"strconv"
	"sync"
	"syscall"
)

// snapshotIOProcAttr starts the helper in the cgroup open at fd (clone3
// with CLONE_INTO_CGROUP, Linux 5.7+), and has the kernel kill it if
// sandboxd dies first: nothing would read its reply. A var so tests can
// start the helper without a cgroup.
var snapshotIOProcAttr = func(fd int) *syscall.SysProcAttr {
	return &syscall.SysProcAttr{UseCgroupFD: true, CgroupFD: fd, Pdeathsig: syscall.SIGKILL}
}

// newSnapshotIOCgroup is the helper's cgroup, <root>/aerolvm-snapshot-io,
// made on the first stop, start or template build that needs it: a node
// may never pause a VM. memoryHigh is its memory.high in bytes; 0 is none
// ("max").
func newSnapshotIOCgroup(logger *slog.Logger, root string, memoryHigh int64) snapshotIOCgroup {
	return &cgroupDir{logger: logger, root: root, memoryHigh: memoryHigh}
}

// cgroupDir is the helper's cgroup on a cgroup v2 host.
//
// Its fd and disable are close to pkg/mounts' helperCgroup (cgroup.go); see
// TODOS.md, "One lazy cgroup directory for the helper cgroups".
type cgroupDir struct {
	logger     *slog.Logger
	root       string
	memoryHigh int64

	setup   sync.Once
	logOnce sync.Once

	mu sync.Mutex
	// dir is the open cgroup directory, passed to each clone. Never closed
	// once open: a helper may be starting with its descriptor number.
	dir *os.File
	off bool
}

func (c *cgroupDir) path() string { return filepath.Join(c.root, snapshotIOCgroupName) }

func (c *cgroupDir) fd() (int, bool) {
	c.setup.Do(func() {
		dir, err := c.open()
		if err != nil {
			c.disable(err)
			return
		}
		c.mu.Lock()
		c.dir = dir
		c.mu.Unlock()
	})
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.off || c.dir == nil {
		return 0, false
	}
	return int(c.dir.Fd()), true
}

// open makes the cgroup, sets its memory.high, ends what a sandboxd before
// this one left running in it, and opens it for clone.
func (c *cgroupDir) open() (*os.File, error) {
	if _, err := os.Stat(filepath.Join(c.root, "cgroup.controllers")); err != nil {
		return nil, fmt.Errorf("no cgroup v2 hierarchy at %s: %w", c.root, err)
	}
	dir := c.path()
	if err := os.Mkdir(dir, 0o755); err != nil && !errors.Is(err, fs.ErrExist) {
		return nil, err
	}
	// The kernel makes cgroup.procs with the cgroup, so a missing one means
	// dir is not a cgroup.
	if _, err := os.Stat(filepath.Join(dir, "cgroup.procs")); err != nil {
		return nil, fmt.Errorf("%s is not a cgroup: %w", dir, err)
	}
	// A helper dies with the sandboxd that started it (Pdeathsig), so one
	// here now is a leftover of a sandboxd that died oddly. Nothing reads
	// its reply. cgroup.kill is Linux 5.14+; before it, it stays, quietly:
	// the file is opened without O_CREATE, so on an older kernel the open
	// finds no file (a create there fails with EACCES, which read as a fault).
	if err := writeExisting(filepath.Join(dir, "cgroup.kill"), "1"); err != nil && !errors.Is(err, fs.ErrNotExist) {
		c.logger.Warn("firecracker: cannot end leftover snapshot I/O helpers", "cgroup", dir, "error", err)
	}
	// Written every time, "max" for no cap, so a cap an earlier sandboxd
	// set does not outlive the setting. No cap is the default: these pages
	// back the memory of VMs started from a snapshot and of templates, and
	// a cap below one stop and start of the largest guest evicts pages
	// those VMs map. Without one, the group's page cache shrinks when the
	// parent runs short, as the VMs' own does. The helpers still run when
	// it cannot be set: their pages are still not sandboxd's. A parent that
	// hands no memory controller down gives the group no memory.high; as
	// with cgroup.kill, the open makes no file, so the warning says the
	// file is missing.
	high := "max"
	if c.memoryHigh > 0 {
		high = strconv.FormatInt(c.memoryHigh, 10)
	}
	if err := writeExisting(filepath.Join(dir, "memory.high"), high); err != nil && c.memoryHigh > 0 {
		c.logger.Warn("firecracker: cannot set memory.high on the snapshot I/O cgroup; its page cache is not capped",
			"cgroup", dir, "memory_high", c.memoryHigh, "error", err)
	}
	return os.Open(dir)
}

// writeExisting writes s to a file that is already there, as a cgroup
// interface file is; it makes none.
func writeExisting(path, s string) error {
	f, err := os.OpenFile(path, os.O_WRONLY|os.O_TRUNC, 0)
	if err != nil {
		return err
	}
	_, err = f.WriteString(s)
	if cerr := f.Close(); err == nil {
		err = cerr
	}
	return err
}

func (c *cgroupDir) disable(err error) {
	c.mu.Lock()
	c.off = true
	c.mu.Unlock()
	c.logOnce.Do(func() {
		c.logger.Warn("firecracker: snapshot files are copied and hashed in sandboxd's own cgroup",
			"cgroup", c.path(), "error", err)
	})
}
