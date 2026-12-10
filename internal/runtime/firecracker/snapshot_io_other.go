//go:build !linux

package firecracker

import (
	"errors"
	"log/slog"
	"sync"
	"syscall"
)

// snapshotIOProcAttr is nil off Linux: there is no cgroup to start in. A
// var so tests match the Linux file.
var snapshotIOProcAttr = func(int) *syscall.SysProcAttr { return nil }

// newSnapshotIOCgroup is off off Linux, which has no cgroups: the work
// stays in process.
func newSnapshotIOCgroup(logger *slog.Logger, _ string, _ int64) snapshotIOCgroup {
	return &cgroupOff{logger: logger, why: errors.New("cgroups need Linux")}
}

// cgroupOff is a snapshotIOCgroup that is off from the start, and says why
// the first time it is asked.
type cgroupOff struct {
	logger *slog.Logger
	why    error
	once   sync.Once
}

func (c *cgroupOff) fd() (int, bool) {
	c.once.Do(func() {
		c.logger.Warn("firecracker: snapshot files are copied and hashed in sandboxd's own cgroup", "error", c.why)
	})
	return 0, false
}

func (c *cgroupOff) disable(error) {}
func (c *cgroupOff) path() string  { return "" }
