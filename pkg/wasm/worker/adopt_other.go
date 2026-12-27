//go:build !linux

package worker

import "errors"

// listenerPID reads no listener off Linux, so no socket is proved there.
// Workers are found only on Linux: FindWorkers lists a cgroup.
func listenerPID(string) (int, error) { return 0, errors.ErrUnsupported }
