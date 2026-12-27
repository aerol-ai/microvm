//go:build linux

package worker

import (
	"net"
	"syscall"
	"time"
)

// listenerCheckWait bounds the connect listenerPID makes. A Unix connect
// does not wait for the worker to accept it; only a full backlog holds it.
const listenerCheckWait = 500 * time.Millisecond

// listenerPID is the pid of the process listening on socket: the one that
// called listen(2) on it, which the kernel gives a connection to it as its
// peer (SO_PEERCRED), in this process's PID namespace, as cgroup.procs
// lists it. The connect asks the worker nothing, and it closes unused.
func listenerPID(socket string) (int, error) {
	c, err := net.DialTimeout("unix", socket, listenerCheckWait)
	if err != nil {
		return 0, err
	}
	defer c.Close()
	raw, err := c.(*net.UnixConn).SyscallConn()
	if err != nil {
		return 0, err
	}
	var cred *syscall.Ucred
	var credErr error
	if err := raw.Control(func(fd uintptr) {
		cred, credErr = syscall.GetsockoptUcred(int(fd), syscall.SOL_SOCKET, syscall.SO_PEERCRED)
	}); err != nil {
		return 0, err
	}
	if credErr != nil {
		return 0, credErr
	}
	return int(cred.Pid), nil
}
