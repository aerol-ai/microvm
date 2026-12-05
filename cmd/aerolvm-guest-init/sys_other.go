//go:build !linux

package main

import (
	"errors"
	"io"
	"os"
	"time"
)

// errLinuxOnly: the measured guest is a Linux VM. This file lets the
// module build and test on a developer's Mac.
var errLinuxOnly = errors.New("aerolvm-guest-init runs only in a Linux guest")

type otherSystem struct{}

func newSystem() system { return otherSystem{} }

func (otherSystem) pid() int                                { return os.Getpid() }
func (otherSystem) mount() error                            { return errLinuxOnly }
func (otherSystem) sysctl(string, string) (string, error)   { return "", errLinuxOnly }
func (otherSystem) console() io.Writer                      { return os.Stderr }
func (otherSystem) release() string                         { return "" }
func (otherSystem) dial() (conn, error)                     { return nil, errLinuxOnly }
func (otherSystem) nsm([]byte) ([]byte, error)              { return nil, errLinuxOnly }
func (otherSystem) sleep(time.Duration)                     {}
func (otherSystem) powerOff() error                         { return errLinuxOnly }
func (otherSystem) links() ([]link, error)                  { return nil, errLinuxOnly }
func (otherSystem) netlink([]byte) ([]byte, error)          { return nil, errLinuxOnly }
func (otherSystem) openDrive(string) (io.ReadCloser, error) { return nil, errLinuxOnly }
func (otherSystem) diskSectors(string) (uint64, error)      { return 0, errLinuxOnly }
func (otherSystem) cryptDisk(string, uint64, []byte) (string, error) {
	return "", errLinuxOnly
}
func (otherSystem) mkfs(string) error                               { return errLinuxOnly }
func (otherSystem) mountRoot(string) error                          { return errLinuxOnly }
func (otherSystem) resolver(string) error                           { return errLinuxOnly }
func (otherSystem) switchRoot() error                               { return errLinuxOnly }
func (otherSystem) envFile([]byte) (int, error)                     { return -1, errLinuxOnly }
func (otherSystem) exec(*os.File, []string, []string, string) error { return errLinuxOnly }
