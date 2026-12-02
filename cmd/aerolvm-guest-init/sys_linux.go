//go:build linux

package main

import (
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"path/filepath"
	"sync"
	"syscall"
	"time"
	"unsafe"
)

// The kernel interfaces, from include/uapi/linux/{vm_sockets,nsm}.h.
const (
	afVsock = 40 // AF_VSOCK; package syscall has no name for it.
	// nsmIoctlRaw is _IOWR(0x0A, 0, struct nsm_raw): read and write (3)
	// << 30 | sizeof(struct nsm_raw) (32) << 16 | 0x0A << 8.
	nsmIoctlRaw = 0xC0200A00
	// The NSM driver's limits on one request and one answer.
	nsmMaxRequest  = 0x1000
	nsmMaxResponse = 0x3000
)

// sockaddrVM is struct sockaddr_vm: 16 bytes, no padding.
type sockaddrVM struct {
	family   uint16
	reserved uint16
	port     uint32
	cid      uint32
	zero     [4]uint8
}

// nsmIovec and nsmRaw are struct nsm_iovec and struct nsm_raw.
type nsmIovec struct {
	addr uint64
	len  uint64
}

type nsmRaw struct {
	request  nsmIovec
	response nsmIovec
}

// The system calls, as variables the tests replace.
var (
	sysMount      = syscall.Mount
	sysUnmount    = syscall.Unmount
	sysOpenFile   = os.OpenFile
	sysSocket     = syscall.Socket
	sysConnect    = rawConnect
	sysIoctl      = rawIoctl
	sysReboot     = syscall.Reboot
	sysInterfaces = net.Interfaces
	sysChdir      = syscall.Chdir
	sysChroot     = syscall.Chroot
	sysExec       = syscall.Exec
	sysRemove     = os.Remove
	// netlinkRoute is the rtnetlink socket's protocol (NETLINK_ROUTE);
	// the tests use another to see a refusal.
	netlinkRoute = syscall.NETLINK_ROUTE
)

func rawConnect(fd int, sa *sockaddrVM) error {
	_, _, errno := syscall.Syscall(syscall.SYS_CONNECT, uintptr(fd), uintptr(unsafe.Pointer(sa)), unsafe.Sizeof(*sa))
	if errno != 0 {
		return errno
	}
	return nil
}

func rawIoctl(fd, req, arg uintptr) syscall.Errno {
	_, _, errno := syscall.Syscall(syscall.SYS_IOCTL, fd, req, arg)
	return errno
}

// The NSM call's buffers are package variables, not locals: the request
// holds their addresses as plain numbers, which the garbage collector does
// not track, and a package variable never moves the way a goroutine stack
// can. nsmMu keeps one call at a time on them.
var (
	nsmMu   sync.Mutex
	nsmReq  [nsmMaxRequest]byte
	nsmResp [nsmMaxResponse]byte
	nsmArgs nsmRaw
)

type linuxSystem struct {
	log io.Writer
}

func newSystem() system { return &linuxSystem{log: os.Stderr} }

func (s *linuxSystem) pid() int { return os.Getpid() }

func (s *linuxSystem) console() io.Writer { return s.log }

// mount mounts what the init and the NSM need. The initrd holds only empty
// /proc, /sys and /dev folders, so /dev/console and /dev/nsm appear once
// devtmpfs is there; the console is opened then. An earlier mount (EBUSY)
// is fine.
func (s *linuxSystem) mount() error {
	for _, m := range []struct {
		source, target, fstype string
		flags                  uintptr
	}{
		{"proc", "/proc", "proc", syscall.MS_NOSUID | syscall.MS_NODEV | syscall.MS_NOEXEC},
		{"sysfs", "/sys", "sysfs", syscall.MS_NOSUID | syscall.MS_NODEV | syscall.MS_NOEXEC},
		{"devtmpfs", "/dev", "devtmpfs", syscall.MS_NOSUID | syscall.MS_NOEXEC},
	} {
		if err := sysMount(m.source, m.target, m.fstype, m.flags, ""); err != nil && !errors.Is(err, syscall.EBUSY) {
			return fmt.Errorf("%s on %s: %w", m.fstype, m.target, err)
		}
	}
	if f, err := sysOpenFile("/dev/console", os.O_WRONLY|syscall.O_NOCTTY, 0); err == nil {
		s.log = f
	}
	return nil
}

func (s *linuxSystem) release() string {
	var u syscall.Utsname
	if err := syscall.Uname(&u); err != nil {
		return "unknown"
	}
	b := make([]byte, 0, len(u.Release))
	for _, c := range u.Release {
		if c == 0 {
			break
		}
		b = append(b, byte(c))
	}
	return string(b)
}

func (s *linuxSystem) dial() (conn, error) {
	fd, err := sysSocket(afVsock, syscall.SOCK_STREAM|syscall.SOCK_CLOEXEC, 0)
	if err != nil {
		return nil, fmt.Errorf("vsock socket: %w", err)
	}
	sa := sockaddrVM{family: afVsock, port: hostPort, cid: hostCID}
	if err := sysConnect(fd, &sa); err != nil {
		_ = syscall.Close(fd)
		return nil, fmt.Errorf("vsock connect to %d:%d: %w", hostCID, hostPort, err)
	}
	// Non-blocking once connected, so os.NewFile hands back a file the
	// runtime polls: its deadlines then bound every read and write
	// (ioTimeout). A blocking one would ignore them.
	if err := syscall.SetNonblock(fd, true); err != nil {
		_ = syscall.Close(fd)
		return nil, fmt.Errorf("vsock: %w", err)
	}
	return os.NewFile(uintptr(fd), "vsock"), nil
}

func (s *linuxSystem) nsm(req []byte) ([]byte, error) {
	if len(req) > nsmMaxRequest {
		return nil, fmt.Errorf("request of %d bytes is over the NSM's %d", len(req), nsmMaxRequest)
	}
	f, err := sysOpenFile("/dev/nsm", os.O_RDWR, 0)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	nsmMu.Lock()
	defer nsmMu.Unlock()
	n := copy(nsmReq[:], req)
	nsmArgs = nsmRaw{
		request:  nsmIovec{addr: uint64(uintptr(unsafe.Pointer(&nsmReq[0]))), len: uint64(n)},
		response: nsmIovec{addr: uint64(uintptr(unsafe.Pointer(&nsmResp[0]))), len: nsmMaxResponse},
	}
	if errno := sysIoctl(f.Fd(), nsmIoctlRaw, uintptr(unsafe.Pointer(&nsmArgs))); errno != 0 {
		return nil, fmt.Errorf("ioctl: %w", errno)
	}
	if nsmArgs.response.len > nsmMaxResponse {
		return nil, fmt.Errorf("the NSM answered %d bytes, over its %d", nsmArgs.response.len, nsmMaxResponse)
	}
	return append([]byte(nil), nsmResp[:nsmArgs.response.len]...), nil
}

func (s *linuxSystem) sleep(d time.Duration) { time.Sleep(d) }

// powerOff ends the VM. Writes reach the disks first.
func (s *linuxSystem) powerOff() error {
	syscall.Sync()
	return sysReboot(syscall.LINUX_REBOOT_CMD_POWER_OFF)
}

func (s *linuxSystem) links() ([]link, error) {
	ifaces, err := sysInterfaces()
	if err != nil {
		return nil, err
	}
	out := make([]link, 0, len(ifaces))
	for _, i := range ifaces {
		out = append(out, link{name: i.Name, index: i.Index, mac: i.HardwareAddr.String()})
	}
	return out, nil
}

// netlink sends one request on a fresh rtnetlink socket and returns the
// kernel's first answer, which holds the acknowledgement asked for.
func (s *linuxSystem) netlink(req []byte) ([]byte, error) {
	fd, err := sysSocket(syscall.AF_NETLINK, syscall.SOCK_RAW|syscall.SOCK_CLOEXEC, netlinkRoute)
	if err != nil {
		return nil, fmt.Errorf("netlink socket: %w", err)
	}
	defer syscall.Close(fd)
	kernel := &syscall.SockaddrNetlink{Family: syscall.AF_NETLINK}
	if err := syscall.Sendto(fd, req, 0, kernel); err != nil {
		return nil, fmt.Errorf("netlink send: %w", err)
	}
	buf := make([]byte, 8192)
	n, _, err := syscall.Recvfrom(fd, buf, 0)
	if err != nil {
		return nil, fmt.Errorf("netlink receive: %w", err)
	}
	return buf[:n], nil
}

func (s *linuxSystem) mountRoot(device string) error {
	if err := os.Mkdir(newRoot, 0o755); err != nil && !errors.Is(err, os.ErrExist) {
		return err
	}
	return sysMount("/dev/"+device, newRoot, "ext4", 0, "")
}

// writeFile replaces path under newRoot. The old file goes first and the
// new one is made exclusively, without following a symbolic link: the
// image's own /etc could hold one by that name.
func (s *linuxSystem) writeFile(path string, data []byte, perm os.FileMode) error {
	full := filepath.Join(newRoot, path)
	if err := os.MkdirAll(filepath.Dir(full), 0o755); err != nil {
		return err
	}
	if err := sysRemove(full); err != nil && !errors.Is(err, os.ErrNotExist) {
		return err
	}
	f, err := sysOpenFile(full, os.O_WRONLY|os.O_CREATE|os.O_EXCL|syscall.O_NOFOLLOW, perm)
	if err != nil {
		return err
	}
	_, werr := f.Write(data)
	if err := f.Chmod(perm); werr == nil {
		werr = err
	}
	if err := f.Close(); werr == nil {
		werr = err
	}
	return werr
}

// switchRoot is what switch_root does from an initramfs: /dev moves to the
// sandbox's root (the kernel mounts it there itself when it mounts a root=
// disk), /proc and /sys go (its init mounts its own), the init's file is
// removed to give its memory back, and the new root moves over /.
func (s *linuxSystem) switchRoot() error {
	dev := filepath.Join(newRoot, "dev")
	if err := os.MkdirAll(dev, 0o755); err != nil {
		return err
	}
	if err := sysMount("/dev", dev, "", syscall.MS_MOVE, ""); err != nil {
		return fmt.Errorf("move /dev: %w", err)
	}
	for _, m := range []string{"/proc", "/sys"} {
		_ = sysUnmount(m, syscall.MNT_DETACH)
	}
	_ = sysRemove("/init")
	if err := sysChdir(newRoot); err != nil {
		return err
	}
	if err := sysMount(".", "/", "", syscall.MS_MOVE, ""); err != nil {
		return fmt.Errorf("move the root: %w", err)
	}
	if err := sysChroot("."); err != nil {
		return err
	}
	return sysChdir("/")
}

func (s *linuxSystem) exec(path string, argv, env []string) error {
	return sysExec(path, argv, env)
}
