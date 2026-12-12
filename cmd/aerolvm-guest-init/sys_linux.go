//go:build linux && !386

package main

import (
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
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
	sysExecveat   = execveat
	sysRemove     = os.Remove
	sysReadFile   = os.ReadFile
	sysWriteFile  = os.WriteFile
	sysCommand    = exec.Command
	sysStat       = os.Stat
	sysMkdirAll   = os.MkdirAll
	sysSleep      = time.Sleep
	// dmIoctl is one device mapper ioctl on b; the tests read b.
	dmIoctl = func(fd, cmd uintptr, b []byte) syscall.Errno {
		return rawIoctl(fd, cmd, uintptr(unsafe.Pointer(&b[0])))
	}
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

// atEmptyPath is AT_EMPTY_PATH: execveat runs the file fd is open on.
const atEmptyPath = 0x1000

// nrExecveat is execveat's system call number. Package syscall's list for
// amd64 (the Nitro guest's) is older than the call, so it is written here;
// arm64 is where the tests also run.
var nrExecveat = map[string]uintptr{"amd64": 322, "arm64": 281}[runtime.GOARCH]

// execveat runs the file open at fd in place of this process
// (execveat(fd, "", argv, env, AT_EMPTY_PATH), what fexecve does). The
// package syscall has no call for it. The file is open close-on-exec, which
// a static binary such as the agent does not mind: only a script would
// need the file again by a name.
func execveat(fd uintptr, argv, env []string) error {
	empty, err := syscall.BytePtrFromString("")
	if err != nil {
		return err
	}
	argvp, err := syscall.SlicePtrFromStrings(argv)
	if err != nil {
		return err
	}
	envp, err := syscall.SlicePtrFromStrings(env)
	if err != nil {
		return err
	}
	if nrExecveat == 0 {
		return syscall.ENOSYS
	}
	_, _, errno := syscall.RawSyscall6(nrExecveat, fd, uintptr(unsafe.Pointer(empty)),
		uintptr(unsafe.Pointer(&argvp[0])), uintptr(unsafe.Pointer(&envp[0])), atEmptyPath, 0)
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

// sysctl writes value to /proc/sys/<name> and reads it back. The file is
// opened without O_CREATE: a sysctl the kernel lacks is ENOENT, not a
// refused create.
func (s *linuxSystem) sysctl(name, value string) (string, error) {
	path := "/proc/sys/" + name
	f, err := sysOpenFile(path, os.O_WRONLY|os.O_TRUNC|syscall.O_CLOEXEC, 0)
	if err != nil {
		return "", err
	}
	_, err = io.WriteString(f, value)
	if cerr := f.Close(); err == nil {
		err = cerr
	}
	if err != nil {
		return "", fmt.Errorf("write %s: %w", path, err)
	}
	raw, err := sysReadFile(path)
	if err != nil {
		return "", fmt.Errorf("read %s back: %w", path, err)
	}
	return string(raw), nil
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
	// An answer can hold a secret (GetRandom's bytes are the disk's key):
	// none stays in these buffers after the call.
	defer clear(nsmResp[:])
	defer clear(nsmReq[:])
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

func (s *linuxSystem) openDrive(device string) (io.ReadCloser, error) {
	return sysOpenFile("/dev/"+device, os.O_RDONLY|syscall.O_CLOEXEC, 0)
}

// diskSectors reads the drive's size from sysfs, in 512-byte sectors.
func (s *linuxSystem) diskSectors(device string) (uint64, error) {
	raw, err := sysReadFile("/sys/block/" + device + "/size")
	if err != nil {
		return 0, err
	}
	return strconv.ParseUint(strings.TrimSpace(string(raw)), 10, 64)
}

// cryptDisk creates the dm-crypt mapping over /dev/<device>: create the
// device, load its table, resume it (which makes the table live). The
// table holds the key in hex; both buffers are wiped once the kernel has
// them. A failure after the create removes the device again.
func (s *linuxSystem) cryptDisk(device string, sectors uint64, key []byte) (string, error) {
	target, err := cryptTarget(device, sectors, key)
	if err != nil {
		return "", err
	}
	ctl, err := sysOpenFile("/dev/mapper/control", os.O_RDWR|syscall.O_CLOEXEC, 0)
	if err != nil {
		return "", err
	}
	defer ctl.Close()
	call := func(cmd uintptr, b []byte) error {
		if errno := dmIoctl(ctl.Fd(), cmd, b); errno != 0 {
			return errno
		}
		return nil
	}
	create, err := dmBuffer(cryptName, nil)
	if err != nil {
		return "", err
	}
	if err := call(dmDevCreate, create); err != nil {
		return "", fmt.Errorf("create %s: %w", cryptName, err)
	}
	name, err := dmDevice(create)
	if err == nil {
		var table []byte
		table, err = dmBuffer(cryptName, target)
		if err == nil {
			err = call(dmTableLoad, table)
			clear(table)
			if err != nil {
				err = fmt.Errorf("load the table: %w", err)
			}
		}
	}
	clear(target.params)
	if err == nil {
		var resume []byte
		if resume, err = dmBuffer(cryptName, nil); err == nil {
			if err = call(dmDevSuspend, resume); err != nil {
				err = fmt.Errorf("resume: %w", err)
			}
		}
	}
	if err != nil {
		if remove, rerr := dmBuffer(cryptName, nil); rerr == nil {
			_ = call(dmDevRemove, remove)
		}
		return "", err
	}
	// devtmpfs makes the node as the kernel adds the disk.
	for try := 0; ; try++ {
		if _, err := sysStat("/dev/" + name); err == nil {
			return name, nil
		} else if try == waitTries {
			return "", fmt.Errorf("no /dev/%s: %w", name, err)
		}
		sysSleep(waitStep)
	}
}

// The initrd's mke2fs (packaging/guest-initrd build.sh guest_mkfs_files),
// run through the loader with the library folder named: the initrd has no
// ld.so.cache.
const (
	mkfsLoader = "/lib/ld-linux-x86-64.so.2"
	mkfsLibs   = "/lib"
	mkfsBinary = "/sbin/mke2fs"
	mkfsConf   = "/etc/mke2fs.conf"
)

// mkfs makes ext4 on /dev/<device>, with no blocks reserved for root, no
// discards (dm-crypt passes none) and the inode tables and journal zeroed
// later by the kernel, so the format takes a moment whatever the size.
func (s *linuxSystem) mkfs(device string) error {
	cmd := sysCommand(mkfsLoader, "--library-path", mkfsLibs, mkfsBinary, "-t", "ext4", "-q", "-F", "-m", "0",
		"-E", "nodiscard,lazy_itable_init=1,lazy_journal_init=1", "/dev/"+device)
	cmd.Env = []string{"MKE2FS_CONFFILE=" + mkfsConf, "PATH=/sbin"}
	cmd.Stdout, cmd.Stderr = s.log, s.log
	return cmd.Run()
}

func (s *linuxSystem) mountRoot(device string) error {
	if err := os.Mkdir(newRoot, 0o755); err != nil && !errors.Is(err, os.ErrExist) {
		return err
	}
	return sysMount("/dev/"+device, newRoot, "ext4", 0, "")
}

// switchRoot is what switch_root does from an initramfs: /dev moves to the
// sandbox's root, /proc and /sys go, the initramfs's own files are removed
// to give their memory back, and the new root moves over /. Then it mounts
// what the agent and the sandbox's programs need there, as toolboxd-init
// does on any other Firecracker guest: /proc, /sys, a /tmp, /dev/pts for
// terminals (the options runc uses; gid 5 is "tty"), /dev/shm and
// /dev/mqueue (switchRootMounts). Those mounts are best effort, as there.
func (s *linuxSystem) switchRoot() error {
	// prepare made dev a real folder (mountPoints): a symbolic link the
	// image put there would move /dev wherever it points.
	dev := filepath.Join(newRoot, "dev")
	fi, err := os.Lstat(dev)
	if err == nil && !fi.IsDir() {
		err = errors.New("not a folder")
	}
	if err != nil {
		return fmt.Errorf("the new root's dev: %w", err)
	}
	if err := sysMount("/dev", dev, "", syscall.MS_MOVE, ""); err != nil {
		return fmt.Errorf("move /dev: %w", err)
	}
	for _, m := range []string{"/proc", "/sys"} {
		_ = sysUnmount(m, syscall.MNT_DETACH)
	}
	for _, f := range initrdFiles {
		_ = sysRemove(f)
	}
	if err := sysChdir(newRoot); err != nil {
		return err
	}
	if err := sysMount(".", "/", "", syscall.MS_MOVE, ""); err != nil {
		return fmt.Errorf("move the root: %w", err)
	}
	if err := sysChroot("."); err != nil {
		return err
	}
	if err := sysChdir("/"); err != nil {
		return err
	}
	for _, m := range switchRootMounts {
		_ = sysMkdirAll(m.target, 0o755)
		_ = sysMount(m.source, m.target, m.fstype, m.flags, m.data)
	}
	return nil
}

// switchRootMounts are the mounts switchRoot makes on the sandbox's root,
// in order. /dev/shm is POSIX shared memory (shm_open, sem_open: Python's
// multiprocessing, Chromium, PostgreSQL), which the moved devtmpfs has no
// folder for, and /dev/mqueue is POSIX message queues. Both have the
// options and the 64 MiB cap a container gets (containerd's default spec,
// Docker's default --shm-size), as toolboxd-init gives every other
// Firecracker guest. The cap is a limit, not a reservation: tmpfs takes
// memory only as files are written.
var switchRootMounts = []struct {
	source, target, fstype string
	flags                  uintptr
	data                   string
}{
	{"proc", "/proc", "proc", 0, ""},
	{"sys", "/sys", "sysfs", 0, ""},
	{"tmp", "/tmp", "tmpfs", 0, ""},
	{"devpts", "/dev/pts", "devpts", 0, "newinstance,ptmxmode=0666,mode=0620,gid=5"},
	{"shm", "/dev/shm", "tmpfs", syscall.MS_NOSUID | syscall.MS_NODEV | syscall.MS_NOEXEC, "mode=1777,size=65536k"},
	{"mqueue", "/dev/mqueue", "mqueue", syscall.MS_NOSUID | syscall.MS_NODEV | syscall.MS_NOEXEC, ""},
}

// initrdResolvConf is the initramfs's resolv.conf: the init's AWS calls
// resolve STS's and KMS's names with it (Go's own resolver reads it).
const initrdResolvConf = "/etc/resolv.conf"

func (s *linuxSystem) resolver(conf string) error {
	return sysWriteFile(initrdResolvConf, []byte(conf), 0o644)
}

// initrdFiles are the initramfs's files, removed before the switch: once
// the new root covers them nothing could reach them, but their memory
// would stay taken.
var initrdFiles = []string{"/init", mkfsBinary, mkfsConf, "/etc/mtab", initrdResolvConf, mkfsLoader,
	"/lib/libext2fs.so.2", "/lib/libe2p.so.2", "/lib/libcom_err.so.2", "/lib/libblkid.so.1", "/lib/libuuid.so.1", "/lib/libc.so.6"}

// The memfd calls, from include/uapi/linux/{memfd,fcntl}.h. Package
// syscall's list for amd64 has no memfd_create, so its number is written
// here, as execveat's is.
const (
	mfdAllowSealing = 0x2
	fAddSeals       = 1024 + 9 // F_LINUX_SPECIFIC_BASE + 9
	fSealSeal       = 0x1
	fSealShrink     = 0x2
	fSealGrow       = 0x4
	fSealWrite      = 0x8
)

var nrMemfdCreate = map[string]uintptr{"amd64": 319, "arm64": 279}[runtime.GOARCH]

// memfdCreate is memfd_create(name, flags); the tests replace it.
var memfdCreate = func(name string, flags uintptr) (int, error) {
	p, err := syscall.BytePtrFromString(name)
	if err != nil {
		return -1, err
	}
	if nrMemfdCreate == 0 {
		return -1, syscall.ENOSYS
	}
	fd, _, errno := syscall.Syscall(nrMemfdCreate, uintptr(unsafe.Pointer(p)), flags, 0)
	if errno != 0 {
		return -1, errno
	}
	return int(fd), nil
}

// envFile writes env to a memfd made without close-on-exec, so the agent
// inherits it, then seals it (no write, no size change, no other seal)
// and rewinds it: the agent reads exactly what the init opened. The env
// never touches a file system.
func (s *linuxSystem) envFile(env []byte) (int, error) {
	fd, err := memfdCreate("aerolvm-sealed-env", mfdAllowSealing)
	if err != nil {
		return -1, fmt.Errorf("memfd_create: %w", err)
	}
	ok := false
	defer func() {
		if !ok {
			_ = syscall.Close(fd)
		}
	}()
	for rest := env; len(rest) > 0; {
		n, err := syscall.Write(fd, rest)
		if err != nil {
			return -1, fmt.Errorf("write the memfd: %w", err)
		}
		rest = rest[n:]
	}
	if _, _, errno := syscall.Syscall(syscall.SYS_FCNTL, uintptr(fd), fAddSeals, fSealSeal|fSealShrink|fSealGrow|fSealWrite); errno != 0 {
		return -1, fmt.Errorf("seal the memfd: %w", errno)
	}
	if _, err := syscall.Seek(fd, 0, io.SeekStart); err != nil {
		return -1, fmt.Errorf("rewind the memfd: %w", err)
	}
	ok = true
	return fd, nil
}

func (s *linuxSystem) exec(agent *os.File, argv, env []string, dir string) error {
	// After switchRoot: dir resolves inside the sandbox's root.
	if dir != "" {
		_ = sysMkdirAll(dir, 0o755)
		if err := sysChdir(dir); err != nil {
			return fmt.Errorf("the image's working folder %s: %w", dir, err)
		}
	}
	return sysExecveat(agent.Fd(), argv, env)
}
