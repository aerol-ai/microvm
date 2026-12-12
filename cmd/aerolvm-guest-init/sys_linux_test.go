//go:build linux && !386

package main

import (
	"bufio"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"testing"
	"time"
	"unsafe"
)

// The structs must have the kernel's layout byte for byte.
func TestKernelStructLayout(t *testing.T) {
	var sa sockaddrVM
	if unsafe.Sizeof(sa) != 16 || unsafe.Offsetof(sa.port) != 4 || unsafe.Offsetof(sa.cid) != 8 {
		t.Errorf("sockaddrVM: size %d, port at %d, cid at %d; want 16, 4, 8",
			unsafe.Sizeof(sa), unsafe.Offsetof(sa.port), unsafe.Offsetof(sa.cid))
	}
	var raw nsmRaw
	if unsafe.Sizeof(raw) != 32 || unsafe.Offsetof(raw.response) != 16 {
		t.Errorf("nsmRaw: size %d, response at %d; want 32, 16", unsafe.Sizeof(raw), unsafe.Offsetof(raw.response))
	}
	// _IOWR(0x0A, 0, struct nsm_raw), computed from the parts.
	if want := uintptr(3)<<30 | unsafe.Sizeof(raw)<<16 | 0x0A<<8; nsmIoctlRaw != want {
		t.Errorf("nsmIoctlRaw = %#x, want %#x", uintptr(nsmIoctlRaw), want)
	}
}

// swap sets *p to v for the test.
func swap[T any](t *testing.T, p *T, v T) {
	t.Helper()
	old := *p
	*p = v
	t.Cleanup(func() { *p = old })
}

func tempFile(t *testing.T) *os.File {
	t.Helper()
	f, err := os.Create(filepath.Join(t.TempDir(), "f"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { f.Close() })
	return f
}

func TestMount(t *testing.T) {
	for _, tc := range []struct {
		name      string
		errs      map[string]error
		console   bool
		wantErr   string
		wantMount int
	}{
		{name: "all three, then the console", console: true, wantMount: 3},
		{name: "already mounted is fine", errs: map[string]error{"/proc": syscall.EBUSY}, console: true, wantMount: 3},
		{name: "no console: logs stay on stderr", wantMount: 3},
		{name: "a failed mount stops", errs: map[string]error{"/sys": syscall.EPERM}, wantErr: "sysfs on /sys: operation not permitted", wantMount: 2},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var mounted []string
			swap(t, &sysMount, func(source, target, fstype string, flags uintptr, data string) error {
				mounted = append(mounted, fstype+" "+target)
				if flags&syscall.MS_NOSUID == 0 {
					t.Errorf("%s mounted without nosuid", target)
				}
				return tc.errs[target]
			})
			console := tempFile(t)
			swap(t, &sysOpenFile, func(name string, flag int, perm os.FileMode) (*os.File, error) {
				if name != "/dev/console" || flag&os.O_WRONLY == 0 {
					t.Errorf("opened %s with %#x", name, flag)
				}
				if !tc.console {
					return nil, os.ErrNotExist
				}
				return console, nil
			})
			s := &linuxSystem{log: os.Stderr}
			err := s.mount()
			if (err != nil) != (tc.wantErr != "") || (err != nil && !strings.Contains(err.Error(), tc.wantErr)) {
				t.Fatalf("mount = %v, want %q", err, tc.wantErr)
			}
			if len(mounted) != tc.wantMount {
				t.Errorf("mounted %v", mounted)
			}
			if tc.wantErr == "" && strings.Join(mounted, ",") != "proc /proc,sysfs /sys,devtmpfs /dev" {
				t.Errorf("mounted %v, want proc, sysfs, devtmpfs in that order", mounted)
			}
			if want := tc.console && tc.wantErr == ""; (s.console() == console) != want {
				t.Errorf("console switched = %v, want %v", s.console() == console, want)
			}
		})
	}
}

func TestDial(t *testing.T) {
	t.Run("connects to the parent", func(t *testing.T) {
		pair, err := syscall.Socketpair(syscall.AF_UNIX, syscall.SOCK_STREAM, 0)
		if err != nil {
			t.Fatal(err)
		}
		host := os.NewFile(uintptr(pair[1]), "host")
		defer host.Close()
		swap(t, &sysSocket, func(domain, typ, proto int) (int, error) {
			if domain != afVsock || typ&syscall.SOCK_STREAM == 0 {
				t.Errorf("socket(%d, %#x)", domain, typ)
			}
			return pair[0], nil
		})
		swap(t, &sysConnect, func(fd int, sa *sockaddrVM) error {
			if fd != pair[0] || *sa != (sockaddrVM{family: afVsock, port: hostPort, cid: hostCID}) {
				t.Errorf("connect(%d, %+v)", fd, *sa)
			}
			return nil
		})
		c, err := (&linuxSystem{}).dial()
		if err != nil {
			t.Fatal(err)
		}
		defer c.Close()
		if _, err := c.Write([]byte("ping\n")); err != nil {
			t.Fatal(err)
		}
		if line, err := bufio.NewReader(host).ReadString('\n'); err != nil || line != "ping\n" {
			t.Errorf("host read %q, %v", line, err)
		}
		// The connection's deadlines work: a host that says nothing cannot
		// hold a read.
		if err := c.SetDeadline(time.Now().Add(20 * time.Millisecond)); err != nil {
			t.Fatalf("SetDeadline = %v: the connection is not polled", err)
		}
		if _, err := c.Read(make([]byte, 1)); !errors.Is(err, os.ErrDeadlineExceeded) {
			t.Errorf("a read past the deadline = %v, want ErrDeadlineExceeded", err)
		}
	})
	t.Run("a socket that cannot be made non-blocking is closed", func(t *testing.T) {
		swap(t, &sysSocket, func(int, int, int) (int, error) { return 1 << 20, nil })
		swap(t, &sysConnect, func(int, *sockaddrVM) error { return nil })
		if _, err := (&linuxSystem{}).dial(); !errors.Is(err, syscall.EBADF) {
			t.Fatalf("dial = %v, want EBADF", err)
		}
	})
	t.Run("no vsock", func(t *testing.T) {
		swap(t, &sysSocket, func(int, int, int) (int, error) { return -1, syscall.EAFNOSUPPORT })
		if _, err := (&linuxSystem{}).dial(); !errors.Is(err, syscall.EAFNOSUPPORT) {
			t.Fatalf("dial = %v, want EAFNOSUPPORT", err)
		}
	})
	t.Run("the parent does not listen: the socket is closed", func(t *testing.T) {
		fd, err := syscall.Socket(syscall.AF_UNIX, syscall.SOCK_STREAM, 0)
		if err != nil {
			t.Fatal(err)
		}
		swap(t, &sysSocket, func(int, int, int) (int, error) { return fd, nil })
		swap(t, &sysConnect, func(int, *sockaddrVM) error { return syscall.ECONNRESET })
		if _, err := (&linuxSystem{}).dial(); !errors.Is(err, syscall.ECONNRESET) || !strings.Contains(err.Error(), "2:5000") {
			t.Fatalf("dial = %v, want ECONNRESET naming 2:5000", err)
		}
		if err := syscall.Close(fd); !errors.Is(err, syscall.EBADF) {
			t.Errorf("the failed socket is still open (close = %v)", err)
		}
	})
	t.Run("the real connect refuses a non-vsock socket", func(t *testing.T) {
		fd, err := syscall.Socket(syscall.AF_UNIX, syscall.SOCK_STREAM, 0)
		if err != nil {
			t.Fatal(err)
		}
		defer syscall.Close(fd)
		if err := rawConnect(fd, &sockaddrVM{family: afVsock, port: hostPort, cid: hostCID}); err == nil {
			t.Fatal("connect of an AF_UNIX socket to a vsock address succeeded")
		}
	})
}

func TestNSM(t *testing.T) {
	answer := []byte("the document")
	for _, tc := range []struct {
		name    string
		req     []byte
		openErr error
		errno   syscall.Errno
		respLen uint64
		wantErr string
	}{
		{name: "a document", req: attestationRequest([]byte{1, 2}, nil), respLen: uint64(len(answer))},
		{name: "no /dev/nsm (direct mode)", req: []byte{1}, openErr: os.ErrNotExist, wantErr: "not exist"},
		{name: "the ioctl fails", req: []byte{1}, errno: syscall.EINVAL, wantErr: "ioctl: invalid argument"},
		{name: "an answer over the limit", req: []byte{1}, respLen: nsmMaxResponse + 1, wantErr: "over its"},
		{name: "a request over the limit", req: make([]byte, nsmMaxRequest+1), wantErr: "over the NSM's"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			dev := tempFile(t)
			swap(t, &sysOpenFile, func(name string, flag int, perm os.FileMode) (*os.File, error) {
				if name != "/dev/nsm" || flag != os.O_RDWR {
					t.Errorf("opened %s with %#x", name, flag)
				}
				return dev, tc.openErr
			})
			swap(t, &sysIoctl, func(fd, req, arg uintptr) syscall.Errno {
				if fd != dev.Fd() || req != nsmIoctlRaw || arg != uintptr(unsafe.Pointer(&nsmArgs)) {
					t.Errorf("ioctl(%d, %#x, %#x)", fd, req, arg)
				}
				if nsmArgs.request.addr != uint64(uintptr(unsafe.Pointer(&nsmReq[0]))) ||
					nsmArgs.response.addr != uint64(uintptr(unsafe.Pointer(&nsmResp[0]))) ||
					nsmArgs.response.len != nsmMaxResponse {
					t.Errorf("nsm_raw = %+v does not point at the buffers", nsmArgs)
				}
				if got := string(nsmReq[:nsmArgs.request.len]); got != string(tc.req) {
					t.Errorf("the NSM got request % x, want % x", got, tc.req)
				}
				copy(nsmResp[:], answer)
				nsmArgs.response.len = tc.respLen
				return tc.errno
			})
			got, err := (&linuxSystem{}).nsm(tc.req)
			if (err != nil) != (tc.wantErr != "") || (err != nil && !strings.Contains(err.Error(), tc.wantErr)) {
				t.Fatalf("nsm = %v, want %q", err, tc.wantErr)
			}
			// An answer can hold the disk's key: nothing stays behind.
			for _, b := range [][]byte{nsmReq[:], nsmResp[:]} {
				for _, c := range b {
					if c != 0 {
						t.Fatal("the NSM's buffers still hold the call after it")
					}
				}
			}
			if tc.wantErr == "" && string(got) != string(answer) {
				t.Errorf("nsm = %q, want %q", got, answer)
			}
		})
	}
	t.Run("the real ioctl on a file that is not the NSM", func(t *testing.T) {
		if errno := rawIoctl(tempFile(t).Fd(), nsmIoctlRaw, uintptr(unsafe.Pointer(&nsmArgs))); errno == 0 {
			t.Fatal("the NSM ioctl succeeded on a plain file")
		}
	})
}

func TestLinuxSystem(t *testing.T) {
	s := newSystem()
	if s.console() != os.Stderr {
		t.Error("logs go to stderr until the console is open")
	}
	if s.pid() == 1 {
		t.Skip("the test runs as PID 1")
	}
	// The real system outside a guest: run stops before it mounts anything.
	if err := run(s, 1); !errors.Is(err, errNotInit) {
		t.Fatalf("run = %v, want errNotInit", err)
	}
	if r := s.release(); r == "" || r == "unknown" || strings.ContainsRune(r, 0) {
		t.Errorf("release = %q", r)
	}
	s.sleep(0)
	var cmd int
	swap(t, &sysReboot, func(c int) error { cmd = c; return syscall.EPERM })
	if err := s.powerOff(); !errors.Is(err, syscall.EPERM) || cmd != syscall.LINUX_REBOOT_CMD_POWER_OFF {
		t.Errorf("powerOff = %v with command %#x, want EPERM with power off", err, cmd)
	}
}

func TestLinks(t *testing.T) {
	swap(t, &sysInterfaces, func() ([]net.Interface, error) {
		return []net.Interface{{Index: 1, Name: "lo"}, {Index: 2, Name: "eth0", HardwareAddr: net.HardwareAddr{2, 0, 0, 0, 0, 3}}}, nil
	})
	got, err := (&linuxSystem{}).links()
	if err != nil || len(got) != 2 || got[1] != (link{name: "eth0", index: 2, mac: "02:00:00:00:00:03"}) || got[0].name != "lo" {
		t.Fatalf("links = %+v, %v", got, err)
	}
	swap(t, &sysInterfaces, func() ([]net.Interface, error) { return nil, syscall.EPERM })
	if _, err := (&linuxSystem{}).links(); !errors.Is(err, syscall.EPERM) {
		t.Fatalf("links = %v, want EPERM", err)
	}
}

func TestNetlink(t *testing.T) {
	t.Run("the kernel answers a request with its acknowledgement", func(t *testing.T) {
		// Setting the loopback up: done already, so harmless; as root in a
		// container it is acknowledged, elsewhere refused with EPERM. Either
		// way the kernel's answer comes back and parses.
		ifaces, err := net.Interfaces()
		if err != nil {
			t.Skip(err)
		}
		lo := 0
		for _, i := range ifaces {
			if i.Flags&net.FlagLoopback != 0 {
				lo = i.Index
			}
		}
		if lo == 0 {
			t.Skip("no loopback")
		}
		resp, err := (&linuxSystem{}).netlink(linkUpRequest(lo, 41))
		if err != nil {
			t.Fatal(err)
		}
		if err := parseAck(resp, 41); err != nil && !errors.Is(err, syscall.EPERM) {
			t.Fatalf("parseAck = %v, want nil or EPERM", err)
		}
	})
	t.Run("no netlink socket", func(t *testing.T) {
		swap(t, &netlinkRoute, 31) // NETLINK protocol 31 does not exist
		if _, err := (&linuxSystem{}).netlink(linkUpRequest(1, 1)); err == nil || !strings.Contains(err.Error(), "netlink socket") {
			t.Fatalf("netlink = %v", err)
		}
	})
	t.Run("a socket that is not netlink cannot send", func(t *testing.T) {
		swap(t, &sysSocket, func(int, int, int) (int, error) { return syscall.Socket(syscall.AF_INET, syscall.SOCK_DGRAM, 0) })
		if _, err := (&linuxSystem{}).netlink(linkUpRequest(1, 1)); err == nil || !strings.Contains(err.Error(), "netlink send") {
			t.Fatalf("netlink = %v", err)
		}
	})
}

// The initramfs's resolver is a file the init writes, and removes at the
// switch.
func TestResolver(t *testing.T) {
	var path string
	var body []byte
	swap(t, &sysWriteFile, func(name string, data []byte, _ os.FileMode) error {
		path, body = name, data
		return nil
	})
	if err := (&linuxSystem{}).resolver("nameserver 10.0.0.2\n"); err != nil || path != "/etc/resolv.conf" || string(body) != "nameserver 10.0.0.2\n" {
		t.Fatalf("resolver wrote %q to %s: %v", body, path, err)
	}
	found := false
	for _, f := range initrdFiles {
		found = found || f == initrdResolvConf
	}
	if !found {
		t.Error("the switch leaves the initramfs's resolv.conf")
	}
}

// sysctl writes the value to /proc/sys/<name>, opened to write without
// O_CREATE (a sysctl the kernel lacks stays ENOENT), then reads it back.
// Each step's failure comes back, the missing sysctl as fs.ErrNotExist.
func TestSysctl(t *testing.T) {
	dir := t.TempDir()
	file := filepath.Join(dir, "hotplug")
	mustWriteFile(t, file, "/sbin/hotplug\n")
	var opened string
	var flags int
	open := func(name string, flag int, perm os.FileMode) (*os.File, error) {
		opened, flags = name, flag
		return os.OpenFile(file, flag, perm)
	}
	swap(t, &sysOpenFile, open)
	swap(t, &sysReadFile, func(name string) ([]byte, error) {
		if name != "/proc/sys/kernel/hotplug" {
			t.Errorf("read back %s", name)
		}
		return os.ReadFile(file)
	})
	got, err := (&linuxSystem{}).sysctl("kernel/hotplug", "\n")
	if err != nil || got != "\n" || opened != "/proc/sys/kernel/hotplug" || flags&os.O_CREATE != 0 || flags&os.O_WRONLY == 0 {
		t.Fatalf("sysctl = %q, %v; opened %s with %#x", got, err, opened, flags)
	}

	swap(t, &sysOpenFile, func(string, int, os.FileMode) (*os.File, error) { return nil, syscall.ENOENT })
	if _, err := (&linuxSystem{}).sysctl("kernel/hotplug", "\n"); !errors.Is(err, fs.ErrNotExist) {
		t.Fatalf("a sysctl the kernel lacks = %v, want fs.ErrNotExist", err)
	}
	// A file open to read only: the write fails.
	swap(t, &sysOpenFile, func(string, int, os.FileMode) (*os.File, error) { return os.Open(file) })
	if _, err := (&linuxSystem{}).sysctl("kernel/hotplug", "\n"); err == nil || !strings.Contains(err.Error(), "write /proc/sys/kernel/hotplug") {
		t.Fatalf("a failed write = %v", err)
	}
	swap(t, &sysOpenFile, open)
	swap(t, &sysReadFile, func(string) ([]byte, error) { return nil, syscall.EIO })
	if _, err := (&linuxSystem{}).sysctl("kernel/hotplug", "\n"); err == nil || !strings.Contains(err.Error(), "read /proc/sys/kernel/hotplug back") {
		t.Fatalf("a failed read back = %v", err)
	}
}

func mustWriteFile(t *testing.T, path, body string) {
	t.Helper()
	if err := os.WriteFile(path, []byte(body), 0o644); err != nil {
		t.Fatal(err)
	}
}

func TestMountRoot(t *testing.T) {
	dir := t.TempDir()
	swap(t, &newRoot, filepath.Join(dir, "newroot"))
	var got []string
	swap(t, &sysMount, func(source, target, fstype string, flags uintptr, data string) error {
		got = append(got, source, target, fstype)
		if flags != 0 || data != "" {
			t.Errorf("mount flags %#x data %q: want read-write, no options", flags, data)
		}
		return syscall.EINVAL
	})
	if err := (&linuxSystem{}).mountRoot("dm-0"); !errors.Is(err, syscall.EINVAL) {
		t.Fatalf("mountRoot = %v, want the mount's EINVAL", err)
	}
	if strings.Join(got, " ") != "/dev/dm-0 "+newRoot+" ext4" {
		t.Errorf("mounted %v", got)
	}
	if fi, err := os.Stat(newRoot); err != nil || !fi.IsDir() {
		t.Errorf("no %s: %v", newRoot, err)
	}
	// Again: the folder is there already.
	if err := (&linuxSystem{}).mountRoot("dm-0"); !errors.Is(err, syscall.EINVAL) {
		t.Fatalf("second mountRoot = %v", err)
	}
	swap(t, &newRoot, filepath.Join(dir, "newroot", "a", "b"))
	if err := (&linuxSystem{}).mountRoot("dm-0"); err == nil || errors.Is(err, os.ErrExist) {
		t.Fatalf("mountRoot with no parent folder = %v", err)
	}
}

func TestOpenDrive(t *testing.T) {
	var name string
	var flags int
	swap(t, &sysOpenFile, func(n string, f int, _ os.FileMode) (*os.File, error) {
		name, flags = n, f
		return nil, syscall.ENOENT
	})
	if _, err := (&linuxSystem{}).openDrive("vdb"); !errors.Is(err, os.ErrNotExist) || name != "/dev/vdb" || flags&(os.O_WRONLY|os.O_RDWR) != 0 {
		t.Fatalf("openDrive = %v, opened %s with %#x (want read-only)", err, name, flags)
	}
}

func TestDiskSectors(t *testing.T) {
	for _, tc := range []struct {
		raw  string
		err  error
		want uint64
		bad  bool
	}{{"2097152\n", nil, 2097152, false}, {"", syscall.ENOENT, 0, true}, {"lots\n", nil, 0, true}} {
		swap(t, &sysReadFile, func(name string) ([]byte, error) {
			if name != "/sys/block/vda/size" {
				t.Errorf("read %s", name)
			}
			return []byte(tc.raw), tc.err
		})
		got, err := (&linuxSystem{}).diskSectors("vda")
		if got != tc.want || (err != nil) != tc.bad {
			t.Errorf("%q: %d, %v", tc.raw, got, err)
		}
	}
}

// cryptDisk: create, load the table, resume, then wait for the node; the
// buffer that held the key is zeros afterwards; a failure after the create
// removes the device.
func TestCryptDisk(t *testing.T) {
	key := make([]byte, 64)
	for i := range key {
		key[i] = byte(i + 1)
	}
	run := func(t *testing.T, fail map[uintptr]syscall.Errno, statErr error) (string, error, []string, [][]byte) {
		t.Helper()
		var cmds []string
		var bufs [][]byte
		swap(t, &sysOpenFile, func(name string, _ int, _ os.FileMode) (*os.File, error) {
			if name != "/dev/mapper/control" {
				t.Errorf("opened %s", name)
			}
			return tempFile(t), nil
		})
		names := map[uintptr]string{dmDevCreate: "create", dmTableLoad: "load", dmDevSuspend: "resume", dmDevRemove: "remove"}
		swap(t, &dmIoctl, func(_, cmd uintptr, b []byte) syscall.Errno {
			cmds = append(cmds, names[cmd])
			bufs = append(bufs, b)
			if cmd == dmDevCreate {
				binary.NativeEndian.PutUint64(b[40:], 253<<8|3) // dm-3
			}
			if cmd == dmTableLoad && !strings.Contains(string(b), "aes-xts-plain64 0102") {
				t.Errorf("the table holds no key: %q", b[312+40:])
			}
			if flags := binary.NativeEndian.Uint32(b[28:]); (cmd == dmTableLoad) != (flags&dmSecureDataFlag != 0) {
				t.Errorf("%s: flags %#x; only the table load (it holds the key) asks the kernel to wipe its copy", names[cmd], flags)
			}
			return fail[cmd]
		})
		swap(t, &sysStat, func(string) (os.FileInfo, error) { return nil, statErr })
		swap(t, &sysSleep, func(time.Duration) {})
		name, err := (&linuxSystem{}).cryptDisk("vda", 2097152, key)
		return name, err, cmds, bufs
	}
	name, err, cmds, bufs := run(t, nil, nil)
	if err != nil || name != "dm-3" || strings.Join(cmds, ",") != "create,load,resume" {
		t.Fatalf("cryptDisk = %q, %v (%v)", name, err, cmds)
	}
	for _, c := range bufs[1][312:] {
		if c != 0 {
			t.Fatal("the table buffer still holds the key")
		}
	}
	for _, tc := range []struct {
		name  string
		fail  map[uintptr]syscall.Errno
		stat  error
		cmds  string
		error string
	}{
		{"the create fails", map[uintptr]syscall.Errno{dmDevCreate: syscall.EBUSY}, nil, "create", "create aerolvm-disk: device or resource busy"},
		{"the table is refused", map[uintptr]syscall.Errno{dmTableLoad: syscall.EINVAL}, nil, "create,load,remove", "load the table: invalid argument"},
		{"the resume fails", map[uintptr]syscall.Errno{dmDevSuspend: syscall.EIO}, nil, "create,load,resume,remove", "resume: input/output error"},
		{"the node never appears", nil, syscall.ENOENT, "create,load,resume", "no /dev/dm-3"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			_, err, cmds, _ := run(t, tc.fail, tc.stat)
			if err == nil || !strings.Contains(err.Error(), tc.error) || strings.Join(cmds, ",") != tc.cmds {
				t.Fatalf("cryptDisk = %v (%v), want %q (%s)", err, cmds, tc.error, tc.cmds)
			}
		})
	}
	t.Run("no control device", func(t *testing.T) {
		swap(t, &sysOpenFile, func(string, int, os.FileMode) (*os.File, error) { return nil, syscall.ENOENT })
		if _, err := (&linuxSystem{}).cryptDisk("vda", 8, key); !errors.Is(err, syscall.ENOENT) {
			t.Fatalf("cryptDisk = %v", err)
		}
	})
	t.Run("a short key", func(t *testing.T) {
		if _, err := (&linuxSystem{}).cryptDisk("vda", 8, key[:8]); err == nil {
			t.Fatal("took a short key")
		}
	})
}

func TestMkfs(t *testing.T) {
	var got []string
	var cmd *exec.Cmd
	swap(t, &sysCommand, func(name string, args ...string) *exec.Cmd {
		got = append([]string{name}, args...)
		cmd = exec.Command("sh", "-c", "exit 3")
		return cmd
	})
	err := (&linuxSystem{log: io.Discard}).mkfs("dm-0")
	want := "/lib/ld-linux-x86-64.so.2 --library-path /lib /sbin/mke2fs -t ext4 -q -F -m 0 -E nodiscard,lazy_itable_init=1,lazy_journal_init=1 /dev/dm-0"
	if strings.Join(got, " ") != want {
		t.Errorf("ran %v\nwant %s", got, want)
	}
	if strings.Join(cmd.Env, " ") != "MKE2FS_CONFFILE=/etc/mke2fs.conf PATH=/sbin" {
		t.Errorf("env %v", cmd.Env)
	}
	if err == nil || !strings.Contains(err.Error(), "exit status 3") {
		t.Fatalf("mkfs = %v, want the tool's exit status", err)
	}
}

func TestSwitchRoot(t *testing.T) {
	dir := t.TempDir()
	swap(t, &newRoot, dir)
	if err := os.Mkdir(filepath.Join(dir, "dev"), 0o755); err != nil { // prepare's mountPoints
		t.Fatal(err)
	}
	var calls []string
	fail := map[string]error{}
	swap(t, &sysMount, func(source, target, fstype string, flags uintptr, data string) error {
		if flags == syscall.MS_MOVE {
			calls = append(calls, "move "+source+" "+target)
			return fail["move "+source]
		}
		calls = append(calls, fmt.Sprintf("mount %s %s %s %#x", fstype, target, data, flags))
		return syscall.EBUSY // best effort: ignored
	})
	swap(t, &sysUnmount, func(target string, flags int) error {
		if flags != syscall.MNT_DETACH {
			t.Errorf("unmount %s with %#x", target, flags)
		}
		calls = append(calls, "umount "+target)
		return syscall.EINVAL // ignored
	})
	removed := 0
	swap(t, &sysRemove, func(name string) error { removed++; return nil })
	swap(t, &sysChdir, func(path string) error { calls = append(calls, "cd "+path); return fail["cd "+path] })
	swap(t, &sysChroot, func(path string) error { calls = append(calls, "chroot "+path); return fail["chroot"] })
	var made []string
	swap(t, &sysMkdirAll, func(path string, _ os.FileMode) error { made = append(made, path); return nil })
	if err := (&linuxSystem{}).switchRoot(); err != nil {
		t.Fatal(err)
	}
	want := "move /dev " + dir + "/dev,umount /proc,umount /sys,cd " + dir + ",move . /,chroot .,cd /," +
		"mount proc /proc  0x0,mount sysfs /sys  0x0,mount tmpfs /tmp  0x0,mount devpts /dev/pts newinstance,ptmxmode=0666,mode=0620,gid=5 0x0," +
		"mount tmpfs /dev/shm mode=1777,size=65536k 0xe,mount mqueue /dev/mqueue  0xe"
	if got := strings.Join(calls, ","); got != want {
		t.Errorf("calls\n got %s\nwant %s", got, want)
	}
	if removed != len(initrdFiles) || initrdFiles[0] != "/init" {
		t.Errorf("removed %d of the initramfs's %d files", removed, len(initrdFiles))
	}
	if strings.Join(made, " ") != "/proc /sys /tmp /dev/pts /dev/shm /dev/mqueue" {
		t.Errorf("made %v", made)
	}
	for _, step := range []string{"move /dev", "cd " + dir, "move .", "chroot", "cd /"} {
		t.Run("fails at "+step, func(t *testing.T) {
			calls, fail = nil, map[string]error{step: syscall.EINVAL}
			if err := (&linuxSystem{}).switchRoot(); !errors.Is(err, syscall.EINVAL) {
				t.Fatalf("switchRoot = %v", err)
			}
		})
	}
	// /dev moves only onto a real folder: not through a link the image
	// made, and not where there is none.
	for name, setup := range map[string]func(string) error{
		"dev is a symbolic link": func(dev string) error { return os.Symlink("/tmp", dev) },
		"dev is a file":          func(dev string) error { return os.WriteFile(dev, nil, 0o644) },
		"no dev":                 func(string) error { return nil },
	} {
		t.Run(name, func(t *testing.T) {
			root := t.TempDir()
			swap(t, &newRoot, root)
			if err := setup(filepath.Join(root, "dev")); err != nil {
				t.Fatal(err)
			}
			calls = nil
			if err := (&linuxSystem{}).switchRoot(); err == nil || !strings.Contains(err.Error(), "the new root's dev: ") || calls != nil {
				t.Fatalf("switchRoot = %v after %v", err, calls)
			}
		})
	}
}

func TestExec(t *testing.T) {
	var gotFD uintptr
	var got []string
	swap(t, &sysExecveat, func(fd uintptr, argv, env []string) error {
		gotFD, got = fd, append(append([]string{}, argv...), env...)
		return syscall.ENOENT
	})
	agent := tempFile(t)
	var dirs []string
	swap(t, &sysChdir, func(dir string) error { dirs = append(dirs, "cd "+dir); return nil })
	swap(t, &sysMkdirAll, func(dir string, perm os.FileMode) error {
		dirs = append(dirs, fmt.Sprintf("mkdir %s %o", dir, perm))
		return nil
	})
	if err := (&linuxSystem{}).exec(agent, []string{"x"}, []string{"A=1"}, ""); !errors.Is(err, syscall.ENOENT) ||
		gotFD != agent.Fd() || strings.Join(got, " ") != "x A=1" || dirs != nil {
		t.Fatalf("exec = %v with fd %d, %v (folders %v)", err, gotFD, got, dirs)
	}
	// The image's WorkingDir: made if missing, as Docker does, then the
	// agent's folder.
	if err := (&linuxSystem{}).exec(agent, []string{"x"}, nil, "/srv/app"); !errors.Is(err, syscall.ENOENT) ||
		strings.Join(dirs, ", ") != "mkdir /srv/app 755, cd /srv/app" {
		t.Fatalf("exec in a folder = %v (%v)", err, dirs)
	}
	got = nil
	swap(t, &sysChdir, func(string) error { return syscall.ENOTDIR })
	if err := (&linuxSystem{}).exec(agent, []string{"x"}, nil, "/srv/app"); !errors.Is(err, syscall.ENOTDIR) ||
		!strings.Contains(err.Error(), "the image's working folder /srv/app") || got != nil {
		t.Fatalf("exec with a folder it cannot enter = %v (ran %v)", err, got)
	}
}

// TestExecveat runs the real execveat in a child process: the file it runs
// is the one open at the fd, whatever its name points at by then. The
// child opens a copy of this test binary named toolboxd, puts a symbolic
// link to another program (false) at that name, and runs the open file;
// the copy then says it ran. (Not a system tool: some are multicall
// binaries that check the name they were run by.)
func TestExecveat(t *testing.T) {
	switch os.Getenv("GUEST_INIT_EXECVEAT_CHILD") {
	case "ran":
		os.Stdout.WriteString("ran the open file: " + os.Getenv("FROM_EXECVEAT") + "\n")
		os.Exit(0)
	case "exec":
		dir := os.Getenv("GUEST_INIT_EXECVEAT_DIR")
		agent := filepath.Join(dir, "toolboxd")
		f, err := os.Open(agent)
		if err == nil {
			err = os.Remove(agent)
		}
		if err == nil {
			err = os.Symlink("/bin/false", agent)
		}
		if err == nil {
			err = execveat(f.Fd(), []string{"toolboxd", "-test.run=^TestExecveat$"},
				[]string{"GUEST_INIT_EXECVEAT_CHILD=ran", "FROM_EXECVEAT=yes"})
		}
		os.Stdout.WriteString("execveat returned: " + err.Error() + "\n")
		os.Exit(3)
	}
	self, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	body, err := os.ReadFile(self)
	if err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "toolboxd"), body, 0o755); err != nil {
		t.Fatal(err)
	}
	cmd := exec.Command(self, "-test.run=^TestExecveat$")
	cmd.Env = []string{"GUEST_INIT_EXECVEAT_CHILD=exec", "GUEST_INIT_EXECVEAT_DIR=" + dir}
	// Standard output only: a binary built for coverage warns on standard
	// error that it writes none.
	var stderr strings.Builder
	cmd.Stderr = &stderr
	out, err := cmd.Output()
	if err != nil || string(out) != "ran the open file: yes\n" {
		t.Fatalf("the child printed %q (%v; stderr %q), want the copy's line", out, err, stderr.String())
	}
	// A file that is not executable is refused, and the process goes on.
	if err := execveat(tempFile(t).Fd(), []string{"x"}, nil); !errors.Is(err, syscall.EACCES) {
		t.Fatalf("execveat of a plain file = %v, want EACCES", err)
	}
}

// The sealed env's memfd: the init's bytes, sealed against every change,
// not close-on-exec, read from its start, and in no file system.
func TestEnvFile(t *testing.T) {
	s := &linuxSystem{log: io.Discard}
	fd, err := s.envFile([]byte(`{"K":"v"}`))
	if err != nil {
		t.Fatal(err)
	}
	defer syscall.Close(fd)
	flags, _, errno := syscall.Syscall(syscall.SYS_FCNTL, uintptr(fd), syscall.F_GETFD, 0)
	if errno != 0 || flags&syscall.FD_CLOEXEC != 0 {
		t.Fatalf("fd flags %#x, %v: the agent would not inherit it", flags, errno)
	}
	const fGetSeals = 1024 + 10
	seals, _, errno := syscall.Syscall(syscall.SYS_FCNTL, uintptr(fd), fGetSeals, 0)
	if errno != 0 || seals != fSealSeal|fSealShrink|fSealGrow|fSealWrite {
		t.Fatalf("seals %#x, %v", seals, errno)
	}
	if link, _ := os.Readlink(fmt.Sprintf("/proc/self/fd/%d", fd)); !strings.HasPrefix(link, "/memfd:aerolvm-sealed-env") {
		t.Fatalf("fd %d is %q, not a memfd", fd, link)
	}
	buf := make([]byte, 64)
	n, _ := syscall.Read(fd, buf)
	if string(buf[:n]) != `{"K":"v"}` {
		t.Fatalf("the memfd holds %q", buf[:n])
	}
	if _, err := syscall.Write(fd, []byte("x")); err == nil {
		t.Fatal("wrote to a sealed memfd")
	}
	if err := syscall.Ftruncate(fd, 0); err == nil {
		t.Fatal("cut a sealed memfd")
	}
}

// Each failure closes what it made and says which step failed.
func TestEnvFileFails(t *testing.T) {
	s := &linuxSystem{log: io.Discard}
	swap(t, &memfdCreate, func(string, uintptr) (int, error) { return -1, syscall.EMFILE })
	if _, err := s.envFile([]byte("x")); !errors.Is(err, syscall.EMFILE) || !strings.Contains(err.Error(), "memfd_create") {
		t.Fatalf("envFile = %v", err)
	}
	// A file opened to read only: the write fails.
	var made int
	swap(t, &memfdCreate, func(string, uintptr) (int, error) {
		fd, err := syscall.Open(os.DevNull, syscall.O_RDONLY, 0)
		made = fd
		return fd, err
	})
	if _, err := s.envFile([]byte("x")); err == nil || !strings.Contains(err.Error(), "write the memfd") {
		t.Fatalf("envFile = %v", err)
	}
	if _, err := syscall.Write(made, nil); !errors.Is(err, syscall.EBADF) {
		t.Fatalf("the fd stayed open: %v", err)
	}
	// A plain file takes no seals.
	path := filepath.Join(t.TempDir(), "plain")
	swap(t, &memfdCreate, func(string, uintptr) (int, error) {
		return syscall.Open(path, syscall.O_RDWR|syscall.O_CREAT, 0o600)
	})
	if _, err := s.envFile([]byte("x")); err == nil || !strings.Contains(err.Error(), "seal the memfd") {
		t.Fatalf("envFile = %v", err)
	}
}

// The agent inherits the memfd across a real exec: a child makes it, runs
// this test binary again in its place with the number in
// SB_TOOLBOX_SEALED_ENV_FD, and that program reads the env from it.
func TestEnvFileInheritedAcrossExec(t *testing.T) {
	switch os.Getenv("GUEST_INIT_ENVFILE_CHILD") {
	case "read":
		fd, _ := strconv.Atoi(os.Getenv(sealedEnvFDEnv))
		buf := make([]byte, 64)
		n, err := syscall.Read(fd, buf)
		fmt.Printf("read %q %v\n", buf[:n], err)
		os.Exit(0)
	case "exec":
		fd, err := (&linuxSystem{log: io.Discard}).envFile([]byte(`{"K":"inherited"}`))
		if err != nil {
			fmt.Println(err)
			os.Exit(1)
		}
		// The first value of a name wins, so the child's own mode goes.
		var env []string
		for _, kv := range os.Environ() {
			if !strings.HasPrefix(kv, "GUEST_INIT_ENVFILE_CHILD=") {
				env = append(env, kv)
			}
		}
		env = append(env, "GUEST_INIT_ENVFILE_CHILD=read", sealedEnvFDEnv+"="+strconv.Itoa(fd))
		fmt.Println(syscall.Exec(os.Args[0], []string{os.Args[0], "-test.run=^TestEnvFileInheritedAcrossExec$"}, env))
		os.Exit(1)
	}
	cmd := exec.Command(os.Args[0], "-test.run=^TestEnvFileInheritedAcrossExec$")
	cmd.Env = append(os.Environ(), "GUEST_INIT_ENVFILE_CHILD=exec")
	out, err := cmd.CombinedOutput()
	if err != nil || !strings.Contains(string(out), `read "{\"K\":\"inherited\"}" <nil>`) {
		t.Fatalf("child: %v\n%s", err, out)
	}
}

// memfd_create's own refusals reach envFile as errors: a name with a NUL,
// flags the kernel does not know, and an architecture whose call number
// the init does not carry.
func TestMemfdCreateRefuses(t *testing.T) {
	if _, err := memfdCreate("a\x00b", mfdAllowSealing); !errors.Is(err, syscall.EINVAL) {
		t.Fatalf("a name with a NUL: %v", err)
	}
	if _, err := memfdCreate("aerolvm-test", 1<<30); !errors.Is(err, syscall.EINVAL) {
		t.Fatalf("unknown flags: %v", err)
	}
	swap(t, &nrMemfdCreate, 0)
	if _, err := memfdCreate("aerolvm-test", mfdAllowSealing); !errors.Is(err, syscall.ENOSYS) {
		t.Fatalf("no call number: %v", err)
	}
}
