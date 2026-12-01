//go:build linux

package main

import (
	"bufio"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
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
		t.Errorf("nsmIoctlRaw = %#x, want %#x", nsmIoctlRaw, want)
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
		{name: "a document", req: attestationRequest([]byte{1, 2}), respLen: uint64(len(answer))},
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
