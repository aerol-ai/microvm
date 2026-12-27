//go:build unix

package oci

import (
	"errors"
	"io/fs"
	"net"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
	"time"
)

// TestInjectFiles_ReplaceExistingFIFO: a FIFO at /etc/resolv.conf is
// replaced by the new file. Opening it for writing would block until a
// reader came, which in a build never happens, so the create or template
// build would hang. The test fails after a few seconds instead of hanging.
func TestInjectFiles_ReplaceExistingFIFO(t *testing.T) {
	const body = "nameserver 10.0.0.2\n"
	root := t.TempDir()
	etc := filepath.Join(root, "etc")
	if err := syscall.Mkdir(etc, 0o755); err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(etc, "resolv.conf")
	if err := syscall.Mkfifo(path, 0o644); err != nil {
		t.Fatal(err)
	}
	done := make(chan error, 1)
	go func() {
		done <- injectFiles(root, []InjectFile{
			{Content: []byte(body), GuestPath: "/etc/resolv.conf", Mode: 0o644, ReplaceExisting: true},
		})
	}()
	select {
	case err := <-done:
		if err != nil {
			t.Fatalf("injectFiles: %v", err)
		}
	case <-time.After(5 * time.Second):
		// The blocked open stays behind; the test binary exits anyway.
		t.Fatal("injectFiles blocked on the FIFO at /etc/resolv.conf")
	}
	assertInjectedResolvConf(t, path, body)
}

// coldBootInjectPaths are the files a Firecracker cold boot writes into the
// image, as internal/runtime/firecracker's coldBootInjectFiles lists them
// (TestCreateWithoutCommandKeepsItsBootPath pins that list there). Only
// /etc/resolv.conf replaces what the image has.
var coldBootInjectPaths = []struct {
	guestPath string
	replace   bool
}{
	{"/usr/local/bin/toolboxd", false},
	{"/usr/local/bin/toolboxd-init", false},
	{"/etc/toolboxd.env", false},
	{"/etc/resolv.conf", true},
}

// within runs fn and fails the test if it has not returned in 5 s: an open
// for writing waits on a FIFO for ever. The blocked call stays behind; the
// test binary exits anyway.
func within(t *testing.T, what string, fn func() error) error {
	t.Helper()
	done := make(chan error, 1)
	go func() { done <- fn() }()
	select {
	case err := <-done:
		return err
	case <-time.After(5 * time.Second):
		t.Fatalf("%s blocked for 5 s", what)
		return nil
	}
}

// makeSocket binds a unix socket at path, by its name from path's folder: a
// socket path is capped at about 100 bytes, and a test's temp folder can be
// longer than that.
func makeSocket(t *testing.T, path string) {
	t.Helper()
	t.Chdir(filepath.Dir(path))
	l, err := net.Listen("unix", filepath.Base(path))
	if err != nil {
		t.Fatal(err)
	}
	l.(*net.UnixListener).SetUnlinkOnClose(false)
	t.Cleanup(func() { _ = l.Close() })
}

func symlinkTo(t *testing.T, target, path string) {
	t.Helper()
	if err := os.Symlink(target, path); err != nil {
		t.Fatal(err)
	}
}

// parentOutside makes path's parent folder a symlink to outside, and
// returns a check that nothing was written there.
func parentOutside(t *testing.T, path, outside string) func(*testing.T) {
	symlinkTo(t, outside, filepath.Dir(path))
	return func(t *testing.T) {
		if _, err := os.Lstat(filepath.Join(outside, filepath.Base(path))); !errors.Is(err, fs.ErrNotExist) {
			t.Fatalf("a file was written outside the rootfs (%v)", err)
		}
	}
}

// TestInjectFiles_NonRegularAtEachInjectedPath (#1944): a tenant image can
// put anything at a path the build writes. At each path a cold boot writes,
// and for each shape an image can have there, the build ends at once. A
// path written in place refuses anything but a regular file with one name
// (a hard link's other name would change too), and leaves the image's entry
// as it was; /etc/resolv.conf replaces it with the new file.
// Before, a FIFO at the agent, init or env path hung the build for good,
// and with it the create's TAP and admission slots.
func TestInjectFiles_NonRegularAtEachInjectedPath(t *testing.T) {
	const body = "injected\n"
	shapes := []struct {
		name string
		kind string // what a refusal calls it
		// refusal is what the error says; empty is kind + ", not a
		// regular file".
		refusal string
		make    func(t *testing.T, path, outside string)
		// full: a directory that is not empty, which a replacing write
		// refuses too.
		full bool
	}{
		{name: "a hard link to a host file", refusal: "is a hard link (2 names), not a file of its own", make: func(t *testing.T, path, outside string) {
			if err := os.Link(filepath.Join(outside, "host-file"), path); err != nil {
				t.Fatal(err)
			}
		}},
		{name: "a FIFO", kind: "a named pipe (FIFO)", make: func(t *testing.T, path, _ string) {
			if err := syscall.Mkfifo(path, 0o644); err != nil {
				t.Fatal(err)
			}
		}},
		{name: "a socket", kind: "a socket", make: func(t *testing.T, path, _ string) { makeSocket(t, path) }},
		{name: "a symlink to a FIFO outside the rootfs", kind: "a symlink", make: func(t *testing.T, path, outside string) {
			symlinkTo(t, filepath.Join(outside, "fifo"), path)
		}},
		{name: "a symlink to a host file", kind: "a symlink", make: func(t *testing.T, path, outside string) {
			symlinkTo(t, filepath.Join(outside, "host-file"), path)
		}},
		{name: "an empty directory", kind: "a directory", make: func(t *testing.T, path, _ string) {
			if err := os.Mkdir(path, 0o755); err != nil {
				t.Fatal(err)
			}
		}},
		{name: "a directory that is not empty", kind: "a directory", full: true, make: func(t *testing.T, path, _ string) {
			if err := os.MkdirAll(filepath.Join(path, "keep"), 0o755); err != nil {
				t.Fatal(err)
			}
		}},
	}
	for _, p := range coldBootInjectPaths {
		for _, sh := range shapes {
			t.Run(p.guestPath+"/"+sh.name, func(t *testing.T) {
				base := t.TempDir()
				root := filepath.Join(base, "rootfs")
				outside := filepath.Join(base, "outside")
				for _, dir := range []string{filepath.Join(root, filepath.Dir(p.guestPath)), outside} {
					if err := os.MkdirAll(dir, 0o755); err != nil {
						t.Fatal(err)
					}
				}
				if err := syscall.Mkfifo(filepath.Join(outside, "fifo"), 0o644); err != nil {
					t.Fatal(err)
				}
				if err := os.WriteFile(filepath.Join(outside, "host-file"), []byte("host\n"), 0o644); err != nil {
					t.Fatal(err)
				}
				path := filepath.Join(root, p.guestPath)
				sh.make(t, path, outside)
				before, err := os.Lstat(path)
				if err != nil {
					t.Fatal(err)
				}

				err = within(t, "injectFiles at "+p.guestPath, func() error {
					return injectFiles(root, []InjectFile{
						{Content: []byte(body), GuestPath: p.guestPath, Mode: 0o644, ReplaceExisting: p.replace},
					})
				})
				switch {
				case p.replace && sh.full:
					if err == nil || !strings.Contains(err.Error(), "not empty") {
						t.Fatalf("injectFiles = %v, want an error saying the directory is not empty", err)
					}
				case p.replace:
					if err != nil {
						t.Fatalf("injectFiles: %v", err)
					}
					assertInjectedResolvConf(t, path, body)
				default:
					want := sh.kind + ", not a regular file"
					if sh.refusal != "" {
						want = sh.refusal
					}
					if err == nil || !strings.Contains(err.Error(), want) {
						t.Fatalf("injectFiles = %v, want an error saying %q", err, want)
					}
					after, err := os.Lstat(path)
					if err != nil || after.Mode().Type() != before.Mode().Type() {
						t.Fatalf("the image's entry at %s is now %v (%v), want it left as %v", p.guestPath, after, err, before.Mode().Type())
					}
				}
				// Nothing outside the rootfs was opened or changed.
				if got, err := os.ReadFile(filepath.Join(outside, "host-file")); err != nil || string(got) != "host\n" {
					t.Fatalf("host file = %q (%v), want it unchanged", got, err)
				}
				if info, err := os.Lstat(filepath.Join(outside, "fifo")); err != nil || info.Mode()&os.ModeNamedPipe == 0 {
					t.Fatalf("outside FIFO = %v (%v), want it unchanged", info, err)
				}
			})
		}
	}
}

// TestWriteInjectFile_OpenGuards: the open itself never leaves the rootfs,
// never waits, never follows a symlink, and writes only a regular file with
// one name, even on a path prepareInjectDestination did not vet first
// (#1944). The rootfs is base/rootfs; outside is base/outside.
func TestWriteInjectFile_OpenGuards(t *testing.T) {
	const body = "new\n"
	for _, tc := range []struct {
		name  string
		rel   string // under the rootfs; empty is "toolboxd"
		fresh bool
		// make puts the entry at path (the rootfs and rel) and returns a
		// check run after the write, or nil.
		make      func(t *testing.T, path, outside string) func(t *testing.T)
		wantErrIs error  // the open's own error
		wantErr   string // or the type check's
	}{
		{name: "a parent folder that is a symlink out of the rootfs", rel: "lib/toolboxd", wantErr: "escapes from parent", make: parentOutside},
		{name: "a parent folder that is a symlink out of the rootfs, fresh", rel: "lib/toolboxd", fresh: true, wantErr: "escapes from parent", make: parentOutside},
		{name: "a symlink to another file of the image", wantErr: "is a symlink, not a regular file", make: func(t *testing.T, path, _ string) func(*testing.T) {
			other := filepath.Join(filepath.Dir(path), "sh")
			if err := os.WriteFile(other, []byte("image shell\n"), 0o755); err != nil {
				t.Fatal(err)
			}
			symlinkTo(t, "sh", path)
			return func(t *testing.T) { assertRegular(t, other, "image shell\n", 0o755) }
		}},
		{name: "a symlink to a missing file of the image", wantErr: "is a symlink, not a regular file", make: func(t *testing.T, path, _ string) func(*testing.T) {
			symlinkTo(t, "missing", path)
			return func(t *testing.T) {
				if _, err := os.Lstat(filepath.Join(filepath.Dir(path), "missing")); !errors.Is(err, fs.ErrNotExist) {
					t.Fatalf("the open made the symlink's target (%v)", err)
				}
			}
		}},
		{name: "a hard link to another file of the image", wantErr: "is a hard link (2 names), not a file of its own", make: func(t *testing.T, path, _ string) func(*testing.T) {
			other := filepath.Join(filepath.Dir(path), "sh")
			if err := os.WriteFile(other, []byte("image shell\n"), 0o755); err != nil {
				t.Fatal(err)
			}
			if err := os.Link(other, path); err != nil {
				t.Fatal(err)
			}
			return func(t *testing.T) { assertRegular(t, other, "image shell\n", 0o755) }
		}},
		{name: "a hard link to a file outside the rootfs", wantErr: "is a hard link (2 names), not a file of its own", make: func(t *testing.T, path, outside string) func(*testing.T) {
			host := filepath.Join(outside, "host-file")
			if err := os.WriteFile(host, []byte("host\n"), 0o600); err != nil {
				t.Fatal(err)
			}
			if err := os.Link(host, path); err != nil {
				t.Fatal(err)
			}
			return func(t *testing.T) { assertRegular(t, host, "host\n", 0o600) }
		}},
		{name: "a FIFO with no reader", wantErrIs: syscall.ENXIO, make: func(t *testing.T, path, _ string) func(*testing.T) {
			if err := syscall.Mkfifo(path, 0o644); err != nil {
				t.Fatal(err)
			}
			return nil
		}},
		{name: "a FIFO with a reader", wantErr: "a named pipe (FIFO), not a regular file", make: func(t *testing.T, path, _ string) func(*testing.T) {
			if err := syscall.Mkfifo(path, 0o644); err != nil {
				t.Fatal(err)
			}
			// With a reader the open succeeds, so the type check is what
			// refuses it.
			fd, err := syscall.Open(path, syscall.O_RDONLY|syscall.O_NONBLOCK, 0)
			if err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() { _ = syscall.Close(fd) })
			return func(t *testing.T) {
				if n, _ := syscall.Read(fd, make([]byte, 64)); n > 0 {
					t.Fatalf("the reader got %d bytes: the write went into the FIFO", n)
				}
			}
		}},
		{name: "a symlink to a host file", wantErr: "is a symlink, not a regular file", make: func(t *testing.T, path, outside string) func(*testing.T) {
			host := filepath.Join(outside, "host-file")
			if err := os.WriteFile(host, []byte("host\n"), 0o644); err != nil {
				t.Fatal(err)
			}
			symlinkTo(t, host, path)
			return func(t *testing.T) {
				if got, _ := os.ReadFile(host); string(got) != "host\n" {
					t.Fatalf("host file = %q: the write followed the symlink", got)
				}
			}
		}},
		{name: "a symlink, fresh", fresh: true, wantErrIs: fs.ErrExist, make: func(t *testing.T, path, outside string) func(*testing.T) {
			symlinkTo(t, filepath.Join(outside, "missing"), path)
			return nil
		}},
		{name: "a regular file with longer content", make: func(t *testing.T, path, _ string) func(*testing.T) {
			if err := os.WriteFile(path, []byte("old content, longer than the new\n"), 0o600); err != nil {
				t.Fatal(err)
			}
			return func(t *testing.T) { assertRegular(t, path, body, 0o755) }
		}},
		{name: "nothing there", make: func(t *testing.T, path, _ string) func(*testing.T) {
			return func(t *testing.T) { assertRegular(t, path, body, 0o755) }
		}},
		{name: "nothing there, fresh", fresh: true, make: func(t *testing.T, path, _ string) func(*testing.T) {
			return func(t *testing.T) { assertRegular(t, path, body, 0o755) }
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			base := t.TempDir()
			outside := filepath.Join(base, "outside")
			rootfs := filepath.Join(base, "rootfs")
			for _, dir := range []string{outside, rootfs} {
				if err := os.Mkdir(dir, 0o755); err != nil {
					t.Fatal(err)
				}
			}
			rel := tc.rel
			if rel == "" {
				rel = "toolboxd"
			}
			after := tc.make(t, filepath.Join(rootfs, rel), outside)
			root, err := os.OpenRoot(rootfs)
			if err != nil {
				t.Fatal(err)
			}
			defer root.Close()
			err = within(t, "writeInjectFile", func() error {
				return writeInjectFile(root, rel, []byte(body), 0o755, tc.fresh)
			})
			switch {
			case tc.wantErrIs != nil:
				if !errors.Is(err, tc.wantErrIs) {
					t.Fatalf("writeInjectFile = %v, want %v", err, tc.wantErrIs)
				}
			case tc.wantErr != "":
				if err == nil || !strings.Contains(err.Error(), tc.wantErr) {
					t.Fatalf("writeInjectFile = %v, want an error saying %q", err, tc.wantErr)
				}
			case err != nil:
				t.Fatalf("writeInjectFile: %v", err)
			}
			if after != nil {
				after(t)
			}
		})
	}
}

// noStatInfo is a FileInfo with no Stat_t behind it, as a file system
// that is not the host's might give.
type noStatInfo struct{ os.FileInfo }

func (noStatInfo) Sys() any { return nil }

// TestInjectLinks: the count of names comes from Stat_t. A FileInfo with
// none counts as one name, so it is not refused as a hard link.
func TestInjectLinks(t *testing.T) {
	dir := t.TempDir()
	one := filepath.Join(dir, "one")
	if err := os.WriteFile(one, []byte("x"), 0o644); err != nil {
		t.Fatal(err)
	}
	two := filepath.Join(dir, "two")
	if err := os.WriteFile(two, []byte("x"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.Link(two, filepath.Join(dir, "two-again")); err != nil {
		t.Fatal(err)
	}
	stat := func(path string) os.FileInfo {
		t.Helper()
		info, err := os.Lstat(path)
		if err != nil {
			t.Fatal(err)
		}
		return info
	}
	for _, tc := range []struct {
		name string
		info os.FileInfo
		want uint64
	}{
		{"a file of its own", stat(one), 1},
		{"a file with a second name", stat(two), 2},
		{"no Stat_t", noStatInfo{stat(two)}, 1},
	} {
		if got := injectLinks(tc.info); got != tc.want {
			t.Errorf("%s: injectLinks = %d, want %d", tc.name, got, tc.want)
		}
	}
}

// TestInjectFiles_RefusesADeviceNode: a device node at an injected path is
// refused before it is opened. /dev/null stands in for an image's device
// node (making one needs root). Not run as root: a regression there would
// write to, and chmod, the host's /dev/null.
func TestInjectFiles_RefusesADeviceNode(t *testing.T) {
	if os.Geteuid() == 0 {
		t.Skip("as root a regression would change the host's /dev/null")
	}
	before, err := os.Lstat("/dev/null")
	if err != nil {
		t.Skip(err)
	}
	err = within(t, "injectFiles at /dev/null", func() error {
		return injectFiles("/dev", []InjectFile{{Content: []byte("x"), GuestPath: "/null", Mode: 0o644}})
	})
	if want := "inject destination /dev/null is a character device, not a regular file"; err == nil || !strings.Contains(err.Error(), want) {
		t.Fatalf("injectFiles = %v, want an error saying %q", err, want)
	}
	if after, err := os.Lstat("/dev/null"); err != nil || after.Mode() != before.Mode() {
		t.Fatalf("/dev/null is now %v (%v), was %v", after, err, before.Mode())
	}
}

// TestInjectFiles_WriteErrorNamesThePath: a regular file the build may not
// open passes the type check and fails the write, and the error names the
// path. Not run as root, who may open it.
func TestInjectFiles_WriteErrorNamesThePath(t *testing.T) {
	if os.Geteuid() == 0 {
		t.Skip("root may open a read-only file for writing")
	}
	root := t.TempDir()
	if err := os.MkdirAll(filepath.Join(root, "etc"), 0o755); err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(root, "etc/toolboxd.env")
	if err := os.WriteFile(path, []byte("old\n"), 0o444); err != nil {
		t.Fatal(err)
	}
	err := injectFiles(root, []InjectFile{{Content: []byte("new\n"), GuestPath: "/etc/toolboxd.env", Mode: 0o600}})
	if !errors.Is(err, fs.ErrPermission) || !strings.Contains(err.Error(), "oci: inject write "+path) {
		t.Fatalf("injectFiles = %v, want a permission error naming %s", err, path)
	}
}

// assertRegular: path is a regular file with this mode, holding body.
func assertRegular(t *testing.T, path, body string, perm os.FileMode) {
	t.Helper()
	info, err := os.Lstat(path)
	if err != nil || !info.Mode().IsRegular() || info.Mode().Perm() != perm {
		t.Fatalf("%s = %v, %v; want a regular %v file", path, info, err, perm)
	}
	if got, _ := os.ReadFile(path); string(got) != body {
		t.Fatalf("%s = %q, want %q", path, got, body)
	}
}
