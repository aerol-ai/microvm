package firecracker

import (
	"bytes"
	"context"
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/aerol-ai/microvm/pkg/models"
)

// Under the jailer, in privilege mode single, the template's overlay save
// and a running sandbox's export copy open their source as the stop's copy
// does (openNoFollow): a link, a FIFO, a folder or a device in its place is
// refused at once and leaves no file, and a regular file or a hard link
// copies. Without the jailer the folder is sandboxd's own, and the copies
// still follow a link, as copyFile does.

// atOnce runs copy, and fails the test if it still waits after 20 s, as
// an open of a FIFO that waits for a writer does. The FIFO is then opened
// to write, so the waiting open returns and nothing is left waiting.
func atOnce(t *testing.T, fifo string, copy func() error) error {
	t.Helper()
	done := make(chan error, 1)
	go func() { done <- copy() }()
	select {
	case err := <-done:
		return err
	case <-time.After(20 * time.Second):
		if w, err := os.OpenFile(fifo, os.O_WRONLY|syscall.O_NONBLOCK, 0); err == nil {
			_ = w.Close()
		}
		t.Fatal("the copy still waited after 20 s")
		return nil
	}
}

// refusedSource is a source a jailed copy must refuse.
type refusedSource struct {
	name string
	// plant puts it at path (the chroot's name).
	plant func(t *testing.T, path string)
	want  func(error) bool
}

func notRegular(err error) bool { return strings.Contains(err.Error(), "not a regular file") }

// refusedSources: a link to a regular file elsewhere, a FIFO and a folder;
// fifo is the FIFO's path once planted (for atOnce).
func refusedSources(t *testing.T) (sources []refusedSource, fifo *string) {
	t.Helper()
	target := filepath.Join(t.TempDir(), "elsewhere")
	if err := os.WriteFile(target, []byte("not the VM's"), 0o600); err != nil {
		t.Fatal(err)
	}
	fifo = new(string)
	return []refusedSource{
		{"a link", func(t *testing.T, path string) {
			if err := os.Symlink(target, path); err != nil {
				t.Fatal(err)
			}
		}, func(err error) bool { return errors.Is(err, syscall.ELOOP) }},
		{"a FIFO", func(t *testing.T, path string) {
			if err := syscall.Mkfifo(path, 0o600); err != nil {
				t.Fatal(err)
			}
			*fifo = path
		}, notRegular},
		{"a folder", func(t *testing.T, path string) {
			if err := os.Mkdir(path, 0o700); err != nil {
				t.Fatal(err)
			}
		}, notRegular},
	}, fifo
}

// copiedSources: a regular file, and a hard link to a regular file; each
// plants the bytes the copy must hold.
func copiedSources(t *testing.T) []struct {
	name  string
	plant func(t *testing.T, path string) string
} {
	t.Helper()
	other := filepath.Join(t.TempDir(), "other")
	if err := os.WriteFile(other, []byte("a second name's bytes"), 0o600); err != nil {
		t.Fatal(err)
	}
	return []struct {
		name  string
		plant func(t *testing.T, path string) string
	}{
		{"a regular file", func(t *testing.T, path string) string {
			if err := os.WriteFile(path, []byte("the VM's disk"), 0o600); err != nil {
				t.Fatal(err)
			}
			return "the VM's disk"
		}},
		{"a hard link", func(t *testing.T, path string) string {
			if err := os.Link(other, path); err != nil {
				t.Fatal(err)
			}
			return "a second name's bytes"
		}},
	}
}

func TestSaveTemplateOverlayUnderTheJailerOpensNoLink(t *testing.T) {
	ctx := context.Background()
	jailed := New(Config{UseJailer: true}, nil)
	sources, fifo := refusedSources(t)
	sources = append(sources, refusedSource{"a device", nil, notRegular})
	for _, tc := range sources {
		t.Run(tc.name, func(t *testing.T) {
			src := "/dev/null"
			if tc.plant != nil {
				src = filepath.Join(t.TempDir(), overlayFileName)
				tc.plant(t, src)
			}
			out := filepath.Join(t.TempDir(), "snapshot.overlay")
			if err := os.WriteFile(out, []byte("stale"), 0o600); err != nil {
				t.Fatal(err)
			}
			err := atOnce(t, *fifo, func() error { return jailed.saveTemplateOverlay(ctx, "", src, out) })
			if err == nil || !tc.want(err) {
				t.Fatalf("save of %s: err = %v", tc.name, err)
			}
			if _, err := os.Lstat(out); !errors.Is(err, fs.ErrNotExist) {
				t.Fatalf("a refused save left a file: %v", err)
			}
		})
	}
	for _, tc := range copiedSources(t) {
		t.Run(tc.name, func(t *testing.T) {
			src := filepath.Join(t.TempDir(), overlayFileName)
			want := tc.plant(t, src)
			out := filepath.Join(t.TempDir(), "snapshot.overlay")
			if err := jailed.saveTemplateOverlay(ctx, "", src, out); err != nil {
				t.Fatal(err)
			}
			if got, _ := os.ReadFile(out); string(got) != want {
				t.Fatalf("saved %q, want %q", got, want)
			}
		})
	}
	// The disk is opened once. As soon as it is open, the name is changed
	// to a link to a larger file: the reflink still gets the open file, and
	// when it fails, the copy reads the same file, its size included.
	t.Run("one open: the name changed once the disk is open", func(t *testing.T) {
		src := filepath.Join(t.TempDir(), overlayFileName)
		want := make([]byte, 2<<20)
		copy(want, "HEAD-OF-DISK")
		copy(want[len(want)-12:], "TAIL-OF-DISK")
		if err := os.WriteFile(src, want, 0o600); err != nil {
			t.Fatal(err)
		}
		srcInfo, err := os.Lstat(src)
		if err != nil {
			t.Fatal(err)
		}
		larger := filepath.Join(t.TempDir(), "larger")
		if err := os.WriteFile(larger, bytes.Repeat([]byte("X"), 3<<20), 0o600); err != nil {
			t.Fatal(err)
		}
		origOpen, origFrom, origFile := openTemplateOverlayFn, cloneFromFn, cloneFileFn
		t.Cleanup(func() { openTemplateOverlayFn, cloneFromFn, cloneFileFn = origOpen, origFrom, origFile })
		opens := 0
		openTemplateOverlayFn = func(path string, jailed bool) (*os.File, os.FileInfo, error) {
			opens++
			in, info, err := origOpen(path, jailed)
			if err == nil && opens == 1 {
				if err := os.Remove(path); err != nil {
					t.Fatal(err)
				}
				if err := os.Symlink(larger, path); err != nil {
					t.Fatal(err)
				}
			}
			return in, info, err
		}
		var fromCalled, byName bool
		cloneFileFn = func(string, string) error { byName = true; return errors.ErrUnsupported }
		cloneFromFn = func(in *os.File, _ string) error {
			fromCalled = true
			if got, err := in.Stat(); err != nil || !os.SameFile(got, srcInfo) {
				t.Errorf("the reflink got another file: %v", err)
			}
			return errors.ErrUnsupported
		}
		out := filepath.Join(t.TempDir(), "snapshot.overlay")
		if err := jailed.saveTemplateOverlay(ctx, "", src, out); err != nil {
			t.Fatal(err)
		}
		if opens != 1 || !fromCalled || byName {
			t.Fatalf("%d opens, reflink of the open file %v, by name %v", opens, fromCalled, byName)
		}
		if got, _ := os.ReadFile(out); !bytes.Equal(got, want) {
			t.Fatalf("the copy read the changed name: %d bytes, want %d", len(got), len(want))
		}
	})
	t.Run("without the jailer a link is followed", func(t *testing.T) {
		src := filepath.Join(t.TempDir(), overlayFileName)
		sources[0].plant(t, src)
		out := filepath.Join(t.TempDir(), "snapshot.overlay")
		if err := New(Config{}, nil).saveTemplateOverlay(ctx, "", src, out); err != nil {
			t.Fatal(err)
		}
		if got, _ := os.ReadFile(out); string(got) != "not the VM's" {
			t.Fatalf("saved %q", got)
		}
	})
}

// runningSandboxWithRootfs creates a running sandbox, under the jailer or
// not, and gives its live disk's path with nothing there yet.
func runningSandboxWithRootfs(t *testing.T, id string, jailer bool) (*driverFixture, string) {
	t.Helper()
	f := newDriverFixture(t)
	f.driver.cfg.UseJailer = jailer
	if _, err := f.driver.Create(context.Background(), models.CreateSandboxRequest{
		Image: "alpine:3.20", CPU: 1, MemoryMB: 128,
	}, id, "tok", nil); err != nil {
		t.Fatalf("Create: %v", err)
	}
	f.driver.mu.Lock()
	handle := f.driver.vmms[id]
	f.driver.mu.Unlock()
	live := filepath.Join(handle.RunDir(), rootfsFileName)
	if err := os.Remove(live); err != nil && !errors.Is(err, fs.ErrNotExist) {
		t.Fatal(err)
	}
	return f, live
}

func TestRunningExportUnderTheJailerOpensNoLink(t *testing.T) {
	ctx := context.Background()
	const id = "sb-export"
	sources, fifo := refusedSources(t)
	for _, tc := range sources {
		t.Run(tc.name, func(t *testing.T) {
			f, live := runningSandboxWithRootfs(t, id, true)
			tc.plant(t, live)
			diskCopy := filepath.Join(t.TempDir(), exportDiskFileName)
			before := len(vsockOps(t, f.vsock))
			err := atOnce(t, *fifo, func() error { return f.driver.copyRunningDisk(ctx, id, diskCopy) })
			if err == nil || !strings.Contains(err.Error(), "copy running disk") || !tc.want(err) {
				t.Fatalf("export copy of %s: err = %v", tc.name, err)
			}
			if _, err := os.Lstat(diskCopy); !errors.Is(err, fs.ErrNotExist) {
				t.Fatalf("a refused copy left a file: %v", err)
			}
			if ops := opsSince(t, f, before); strings.Join(ops, ",") != "freeze_fs,thaw_fs" {
				t.Fatalf("ops = %v, want the sandbox thawed after the refused copy", ops)
			}
		})
	}
	for _, tc := range copiedSources(t) {
		t.Run(tc.name, func(t *testing.T) {
			f, live := runningSandboxWithRootfs(t, id, true)
			want := tc.plant(t, live)
			diskCopy := filepath.Join(t.TempDir(), exportDiskFileName)
			if err := f.driver.copyRunningDisk(ctx, id, diskCopy); err != nil {
				t.Fatal(err)
			}
			if got, _ := os.ReadFile(diskCopy); string(got) != want {
				t.Fatalf("copied %q, want %q", got, want)
			}
		})
	}
	t.Run("without the jailer a link is followed", func(t *testing.T) {
		f, live := runningSandboxWithRootfs(t, id, false)
		sources[0].plant(t, live)
		diskCopy := filepath.Join(t.TempDir(), exportDiskFileName)
		if err := f.driver.copyRunningDisk(ctx, id, diskCopy); err != nil {
			t.Fatal(err)
		}
		if got, _ := os.ReadFile(diskCopy); string(got) != "not the VM's" {
			t.Fatalf("copied %q", got)
		}
	})
}
