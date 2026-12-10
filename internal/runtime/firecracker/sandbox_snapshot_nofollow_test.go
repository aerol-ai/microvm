package firecracker

import (
	"context"
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"testing"

	"github.com/aerol-ai/microvm/pkg/firecracker"
	"github.com/aerol-ai/microvm/pkg/models"
)

// chrootOddFiles makes, in dir, a link to a regular file, a FIFO and a
// folder: names a VM's chroot may hold where sandboxd expects a file.
func chrootOddFiles(t *testing.T, dir string) (link, fifo, folder string) {
	t.Helper()
	target := filepath.Join(dir, "elsewhere")
	if err := os.WriteFile(target, []byte("not the VM's"), 0o600); err != nil {
		t.Fatal(err)
	}
	link, fifo, folder = filepath.Join(dir, "link"), filepath.Join(dir, "fifo"), filepath.Join(dir, "folder")
	if err := os.Symlink(target, link); err != nil {
		t.Fatal(err)
	}
	if err := syscall.Mkfifo(fifo, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Mkdir(folder, 0o700); err != nil {
		t.Fatal(err)
	}
	return link, fifo, folder
}

// In privilege mode single, sandboxd copies a VM's files out of its jailer
// chroot itself. It opens each without following a link and without
// waiting on a FIFO, and copies it only when it is a regular file, as
// split mode's copy does (copyFromChroot). copyFile, which copies files
// that are not in a chroot (such as the operator's toolboxd), still
// follows a link.
func TestCopyOutOfTheChrootFollowsNoLink(t *testing.T) {
	dir := t.TempDir()
	link, fifo, folder := chrootOddFiles(t, dir)
	plain := filepath.Join(dir, "plain")
	if err := os.WriteFile(plain, []byte("the VM's"), 0o600); err != nil {
		t.Fatal(err)
	}
	copies := []struct {
		name string
		copy func(src, dst string) error
	}{
		{"copyChrootFile", copyChrootFile},
		{"copyFileHashed", func(src, dst string) error { _, err := copyFileHashed(src, dst); return err }},
	}
	for _, c := range copies {
		for _, tc := range []struct {
			name, src string
			want      func(error) bool
		}{
			{"a link", link, func(err error) bool { return errors.Is(err, syscall.ELOOP) }},
			{"a FIFO", fifo, func(err error) bool { return strings.Contains(err.Error(), "not a regular file") }},
			{"a folder", folder, func(err error) bool { return strings.Contains(err.Error(), "not a regular file") }},
		} {
			t.Run(c.name+": "+tc.name, func(t *testing.T) {
				dst := filepath.Join(t.TempDir(), "out")
				err := c.copy(tc.src, dst)
				if err == nil || !tc.want(err) {
					t.Fatalf("copy of %s: err = %v", tc.name, err)
				}
				if _, err := os.Lstat(dst); !errors.Is(err, fs.ErrNotExist) {
					t.Fatalf("a refused copy left its destination: %v", err)
				}
			})
		}
		t.Run(c.name+": a regular file", func(t *testing.T) {
			dst := filepath.Join(t.TempDir(), "out")
			if err := c.copy(plain, dst); err != nil {
				t.Fatal(err)
			}
			if got, _ := os.ReadFile(dst); string(got) != "the VM's" {
				t.Fatalf("copied %q", got)
			}
		})
	}
	t.Run("copyFile still follows a link", func(t *testing.T) {
		dst := filepath.Join(t.TempDir(), "out")
		if err := copyFile(link, dst); err != nil {
			t.Fatal(err)
		}
		if got, _ := os.ReadFile(dst); string(got) != "not the VM's" {
			t.Fatalf("copied %q", got)
		}
	})
}

// linkingClient's VMM writes its snapshot, then a link is put in place of
// the memory file, as the chroot's owner could.
type linkingClient struct {
	*fakeClient
	target string
}

func (c linkingClient) CreateSnapshot(ctx context.Context, req firecracker.SnapshotCreate) error {
	if err := c.fakeClient.CreateSnapshot(ctx, req); err != nil {
		return err
	}
	path := filepath.Join(c.snapshotBase, req.MemFilePath)
	if err := os.Remove(path); err != nil {
		return err
	}
	return os.Symlink(c.target, path)
}

// Through the driver: a jailed stop whose memory file, or whose rootfs, is
// a link fails, and keeps no stop folder.
func TestJailedStopRefusesALinkInTheChroot(t *testing.T) {
	target := filepath.Join(t.TempDir(), "elsewhere")
	if err := os.WriteFile(target, []byte("not the VM's"), 0o600); err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		name, want   string
		beforeCreate bool
		plant        func(f *driverFixture, id string)
	}{
		{"the memory file", "copy snapshot memory out of jailer chroot", true, func(f *driverFixture, _ string) {
			f.driver.SetClientFactory(func(string) VMMClient { return linkingClient{fakeClient: f.client, target: target} })
		}},
		{"the rootfs", "copy rootfs", false, func(f *driverFixture, id string) {
			rootfs := filepath.Join(f.driver.cfg.RunDir, id, rootfsFileName)
			if err := os.Remove(rootfs); err != nil {
				t.Fatal(err)
			}
			if err := os.Symlink(target, rootfs); err != nil {
				t.Fatal(err)
			}
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := newDriverFixture(t)
			f.driver.cfg.UseJailer = true
			if tc.beforeCreate {
				tc.plant(f, "")
			}
			ctx := context.Background()
			const id = "sb-link"
			if _, err := f.driver.Create(ctx, models.CreateSandboxRequest{
				Image: "alpine:3.20", CPU: 1, MemoryMB: 128, DiskGB: 1,
			}, id, "tok", nil); err != nil {
				t.Fatalf("Create: %v", err)
			}
			if !tc.beforeCreate {
				tc.plant(f, id)
			}
			err := f.driver.Stop(ctx, id)
			if err == nil || !strings.Contains(err.Error(), tc.want) || !errors.Is(err, syscall.ELOOP) {
				t.Fatalf("Stop: err = %v, want %q and a link refused", err, tc.want)
			}
			if _, err := f.driver.readSandboxSnapshotManifest(id); err == nil {
				t.Fatal("a refused stop kept a stop folder")
			}
		})
	}
}

// The stat of the opened file can fail; the chroot copies say so.
func TestChrootCopyReportsAFailedStat(t *testing.T) {
	path := filepath.Join(t.TempDir(), "f")
	if err := os.WriteFile(path, []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}
	orig := statFile
	t.Cleanup(func() { statFile = orig })
	statFile = func(*os.File) (os.FileInfo, error) { return nil, errors.New("stat boom") }
	want := "stat " + path + ": stat boom"
	if _, err := copyFileHashed(path, filepath.Join(t.TempDir(), "out")); err == nil || !strings.Contains(err.Error(), want) {
		t.Fatalf("copyFileHashed: err = %v, want %q", err, want)
	}
	if err := copyChrootFile(path, filepath.Join(t.TempDir(), "out")); err == nil || !strings.Contains(err.Error(), want) {
		t.Fatalf("copyChrootFile: err = %v, want %q", err, want)
	}
}
