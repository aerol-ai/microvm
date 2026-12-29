package wasmtestguest

import (
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"testing"
	"time"
)

// captureTB records Skip and Fatal. Path calls them and, on the real TB,
// they stop the test; here they only stop Path.
type captureTB struct {
	testing.TB
	skipped bool
	failed  bool
	msg     string
}

func (c *captureTB) Helper() {}

func (c *captureTB) Skip(args ...any) {
	c.skipped = true
	c.msg = fmt.Sprint(args...)
	runtime.Goexit()
}

func (c *captureTB) Fatal(args ...any) {
	c.failed = true
	c.msg = fmt.Sprint(args...)
	runtime.Goexit()
}

// stat of "." fails when the working directory is mode 000 and PWD is an
// absolute path: Getwd returns before it trusts PWD. Path treats that as
// the guest being unavailable and skips.
func TestPathSkipsWhenGetwdFails(t *testing.T) {
	dir := t.TempDir()
	wd, err := os.Getwd()
	if err != nil {
		t.Fatal(err)
	}
	t.Setenv("PWD", "/tmp")
	if err := os.Chdir(dir); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		_ = os.Chmod(dir, 0o755)
		_ = os.Chdir(wd)
	})
	if err := os.Chmod(dir, 0); err != nil {
		t.Fatal(err)
	}
	if _, err := repoRoot(); !errors.Is(err, errUnavailable) {
		t.Fatalf("repoRoot = %v, want unavailable", err)
	}
	tb := &captureTB{}
	done := make(chan struct{})
	go func() {
		defer close(done)
		Path(tb, Stdio)
	}()
	<-done
	if !tb.skipped || tb.failed {
		t.Fatalf("Path skipped=%v failed=%v (%s)", tb.skipped, tb.failed, tb.msg)
	}
}

// A guest that does not compile is a defect, not an unavailable toolchain,
// so Path fails the test instead of skipping it.
func TestPathFailsABrokenBuild(t *testing.T) {
	if _, err := exec.LookPath("go"); err != nil {
		t.Skip("go toolchain unavailable")
	}
	root := fakeRepo(t, "aerolbroken", "package main\n\nfunc main() { undefined() }\n")
	wd, err := os.Getwd()
	if err != nil {
		t.Fatal(err)
	}
	if err := os.Chdir(root); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.Chdir(wd) })
	tb := &captureTB{}
	done := make(chan struct{})
	go func() {
		defer close(done)
		Path(tb, "aerolbroken")
	}()
	<-done
	if !tb.failed || tb.skipped {
		t.Fatalf("Path failed=%v skipped=%v (%s)", tb.failed, tb.skipped, tb.msg)
	}
}

func TestBuildCreateAndRenameErrors(t *testing.T) {
	t.Run("unwritable testdata", func(t *testing.T) {
		// Root has CAP_DAC_OVERRIDE and writes into a 0555 folder
		// anyway, so there is nothing to refuse (#2383).
		if os.Geteuid() == 0 {
			t.Skip("root has CAP_DAC_OVERRIDE: the kernel refuses nothing here")
		}
		root := fakeRepo(t, "aerolro", "package main\n\nfunc main() {}\n")
		testdata := filepath.Join(root, "pkg", "wasm", "testdata")
		if err := os.Chmod(testdata, 0o555); err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = os.Chmod(testdata, 0o755) })
		if _, err := build(root, "aerolro"); err == nil {
			t.Fatal("built into a directory that cannot be written")
		}
	})
	t.Run("output is a directory", func(t *testing.T) {
		if _, err := exec.LookPath("go"); err != nil {
			t.Skip("go toolchain unavailable")
		}
		root := fakeRepo(t, "aerolren", "package main\n\nfunc main() {}\n")
		out := filepath.Join(root, "pkg", "wasm", "testdata", OutputName("aerolren"))
		// An empty directory is a valid rename target here. A file inside
		// it is not: rename then fails and the guest is not that directory.
		if err := os.Mkdir(out, 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(out, "keep"), []byte("x"), 0o644); err != nil {
			t.Fatal(err)
		}
		// A directory just made is newer than the source and has a size,
		// which is the "already built" check. An old directory is not, so
		// the build reaches the rename.
		past := time.Unix(1, 0)
		if err := os.Chtimes(out, past, past); err != nil {
			t.Fatal(err)
		}
		if _, err := build(root, "aerolren"); err == nil {
			t.Fatal("renamed the guest onto a directory")
		}
	})
}
