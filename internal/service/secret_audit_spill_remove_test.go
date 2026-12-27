package service

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"sync"
	"testing"

	"golang.org/x/sys/unix"
)

// removeFiles makes dir and n empty files in it named prefix0...
func removeFiles(t *testing.T, dir, prefix string, n int) {
	t.Helper()
	if err := os.MkdirAll(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	for i := range n {
		cov96aWrite(t, filepath.Join(dir, fmt.Sprintf("%s%d", prefix, i)), nil)
	}
}

// openRemoveDir opens dir as removeAt's parent.
func openRemoveDir(t *testing.T, dir string) int {
	t.Helper()
	fd, err := unix.Open(dir, unix.O_RDONLY|unix.O_DIRECTORY|unix.O_CLOEXEC, 0)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = unix.Close(fd) })
	return fd
}

// #2397 review: what else a broken spill folder holds goes the way
// os.RemoveAll removes it, by descriptor with no link followed, but a pass
// removes at most its budget and stops when the cap stops.
func TestRemoveAt(t *testing.T) {
	t.Run("a tree, a file, a link and a missing name", func(t *testing.T) {
		dir := t.TempDir()
		outside := t.TempDir()
		cov96aWrite(t, filepath.Join(outside, "keep"), []byte("x"))
		deep := filepath.Join(dir, "tree", "a", "b")
		if err := os.MkdirAll(deep, 0o700); err != nil {
			t.Fatal(err)
		}
		for i := range 600 { // more than two batches in one folder
			cov96aWrite(t, filepath.Join(dir, "tree", fmt.Sprintf("f%d", i)), nil)
		}
		cov96aWrite(t, filepath.Join(deep, "leaf"), nil)
		cov96aWrite(t, filepath.Join(dir, "file"), []byte("y"))
		if err := os.Symlink(outside, filepath.Join(dir, "link")); err != nil {
			t.Fatal(err)
		}
		if err := os.Symlink(outside, filepath.Join(dir, "tree", "a", "inner-link")); err != nil {
			t.Fatal(err)
		}
		fd := openRemoveDir(t, dir)
		for _, name := range []string{"tree", "file", "link", "missing"} {
			b := &removeBudget{left: workerSpillRemoveBudget}
			done, err := removeAt(fd, name, b)
			if err != nil || !done {
				t.Fatalf("%s: done %v, err %v", name, done, err)
			}
			if _, err := os.Lstat(filepath.Join(dir, name)); !os.IsNotExist(err) {
				t.Fatalf("%s is still there", name)
			}
		}
		if _, err := os.Stat(filepath.Join(outside, "keep")); err != nil {
			t.Fatal("a link was followed: the folder it names lost its file")
		}
	})

	t.Run("the budget runs out: not done, no error, the rest stays", func(t *testing.T) {
		dir := t.TempDir()
		removeFiles(t, filepath.Join(dir, "tree"), "f", 50)
		fd := openRemoveDir(t, dir)
		b := &removeBudget{left: 10}
		done, err := removeAt(fd, "tree", b)
		if done || err != nil || b.left != 0 {
			t.Fatalf("done %v, err %v, left %d", done, err, b.left)
		}
		left, _ := os.ReadDir(filepath.Join(dir, "tree"))
		if len(left) != 41 { // the folder itself took one of the 10
			t.Fatalf("%d entries left, want 41", len(left))
		}
		// The next pass goes on.
		if done, err := removeAt(fd, "tree", &removeBudget{left: 100}); !done || err != nil {
			t.Fatalf("the next pass: done %v, err %v", done, err)
		}
	})

	t.Run("stop: the pass removes no more", func(t *testing.T) {
		dir := t.TempDir()
		removeFiles(t, filepath.Join(dir, "tree"), "f", 20)
		fd := openRemoveDir(t, dir)
		stop := make(chan struct{})
		close(stop)
		b := &removeBudget{left: workerSpillRemoveBudget, stop: stop}
		if done, err := removeAt(fd, "tree", b); done || err != nil {
			t.Fatalf("done %v, err %v after stop", done, err)
		}
		if left, _ := os.ReadDir(filepath.Join(dir, "tree")); len(left) != 20 {
			t.Fatalf("removed %d entries after stop", 20-len(left))
		}
	})

	t.Run("a folder that will not empty: the error, once per batch", func(t *testing.T) {
		if os.Geteuid() == 0 {
			t.Skip("root empties a shut folder")
		}
		dir := t.TempDir()
		shut := filepath.Join(dir, "shut")
		removeFiles(t, shut, "f", 3)
		if err := os.Chmod(shut, 0o500); err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = os.Chmod(shut, 0o700) })
		fd := openRemoveDir(t, dir)
		b := &removeBudget{left: workerSpillRemoveBudget}
		done, err := removeAt(fd, "shut", b)
		if done || err == nil {
			t.Fatalf("done %v, err %v", done, err)
		}
		if spent := workerSpillRemoveBudget - b.left; spent != 4 {
			t.Fatalf("spent %d of the budget, want 4: the folder and its three files, read once", spent)
		}
	})

	t.Run("a file it may not remove is an error", func(t *testing.T) {
		if os.Geteuid() == 0 {
			t.Skip("root removes any file")
		}
		dir := t.TempDir()
		cov96aWrite(t, filepath.Join(dir, "f"), nil)
		if err := os.Chmod(dir, 0o500); err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = os.Chmod(dir, 0o700) })
		fd := openRemoveDir(t, dir)
		if done, err := removeAt(fd, "f", &removeBudget{left: 10}); done || err == nil {
			t.Fatalf("done %v, err %v", done, err)
		}
	})

	t.Run("a parent that is no folder: the error", func(t *testing.T) {
		if done, err := removeAt(-1, "x", &removeBudget{left: 10}); done || !errors.Is(err, unix.EBADF) {
			t.Fatalf("done %v, err %v", done, err)
		}
	})

	t.Run("a folder it may not read: the error", func(t *testing.T) {
		if os.Geteuid() == 0 {
			t.Skip("root reads any folder")
		}
		dir := t.TempDir()
		shut := filepath.Join(dir, "shut")
		removeFiles(t, shut, "f", 1)
		if err := os.Chmod(shut, 0); err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = os.Chmod(shut, 0o700) })
		fd := openRemoveDir(t, dir)
		if done, err := removeAt(fd, "shut", &removeBudget{left: 10}); done || !errors.Is(err, unix.EACCES) {
			t.Fatalf("done %v, err %v", done, err)
		}
	})

	t.Run("some of a batch will not go: the error, the rest gone", func(t *testing.T) {
		if os.Geteuid() == 0 {
			t.Skip("root empties a shut folder")
		}
		dir := t.TempDir()
		tree := filepath.Join(dir, "tree")
		removeFiles(t, tree, "f", 3)
		shut := filepath.Join(tree, "shut")
		removeFiles(t, shut, "g", 1)
		if err := os.Chmod(shut, 0o500); err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = os.Chmod(shut, 0o700) })
		fd := openRemoveDir(t, dir)
		done, err := removeAt(fd, "tree", &removeBudget{left: 100})
		if done || !errors.Is(err, unix.EACCES) {
			t.Fatalf("done %v, err %v", done, err)
		}
		if left, _ := os.ReadDir(tree); len(left) != 1 || left[0].Name() != "shut" {
			t.Fatalf("left %v, want only the shut folder", left)
		}
	})

	t.Run("a worker that keeps writing: the budget ends the pass", func(t *testing.T) {
		dir := t.TempDir()
		tree := filepath.Join(dir, "tree")
		removeFiles(t, tree, "seed-", 300)
		stop := make(chan struct{})
		var feeders sync.WaitGroup
		for w := range 4 {
			feeders.Add(1)
			go func() {
				defer feeders.Done()
				for i := 0; ; i++ {
					select {
					case <-stop:
						return
					default:
					}
					_ = os.Mkdir(tree, 0o700)
					if f, err := os.Create(filepath.Join(tree, fmt.Sprintf("w%d-%d", w, i))); err == nil {
						_ = f.Close()
					}
				}
			}()
		}
		fd := openRemoveDir(t, dir)
		b := &removeBudget{left: 2000}
		done, err := removeAt(fd, "tree", b)
		close(stop)
		feeders.Wait()
		// It returns: done if it emptied the folder between two writes,
		// else on its budget, never on its own.
		if err != nil || (!done && b.left != 0) {
			t.Fatalf("done %v, err %v, left %d", done, err, b.left)
		}
		if done, err := removeAt(fd, "tree", &removeBudget{left: 1 << 20}); !done || err != nil {
			t.Fatalf("once the worker stopped: done %v, err %v", done, err)
		}
	})
}
