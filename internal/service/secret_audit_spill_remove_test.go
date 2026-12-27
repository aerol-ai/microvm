package service

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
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

// removeChain makes a chain of depth folders named d, each in the one
// before, under parent, by descriptor: the path can be far past PATH_MAX.
// A file system that will not nest that deep skips the test.
func removeChain(t *testing.T, parent string, depth int) {
	t.Helper()
	fd, err := unix.Open(parent, unix.O_RDONLY|unix.O_DIRECTORY|unix.O_CLOEXEC, 0)
	if err != nil {
		t.Fatal(err)
	}
	for i := range depth {
		next := -1
		err := unix.Mkdirat(fd, "d", 0o700)
		if err == nil {
			next, err = unix.Openat(fd, "d", unix.O_RDONLY|unix.O_DIRECTORY|unix.O_CLOEXEC, 0)
		}
		_ = unix.Close(fd)
		if errors.Is(err, unix.ENAMETOOLONG) {
			t.Skipf("this file system nests folders only %d deep: %v", i, err)
		}
		if err != nil {
			t.Fatalf("depth %d: %v", i, err)
		}
		fd = next
	}
	_ = unix.Close(fd)
}

// spillRemovePasses runs the cap pass's removal on root, less the writer
// and the quarantines, with budget units a pass, until a pass has nothing
// to cut. It reports how many passes cut; after runs after each one.
func spillRemovePasses(t *testing.T, root string, budget, limit int, after func(pass int)) int {
	t.Helper()
	c := &spillCap{root: root, stuck: map[string]struct{}{}}
	for pass := 1; pass <= limit+1; pass++ {
		folders, total := sizeWorkerSpill(root)
		cuts, _ := planSpillCuts(folders, total, 1<<40)
		if len(cuts) == 0 {
			return pass - 1
		}
		b := &removeBudget{left: budget}
		for _, cut := range cuts {
			c.removeForeign(cut, b)
		}
		if after != nil {
			after(pass)
		}
	}
	t.Fatalf("still cutting after %d passes", limit)
	return 0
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

// #2397 review: a worker can nest folders deeper than a pass's whole
// budget (fd-relative mkdirat gets past PATH_MAX). Each folder on the way
// down takes a unit, so such a chain once took every pass's budget before
// its bottom and was never removed, and the broken folders sorted after it
// never got a turn. Now the folder the walk reached, at removeDepth or
// when the budget runs out, is moved up, and the next pass starts there.
func TestRemoveAtDeepChain(t *testing.T) {
	for _, tc := range []struct {
		name                 string
		depth, budget, limit int
		// passes is how many passes the chain takes. firstPass is whether
		// the folder sorted after it is cut on the first one.
		passes    int
		firstPass bool
	}{
		// 16 levels a pass for 17 units: 11 passes, and the budget left
		// on each cuts the folder after it at once.
		{name: "the depth cap moves the rest up", depth: 164, budget: 64, limit: 16, passes: 11, firstPass: true},
		// 64 levels walked, the 64th moved, 63 removed on the way back:
		// 164 levels in 3 passes. The chain takes each pass's budget until
		// the last, which cuts the folder after it too.
		{name: "out of budget inside the chain, the folder reached moves up", depth: 164, budget: 64, limit: 1024, passes: 3},
		// The full size: 1,024 levels a pass. Slow on file systems that
		// walk every level up on each call (APFS: 80 s to make it), so
		// Linux only.
		{name: "full size", depth: workerSpillRemoveBudget + 100, budget: workerSpillRemoveBudget, limit: 1024, passes: 5, firstPass: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if tc.depth > workerSpillRemoveBudget && runtime.GOOS != "linux" {
				t.Skip("deep folder chains are slow to make here; the Linux runs cover the full size")
			}
			old := removeDepth
			removeDepth = tc.limit
			t.Cleanup(func() { removeDepth = old })
			root := t.TempDir()
			removeChain(t, spillCapFolder(t, root, "sb-a-deep", 10), tc.depth)
			after := spillCapFolder(t, root, "sb-b-after", 10)
			cov96aWrite(t, filepath.Join(after, "extra"), nil)
			passes := spillRemovePasses(t, root, tc.budget, 2*tc.passes+2, func(pass int) {
				_, err := os.Lstat(filepath.Join(after, "extra"))
				if pass == 1 && tc.firstPass && !os.IsNotExist(err) {
					t.Fatal("the chain took the first pass's whole budget: the folder after it was not cut")
				}
			})
			if passes != tc.passes {
				t.Fatalf("the chain went in %d passes, want %d", passes, tc.passes)
			}
			for _, name := range []string{"sb-a-deep", "sb-b-after"} {
				if left, _ := os.ReadDir(filepath.Join(root, name)); len(left) != 2 {
					t.Fatalf("%s holds %d entries after the passes, want its spill file and lock", name, len(left))
				}
			}
			// Moves land in the broken folder, never in the root folder,
			// whose folders are the workers'.
			if left, _ := os.ReadDir(root); len(left) != 2 {
				t.Fatalf("the root folder holds %d entries, want the two workers' folders", len(left))
			}
		})
	}

	t.Run("out of budget: one move a pass", func(t *testing.T) {
		dir := t.TempDir()
		for _, y := range []string{"y1", "y2"} {
			removeFiles(t, filepath.Join(dir, "x", "w", y), "f", 10)
		}
		fd := openRemoveDir(t, dir)
		// x, w, one of the y folders and 7 of its files: the budget runs
		// out in that y folder, which moves up. Its sibling and the
		// folders above it stay for the next pass.
		if done, err := removeAt(fd, "x", &removeBudget{left: 10}); done || err != nil {
			t.Fatalf("done %v, err %v", done, err)
		}
		left, _ := os.ReadDir(dir)
		if len(left) != 2 || left[0].Name() != ".aerolvm-removing-"+fmt.Sprint(removeMoved.Load()) || left[1].Name() != "x" {
			t.Fatalf("left %v, want one moved folder and x", left)
		}
		if w, _ := os.ReadDir(filepath.Join(dir, "x", "w")); len(w) != 1 {
			t.Fatalf("x/w holds %v, want the y folder not reached", w)
		}
	})

	t.Run("the name it moves to is taken: the error, and the next pass goes on", func(t *testing.T) {
		old := removeDepth
		removeDepth = 4
		t.Cleanup(func() { removeDepth = old })
		dir := t.TempDir()
		removeChain(t, dir, 10)
		// Not empty, so the move cannot replace it.
		removeFiles(t, filepath.Join(dir, fmt.Sprintf(".aerolvm-removing-%d", removeMoved.Load()+1)), "f", 1)
		fd := openRemoveDir(t, dir)
		b := &removeBudget{left: 100}
		if done, err := removeAt(fd, "d", b); done || err == nil {
			t.Fatalf("done %v, err %v with the name taken", done, err)
		}
		if spent := 100 - b.left; spent != removeDepth+1 {
			t.Fatalf("spent %d of the budget, want %d: down to removeDepth and no further", spent, removeDepth+1)
		}
		if done, err := removeAt(fd, "d", &removeBudget{left: 100}); !done || err != nil {
			t.Fatalf("the next pass: done %v, err %v", done, err)
		}
		if left, _ := os.ReadDir(dir); len(left) != 2 {
			t.Fatalf("left %v, want the taken name and the moved rest", left)
		}
	})
}
