package main

import (
	"archive/tar"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path"
	"strings"
)

// Unpacking a layer onto the sandbox's disk, as an OCI runtime would
// (the image-spec's "Applying Changesets"): files, folders, links and
// symbolic links in tar order, a ".wh.<name>" entry removing <name> from
// the layers below, and ".wh..wh..opq" emptying its folder of what the
// layers below put there.
//
// Every name is the image's, and the image is the tenant's, so nothing may
// land outside the sandbox's root, whatever the names and links say. Two
// things make sure of it:
//   - resolveIn resolves a name inside the root the way a chroot would: a
//     symbolic link is followed with "/" meaning the root and ".." stopping
//     at it, so a link to "/" or "../../.." points at the root itself. Real
//     images need this: Debian's /var/run links to the absolute "/run".
//   - every file operation then goes through os.Root, on a name with no
//     symbolic link left in its folders, so a mistake in resolveIn is
//     refused rather than followed out of the root.
// The last part of a name is never followed: a file written over a link
// replaces the link. A name with ".." in it, or a hard link to one, is
// refused outright: no image needs one.

const (
	whiteoutPrefix = ".wh."
	whiteoutOpaque = ".wh..wh..opq"
	// maxLinkHops bounds the links one name may go through, as the
	// kernel's own ELOOP limit does.
	maxLinkHops = 40
)

// errEscape is a name that tries to leave the sandbox's root.
var errEscape = errors.New("leaves the sandbox's root")

// The ownership calls, which need root: the tests record them instead.
var (
	lchownIn = func(root *os.Root, name string, uid, gid int) error { return root.Lchown(name, uid, gid) }
)

// layerState is one layer's bookkeeping: the names it made, so an opaque
// whiteout keeps what this layer put in its folder.
type layerState struct {
	root *os.Root
	made map[string]bool
}

// applyLayer unpacks one layer's tar into root. It returns how many device
// files and FIFOs it skipped.
func applyLayer(root *os.Root, tr *tar.Reader) (int, error) {
	st := &layerState{root: root, made: map[string]bool{}}
	skipped := 0
	for {
		hdr, err := tr.Next()
		if errors.Is(err, io.EOF) {
			return skipped, nil
		}
		if err != nil {
			return skipped, err
		}
		done, err := st.apply(hdr, tr)
		if err != nil {
			return skipped, fmt.Errorf("%q: %w", hdr.Name, err)
		}
		if !done {
			skipped++
		}
	}
}

// cleanName turns a tar name into a clean name relative to the root ("."
// for the root itself), refusing one with a ".." in it.
func cleanName(name string) (string, error) {
	if name == "" || strings.ContainsRune(name, 0) {
		return "", errors.New("an empty or NUL name")
	}
	for _, part := range strings.Split(name, "/") {
		if part == ".." {
			return "", errEscape
		}
	}
	clean := strings.TrimPrefix(path.Clean("/"+name), "/")
	if clean == "" {
		clean = "."
	}
	return clean, nil
}

// resolveIn resolves name's folders inside the root as a chroot would and
// returns the name with no symbolic link left in them, its last part as it
// was. name is clean and relative.
func resolveIn(root *os.Root, name string) (string, error) {
	if name == "." {
		return ".", nil
	}
	dir, base := path.Split(name)
	parent, err := resolveDir(root, strings.TrimSuffix(dir, "/"))
	if err != nil {
		return "", err
	}
	return path.Join(parent, base), nil
}

// resolveDir resolves every part of dir, following symbolic links chroot
// style. A part that does not exist yet stays as it is: the caller makes it
// a folder.
func resolveDir(root *os.Root, dir string) (string, error) {
	var done []string
	todo := splitPath(dir)
	hops := 0
	for len(todo) > 0 {
		part := todo[0]
		todo = todo[1:]
		switch part {
		case "", ".":
			continue
		case "..":
			if len(done) > 0 {
				done = done[:len(done)-1]
			}
			continue
		}
		next := path.Join(append(append([]string{}, done...), part)...)
		fi, err := root.Lstat(next)
		switch {
		case errors.Is(err, fs.ErrNotExist):
			done = append(done, part)
			continue
		case err != nil:
			return "", err
		case fi.Mode()&fs.ModeSymlink == 0:
			done = append(done, part)
			continue
		}
		if hops++; hops > maxLinkHops {
			return "", fmt.Errorf("more than %d symbolic links", maxLinkHops)
		}
		target, err := root.Readlink(next)
		if err != nil {
			return "", err
		}
		if strings.HasPrefix(target, "/") {
			done = nil
		}
		todo = append(splitPath(target), todo...)
	}
	if len(done) == 0 {
		return ".", nil
	}
	return path.Join(done...), nil
}

func splitPath(p string) []string {
	return strings.FieldsFunc(p, func(r rune) bool { return r == '/' })
}

// apply applies one entry. It reports false for an entry it skipped.
func (st *layerState) apply(hdr *tar.Header, r io.Reader) (bool, error) {
	switch hdr.Typeflag {
	case tar.TypeChar, tar.TypeBlock, tar.TypeFifo:
		return false, nil
	case tar.TypeXGlobalHeader:
		return true, nil
	case tar.TypeReg, tar.TypeDir, tar.TypeSymlink, tar.TypeLink:
	default:
		return false, fmt.Errorf("tar entry type %q", hdr.Typeflag)
	}
	name, err := cleanName(hdr.Name)
	if err != nil {
		return false, err
	}
	dir, base := path.Split(name)
	if strings.HasPrefix(base, whiteoutPrefix) {
		return true, st.whiteout(strings.TrimSuffix(dir, "/"), base)
	}
	target, err := resolveIn(st.root, name)
	if err != nil {
		return false, err
	}
	if parent := path.Dir(target); parent != "." {
		if err := st.root.MkdirAll(parent, 0o755); err != nil {
			return false, err
		}
	}
	mode := hdr.FileInfo().Mode()
	switch hdr.Typeflag {
	case tar.TypeDir:
		err = st.dir(target, mode)
	case tar.TypeReg:
		err = st.file(target, mode, r)
	case tar.TypeSymlink:
		err = st.replace(target)
		if err == nil {
			err = st.root.Symlink(hdr.Linkname, target)
		}
	case tar.TypeLink:
		err = st.link(target, hdr.Linkname)
	}
	if err != nil {
		return false, err
	}
	st.made[target] = true
	if err := lchownIn(st.root, target, hdr.Uid, hdr.Gid); err != nil {
		return false, err
	}
	// A chown clears set-user-ID bits, so the mode goes after it. Neither
	// a symbolic link nor a hard link has a mode of its own here.
	if hdr.Typeflag == tar.TypeDir || hdr.Typeflag == tar.TypeReg {
		if err := st.root.Chmod(target, mode.Perm()|mode&(fs.ModeSetuid|fs.ModeSetgid|fs.ModeSticky)); err != nil {
			return false, err
		}
	}
	if hdr.Typeflag == tar.TypeReg {
		if err := st.root.Chtimes(target, hdr.ModTime, hdr.ModTime); err != nil {
			return false, err
		}
	}
	return true, nil
}

// whiteout removes what a whiteout names from the layers below.
func (st *layerState) whiteout(dir, base string) error {
	parent, err := resolveDir(st.root, dir)
	if err != nil {
		return err
	}
	if base == whiteoutOpaque {
		return st.opaque(parent)
	}
	victim := strings.TrimPrefix(base, whiteoutPrefix)
	switch {
	case victim == "" || victim == "." || strings.HasPrefix(victim, whiteoutPrefix):
		return fmt.Errorf("whiteout %q names nothing", base)
	case victim == "..":
		// It would remove the folder's parent: no image names one.
		return fmt.Errorf("whiteout %q: %w", base, errEscape)
	}
	return st.root.RemoveAll(path.Join(parent, victim))
}

// opaque empties dir of what the layers below put there, keeping what this
// layer made in it.
func (st *layerState) opaque(dir string) error {
	f, err := st.root.Open(dir)
	if errors.Is(err, fs.ErrNotExist) {
		return nil
	}
	if err != nil {
		return err
	}
	entries, err := f.ReadDir(-1)
	_ = f.Close()
	if err != nil {
		return err
	}
	for _, e := range entries {
		child := path.Join(dir, e.Name())
		if st.made[child] {
			continue
		}
		if err := st.root.RemoveAll(child); err != nil {
			return err
		}
	}
	return nil
}

// replace removes whatever is at name, a folder with all it holds
// included, so a new entry of another kind can take its place.
func (st *layerState) replace(name string) error {
	if name == "." {
		return errors.New("an entry replaces the root")
	}
	return st.root.RemoveAll(name)
}

func (st *layerState) dir(name string, mode fs.FileMode) error {
	if fi, err := st.root.Lstat(name); err == nil && fi.IsDir() {
		return nil
	}
	if err := st.replace(name); err != nil {
		return err
	}
	return st.root.Mkdir(name, mode.Perm())
}

// file writes a regular file at name, in place of what was there: never
// through a symbolic link at that name.
func (st *layerState) file(name string, mode fs.FileMode, r io.Reader) error {
	_, err := st.writeFile(name, mode, r)
	return err
}

// writeFile is file, and returns the file it made, as fstat saw it.
func (st *layerState) writeFile(name string, mode fs.FileMode, r io.Reader) (fs.FileInfo, error) {
	if err := st.replace(name); err != nil {
		return nil, err
	}
	f, err := st.root.OpenFile(name, os.O_WRONLY|os.O_CREATE|os.O_EXCL, mode.Perm())
	if err != nil {
		return nil, err
	}
	_, werr := io.Copy(f, r)
	fi, serr := f.Stat()
	if werr == nil {
		werr = serr
	}
	if err := f.Close(); werr == nil {
		werr = err
	}
	if werr != nil {
		return nil, werr
	}
	return fi, nil
}

// link makes name a hard link to the image's file target. The target is
// resolved inside the root like any name and must be a file there already.
func (st *layerState) link(name, target string) error {
	clean, err := cleanName(target)
	if err != nil {
		return fmt.Errorf("hard link to %q: %w", target, err)
	}
	old, err := resolveIn(st.root, clean)
	if err != nil {
		return err
	}
	fi, err := st.root.Lstat(old)
	if err != nil {
		return fmt.Errorf("hard link to %q: %w", target, err)
	}
	if fi.IsDir() {
		return fmt.Errorf("hard link to the folder %q", target)
	}
	if old == name {
		return nil
	}
	if err := st.replace(name); err != nil {
		return err
	}
	return st.root.Link(old, name)
}

// writeInRoot writes one file of the init's own (resolv.conf) into the
// root, in place of whatever the image had there, its folders resolved as
// a layer's names are. Owner root.
func writeInRoot(root *os.Root, name string, r io.Reader, perm fs.FileMode) error {
	_, _, err := placeInRoot(root, name, r, perm)
	return err
}

// writeAgent writes the agent as writeInRoot writes a file and returns it
// opened to read. The init runs the agent through this open file, never
// through its name: the image owns every folder on the way, and a link
// there (one into /proc, which means something else once /proc is
// mounted) could make the name run another file. The file opened must be
// the one written: same device, same inode.
func writeAgent(root *os.Root, r io.Reader) (*os.File, error) {
	target, written, err := placeInRoot(root, agentPath, r, 0o755)
	if err != nil {
		return nil, err
	}
	f, err := root.OpenFile(target, os.O_RDONLY, 0)
	if err != nil {
		return nil, err
	}
	fi, err := f.Stat()
	if err == nil && !os.SameFile(fi, written) {
		err = errors.New("the file opened is not the file written")
	}
	if err != nil {
		_ = f.Close()
		return nil, err
	}
	return f, nil
}

// placeInRoot writes the file and returns where it went (name with its
// folders resolved) and the file it made.
func placeInRoot(root *os.Root, name string, r io.Reader, perm fs.FileMode) (string, fs.FileInfo, error) {
	clean, err := cleanName(name)
	if err != nil {
		return "", nil, err
	}
	st := &layerState{root: root, made: map[string]bool{}}
	target, err := resolveIn(root, clean)
	if err != nil {
		return "", nil, err
	}
	if parent := path.Dir(target); parent != "." {
		if err := root.MkdirAll(parent, 0o755); err != nil {
			return "", nil, err
		}
	}
	fi, err := st.writeFile(target, perm, r)
	if err != nil {
		return "", nil, err
	}
	if err := lchownIn(root, target, 0, 0); err != nil {
		return "", nil, err
	}
	if err := root.Chmod(target, perm); err != nil {
		return "", nil, err
	}
	return target, fi, nil
}

// mountPoints makes each folder the init mounts on in the sandbox's root
// (switchRoot) a real folder: one the image made a symbolic link or a
// file is replaced. The init mounts on these names after the image is
// unpacked; a link there would send a mount somewhere the image chose.
// What the image had in a real one stays, under the mount.
func mountPoints(root *os.Root) error {
	for _, name := range rootMounts {
		fi, err := root.Lstat(name)
		if err == nil && fi.IsDir() {
			continue
		}
		if err == nil {
			if err := root.Remove(name); err != nil {
				return fmt.Errorf("/%s: %w", name, err)
			}
		} else if !errors.Is(err, fs.ErrNotExist) {
			return fmt.Errorf("/%s: %w", name, err)
		}
		if err := root.Mkdir(name, 0o755); err != nil {
			return fmt.Errorf("/%s: %w", name, err)
		}
	}
	return nil
}

// rootMounts are the root's folders the init mounts on (switchRoot).
var rootMounts = []string{"dev", "proc", "sys", "tmp"}
