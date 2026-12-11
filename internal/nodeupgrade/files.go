package nodeupgrade

import (
	"bufio"
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"syscall"
)

// MaxFileBytes caps one file of an upgrade. A release binary is under
// 100 MiB [measured: v0.6.11 sandboxd 77 MiB]; the cap stops a bad source
// from filling the disk (plans/kubectl-style-cluster-ops.md §8).
const MaxFileBytes = 1 << 30

// maxFileBytes is MaxFileBytes; tests lower it.
var maxFileBytes int64 = MaxFileBytes

// midSwapHook runs inside swapIn after the old file is kept as *.prev and
// before the new one is renamed into place: the crash-safety tests stop
// the upgrader there. Nil in production.
var midSwapHook func(dst string)

// errNotPlainFile means a path holds something other than a plain file: a
// link (where links are not followed), a folder, a FIFO or a device.
var errNotPlainFile = errors.New("is not a plain file")

// openPlainFile opens path for reading only when it is a plain file. It
// never waits on a FIFO or a device (O_NONBLOCK), never follows a link
// when nofollow is set (O_NOFOLLOW), and checks the open descriptor
// itself (fstat), so the file it checked is the file it reads.
func openPlainFile(path string, nofollow bool) (*os.File, os.FileInfo, error) {
	flags := os.O_RDONLY | syscall.O_NONBLOCK
	if nofollow {
		flags |= syscall.O_NOFOLLOW
	}
	f, err := os.OpenFile(path, flags, 0)
	if err != nil {
		if nofollow && errors.Is(err, syscall.ELOOP) {
			return nil, nil, fmt.Errorf("%s %w (a link)", path, errNotPlainFile)
		}
		return nil, nil, err
	}
	fi, err := f.Stat()
	if err != nil {
		_ = f.Close()
		return nil, nil, err
	}
	if !fi.Mode().IsRegular() {
		_ = f.Close()
		return nil, nil, fmt.Errorf("%s %w (%s)", path, errNotPlainFile, fi.Mode().Type())
	}
	return f, fi, nil
}

// hashOpen hashes the rest of f.
func hashOpen(f *os.File) (string, error) {
	h := sha256.New()
	if _, err := io.Copy(h, f); err != nil {
		return "", err
	}
	return hex.EncodeToString(h.Sum(nil)), nil
}

// fileSHA256 hashes a plain file as it streams; "" with a nil error when
// there is no file. A link is followed, as it always was for sandboxd,
// toolboxd and Caddy; anything that is not a plain file in the end is an
// error, never a read that blocks or never ends.
func fileSHA256(path string) (string, error) {
	return hashPath(path, false)
}

// prevSHA256 is fileSHA256 for a *.prev file, which the upgrader made
// itself: a link there is no file of its making, so it is never followed.
func prevSHA256(path string) (string, error) {
	return hashPath(path, true)
}

func hashPath(path string, nofollow bool) (string, error) {
	f, _, err := openPlainFile(path, nofollow)
	if err != nil {
		if os.IsNotExist(err) {
			return "", nil
		}
		return "", err
	}
	defer f.Close()
	return hashOpen(f)
}

// installedSHA256 hashes the file installed for role. A Firecracker
// file that is not a plain file (a link, a folder, a FIFO, a device) is
// the operator's own (isOwnFile): plain is false and it is never opened,
// so nothing at the path can block the upgrade or be read through a link.
// Every other role hashes as fileSHA256 does.
func installedSHA256(path, role string) (sum string, plain bool, err error) {
	if !isFirecrackerRole(role) {
		sum, err = fileSHA256(path)
		return sum, true, err
	}
	fi, err := os.Lstat(path)
	if os.IsNotExist(err) {
		return "", true, nil
	}
	if err != nil {
		return "", false, err
	}
	if !fi.Mode().IsRegular() {
		return "", false, nil
	}
	f, _, err := openPlainFile(path, true)
	if errors.Is(err, errNotPlainFile) {
		return "", false, nil // it changed since the Lstat
	}
	if err != nil {
		return "", true, err
	}
	defer f.Close()
	sum, err = hashOpen(f)
	return sum, true, err
}

func fileSize(path string) int64 {
	st, err := os.Stat(path)
	if err != nil {
		return 0
	}
	return st.Size()
}

// syncDir makes a rename in dir durable.
func syncDir(dir string) {
	if d, err := os.Open(dir); err == nil {
		_ = d.Sync()
		_ = d.Close()
	}
}

// writeFileAtomic replaces path with data in one rename.
func writeFileAtomic(path string, data []byte, mode os.FileMode) error {
	dir := filepath.Dir(path)
	tmp, err := os.CreateTemp(dir, "."+filepath.Base(path)+".*")
	if err != nil {
		return err
	}
	name := tmp.Name()
	defer os.Remove(name)
	if _, err := tmp.Write(data); err != nil {
		_ = tmp.Close()
		return err
	}
	if err := tmp.Chmod(mode); err != nil {
		_ = tmp.Close()
		return err
	}
	if err := tmp.Sync(); err != nil {
		_ = tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	if err := os.Rename(name, path); err != nil {
		return err
	}
	syncDir(dir)
	return nil
}

// copyFileExcl copies src to dst, which must not exist yet, with mode, and
// syncs it. A link at dst is never followed.
func copyFileExcl(src, dst string, mode os.FileMode) error {
	return copyFileFlags(src, dst, mode, os.O_WRONLY|os.O_CREATE|os.O_EXCL|syscall.O_NOFOLLOW)
}

// copyFile copies src to dst (created or truncated) with mode and syncs
// it.
func copyFile(src, dst string, mode os.FileMode) error {
	return copyFileFlags(src, dst, mode, os.O_WRONLY|os.O_CREATE|os.O_TRUNC)
}

func copyFileFlags(src, dst string, mode os.FileMode, flags int) error {
	return copyFileAttrs(src, dst, fileAttrs{mode: mode}, flags)
}

// newFileFlags create a file only where nothing is, a link included
// (O_EXCL refuses any name that exists; O_NOFOLLOW is a second guard).
// The upgrader writes its temporary and *.prev files with them, as root,
// so it only ever writes, chowns and chmods a file it has just created
// (hardening).
const newFileFlags = os.O_WRONLY | os.O_CREATE | os.O_EXCL | syscall.O_NOFOLLOW

// beforeCreate runs right before createNew opens its file; tests plant a
// name there. Nil in production.
var beforeCreate func(path string)

// linkFile is os.Link; tests make it fail to take swapIn's copy path.
var linkFile = os.Link

// createNew writes in to a new file at path, as copyFromAttrs does, after
// removing what a run stopped half way left there: a temporary name is the
// upgrader's own, so an old one is removed, never opened.
func createNew(in io.Reader, path string, a fileAttrs) error {
	if err := os.Remove(path); err != nil && !os.IsNotExist(err) {
		return err
	}
	if beforeCreate != nil {
		beforeCreate(path)
	}
	return copyFromAttrs(in, path, a, newFileFlags)
}

// copyFileAttrs is copyFileFlags with an owner as well: the copy is given
// a's owner when a.chown, before its mode, since a chown may clear mode
// bits.
func copyFileAttrs(src, dst string, a fileAttrs, flags int) error {
	in, err := os.Open(src)
	if err != nil {
		return err
	}
	defer in.Close()
	return copyFromAttrs(in, dst, a, flags)
}

// copyFromAttrs is copyFileAttrs from an open reader.
func copyFromAttrs(in io.Reader, dst string, a fileAttrs, flags int) error {
	out, err := os.OpenFile(dst, flags, a.mode)
	if err != nil {
		return err
	}
	if _, err := io.Copy(out, in); err != nil {
		_ = out.Close()
		return err
	}
	if a.chown {
		if err := chownIfNeeded(out, a.uid, a.gid); err != nil {
			_ = out.Close()
			return err
		}
	}
	if err := out.Chmod(a.mode); err != nil {
		_ = out.Close()
		return err
	}
	if err := out.Sync(); err != nil {
		_ = out.Close()
		return err
	}
	return out.Close()
}

// streamToFile writes r to dst while hashing it, never holding more than a
// buffer in memory (eng review Section 4), and refuses more than
// MaxFileBytes. It returns the size and the hex SHA-256.
func streamToFile(r io.Reader, dst string, mode os.FileMode) (int64, string, error) {
	return streamToFileMax(r, dst, mode, maxFileBytes)
}

// streamToFileMax is streamToFile with its own cap (FileStore.MaxBytes).
func streamToFileMax(r io.Reader, dst string, mode os.FileMode, max int64) (int64, string, error) {
	out, err := os.OpenFile(dst, os.O_WRONLY|os.O_CREATE|os.O_TRUNC, mode)
	if err != nil {
		return 0, "", err
	}
	h := sha256.New()
	n, err := io.Copy(io.MultiWriter(out, h), io.LimitReader(r, max+1))
	if err == nil && n > max {
		err = fmt.Errorf("larger than %d bytes", max)
	}
	if err == nil {
		err = out.Sync()
	}
	if cerr := out.Close(); err == nil {
		err = cerr
	}
	if err != nil {
		_ = os.Remove(dst)
		return 0, "", err
	}
	return n, hex.EncodeToString(h.Sum(nil)), nil
}

// containsMarker reports whether the file holds marker anywhere, reading it
// in chunks. It is how the upgrader asks whether a binary has a command
// before running it: a sandboxd older than `sandboxd version` takes an
// unknown first argument as none and boots a second daemon on the live
// state directory.
func containsMarker(path string, marker []byte) bool {
	f, err := os.Open(path)
	if err != nil {
		return false
	}
	defer f.Close()
	r := bufio.NewReaderSize(f, 1<<20)
	buf := make([]byte, 1<<20)
	carry := []byte{}
	for {
		n, err := r.Read(buf)
		if n > 0 {
			chunk := append(carry, buf[:n]...)
			if bytes.Contains(chunk, marker) {
				return true
			}
			keep := len(marker) - 1
			if keep > len(chunk) {
				keep = len(chunk)
			}
			carry = append([]byte{}, chunk[len(chunk)-keep:]...)
		}
		if err != nil {
			return false
		}
	}
}

// swapAttrs is the owner and mode role's file gets at dst: the file it
// replaces keeps them for a Firecracker file (keepAttrs), and every other
// file is 0755 and the upgrader's, as before.
func swapAttrs(dst, role string) (fileAttrs, error) {
	if !keepAttrs(role) {
		return fileAttrs{mode: 0o755}, nil
	}
	return attrsOf(dst, role)
}

// chownIfNeeded gives f the owner uid:gid unless it has it already, so an
// unprivileged run (the tests) never asks for a chown it may not make.
func chownIfNeeded(f *os.File, uid, gid int) error {
	fi, err := f.Stat()
	if err != nil {
		return err
	}
	if st, ok := fi.Sys().(*syscall.Stat_t); ok && int(st.Uid) == uid && int(st.Gid) == gid {
		return nil
	}
	return f.Chown(uid, gid)
}

// swapIn installs staged at dst, keeping the file it replaces as dst.prev.
// At every moment dst exists: the old file is linked to dst.prev first, and
// the new one is renamed over dst in one step. role picks the new file's
// owner and mode (swapAttrs).
func swapIn(staged, dst, role string) error {
	attrs, err := swapAttrs(dst, role)
	if err != nil {
		return fmt.Errorf("read %s: %w", dst, err)
	}
	in, err := os.Open(staged)
	if err != nil {
		return fmt.Errorf("copy %s: %w", dst, err)
	}
	tmp := dst + ".new"
	err = createNew(in, tmp, attrs)
	_ = in.Close()
	if err != nil {
		_ = os.Remove(tmp)
		return fmt.Errorf("copy %s: %w", dst, err)
	}
	if _, err := os.Lstat(dst); err == nil {
		prev := dst + ".prev"
		if err := os.Remove(prev); err != nil && !os.IsNotExist(err) {
			_ = os.Remove(tmp)
			return fmt.Errorf("remove old %s: %w", prev, err)
		}
		if err := linkFile(dst, prev); err != nil {
			// A file system without hard links: a copy keeps the same
			// guarantee, with the old file's size again on disk.
			if cerr := copyNew(dst, prev, attrs); cerr != nil {
				_ = os.Remove(tmp)
				_ = os.Remove(prev)
				return fmt.Errorf("keep %s: %w", prev, cerr)
			}
		}
	} else if !os.IsNotExist(err) {
		_ = os.Remove(tmp)
		return err
	}
	if midSwapHook != nil {
		midSwapHook(dst)
	}
	if err := os.Rename(tmp, dst); err != nil {
		_ = os.Remove(tmp)
		return fmt.Errorf("install %s: %w", dst, err)
	}
	syncDir(filepath.Dir(dst))
	return nil
}

// copyNew copies the installed file src to a new file dst (createNew).
func copyNew(src, dst string, a fileAttrs) error {
	in, err := os.Open(src)
	if err != nil {
		return err
	}
	defer in.Close()
	return createNew(in, dst, a)
}

// errPrevMismatch means dst.prev is not the file the op replaced.
var errPrevMismatch = errors.New("is not the file the upgrade replaced")

// putBack reinstalls dst.prev at dst, but only when it is the file the
// operation replaced (prevSHA256). With no file before (prevSHA256 empty)
// it removes dst. A Firecracker file gets back the owner and mode it had,
// which dst.prev kept (swapAttrs).
func putBack(dst, prevSHA256, role string) error {
	if prevSHA256 == "" {
		if err := os.Remove(dst); err != nil && !os.IsNotExist(err) {
			return err
		}
		return nil
	}
	// One descriptor, opened without following a link and checked to be a
	// plain file, gives the hash, the owner and mode, and the bytes: what
	// is checked is what is put back (hardening).
	prev := dst + ".prev"
	in, fi, err := openPlainFile(prev, true)
	if os.IsNotExist(err) {
		return fmt.Errorf("%s %w (sha256 none, want %s)", prev, errPrevMismatch, prevSHA256)
	}
	if err != nil {
		return err
	}
	defer in.Close()
	got, err := hashOpen(in)
	if err != nil {
		return err
	}
	if got != prevSHA256 {
		return fmt.Errorf("%s %w (sha256 %s, want %s)", prev, errPrevMismatch, orNone(got), prevSHA256)
	}
	attrs := fileAttrs{mode: 0o755}
	if keepAttrs(role) {
		attrs = attrsFromInfo(fi)
	}
	if _, err := in.Seek(0, io.SeekStart); err != nil {
		return err
	}
	tmp := dst + ".new"
	if err := createNew(in, tmp, attrs); err != nil {
		_ = os.Remove(tmp)
		return err
	}
	if err := os.Rename(tmp, dst); err != nil {
		_ = os.Remove(tmp)
		return err
	}
	syncDir(filepath.Dir(dst))
	return nil
}

func orNone(s string) string {
	if s == "" {
		return "none"
	}
	return s
}
