package nodeops

import (
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"maps"
	"os"
	"path/filepath"
	"slices"

	"filippo.io/age"
	"golang.org/x/sys/unix"

	"github.com/aerol-ai/microvm/pkg/backupcrypt"
)

// restoreInputDir is the restore's own folder in /var/lib/sandboxd for its
// one copy of the archive. No backup has an entry there (allowed), so the
// restore never writes into it.
const restoreInputDir = ".restore-input"

// archiveCopy is the one copy of the archive a restore reads. Every read
// goes through f, never a name: the file is unlinked as soon as it is
// made, so nothing else can open it, swap it or write it, and a run that
// is killed leaves no copy behind.
//
// A restore reads its archive three times: the SHA-256, the scan that
// checks every entry, and the extract. Read by name, the file could change
// between them: the operator's restore pod reads it from a volume other
// pods may write. Then the hash checked and the entries checked would not
// be the bytes restored.
type archiveCopy struct {
	f    *os.File
	size int64
	// sum is the SHA-256 of the bytes copied, in hex.
	sum string
	// made are the folders made for it, outermost first; the last is its
	// own folder.
	made []string
}

// reader reads the copy from its start. Each reader is its own; none
// moves the file offset (io.SectionReader reads with ReadAt).
func (c *archiveCopy) reader() io.Reader { return io.NewSectionReader(c.f, 0, c.size) }

// open reads the gzipped tar in the copy from its start, with the
// archive's format: the copy itself when it is plain, or decrypted with
// ids when it is encrypted (#2667). The copy on disk stays as it came, so
// its SHA-256 is the one the backup job recorded. Each call is its own
// decryption; with a KMS key, its own call.
func (c *archiveCopy) open(ids []age.Identity) (io.Reader, string, error) {
	return backupcrypt.Open(c.reader(), ids)
}

// close lets the copy go, and each folder made for it that is now empty:
// once a restore ends, its target holds nothing of the copy.
func (c *archiveCopy) close() {
	if c.f != nil {
		_ = c.f.Close()
	}
	for i := len(c.made) - 1; i >= 0; i-- {
		_ = os.Remove(c.made[i])
	}
}

// errNotPrivate: the copy's folder, which the restore just made 0700, is
// another user's or open to group or others. On a POSIX file system that
// is a folder put in its place; more often it is a file system that keeps
// no POSIX owners or modes (NFS with root squash, an EFS access point, SMB,
// FAT). A run again gets the same answer, so the bootstrap refuses with a
// code (RefusedCopyNotPrivate), and the operator stops, not retries.
type errNotPrivate struct {
	dir       string
	uid, mode uint32
}

func (e *errNotPrivate) Error() string {
	return fmt.Sprintf("%s is not a folder only this restore can open (owner %d, mode %o): the restore keeps its copy of the archive there, private, which needs a file system that keeps POSIX owners and modes (not NFS with root squash, an EFS access point, SMB or FAT)", e.dir, e.uid, e.mode)
}

// errNoSpace: the target disk has no room for the copy (copyArchive), or,
// with files set, for the files the restore writes there (roomToRestore).
type errNoSpace struct {
	dir        string
	free, need uint64
	files      bool
}

func (e *errNoSpace) Error() string {
	if e.files {
		return fmt.Sprintf("%s: the files this restore writes on that disk need at least %d bytes, and %d are free: free space there, or use a bigger disk", e.dir, e.need, e.free)
	}
	return fmt.Sprintf("%s: the restore's one copy of the archive needs %d bytes, and %d are free: free space there, or use a bigger disk", e.dir, e.need, e.free)
}

// deviceOf is the file system dir is on (deviceOfFS); tests put two disks
// under one temporary folder with it.
var deviceOf = deviceOfFS

func deviceOfFS(dir string) (uint64, error) {
	var st unix.Stat_t
	// Stat, not Lstat: free space (freeBytes) is asked through a link too.
	if err := unix.Stat(dir, &st); err != nil {
		return 0, err
	}
	return uint64(st.Dev), nil //nolint:gosec // a key, never a size; int32 on darwin
}

// roomToRestore refuses (errNoSpace), before anything is written, a
// restore whose files do not fit: on each file system below root, the
// regular files the restore writes there (sizes, from the scan) against
// its free space. The copy of the archive is made first, so the space it
// takes is already gone. A size is a floor of the room a file takes
// (blocks round up), so a restore this passes may still run out; one it
// refuses would have failed part way, with a plain error that a run again
// gets again.
func roomToRestore(root string, sizes map[string]int64, freeSpace func(string) (uint64, error)) error {
	type disk struct {
		dir  string // the folder free space is asked of: the first one met there
		need uint64
	}
	var disks []*disk
	byDevice := map[uint64]*disk{}
	nearest := map[string]string{} // a file's folder → the nearest folder that is there
	for _, name := range slices.Sorted(maps.Keys(sizes)) {
		parent := filepath.Dir(filepath.Join(root, filepath.FromSlash(name)))
		have, ok := nearest[parent]
		if !ok {
			// Below root, a link or a file where a folder goes is replaced
			// (the restore never writes through one), so the file lands in
			// the folder above it. At root and above, a link is followed,
			// as the restore follows it.
			above := false
			for have = parent; ; have = filepath.Dir(have) {
				above = above || have == root
				fi, err := os.Lstat(have)
				if err == nil && (fi.IsDir() || above) || filepath.Dir(have) == have {
					break
				}
			}
			nearest[parent] = have
		}
		dev, err := deviceOf(have)
		if err != nil {
			return fmt.Errorf("stat %s: %w", have, err)
		}
		d := byDevice[dev]
		if d == nil {
			d = &disk{dir: have}
			byDevice[dev] = d
			disks = append(disks, d)
		}
		d.need += uint64(max(sizes[name], 0)) //nolint:gosec // not negative after max
	}
	for _, d := range disks {
		free, err := freeSpace(d.dir)
		if err != nil {
			return fmt.Errorf("free space in %s: %w", d.dir, err)
		}
		if d.need > free {
			return &errNoSpace{dir: d.dir, free: free, need: d.need, files: true}
		}
	}
	return nil
}

// copyArchive reads input once, into a file in lib (the target's
// /var/lib/sandboxd), hashing it on the way. The file is 0600, in a 0700
// folder of the restore's own, and unlinked once open (archiveCopy): in
// privilege mode split, sandboxd's user owns lib.
//
// The copy holds the size input had when it was opened, no more: a file
// that grows while it is read cannot fill the disk past the check, and one
// that shrinks fails the copy. A disk with no room for it is refused
// (errNoSpace) before anything is written, but for the folder a killed
// run may have left, which is the restore's own.
func copyArchive(input, lib string, freeSpace func(string) (uint64, error)) (*archiveCopy, error) {
	src, err := os.Open(input)
	if err != nil {
		return nil, err
	}
	defer src.Close()
	st, err := src.Stat()
	if err != nil {
		return nil, err
	}
	if !st.Mode().IsRegular() {
		return nil, fmt.Errorf("%s is not a file", input)
	}
	c := &archiveCopy{size: st.Size()}
	// The nearest folder that is there: free space is asked of it, and
	// what is made below it goes when the restore ends.
	have := lib
	for {
		if _, err := os.Lstat(have); err == nil || filepath.Dir(have) == have {
			break
		}
		c.made = append([]string{have}, c.made...)
		have = filepath.Dir(have)
	}
	dir := filepath.Join(lib, restoreInputDir)
	if err := os.RemoveAll(dir); err != nil {
		return nil, fmt.Errorf("remove %s, which a restore that was stopped left: %w", dir, err)
	}
	free, err := freeSpace(have)
	if err != nil {
		return nil, fmt.Errorf("free space in %s: %w", have, err)
	}
	if need := uint64(c.size); need > free { //nolint:gosec // a file's size is never negative
		return nil, &errNoSpace{dir: have, free: free, need: need}
	}
	if err := os.MkdirAll(lib, 0o755); err != nil {
		c.close()
		return nil, err
	}
	if err := os.Mkdir(dir, 0o700); err != nil {
		c.close()
		return nil, err
	}
	c.made = append(c.made, dir)
	if c.f, err = openUnlinked(dir); err != nil {
		c.close()
		return nil, err
	}
	h := sha256.New()
	if _, err := io.CopyN(io.MultiWriter(c.f, h), src, c.size); err != nil {
		c.close()
		if errors.Is(err, io.EOF) {
			err = fmt.Errorf("%s got shorter while it was read", input)
		}
		return nil, fmt.Errorf("copy %s: %w", input, err)
	}
	c.sum = hex.EncodeToString(h.Sum(nil))
	return c, nil
}

// openUnlinked makes a file in dir and unlinks it, through dir's open
// descriptor: the name is never looked up again. In privilege mode split
// sandboxd's user owns lib, so it could move dir and put another folder,
// or a link, in its place. A link is refused (O_NOFOLLOW), and so is a
// folder that another user owns or that group or others may open: only in
// a folder no one else can write can the name not be swapped between the
// create and the unlink. The owner's own bits are not checked, so an odd
// umask does not refuse a good folder.
func openUnlinked(dir string) (*os.File, error) {
	d, err := unix.Open(dir, unix.O_RDONLY|unix.O_DIRECTORY|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0)
	if err != nil {
		return nil, fmt.Errorf("open %s: %w", dir, err)
	}
	defer unix.Close(d)
	var st unix.Stat_t
	if err := unix.Fstat(d, &st); err != nil {
		return nil, fmt.Errorf("stat %s: %w", dir, err)
	}
	if int(st.Uid) != geteuid() || st.Mode&0o077 != 0 {
		return nil, &errNotPrivate{dir: dir, uid: st.Uid, mode: uint32(st.Mode & 0o777)}
	}
	const name = "archive"
	fd, err := unix.Openat(d, name, unix.O_RDWR|unix.O_CREAT|unix.O_EXCL|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0o600)
	if err != nil {
		return nil, fmt.Errorf("make %s: %w", filepath.Join(dir, name), err)
	}
	f := os.NewFile(uintptr(fd), filepath.Join(dir, name)) //nolint:gosec // an fd is never negative
	if err := unix.Unlinkat(d, name, 0); err != nil {
		_ = f.Close()
		return nil, fmt.Errorf("unlink %s: %w", filepath.Join(dir, name), err)
	}
	return f, nil
}

// geteuid is os.Geteuid; a test swaps it, since only root can make a
// folder another user owns.
var geteuid = os.Geteuid

// freeBytes is what statfs says this user may still write in dir's file
// system.
func freeBytes(dir string) (uint64, error) {
	var st unix.Statfs_t
	if err := unix.Statfs(dir, &st); err != nil {
		return 0, err
	}
	return st.Bavail * uint64(st.Bsize), nil //nolint:gosec // a block size is never negative
}
