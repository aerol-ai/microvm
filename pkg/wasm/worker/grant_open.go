package worker

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"

	"golang.org/x/sys/unix"
)

// How sandboxd opens a path it passes to a worker (openGrant). sandboxd is
// root, so a plain open would follow any link on the path: a worker that
// can write one folder on it (its /work, its checkpoint staging folder)
// could put a link there and have root open another tenant's /work or a
// root-only file, then hand it the descriptor. So, when workers drop their
// privileges, a passed path is opened one name at a time from the trusted
// folder it belongs to (GrantPolicy.Roots), never following a link, and
// refused when any folder on the way is one the worker could write: only
// the last name may be the worker's (its /work, a staging folder, a mount's
// root). A regular file must have one name and not be the worker's to
// write; a snapshot file must also be root's.

// GrantPolicy is how passed paths are opened.
type GrantPolicy struct {
	// Roots are the trusted folders passed paths live under: the run dir,
	// the modules dir, the pull cache, the mounts root. The walk starts at
	// the nearest one (followed as configured: it is the operator's); a
	// path under none starts at /.
	Roots []string
	// Worker is the uid/gid workers drop to. Without it, workers run as
	// sandboxd and paths are opened as they always were.
	Worker Confinement
	// Lend has the root helper lend the worker serving socket the folders
	// it keeps for sandboxID: in privilege mode split, the sandbox's mount
	// points, which sandboxd cannot reach (lend.go). Nil in single mode,
	// where no folder is lent.
	Lend func(ctx context.Context, sandboxID, socket string) error
}

var grantPolicy atomic.Pointer[GrantPolicy]

// SetGrantPolicy sets how this sandboxd opens the paths it passes.
func SetGrantPolicy(p GrantPolicy) {
	var roots []string
	for _, r := range p.Roots {
		r = strings.TrimSpace(r)
		if r == "" || !filepath.IsAbs(r) {
			continue
		}
		roots = append(roots, filepath.Clean(r))
		if real, err := filepath.EvalSymlinks(r); err == nil && filepath.Clean(real) != filepath.Clean(r) {
			roots = append(roots, filepath.Clean(real))
		}
	}
	p.Roots = roots
	grantPolicy.Store(&p)
}

var errGrantRefused = errors.New("refused")

// openGrantPath opens path for a grant. strict asks for a file root owns.
func openGrantPath(path string, strict bool) (*os.File, error) {
	p := grantPolicy.Load()
	if p == nil || !p.Worker.Enabled() {
		name, ok := plainGrantName(path)
		if !ok {
			return nil, refuse(reasonBadPath, "%s: %w: not a clean path below the working folder", path, errGrantRefused)
		}
		f, err := os.OpenFile(name, os.O_RDONLY|unix.O_NONBLOCK, 0)
		if err != nil {
			return nil, err
		}
		if st, err := f.Stat(); err != nil || !(st.IsDir() || st.Mode().IsRegular()) {
			_ = f.Close()
			return nil, refuse(reasonType, "%s: not a directory or a regular file", path)
		}
		return f, nil
	}
	return walkOpen(path, *p, strict)
}

// plainGrantName is path as the plain open (workers not confined) uses it,
// built in the form code scanning (go/path-injection) counts as checked:
// filepath.Clean("/" + path), without its leading "/" for a relative path.
// That is path itself for every clean path that does not climb above the
// working folder, which is every path openGrants passes (it cleans each one
// first, and sandboxd's folders do not climb). Any other path is refused:
// openGrants then leaves the grant out and the worker, which runs as
// sandboxd here, opens the path itself, as for any grant sandboxd cannot
// open.
func plainGrantName(path string) (string, bool) {
	name := filepath.Clean("/" + path)
	if !filepath.IsAbs(path) {
		name = strings.TrimPrefix(name, "/")
		if name == "" {
			name = "."
		}
	}
	return name, name == path
}

// walkOpen is the confined open described above.
func walkOpen(path string, p GrantPolicy, strict bool) (*os.File, error) {
	clean := filepath.Clean(path)
	if !filepath.IsAbs(clean) {
		return nil, refuse(reasonBadPath, "%s: %w: not absolute", path, errGrantRefused)
	}
	root, rel := "/", strings.TrimPrefix(clean, "/")
	for _, r := range p.Roots {
		if r == clean {
			root, rel = r, ""
			break
		}
		if strings.HasPrefix(clean, r+"/") && len(r) > len(root) {
			root, rel = r, strings.TrimPrefix(clean, r+"/")
		}
	}
	// Every open in the walk goes through openatRetry, this one too: a root
	// on an NFS or FUSE mount can end an open with EINTR as well.
	fd, err := openatRetry(unix.AT_FDCWD, root, unix.O_RDONLY|unix.O_DIRECTORY|unix.O_CLOEXEC)
	if err != nil {
		return nil, &os.PathError{Op: "open", Path: root, Err: err}
	}
	name := root
	if err := checkFolder(fd, root, p.Worker); err != nil {
		_ = unix.Close(fd)
		return nil, err
	}
	var parts []string
	if rel != "" {
		parts = strings.Split(rel, "/")
	}
	for i, part := range parts {
		if part == "" || part == "." || part == ".." {
			_ = unix.Close(fd)
			return nil, refuse(reasonBadPath, "%s: %w: bad name %q", path, errGrantRefused, part)
		}
		name = filepath.Join(name, part)
		last := i == len(parts)-1
		flags := unix.O_RDONLY | unix.O_NOFOLLOW | unix.O_CLOEXEC
		if last {
			flags |= unix.O_NONBLOCK
		} else {
			flags |= unix.O_DIRECTORY
		}
		next, err := openatRetry(fd, part, flags)
		if err != nil {
			err = walkOpenError(fd, part, name, last, err)
		}
		_ = unix.Close(fd)
		if err != nil {
			return nil, err
		}
		fd = next
		if !last {
			if err := checkFolder(fd, name, p.Worker); err != nil {
				_ = unix.Close(fd)
				return nil, err
			}
		}
	}
	var st unix.Stat_t
	if err := fstatRetry(fd, &st); err != nil {
		_ = unix.Close(fd)
		return nil, err
	}
	switch st.Mode & unix.S_IFMT {
	case unix.S_IFDIR:
		// The last name may be the worker's own folder.
	case unix.S_IFREG:
		writable, err := workerWritable(fd, st, p.Worker)
		if err != nil {
			_ = unix.Close(fd)
			return nil, aclUnread(path, err)
		}
		if uint64(st.Nlink) != 1 || writable || strict && int(st.Uid) != os.Geteuid() {
			_ = unix.Close(fd)
			return nil, refuse(reasonWritable, "%s: %w: a file the worker may change, or one with another name", path, errGrantRefused)
		}
	default:
		_ = unix.Close(fd)
		return nil, refuse(reasonType, "%s: %w: not a directory or a regular file", path, errGrantRefused)
	}
	// clean is absolute and clean, so this is clean itself, in the form code
	// scanning counts as checked.
	return os.NewFile(uintptr(fd), filepath.Clean("/"+clean)), nil
}

// checkFolder refuses a folder on the way that the worker could write: it
// could swap the next name in it.
func checkFolder(fd int, name string, c Confinement) error {
	var st unix.Stat_t
	if err := fstatRetry(fd, &st); err != nil {
		return &os.PathError{Op: "stat", Path: name, Err: err}
	}
	writable, err := workerWritable(fd, st, c)
	if err != nil {
		return aclUnread(name, err)
	}
	if writable {
		return refuse(reasonWritable, "%s: %w: a folder the worker can write", name, errGrantRefused)
	}
	return nil
}

// workerWritable reports whether the worker uid (with only its own group)
// may write what fd is, st its stat: by the mode bits, by owning it (an
// owner may chmod it writable again, whatever the bits say now), or
// through a POSIX ACL, which the mode bits do not show (any access ACL
// beyond the bits counts: sandboxd does not read its entries). It fails
// when the ACL cannot be read (hasAccessACL).
func workerWritable(fd int, st unix.Stat_t, c Confinement) (bool, error) {
	mode := uint32(st.Mode)
	if int(st.Uid) == c.UID ||
		int(st.Gid) == c.GID && mode&0o020 != 0 ||
		mode&0o002 != 0 {
		return true, nil
	}
	return hasAccessACL(fd)
}

// aclUnread is the refusal for a name whose access ACL could not be read.
func aclUnread(name string, err error) error {
	return refuse(reasonACLUnread, "%s: %w: its access ACL could not be read: %w", name, errGrantRefused, err)
}

// posixACLAccess is the xattr an access ACL beyond the mode bits lives in.
const posixACLAccess = "system.posix_acl_access"

// hasAccessACL reports whether fd carries an access ACL. A file system
// without ACLs, or a platform without them (macOS names its ACLs
// differently), answers "no such attribute" or "not supported" (noACL):
// none. Any other error is returned, and the walk refuses the grant: an ACL
// it could not read may be one that lets the worker write. An error used
// to count as "none", so an EIO or EINTR here let the grant through (#2323).
func hasAccessACL(fd int) (bool, error) {
	n, err := fgetxattrRetry(fd, posixACLAccess)
	switch {
	case err == nil:
		return n > 0, nil
	case noACL(err):
		return false, nil
	}
	return false, err
}

// fstat, fgetxattr and openat are the raw calls the retry helpers below
// make (tests stand in ones that fail).
var (
	fstat     = unix.Fstat
	fgetxattr = unix.Fgetxattr
	openat    = unix.Openat
)

// maxEINTR caps how often one call is tried again after EINTR. A signal
// interrupts a call now and then. A FUSE server that answers EINTR to every
// request would keep the walk asking for good: one goroutine and one thread
// spinning against it per path, long after openGrant gave up on the open
// and the message went without the grant (found in the #2327 review). 64
// in a row is no signal: the call fails, and the grant is refused.
const maxEINTR = 64

// errInterrupted: a call was interrupted maxEINTR times in a row.
var errInterrupted = errors.New("interrupted on every try")

func interrupted(call string) error {
	return fmt.Errorf("%s: %w (%d times): %w", call, errInterrupted, maxEINTR, unix.EINTR)
}

// fstatRetry is fstat, tried again when a signal interrupts it, as
// openatRetry does for the opens: on an NFS or FUSE mount an fstat can end
// with EINTR too, and the grant would be refused for that alone.
func fstatRetry(fd int, st *unix.Stat_t) error {
	for range maxEINTR {
		if err := fstat(fd, st); err != unix.EINTR {
			return err
		}
	}
	return interrupted("fstat")
}

// fgetxattrRetry is fgetxattr's size query for attr, tried again when a
// signal interrupts it, as openatRetry does.
func fgetxattrRetry(fd int, attr string) (int, error) {
	for range maxEINTR {
		n, err := fgetxattr(fd, attr, nil)
		if err != unix.EINTR {
			return n, err
		}
	}
	return -1, interrupted("fgetxattr")
}

// openatRetry is openat, tried again when a signal interrupts it (the Go
// runtime's own preemption signal can, while an open waits on a slow
// mount), as os.Open does. The caller's timeout still bounds the wait.
func openatRetry(dirfd int, name string, flags int) (int, error) {
	for range maxEINTR {
		fd, err := openat(dirfd, name, flags, 0)
		if err != unix.EINTR {
			return fd, err
		}
	}
	return -1, interrupted("openat")
}
