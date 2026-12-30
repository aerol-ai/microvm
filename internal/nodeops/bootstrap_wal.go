package nodeops

import (
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path"
	"path/filepath"
	"slices"
	"strings"
	"syscall"

	"github.com/aerol-ai/microvm/internal/raftlogdir"
)

// A server pod with an AerolCluster's servers.logStorage keeps its Raft log
// on a volume of its own: the pod sets SB_RAFT_WAL_DIR, which wins over the
// env files, and sandboxd (raftlogdir.Resolve) will not start while a log in
// <Raft folder>/raft-wal would be left behind. A backup holds the log there,
// so the bootstrap moves it into SB_RAFT_WAL_DIR and records where it is, as
// sandboxd would have. The volume and the data disk are two file systems: a
// rename cannot move it, so the move copies, and the copy must survive a
// crash at any point. The marker covers all of it (BootstrapInProgress).

// walMove is where the bootstrap moves the log: dir, the folder
// SB_RAFT_WAL_DIR names, cleaned as sandboxd cleans it; files, the log's
// files as the archive lists them. checkOnly: the backup holds no log (an
// online backup's raft/ is a snapshot), so nothing moves, but sandboxd
// starts its new log in dir, which is checked as for a move.
type walMove struct {
	dir       string
	files     []string
	checkOnly bool
}

// target is the folder the bootstrap moves the log into, or "".
func (w walMove) target() string {
	if w.checkOnly {
		return ""
	}
	return w.dir
}

// walAside is the restored log folder's name once its files are copied:
// the record cannot take the folder's name while the folder has it.
const walAside = raftlogdir.DefaultName + ".moving"

// walTmp is the name a log file is copied under before its rename. A rerun
// removes these and the archive's own names, nothing else: the folder is
// the operator's choice, and may hold anything.
func walTmp(name string) string { return "." + name + ".bootstrap-tmp" }

// walTarget is step 3's view of SB_RAFT_WAL_DIR: none set, not this node
// (another target root), or the default place, and nothing moves. Its value
// must be a place sandboxd would open and the restore never writes. With
// no log in the backup nothing moves either, but the folder is checked:
// sandboxd opens it for its new log, and an old log left there would be
// read under the restored snapshot.
func (o *BootstrapOptions) walTarget(idx *archiveIndex, a archived, live bool) (walMove, error) {
	v := strings.TrimSpace(o.getenv("SB_RAFT_WAL_DIR"))
	if !live || v == "" {
		return walMove{}, nil
	}
	if !filepath.IsAbs(v) {
		return walMove{}, refuse(RefusedWALDirUnusable, "this environment's SB_RAFT_WAL_DIR=%q is not an absolute path, and sandboxd will not start on it: set it to the log volume's folder", v)
	}
	dir := filepath.Clean(v)
	if dir == "/"+a.raft+"/"+raftlogdir.DefaultName {
		return walMove{}, nil
	}
	// The restore sets its places in /var/lib/sandboxd aside on a rerun,
	// and a folder holding them is never empty.
	lib := "/" + archiveLib
	if inside(dir, lib) || inside(lib, dir) {
		return walMove{}, refuse(RefusedWALDirUnusable, "SB_RAFT_WAL_DIR=%s is in %s or holds it: the log's own volume is a folder outside it (a server pod's is mounted at /var/lib/aerolvm-raft-log)", dir, lib)
	}
	if !idx.hasTree(archiveRaft + "/" + raftlogdir.DefaultName) {
		return walMove{dir: dir, checkOnly: true}, nil
	}
	files, err := idx.walFiles()
	if err != nil {
		return walMove{}, refuse(RefusedBadArchive, "%v", err)
	}
	return walMove{dir: dir, files: files}, nil
}

// inside reports whether p is dir or below it; both are clean and absolute.
func inside(p, dir string) bool {
	return dir == "/" || p == dir || strings.HasPrefix(p, dir+"/")
}

// walFiles is the log's files in the archive, by name. A log is a folder of
// files (raft-wal); anything else is moved by no rule here.
func (x *archiveIndex) walFiles() ([]string, error) {
	dir := archiveRaft + "/" + raftlogdir.DefaultName
	var files []string
	for n := range x.names {
		if n == dir || !under(n, dir) {
			continue
		}
		if path.Dir(n) != dir || x.notFile[n] {
			return nil, fmt.Errorf("the backup's %s holds %s, which is not a file of the log: take a new backup of server 0", dir, n)
		}
		// entryName already refused a ".." part. Checked again here, where
		// the name becomes a path on the log's own disk (moveWAL).
		name := path.Base(n)
		if strings.Contains(name, "..") {
			return nil, fmt.Errorf("the backup's %s holds %q, which is not a log file's name: take a new backup of server 0", dir, name)
		}
		files = append(files, name)
	}
	slices.Sort(files)
	return files, nil
}

// known reports a name this bootstrap writes in the log's folder.
func (w walMove) known(name string) bool {
	for _, f := range w.files {
		if name == f || name == walTmp(f) {
			return true
		}
	}
	return false
}

// check is the log's folder before the marker: absent with its parent
// there, or a folder, not a link, that is empty or, when an unfinished run's
// marker names it (ours), holds only that run's files.
func (w walMove) check(root string, ours bool) error {
	disk := filepath.Join(root, w.dir)
	st, err := os.Lstat(disk)
	if errors.Is(err, fs.ErrNotExist) {
		// Made with no parent, the folder would be on this container's own
		// disk: a pod that does not mount the log volume, whose log would be
		// gone with the pod.
		if pst, perr := os.Stat(filepath.Dir(disk)); perr != nil || !pst.IsDir() {
			return refuse(RefusedWALDirUnusable, "SB_RAFT_WAL_DIR=%s: its parent folder %s is not there; mount the log volume where the restore runs, then run it again", w.dir, filepath.Dir(w.dir))
		}
		return nil
	}
	if err != nil {
		return err
	}
	if st.Mode()&fs.ModeSymlink != 0 {
		return refuse(RefusedWALDirUnusable, "SB_RAFT_WAL_DIR=%s is a symbolic link: set it to the folder itself", w.dir)
	}
	if !st.IsDir() {
		return refuse(RefusedWALDirUnusable, "SB_RAFT_WAL_DIR=%s is not a folder", w.dir)
	}
	entries, err := os.ReadDir(disk)
	if err != nil {
		return err
	}
	for _, e := range entries {
		if !ours || !w.known(e.Name()) {
			return refuse(RefusedWALDirNotEmpty, "SB_RAFT_WAL_DIR=%s holds %s, which this restore did not write: the log goes only into an empty folder; empty it (another node's log, or an old one), then run the restore again", w.dir, e.Name())
		}
		if !e.Type().IsRegular() {
			return refuse(RefusedWALDirNotEmpty, "SB_RAFT_WAL_DIR=%s holds %s, which is not a file: remove it by hand, then run the restore again", w.dir, e.Name())
		}
	}
	return nil
}

// moveWAL is step 5b, under the marker. In order, each step on the disk
// before the next relies on it:
//
//  1. a rerun's own files from the run the marker names, and only those,
//     removed from the folder (check allowed nothing else there);
//  2. each file copied in under walTmp, synced, renamed to its name; then
//     the folder synced;
//  3. <raft>/raft-wal renamed to walAside, the Raft folder synced;
//  4. the record <raft>/raft-wal naming the folder (raftlogdir's format),
//     written whole and synced before its rename;
//  5. walAside removed.
//
// A crash between 3 and 4 leaves neither the folder nor the record. The
// marker keeps sandboxd from starting, and raftlogdir.Resolve would refuse
// too: the folder holds a log nothing names. A rerun's restore lays the log
// down again, so every crash ends the same way: run it again.
func (o *BootstrapOptions) moveWAL(root, raftDir string, w walMove) error {
	disk := filepath.Join(root, w.dir)
	src := filepath.Join(raftDir, raftlogdir.DefaultName)
	srcSt, err := os.Lstat(src)
	if err != nil {
		return err
	}
	if !srcSt.IsDir() {
		return fmt.Errorf("%s is not the restored log's folder", src)
	}
	for _, f := range w.files {
		for _, n := range []string{f, walTmp(f)} {
			p := filepath.Join(disk, n)
			st, err := os.Lstat(p)
			if errors.Is(err, fs.ErrNotExist) {
				continue
			}
			if err != nil {
				return err
			}
			if !st.Mode().IsRegular() {
				return fmt.Errorf("%s is not a file", p)
			}
			if err := o.remove(p); err != nil {
				return err
			}
		}
	}

	// 2.
	if !exists(disk) {
		if err := os.Mkdir(disk, srcSt.Mode().Perm()); err != nil {
			return err
		}
		if err := o.own(nil, disk, srcSt); err != nil {
			return err
		}
		if err := o.syncDir(filepath.Dir(disk)); err != nil {
			return err
		}
	}
	for i, f := range w.files {
		if err := o.copyWALFile(filepath.Join(src, f), disk, f, i == 0); err != nil {
			return err
		}
		if i == 0 {
			if err := o.stop("wal-file"); err != nil {
				return err
			}
		}
	}
	if err := o.syncDir(disk); err != nil {
		return err
	}
	if err := o.stop("wal-copied"); err != nil {
		return err
	}

	// 3. A walAside the archive brought would take the folder's place
	// silently: the restore lays the Raft folder down whole, so it is not
	// there unless the backup holds one.
	aside := filepath.Join(raftDir, walAside)
	if exists(aside) {
		return fmt.Errorf("%s is in the way: the backup holds it", aside)
	}
	if err := o.rename(src, aside); err != nil {
		return err
	}
	if err := o.syncDir(raftDir); err != nil {
		return err
	}
	if err := o.stop("wal-aside"); err != nil {
		return err
	}

	// 4.
	raftSt, err := os.Lstat(raftDir)
	if err != nil {
		return err
	}
	if err := o.writeRecord(filepath.Join(raftDir, raftlogdir.LocationFile), w.dir, raftSt); err != nil {
		return err
	}
	if err := o.stop("wal-recorded"); err != nil {
		return err
	}

	// 5.
	for _, f := range w.files {
		if err := o.remove(filepath.Join(aside, f)); err != nil && !errors.Is(err, fs.ErrNotExist) {
			return err
		}
	}
	if err := o.remove(aside); err != nil {
		return err
	}
	if err := o.syncDir(raftDir); err != nil {
		return err
	}
	return o.stop("wal-moved")
}

// copyWALFile copies one log file into dir under walTmp, with the source's
// mode and (as root) its owner, synced, then renames it to name.
func (o *BootstrapOptions) copyWALFile(src, dir, name string, first bool) error {
	in, err := os.OpenFile(src, os.O_RDONLY|syscall.O_NOFOLLOW, 0)
	if err != nil {
		return err
	}
	defer in.Close()
	st, err := in.Stat()
	if err != nil {
		return err
	}
	if !st.Mode().IsRegular() {
		return fmt.Errorf("%s is not a file", src)
	}
	tmp := filepath.Join(dir, walTmp(name))
	out, err := os.OpenFile(tmp, os.O_WRONLY|os.O_CREATE|os.O_EXCL|syscall.O_NOFOLLOW, st.Mode().Perm())
	if err != nil {
		return err
	}
	_, err = io.Copy(out, in)
	if err == nil {
		// The umask narrowed the mode OpenFile gave.
		err = out.Chmod(st.Mode().Perm())
	}
	if err == nil {
		err = o.own(out, tmp, st)
	}
	if err == nil {
		err = o.syncFile(out)
	}
	if cerr := out.Close(); err == nil {
		err = cerr
	}
	if err != nil {
		return err
	}
	if first {
		if err := o.stop("wal-temp"); err != nil {
			return err
		}
	}
	return o.rename(tmp, filepath.Join(dir, name))
}

// writeRecord writes raftlogdir's record (the folder and a line feed) as
// raftlogdir.record does, owned like the Raft folder: in privilege mode
// split sandboxd's user reads it.
func (o *BootstrapOptions) writeRecord(p, dir string, like fs.FileInfo) error {
	tmp := filepath.Join(filepath.Dir(p), "."+filepath.Base(p)+".bootstrap-tmp")
	f, err := os.OpenFile(tmp, os.O_WRONLY|os.O_CREATE|os.O_TRUNC|syscall.O_NOFOLLOW, 0o600)
	if err != nil {
		return err
	}
	_, err = f.WriteString(dir + "\n")
	if err == nil {
		err = o.own(f, tmp, like)
	}
	if err == nil {
		err = o.syncFile(f)
	}
	if cerr := f.Close(); err == nil {
		err = cerr
	}
	if err == nil {
		err = o.rename(tmp, p)
	}
	if err == nil {
		err = o.syncDir(filepath.Dir(p))
	}
	return err
}

// own gives p the owner of like when this runs as root, so the move changes
// no owner (as the restore's own files keep the archive's).
func (o *BootstrapOptions) own(f *os.File, p string, like fs.FileInfo) error {
	if o.euid() != 0 {
		return nil
	}
	st, ok := like.Sys().(*syscall.Stat_t)
	if !ok {
		return nil
	}
	uid, gid := int(st.Uid), int(st.Gid)
	switch {
	case o.chown != nil:
		return o.chown(p, uid, gid)
	case f != nil:
		return f.Chown(uid, gid)
	}
	return os.Lchown(p, uid, gid)
}

func (o *BootstrapOptions) syncFile(f *os.File) error {
	if err := f.Sync(); err != nil {
		return err
	}
	o.note("sync", f.Name())
	return nil
}

// syncDir is syncDir that reports its error: the move's next step relies on
// the folder's entries being on the disk.
func (o *BootstrapOptions) syncDir(dir string) error {
	d, err := os.Open(dir)
	if err != nil {
		return err
	}
	defer d.Close()
	if err := d.Sync(); err != nil {
		return err
	}
	o.note("sync", dir)
	return nil
}

func (o *BootstrapOptions) rename(from, to string) error {
	if err := os.Rename(from, to); err != nil {
		return err
	}
	o.note("rename", from+" -> "+to)
	return nil
}

func (o *BootstrapOptions) remove(p string) error {
	if err := os.Remove(p); err != nil {
		return err
	}
	o.note("remove", p)
	return nil
}
