package nodeops

import (
	"encoding/json"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"

	"golang.org/x/sys/unix"

	"github.com/aerol-ai/microvm/internal/raftlogdir"
	"github.com/aerol-ai/microvm/internal/rootfolder"
)

// A restore that puts Raft files back may rewind the cell's history. The
// next sandboxd start decides, from the whole restored log, whether the cell
// gets a new generation id (internal/cluster/cell_generation_marker.go); the
// request file tells it to look. This file also tells the operator, before
// sandboxd starts, which case the backup's newest snapshot points to.

// raftSnapshotMeta is the part of a Raft snapshot's meta.json read here
// (hashicorp/raft's FileSnapshotStore layout).
type raftSnapshotMeta struct {
	Index         uint64
	Term          uint64
	Configuration struct {
		Servers []struct {
			// Suffrage 0 is a voter.
			Suffrage int
			ID       string
		}
	}
}

// restoreRequest leaves the request in the restored Raft folder and reads
// that folder's newest snapshot, for the report. The folder is reached as
// every restore write is (walk), and both go through that one handle: a
// link on the way, or one put in the folder's place after the walk, is
// never written or read through (#2169).
func (r *restorer) restoreRequest() (voters []string, ok bool, err error) {
	dir, base, err := r.walk(r.raft+"/"+raftlogdir.RestoreRequestName, false)
	if err != nil {
		return nil, false, err
	}
	defer unix.Close(dir)
	if err := writeFileAt(dir, base, []byte("restored "+r.stamp+"\n"), filepath.Join(r.path(r.raft), base)); err != nil {
		return nil, false, err
	}
	voters, ok = snapshotVotersAt(dir)
	return voters, ok, nil
}

// writeFileAt writes data to base in the folder open as dir: a new 0600
// file beside it, renamed over it, so a link already there is replaced,
// never written through. sandboxd only checks that the request is there
// and then removes it, so it keeps the restore's own user as its owner,
// as the request always had; it is no file of the archive's. shown is its
// path, for errors and the test hook.
func writeFileAt(dir int, base string, data []byte, shown string) error {
	tmp, err := rootfolder.TmpName(base)
	if err != nil {
		return err
	}
	fd, err := unix.Openat(dir, tmp, unix.O_WRONLY|unix.O_CREAT|unix.O_EXCL|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0o600)
	if err != nil {
		return err
	}
	f := os.NewFile(uintptr(fd), filepath.Join(filepath.Dir(shown), tmp))
	renamed := false
	defer func() {
		if !renamed {
			_ = unix.Unlinkat(dir, tmp, 0)
		}
	}()
	_, err = f.Write(data)
	if err == nil && testHookRestore != nil {
		testHookRestore("temp", f.Name())
	}
	if err == nil {
		err = f.Sync()
	}
	if cerr := f.Close(); err == nil {
		err = cerr
	}
	if err != nil {
		return err
	}
	if err := unix.Renameat(dir, tmp, dir, base); err != nil {
		return err
	}
	renamed = true
	return nil
}

// newestSnapshotVoters is the voter ids of the newest snapshot under
// raftDir; ok is false when there is none to read.
func newestSnapshotVoters(raftDir string) (voters []string, ok bool) {
	dir, err := unix.Open(raftDir, unix.O_RDONLY|unix.O_DIRECTORY|unix.O_CLOEXEC, 0)
	if err != nil {
		return nil, false
	}
	defer unix.Close(dir)
	return snapshotVotersAt(dir)
}

// snapshotVotersAt is newestSnapshotVoters for the Raft folder open as
// raft. Below it no link is followed: one in a snapshot's place is
// skipped, as a snapshot that cannot be read is.
func snapshotVotersAt(raft int) (voters []string, ok bool) {
	fd, err := unix.Openat(raft, "snapshots", unix.O_RDONLY|unix.O_DIRECTORY|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0)
	if err != nil {
		return nil, false
	}
	snaps := os.NewFile(uintptr(fd), "snapshots")
	defer snaps.Close()
	names, err := readDirNames(snaps, -1)
	if err != nil {
		return nil, false
	}
	var best *raftSnapshotMeta
	for _, name := range names {
		b, err := readMetaAt(fd, name)
		if err != nil {
			continue
		}
		var m raftSnapshotMeta
		if json.Unmarshal(b, &m) != nil {
			continue
		}
		if best == nil || m.Index > best.Index || (m.Index == best.Index && m.Term > best.Term) {
			best = &m
		}
	}
	if best == nil {
		return nil, false
	}
	for _, s := range best.Configuration.Servers {
		if s.Suffrage == 0 {
			voters = append(voters, s.ID)
		}
	}
	return voters, true
}

// readDirNames is (*os.File).Readdirnames. Tests replace it: a listing
// that fails part way, after some names, cannot be made to happen on a
// real folder, and snapshotVotersAt must not pick from those names.
var readDirNames = (*os.File).Readdirnames

// readMetaAt reads name/meta.json in the folder open as dir, following no
// link: name must be a folder, and meta.json a file in it.
func readMetaAt(dir int, name string) ([]byte, error) {
	sub, err := unix.Openat(dir, name, walkFlags, 0)
	if err != nil {
		return nil, err
	}
	defer unix.Close(sub)
	fd, err := unix.Openat(sub, "meta.json", unix.O_RDONLY|unix.O_NOFOLLOW|unix.O_NONBLOCK|unix.O_CLOEXEC, 0)
	if err != nil {
		return nil, err
	}
	f := os.NewFile(uintptr(fd), "meta.json")
	defer f.Close()
	if st, err := f.Stat(); err != nil || !st.Mode().IsRegular() {
		return nil, fmt.Errorf("%s/meta.json is not a file", name)
	}
	return io.ReadAll(io.LimitReader(f, maxSnapshotMeta))
}

// maxSnapshotMeta bounds what readMetaAt reads: a meta.json holds the
// snapshot's numbers and its Raft configuration, a few KiB even for a
// large cell.
const maxSnapshotMeta = 1 << 20

// reportRestoredGeneration prints which case the restored Raft files point
// to: voters and ok are their newest snapshot's (newestSnapshotVoters).
// node is the restored node's settings. A one-voter backup on a node whose
// settings name peers to join is the split-brain case (design note 1.3,
// P3-11): a loud warning, not a refusal (--force is already required).
func reportRestoredGeneration(out, errOut io.Writer, voters []string, ok bool, node Node, bootstrapPeers string) {
	switch {
	case !ok:
		fmt.Fprintln(out, "the restored Raft log has no snapshot to read: when sandboxd starts it decides whether the cell gets a new generation id")
		return
	case len(voters) == 1 && voters[0] == node.NodeID:
		fmt.Fprintln(out, "this node is the only voter in the restored Raft configuration: when sandboxd starts, the cell gets a new generation id and every node reloads its copy of the cell's state (setup/runbooks/backup-restore.md)")
	default:
		fmt.Fprintf(out, "the restored Raft configuration has %d voters, not this node alone: sandboxd treats it as a restore into a live cell, and the cell keeps its generation id\n", len(voters))
		return
	}
	var others []string
	for _, p := range strings.Split(bootstrapPeers, ",") {
		if p = strings.TrimSpace(p); p != "" {
			others = append(others, p)
		}
	}
	if len(others) > 0 {
		fmt.Fprintf(errOut, "WARNING: this node's settings list peers to join (SB_BOOTSTRAP_PEERS=%s), but the backup's Raft configuration has one voter, this node. "+
			"If those servers still run this cell, starting sandboxd here splits the cell into two. Restore only when the cell's other servers are gone, as setup/runbooks/backup-restore.md says.\n",
			strings.Join(others, ","))
	}
}
