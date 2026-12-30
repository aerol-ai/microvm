package nodeops

import (
	"io/fs"
	"os"
	"path/filepath"
	"syscall"
	"testing"
)

// A drill restores in a pod like a server's: uid and gid 65532, no
// capabilities, the node certificate Secret's files 0440 (the Secret's
// mode, read through the pod's fsGroup), the Raft log moved to its own
// volume when the backup has it, and a /tmp that is a small emptyDir while
// an archive may be tens of GiB. So the restore chowns nothing, reads the
// Secret as it is mounted, and puts nothing in /tmp: the archive's copy
// goes on the target disk (copyArchive). This runs as a user that is not
// root, as the pod's is: the restore's own chowns follow the real user,
// and the kernel refuses any write to this /tmp.
func TestBootstrapUnderThePodSpec(t *testing.T) {
	if os.Geteuid() == 0 {
		t.Skip("as root the restore keeps the archive's owners; the pod's user is not root")
	}
	for _, tc := range []struct {
		name string
		c    cellOpts
		// moved: the backup's Raft log goes to the log volume, as
		// bootstrap's own copy (own), not the restore's.
		moved bool
	}{
		{name: "an online backup, the certificate from its Secret", c: cellOpts{dbPath: podDB, online: true, noNodeTLS: true, realNodeTLS: true}},
		{name: "a backup with its Raft log, moved to the log volume", c: cellOpts{dbPath: podDB, wal: true}, moved: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			b := newCellBackup(t, tc.c)
			dst := t.TempDir()
			o := walRun(t, b, dst)
			for _, f := range nodeTLSFiles {
				if err := os.Chmod(filepath.Join(o.NodeTLS, f), 0o440); err != nil {
					t.Fatal(err)
				}
			}
			if err := os.Chmod(o.NodeTLS, 0o555); err != nil {
				t.Fatal(err)
			}
			tmp := t.TempDir()
			if err := os.Chmod(tmp, 0o555); err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() {
				_ = os.Chmod(o.NodeTLS, 0o755)
				_ = os.Chmod(tmp, 0o755)
			})
			t.Setenv("TMPDIR", tmp)
			o.euid = func() int { return 65532 }
			o.chown = func(p string, uid, gid int) error {
				t.Errorf("chown %s to %d:%d: the pod's user cannot", p, uid, gid)
				return syscall.EPERM
			}

			if _, out, err := bootstrap(t, o); err != nil {
				t.Fatalf("bootstrap: %v\n%s", err, out)
			}
			if left, err := os.ReadDir(tmp); err != nil || len(left) != 0 {
				t.Fatalf("the restore used /tmp: %v %v", left, err)
			}
			if _, _, disk := podPlaces(dst); tc.moved {
				if moved, err := os.ReadDir(disk); err != nil || len(moved) == 0 {
					t.Fatalf("the log was not moved to %s: %v %v", disk, moved, err)
				}
			}
			// Every restored file is this user's, as the pod's are its user's.
			err := filepath.WalkDir(dst, func(p string, d fs.DirEntry, err error) error {
				if err != nil {
					return err
				}
				info, err := d.Info()
				if err != nil {
					return err
				}
				if st, ok := info.Sys().(*syscall.Stat_t); ok && (int(st.Uid) != os.Getuid()) {
					t.Errorf("%s is %d's", p, st.Uid)
				}
				return nil
			})
			if err != nil {
				t.Fatal(err)
			}
		})
	}
}
