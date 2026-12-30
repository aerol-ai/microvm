//go:build podproof && linux

package nodeops

// The restore drill's pod reads the node certificate Secret through its
// fsGroup: the files are root's, group 65532, mode 0440, and the pod runs as
// uid and gid 65532 with no capabilities. A test that is not root cannot
// make a file it reads only through its group, so this one runs as root in
// a Linux container: it makes the restore's inputs as the kubelet would,
// then runs the bootstrap again in a child as 65532. Run it with:
//
//	docker run --rm --memory 2g -v "$PWD":/src -w /src golang:1.26.12 \
//	  go test -tags podproof -count=1 -run '^TestPodProof$' -v ./internal/nodeops/
//
// It is behind the podproof tag: `make test` never runs it.

import (
	"encoding/json"
	"errors"
	"io/fs"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
)

const podUID = 65532

type podProofArgs struct{ Input, SHA256, ClusterID, NodeID, Advertise, NodeTLS, Target, RootOnly string }

func TestPodProof(t *testing.T) {
	if os.Getenv("PODPROOF_CHILD") != "" {
		t.Skip("the child runs TestPodProofChild")
	}
	if os.Geteuid() != 0 {
		t.Fatal("run as root in a Linux container: it makes files that only root may make")
	}
	must := func(err error) {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
	}
	// openUp makes p and each folder above it, up to the temp folder,
	// readable by others, as a pod's volumes are reachable to its user.
	openUp := func(p string, mode fs.FileMode) {
		t.Helper()
		must(os.Chmod(p, mode))
		for d := filepath.Dir(p); d != os.TempDir() && d != "/"; d = filepath.Dir(d) {
			must(os.Chmod(d, 0o755))
		}
	}
	b := newCellBackup(t, cellOpts{dbPath: podDB, online: true, noNodeTLS: true, realNodeTLS: true, wal: true})
	base := t.TempDir()
	dst := filepath.Join(base, "target")
	o := walRun(t, b, dst)
	// The target volume is the pod user's.
	must(filepath.WalkDir(dst, func(p string, _ fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		return os.Lchown(p, podUID, podUID)
	}))
	// The Secret as the kubelet mounts it with fsGroup 65532: root's
	// files, group 65532, 0440, in a folder only that group may enter.
	sec := filepath.Join(base, "secret")
	must(os.Mkdir(sec, 0o750))
	must(os.Chown(sec, 0, podUID))
	for _, f := range nodeTLSFiles {
		raw, err := os.ReadFile(filepath.Join(o.NodeTLS, f))
		must(err)
		p := filepath.Join(sec, f)
		must(os.WriteFile(p, raw, 0o440))
		must(os.Chown(p, 0, podUID))
		must(os.Chmod(p, 0o440))
	}
	// A file only root may read: the child must not.
	rootOnly := filepath.Join(base, "root-only")
	must(os.WriteFile(rootOnly, []byte("x"), 0o400))
	// A /tmp the child may not write.
	tmp := filepath.Join(base, "tmp")
	must(os.Mkdir(tmp, 0o555))
	openUp(b.archive, 0o444)
	openUp(dst, 0o755)

	args, err := json.Marshal(podProofArgs{Input: b.archive, SHA256: b.sum, ClusterID: b.clusterID, NodeID: "cell-a-server-0",
		Advertise: "cell-a-server-0.cell-a.new.svc", NodeTLS: sec, Target: dst, RootOnly: rootOnly})
	must(err)
	// go test builds the binary in a folder only root may enter, so the
	// child runs a copy in the folder it may.
	bin, err := os.ReadFile(os.Args[0])
	must(err)
	child := filepath.Join(base, "nodeops.test")
	must(os.WriteFile(child, bin, 0o755))
	must(os.Chmod(child, 0o755))
	cmd := exec.Command(child, "-test.run=^TestPodProofChild$", "-test.v", "-test.count=1")
	cmd.Dir = base
	cmd.Env = append(os.Environ(), "PODPROOF_CHILD="+string(args), "TMPDIR="+tmp)
	cmd.SysProcAttr = &syscall.SysProcAttr{Credential: &syscall.Credential{Uid: podUID, Gid: podUID, Groups: []uint32{podUID}}}
	out, err := cmd.CombinedOutput()
	t.Logf("child:\n%s", out)
	if err != nil || !strings.Contains(string(out), "--- PASS: TestPodProofChild") {
		t.Fatalf("child: %v", err)
	}
	if left, err := os.ReadDir(tmp); err != nil || len(left) != 0 {
		t.Fatalf("the child used /tmp: %v %v", left, err)
	}
	must(filepath.WalkDir(dst, func(p string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		info, err := d.Info()
		if err != nil {
			return err
		}
		if st := info.Sys().(*syscall.Stat_t); st.Uid != podUID || st.Gid != podUID {
			t.Errorf("%s is %d:%d, not the pod user's", p, st.Uid, st.Gid)
		}
		return nil
	}))
}

// TestPodProofChild is TestPodProof's child, as the pod's user.
func TestPodProofChild(t *testing.T) {
	raw := os.Getenv("PODPROOF_CHILD")
	if raw == "" {
		t.Skip("TestPodProof runs it")
	}
	var a podProofArgs
	if err := json.Unmarshal([]byte(raw), &a); err != nil {
		t.Fatal(err)
	}
	status, err := os.ReadFile("/proc/self/status")
	if err != nil {
		t.Fatal(err)
	}
	for _, l := range strings.Split(string(status), "\n") {
		if strings.HasPrefix(l, "Uid:") || strings.HasPrefix(l, "Gid:") || strings.HasPrefix(l, "Groups:") || strings.HasPrefix(l, "CapEff:") {
			t.Log(l)
		}
		if strings.HasPrefix(l, "CapEff:") && strings.Trim(strings.TrimPrefix(l, "CapEff:"), " \t0") != "" {
			t.Fatalf("the child has capabilities: %s", l)
		}
	}
	if os.Geteuid() != podUID || os.Getegid() != podUID {
		t.Fatalf("running as %d:%d", os.Geteuid(), os.Getegid())
	}
	if _, err := os.ReadFile(a.RootOnly); !errors.Is(err, fs.ErrPermission) {
		t.Fatalf("read a root-only file: %v", err)
	} else {
		t.Logf("could not read a root-only file: %v", err)
	}
	for _, f := range nodeTLSFiles {
		info, err := os.Stat(filepath.Join(a.NodeTLS, f))
		if err != nil {
			t.Fatal(err)
		}
		st := info.Sys().(*syscall.Stat_t)
		if st.Uid != 0 || st.Gid != podUID || info.Mode().Perm() != 0o440 {
			t.Fatalf("%s is %d:%d %v, not root's, group %d, 0440", f, st.Uid, st.Gid, info.Mode().Perm(), podUID)
		}
		t.Logf("%s: %v %d:%d", f, info.Mode().Perm(), st.Uid, st.Gid)
	}
	o := BootstrapOptions{Input: a.Input, SHA256: a.SHA256, ClusterID: a.ClusterID, NodeID: a.NodeID, Advertise: a.Advertise,
		NodeTLS: a.NodeTLS, Version: "v0.8.1"}
	o.TargetRoot, o.liveRoot = a.Target, a.Target
	o.getenv = func(k string) string {
		return map[string]string{"SB_DB_PATH": podDB, "SB_RAFT_WAL_DIR": podWAL}[k]
	}
	res, out, err := bootstrap(t, o)
	if err != nil {
		t.Fatalf("bootstrap: %v\n%s", err, out)
	}
	t.Logf("bootstrap ok as %d with no capabilities: raft address %s", podUID, res.RaftAddress)
}
