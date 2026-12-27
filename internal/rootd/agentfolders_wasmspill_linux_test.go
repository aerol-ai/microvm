//go:build linux

package rootd

import (
	"errors"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"syscall"
	"testing"

	"github.com/aerol-ai/microvm/pkg/auditlog"
)

// The users of a node for TestGiveToAgentWasmSpillAsTheirUsers: the agent,
// a WASM worker, the workers' group, and the worker's own group in
// privilege mode single. None owns anything in the test's container.
const (
	spillAgentUID  = 70001
	spillWorkerUID = 70002
	spillGroupGID  = 70003
	spillSingleGID = 70004
)

// spillChildEnv names the part a re-run test binary plays
// (TestWasmSpillChild).
const spillChildEnv = "AEROLVM_TEST_SPILL_CHILD"

// The walk and what comes after it, with the real users: an agent, a
// worker and the workers' group, all different, as on a node. The tests in
// agentfolders_wasmspill_test.go play all three with the test user, so
// they cannot tell a file given to the agent from one the worker kept. This
// one can, and it appends and locks as the worker's uid and drains as the
// agent's, each in a process of its own that reaches the folder only
// through a descriptor, as a worker does. It needs root, to make files of
// other users and start those processes, so CI (a normal user) skips it;
// it runs in a root Linux container.
func TestGiveToAgentWasmSpillAsTheirUsers(t *testing.T) {
	if os.Geteuid() != 0 {
		t.Skip("needs root: it makes files of other users and runs as them")
	}
	base := realTemp(t)
	data := filepath.Join(base, "data")
	audit := filepath.Join(data, "audit")
	root := filepath.Join(audit, auditlog.WorkerSpillDirName)
	own := filepath.Join(root, "sb-1")
	spill, lock := filepath.Join(own, auditlog.SpillFileName), filepath.Join(own, auditlog.LockFileName)

	// Privilege mode single's layout: sandboxd (root) made the folders
	// down to the spill root, 0700; the worker's folder and its files are
	// the worker's, in its own group, closed to others.
	write(t, spill, `{"result":"allowed","reason":"before the switch"}`+"\n")
	write(t, lock, "")
	for _, p := range []string{own, spill, lock} {
		if err := os.Chown(p, spillWorkerUID, spillSingleGID); err != nil {
			t.Fatal(err)
		}
	}
	// A file of root's in it: not the worker's, so left as it is.
	other := filepath.Join(own, "other")
	write(t, other, "x")
	bin := childBinary(t)

	// The agent cannot drain it: the folder keeps it out.
	runSpillChild(t, bin, "agent-shut-out", spillAgentUID, spillAgentUID, []uint32{spillGroupGID}, root, audit)

	oldUID, oldGID := movedFromUID, movedFromGID
	movedFromUID, movedFromGID = 0, 0
	t.Cleanup(func() { movedFromUID, movedFromGID = oldUID, oldGID })
	f := AgentFolders{Dirs: []string{data}, UID: spillAgentUID, GID: spillAgentUID,
		WasmSpillRoot: root, WasmWorkerUID: spillWorkerUID, WasmWorkerGID: spillGroupGID}
	res, err := GiveToAgent(f)
	if err != nil {
		t.Fatal(err)
	}
	if res.SpillFolders != 1 || res.SpillFiles != 2 || res.SpillLeft != 1 || len(res.SpillErrors) != 0 {
		t.Fatalf("got %+v", res)
	}
	want := map[string]fileState{
		data:  {os.ModeDir | 0o700, spillAgentUID, spillAgentUID},
		audit: {os.ModeDir | 0o700, spillAgentUID, spillAgentUID},
		root:  {os.ModeDir | 0o700, spillAgentUID, spillAgentUID},
		own:   {os.ModeDir | 0o770, spillAgentUID, spillGroupGID},
		spill: {0o640, spillWorkerUID, spillGroupGID},
		lock:  {0o640, spillWorkerUID, spillGroupGID},
		other: {0o600, 0, 0},
	}
	got := states(t, data)
	for p, w := range want {
		if got[p] != w {
			t.Errorf("%s: %+v, want %+v", p, got[p], w)
		}
	}
	// The helper takes the folder as it is now (openSpillFolder).
	if h, err := openSpillFolder(own, root, spillAgentUID, spillGroupGID); err != nil {
		t.Fatalf("the helper refuses the folder: %v", err)
	} else {
		_ = h.Close()
	}
	// Again: nothing changes or is counted.
	if again, err := GiveToAgent(f); err != nil || again.Changed != 0 || again.SpillFolders != 0 || again.SpillFiles != 0 ||
		again.SpillLeft != 0 || len(again.SpillErrors) != 0 {
		t.Fatalf("the second walk: %+v, %v", again, err)
	}

	// The worker appends and takes its lock, as its uid and the workers'
	// group, through the folder the helper hands it.
	runSpillChild(t, bin, "worker", spillWorkerUID, spillGroupGID, nil, own)
	// The agent, in the workers' group, takes the lock, reads both records
	// and claims the segment into the audit folder, as the drain does.
	runSpillChild(t, bin, "agent-drains", spillAgentUID, spillAgentUID, []uint32{spillGroupGID}, root, audit)
	// The worker makes its next segment in the folder, now the agent's.
	runSpillChild(t, bin, "worker", spillWorkerUID, spillGroupGID, nil, own)
	got = states(t, data)
	if got[spill] != (fileState{0o640, spillWorkerUID, spillGroupGID}) {
		t.Fatalf("the worker's new segment: %+v", got[spill])
	}
	if got[filepath.Join(audit, "claimed")] != (fileState{0o640, spillWorkerUID, spillGroupGID}) {
		t.Fatalf("the claimed segment: %+v", got[filepath.Join(audit, "claimed")])
	}
}

// childBinary is a copy of this test binary that the test's other users
// can run: go test builds it in a folder only root can enter.
func childBinary(t *testing.T) string {
	t.Helper()
	dir, err := os.MkdirTemp("", "spill-child-")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(dir) })
	if err := os.Chmod(dir, 0o755); err != nil {
		t.Fatal(err)
	}
	src, err := os.Open(os.Args[0])
	if err != nil {
		t.Fatal(err)
	}
	defer src.Close()
	bin := filepath.Join(dir, "rootd.test")
	dst, err := os.OpenFile(bin, os.O_CREATE|os.O_WRONLY|os.O_EXCL, 0o755)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := io.Copy(dst, src); err != nil {
		t.Fatal(err)
	}
	if err := dst.Close(); err != nil {
		t.Fatal(err)
	}
	return bin
}

// runSpillChild runs part as uid, in group gid and groups, with each of
// dirs open from descriptor 3 on, and fails the test if it fails.
func runSpillChild(t *testing.T, bin, part string, uid, gid uint32, groups []uint32, dirs ...string) {
	t.Helper()
	cmd := exec.Command(bin, "-test.run=^TestWasmSpillChild$", "-test.count=1")
	cmd.Dir = "/"
	cmd.Env = []string{spillChildEnv + "=" + part}
	if groups == nil {
		groups = []uint32{}
	}
	cmd.SysProcAttr = &syscall.SysProcAttr{Credential: &syscall.Credential{Uid: uid, Gid: gid, Groups: groups}}
	for _, d := range dirs {
		h, err := os.Open(d)
		if err != nil {
			t.Fatal(err)
		}
		defer h.Close()
		cmd.ExtraFiles = append(cmd.ExtraFiles, h)
	}
	if out, err := cmd.CombinedOutput(); err != nil || !strings.Contains(string(out), "PASS") {
		t.Fatalf("%s as uid %d: %v\n%s", part, uid, err, out)
	}
}

// TestWasmSpillChild is one part of TestGiveToAgentWasmSpillAsTheirUsers,
// run as another user. Descriptor 3 is the worker's folder for the worker,
// and the spill root for the agent, with the audit folder at 4.
func TestWasmSpillChild(t *testing.T) {
	part := os.Getenv(spillChildEnv)
	if part == "" {
		t.Skip("TestGiveToAgentWasmSpillAsTheirUsers runs it")
	}
	switch part {
	case "agent-shut-out":
		_, err := auditlog.WithExistingFileLock("/proc/self/fd/3/sb-1/"+auditlog.LockFileName, func() error { return nil })
		if !errors.Is(err, os.ErrPermission) {
			t.Fatalf("the agent reached single's folder: %v", err)
		}
	case "worker":
		w := auditlog.SpillFile{Path: "/proc/self/fd/3/" + auditlog.SpillFileName,
			LockPath: "/proc/self/fd/3/" + auditlog.LockFileName, Mode: 0o640}
		if err := w.Append([]auditlog.Event{{Result: "allowed", Reason: "after the switch"}}); err != nil {
			t.Fatal(err)
		}
	case "agent-drains":
		dir := "/proc/self/fd/3/sb-1/"
		ok, err := auditlog.WithExistingFileLock(dir+auditlog.LockFileName, func() error {
			raw, err := os.ReadFile(dir + auditlog.SpillFileName)
			if err != nil {
				return err
			}
			if s := string(raw); strings.Count(s, "\n") != 2 || !strings.Contains(s, "before the switch") || !strings.Contains(s, "after the switch") {
				return errors.New("the segment holds " + s)
			}
			return os.Rename(dir+auditlog.SpillFileName, "/proc/self/fd/4/claimed")
		})
		if !ok || err != nil {
			t.Fatalf("the drain: %v, %v", ok, err)
		}
	default:
		t.Fatalf("no part %q", part)
	}
}
