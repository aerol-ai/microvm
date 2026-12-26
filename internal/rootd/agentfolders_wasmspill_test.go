package rootd

import (
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"testing"

	"golang.org/x/sys/unix"

	"github.com/aerol-ai/microvm/pkg/auditlog"
)

// The WASM audit spill folders privilege mode single left (#2274,
// agentfolders.go shareWasmSpill). Single gives each worker's folder to the
// worker's user, 0700, with its files 0600; split's sandboxd, not root,
// cannot drain them. These tests play the worker and the agent with the
// test user (root is a uid that owns nothing here), and the workers' group
// with one of the test user's other groups where it has one, so the group
// change shows.

// workerGroup is a group of the test user's other than its own, or its own.
func workerGroup(t *testing.T) uint32 {
	t.Helper()
	gs, err := os.Getgroups()
	if err != nil {
		t.Fatal(err)
	}
	for _, g := range gs {
		if g != os.Getgid() && g > 0 {
			return uint32(g)
		}
	}
	return uint32(os.Getgid())
}

// singleSpillMove is selfMove with the test user's files as the WASM
// worker's, root a uid that owns nothing, and the spill root in data.
func singleSpillMove(t *testing.T, data string) AgentFolders {
	t.Helper()
	f := selfMove(t)
	movedFromUID = f.UID + 1
	f.WasmWorkerUID, f.WasmWorkerGID = f.UID, workerGroup(t)
	f.WasmSpillRoot = filepath.Join(data, "audit", auditlog.WorkerSpillDirName)
	f.Dirs = []string{data}
	return f
}

type fileState struct {
	mode     os.FileMode
	uid, gid uint32
}

// states is every entry under dir, by path, with no link followed.
func states(t *testing.T, dir string) map[string]fileState {
	t.Helper()
	out := map[string]fileState{}
	err := filepath.Walk(dir, func(p string, info os.FileInfo, err error) error {
		if err != nil {
			return err
		}
		st := info.Sys().(*syscall.Stat_t)
		out[p] = fileState{mode: info.Mode(), uid: uint32(st.Uid), gid: uint32(st.Gid)}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	return out
}

func spillMkdir(t *testing.T, p string, mode os.FileMode) {
	t.Helper()
	if err := os.MkdirAll(p, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(p, mode); err != nil {
		t.Fatal(err)
	}
}

func TestGiveToAgentSharesSingleWasmSpill(t *testing.T) {
	base := realTemp(t)
	data := filepath.Join(base, "data")
	f := singleSpillMove(t, data)
	root := f.WasmSpillRoot
	spillMkdir(t, root, 0o700)

	// A worker's folder as single makes it: the spill file and its lock.
	own := filepath.Join(root, "sb-0123abc")
	spill, lock := filepath.Join(own, auditlog.SpillFileName), filepath.Join(own, auditlog.LockFileName)
	write(t, spill, `{"result":"allowed"}`+"\n")
	write(t, lock, "")
	// What else a worker could leave there: left as it is.
	outside := filepath.Join(base, "outside")
	write(t, outside, "keep")
	if err := os.Symlink(outside, filepath.Join(own, "link")); err != nil {
		t.Fatal(err)
	}
	write(t, filepath.Join(own, "sub", "deeper"), "x")
	if err := os.Link(outside, filepath.Join(own, "second-name")); err != nil {
		t.Fatal(err)
	}
	if err := unix.Mkfifo(filepath.Join(own, "fifo"), 0o600); err != nil {
		t.Fatal(err)
	}
	spillMkdir(t, filepath.Join(own, "sb-nested"), 0o700)
	// A retired folder and an empty one.
	gone := filepath.Join(root, auditlog.WorkerSpillRetiredPrefix+"w-0123456789abcdef")
	write(t, filepath.Join(gone, auditlog.SpillFileName), "{}\n")
	empty := filepath.Join(root, "w-fedcba9876543210")
	spillMkdir(t, empty, 0o700)
	// Not spill folders: a name the supervisor does not make, and a spill
	// name outside the spill root.
	for _, p := range []string{filepath.Join(root, "not-a-spill-name", "f"), filepath.Join(root, "gone-", "f"),
		filepath.Join(root, "gone-gone-sb-1", "f"), filepath.Join(data, "audit", "sb-0123abc", "f")} {
		write(t, p, "x")
		spillMkdir(t, filepath.Dir(p), 0o700)
	}
	before := states(t, base)

	res, err := GiveToAgent(f)
	if err != nil {
		t.Fatal(err)
	}
	if res.SpillFolders != 3 || res.SpillFiles != 3 || res.SpillLeft != 5 || len(res.SpillErrors) != 0 || res.Changed != 3 {
		t.Fatalf("got %+v; want 3 folders, 3 files, 5 left, changed 3", res)
	}
	after := states(t, base)
	for p, want := range map[string]fileState{
		own:   {os.ModeDir | 0o770, f.UID, f.WasmWorkerGID},
		gone:  {os.ModeDir | 0o770, f.UID, f.WasmWorkerGID},
		empty: {os.ModeDir | 0o770, f.UID, f.WasmWorkerGID},
		spill: {0o640, f.WasmWorkerUID, f.WasmWorkerGID},
		lock:  {0o640, f.WasmWorkerUID, f.WasmWorkerGID},
		filepath.Join(gone, auditlog.SpillFileName): {0o640, f.WasmWorkerUID, f.WasmWorkerGID},
	} {
		if after[p] != want {
			t.Errorf("%s: %+v, want %+v", p, after[p], want)
		}
	}
	changed := map[string]bool{own: true, gone: true, empty: true, spill: true, lock: true, filepath.Join(gone, auditlog.SpillFileName): true}
	for p, st := range before {
		if !changed[p] && after[p] != st {
			t.Errorf("%s changed: %+v, was %+v", p, after[p], st)
		}
	}

	// Again: the folders have split's layout, and nothing changes or is
	// counted (#2274 condition 3).
	again, err := GiveToAgent(f)
	if err != nil {
		t.Fatal(err)
	}
	if again.Changed != 0 || again.SpillFolders != 0 || again.SpillFiles != 0 || again.SpillLeft != 0 || len(again.SpillErrors) != 0 ||
		again.SkippedLinks != 0 || again.SkippedMounts != 0 {
		t.Fatalf("the second walk: %+v; want nothing changed or counted", again)
	}
	if third := states(t, base); len(third) != len(after) {
		t.Fatalf("the second walk changed the tree: %d entries, was %d", len(third), len(after))
	} else {
		for p, st := range after {
			if third[p] != st {
				t.Errorf("the second walk changed %s: %+v, was %+v", p, third[p], st)
			}
		}
	}

	// The worker still appends to its spill file and takes its lock, and
	// the drain takes the lock it never makes (auditlog
	// WithExistingFileLock). As the test user, the files' owner: a run as
	// a worker uid other than the agent's needs root, which this test
	// does not have; the modes above are what that run would rest on.
	w := auditlog.SpillFile{Path: spill, LockPath: lock, Mode: 0o640}
	if err := w.Append([]auditlog.Event{{Result: "allowed", Reason: "after the switch"}}); err != nil {
		t.Fatalf("the worker's append after the walk: %v", err)
	}
	ok, err := auditlog.WithExistingFileLock(lock, func() error { return nil })
	if !ok || err != nil {
		t.Fatalf("the drain's lock after the walk: %v, %v", ok, err)
	}
	raw, err := os.ReadFile(spill)
	if err != nil || !strings.Contains(string(raw), "after the switch") || strings.Count(string(raw), "\n") != 2 {
		t.Fatalf("the spill file: %q, %v", raw, err)
	}
	if st := states(t, own)[spill]; st != (fileState{0o640, f.WasmWorkerUID, f.WasmWorkerGID}) {
		t.Fatalf("after the append the spill file is %+v", st)
	}
}

// Another walk's owners: split's own folder (the agent's) is never
// entered, whatever is in it; root's goes to the agent as any folder of
// root's does; a spill root the settings do not name changes nothing.
func TestGiveToAgentWasmSpillOwners(t *testing.T) {
	for _, tc := range []struct {
		name string
		edit func(f *AgentFolders)
		// want is the folder's and its file's state after the walk; nil:
		// as before.
		agentsFolder bool
		rootsFolder  bool
	}{
		{name: "split's own folder, the agent's", edit: func(f *AgentFolders) { f.WasmWorkerUID = f.UID + 2 }, agentsFolder: true},
		{name: "root's folder", edit: func(f *AgentFolders) { f.WasmWorkerUID = f.UID + 2; movedFromUID = f.UID }, rootsFolder: true},
		{name: "no spill root", edit: func(f *AgentFolders) { f.WasmSpillRoot = "" }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			data := filepath.Join(realTemp(t), "data")
			f := singleSpillMove(t, data)
			tc.edit(&f)
			own := filepath.Join(data, "audit", auditlog.WorkerSpillDirName, "sb-1")
			write(t, filepath.Join(own, auditlog.SpillFileName), "{}\n")
			before := states(t, data)
			res, err := GiveToAgent(f)
			if err != nil || res.SpillFolders != 0 || res.SpillFiles != 0 || res.SpillLeft != 0 || len(res.SpillErrors) != 0 {
				t.Fatalf("got %+v, %v", res, err)
			}
			after := states(t, data)
			for p, st := range before {
				if after[p] != st {
					t.Errorf("%s changed: %+v, was %+v", p, after[p], st)
				}
			}
			if tc.rootsFolder && res.Changed == 0 {
				t.Fatalf("root's folder was not given to the agent: %+v", res)
			}
			if tc.agentsFolder && res.Walked != 4 {
				// data, audit, the spill root, sb-1: not the file in it.
				t.Fatalf("walked %d, want 4: the agent's spill folder was entered", res.Walked)
			}
		})
	}
}

// A file the walk cannot give the workers' group (here a group the test
// user is not in) stops that folder: it stays the worker's, named in
// SpillErrors, and the walk goes on to the next folder and finishes.
func TestGiveToAgentWasmSpillErrors(t *testing.T) {
	if os.Geteuid() == 0 {
		t.Skip("root may give a file any group")
	}
	data := filepath.Join(realTemp(t), "data")
	f := singleSpillMove(t, data)
	f.WasmWorkerGID = notMyGroup(t)
	root := f.WasmSpillRoot
	write(t, filepath.Join(root, "sb-1", auditlog.SpillFileName), "{}\n")
	write(t, filepath.Join(root, "sb-2", auditlog.SpillFileName), "{}\n")
	write(t, filepath.Join(data, "after", "x"), "x")
	before := states(t, data)
	res, err := GiveToAgent(f)
	if err != nil {
		t.Fatal(err)
	}
	if res.SpillFolders != 0 || len(res.SpillErrors) != 2 || !strings.Contains(res.SpillErrors[0], filepath.Join(root, "sb-1")) ||
		!strings.Contains(res.SpillErrors[0], "not permitted") {
		t.Fatalf("got %+v", res)
	}
	after := states(t, data)
	for p, st := range before {
		if after[p] != st {
			t.Errorf("%s changed: %+v, was %+v", p, after[p], st)
		}
	}
}

// notMyGroup is a gid the test user is not in.
func notMyGroup(t *testing.T) uint32 {
	t.Helper()
	gs, err := os.Getgroups()
	if err != nil {
		t.Fatal(err)
	}
	for g := 4242; ; g++ {
		in := g == os.Getgid()
		for _, h := range gs {
			in = in || h == g
		}
		if !in {
			return uint32(g)
		}
	}
}

func TestWasmSpillFolder(t *testing.T) {
	f := AgentFolders{WasmSpillRoot: "/d/audit/wasm-spill"}
	for path, want := range map[string]bool{
		"/d/audit/wasm-spill/sb-abc_1-2":                true,
		"/d/audit/wasm-spill/w-0123456789abcdef":        true,
		"/d/audit/wasm-spill/gone-sb-abc":               true,
		"/d/audit/wasm-spill/gone-w-0123456789abcdef":   true,
		"/d/audit/wasm-spill/gone-":                     false,
		"/d/audit/wasm-spill/gone-gone-sb-abc":          false,
		"/d/audit/wasm-spill/w-0123":                    false,
		"/d/audit/wasm-spill/other":                     false,
		"/d/audit/wasm-spill/sb-abc/sb-def":             false,
		"/d/audit/sb-abc":                               false,
		"/d/audit/wasm-spill":                           false,
		"/elsewhere/audit/wasm-spill/sb-abc":            false,
		"/d/audit/wasm-spill/" + strings.Repeat("x", 3): false,
	} {
		if got := f.wasmSpillFolder(path); got != want {
			t.Errorf("%s: %v, want %v", path, got, want)
		}
	}
	if (AgentFolders{}).wasmSpillFolder("/d/audit/wasm-spill/sb-abc") {
		t.Error("no spill root names a spill folder")
	}
}

func TestWasmSpillSettings(t *testing.T) {
	const def = "/var/lib/sandboxd/audit/wasm-spill"
	for _, tc := range []struct {
		name     string
		env      map[string]string
		root     string
		uid, gid uint32
	}{
		{"sandboxd's defaults", nil, def, 61000, 61000},
		{"its own database folder", map[string]string{"SB_DB_PATH": "/srv/sb/state.db"}, "/srv/sb/audit/wasm-spill", 61000, 61000},
		{"a relative database", map[string]string{"SB_DB_PATH": "state.db"}, "", 0, 0},
		{"another worker", map[string]string{"SB_WASM_WORKER_UID": "62000", "SB_WASM_WORKER_GID": "62001"}, def, 62000, 62001},
		{"a uid that is not a number", map[string]string{"SB_WASM_WORKER_UID": "x"}, "", 0, 0},
		{"a gid that is not a number", map[string]string{"SB_WASM_WORKER_GID": "x"}, "", 0, 0},
		{"root's uid", map[string]string{"SB_WASM_WORKER_UID": "0"}, "", 0, 0},
		{"root's group", map[string]string{"SB_WASM_WORKER_GID": "0"}, "", 0, 0},
		{"the agent's uid", map[string]string{"SB_WASM_WORKER_UID": "65531"}, "", 0, 0},
		{"a uid past MaxInt32", map[string]string{"SB_WASM_WORKER_UID": "2147483648"}, "", 0, 0},
		{"a gid past MaxInt32", map[string]string{"SB_WASM_WORKER_GID": "2147483648"}, "", 0, 0},
	} {
		t.Run(tc.name, func(t *testing.T) {
			root, uid, gid := wasmSpillSettings(func(k string) string { return tc.env[k] }, 65531)
			if root != tc.root || uid != tc.uid || gid != tc.gid {
				t.Fatalf("got %q %d %d, want %q %d %d", root, uid, gid, tc.root, tc.uid, tc.gid)
			}
		})
	}
	f, err := AgentFoldersFromEnv(func(string) string { return "" }, "70000")
	if err != nil || f.WasmSpillRoot != def || f.WasmWorkerUID != 61000 || f.WasmWorkerGID != 61000 {
		t.Fatalf("got %+v, %v", f, err)
	}
	// The cache's settings off and the spill's on: the spill still knows
	// the worker.
	f, err = AgentFoldersFromEnv(func(k string) string {
		return map[string]string{"SB_WASM_COMPILE_CACHE_DIR": "relative"}[k]
	}, "70000")
	if err != nil || f.WasmCacheRoot != "" || f.WasmSpillRoot != def || f.WasmWorkerUID != 61000 {
		t.Fatalf("got %+v, %v", f, err)
	}
}
