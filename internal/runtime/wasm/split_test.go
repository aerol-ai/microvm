package wasm

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"log/slog"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"testing"

	"github.com/aerol-ai/microvm/pkg/hostproc"
	"github.com/aerol-ai/microvm/pkg/models"
	"github.com/aerol-ai/microvm/pkg/mounts"
	"github.com/aerol-ai/microvm/pkg/wasm/worker"
)

const helperSockets = "/run/aerolvm-rootd/wasm"

// splitDriver is adoptDriver in privilege mode split: workers are the
// helper's, on its sockets, listed through it.
func splitDriver(t *testing.T) (*Driver, *adoptingSupervisor, *adoptingSupervisor, map[string]*socketClient) {
	d, per, res, clients := adoptDriver(t, true)
	d.cfg.HelperSockets = helperSockets
	d.cfg.Worker = worker.Confinement{UID: 61000, GID: shareGID()}
	d.workerCgroup = nil
	return d, per, res, clients
}

func TestSplitSocketsAreTheHelpers(t *testing.T) {
	d, _, _, _ := splitDriver(t)
	if got := d.workerSocketPath("sb-1"); got != helperSockets+"/w-sb-1.sock" {
		t.Fatalf("worker socket %s", got)
	}
	if got := d.workerSocketPath("../x"); got != "" {
		t.Fatalf("worker socket for a bad id %q", got)
	}
	bucket := residentBucketID("", "dig", 128)
	for index, want := range map[int]string{0: helperSockets + "/r-" + bucket + ".sock", 1: helperSockets + "/r-" + bucket + "-2.sock"} {
		sock := d.residentSocketPath(bucket, index)
		if sock != want {
			t.Fatalf("resident socket %d = %s, want %s", index, sock, want)
		}
		if b, i, ok := d.parseResidentSocket(sock); !ok || b != bucket || i != index {
			t.Fatalf("parse %s = %s %d %v", sock, b, i, ok)
		}
	}
	for _, bad := range []string{helperSockets + "/w-" + bucket + ".sock", "/elsewhere/r-" + bucket + ".sock", helperSockets + "/r-x.sock"} {
		if _, _, ok := d.parseResidentSocket(bad); ok {
			t.Fatalf("parsed %s", bad)
		}
	}
	if d.socketsHome() != helperSockets {
		t.Fatalf("sockets home %s", d.socketsHome())
	}
}

// TestSplitAdoptWorkersThroughTheHelper: boot adoption lists the helper's
// hosts, takes a worker on the helper's socket, and stops one elsewhere.
func TestSplitAdoptWorkersThroughTheHelper(t *testing.T) {
	d, _, res, clients := splitDriver(t)
	bucket := residentBucketID("", "dig", 128)
	good := d.residentSocketPath(bucket, 0)
	clients[good] = &socketClient{loaded: map[string]bool{"": true}}
	per := &heldProc{pid: 5}
	stray := &heldProc{pid: 6}
	resident := &heldProc{pid: 7}
	oldStop := stopProcess
	t.Cleanup(func() { stopProcess = oldStop })
	stopProcess = func(p hostproc.Process) bool {
		if hp, ok := p.(*heldProc); ok {
			hp.markStopped()
		}
		return false
	}
	d.SetWorkerLister(func(context.Context) ([]worker.FoundWorker, error) {
		return []worker.FoundWorker{
			{PID: 5, Socket: d.workerSocketPath("sb-a"), Proc: per},
			{PID: 6, Socket: d.cfg.RunDir + "/sockets/sb-b.sock", Proc: stray},
			{PID: 7, Resident: true, Socket: good, Proc: resident},
		}, nil
	})
	report := d.AdoptWorkers(context.Background())
	if report.Workers != 1 || report.ResidentHosts != 1 || report.Stopped != 1 || !stray.wasStopped() || per.wasStopped() {
		t.Fatalf("report %+v stray stopped %v", report, stray.wasStopped())
	}
	if res.adopted[d.residentHostKey(bucket, 0)] != good {
		t.Fatalf("resident adopted %v", res.adopted)
	}
	d.SetWorkerLister(func(context.Context) ([]worker.FoundWorker, error) { return nil, errors.New("helper down") })
	if r := d.AdoptWorkers(context.Background()); r != (AdoptReport{}) {
		t.Fatalf("helper down: %+v", r)
	}
}

// TestSplitHandsFoldersToTheGroup: sandboxd gives a worker's folder to the
// worker's group, setgid and 2770, as it cannot give it to the worker's
// uid.
func TestSplitHandsFoldersToTheGroup(t *testing.T) {
	d, _, _, _ := splitDriver(t)
	work := filepath.Join(d.cfg.RunDir, "sb-1", "work")
	if err := d.ensureWorkDir(work); err != nil {
		t.Fatal(err)
	}
	st, err := os.Stat(work)
	if err != nil {
		t.Fatal(err)
	}
	if st.Mode()&os.ModeSetgid == 0 || st.Mode().Perm() != 0o770 || int(st.Sys().(*syscall.Stat_t).Gid) != shareGID() {
		t.Fatalf("work dir %v gid %d", st.Mode(), st.Sys().(*syscall.Stat_t).Gid)
	}
	// A /work that is there already is handed over the same way.
	if err := os.Chmod(work, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := d.ensureWorkDir(work); err != nil {
		t.Fatal(err)
	}
	if st, _ := os.Stat(work); st.Mode().Perm() != 0o770 {
		t.Fatalf("existing work dir %v", st.Mode())
	}
	// A group sandboxd is not in cannot be given: the error comes back.
	d.cfg.Worker.GID = 4242424
	if err := d.handToWorker(work); err == nil && os.Geteuid() != 0 {
		t.Fatal("a folder went to a group sandboxd is not in")
	}
}

func TestCacheName(t *testing.T) {
	root := "/var/lib/sandboxd/wasm/modules/cache/wazero-compile"
	for dir, want := range map[string]string{
		root + "/owners/operator":               "operator",
		root + "/owners/owner-0123456789abcdef": "owner-0123456789abcdef",
		root + "/slots/0123456789abcdef/cache":  "slots/0123456789abcdef/cache",
		root + "/owners/../../etc":              "",
		"/elsewhere/owners/operator":            "",
		"":                                      "",
		root:                                    "",
	} {
		if got := CacheName(root, dir); got != want {
			t.Errorf("CacheName(%q) = %q, want %q", dir, got, want)
		}
	}
	if CacheName("", root+"/owners/operator") != "" {
		t.Fatal("a name with no root")
	}
}

// TestSplitRecordRoutes: a sandbox record written in split mode names the
// helper's sockets, and boot adoption takes it (the live box found a
// resident sandbox restored instead of adopted, as the record's resident
// socket was read against the run dir).
func TestSplitRecordRoutes(t *testing.T) {
	d, _, _, _ := splitDriver(t)
	bucket := residentBucketID("", "dig", 128)
	for name, tc := range map[string]struct {
		rec  instanceRecord
		want bool
	}{
		"resident":                   {instanceRecord{Socket: d.residentSocketPath(bucket, 1), Resident: true, WorkerKey: d.residentHostKey(bucket, 1)}, true},
		"resident under another key": {instanceRecord{Socket: d.residentSocketPath(bucket, 1), Resident: true, WorkerKey: bucket}, false},
		"resident in the run dir":    {instanceRecord{Socket: filepath.Join(d.cfg.RunDir, "resident", bucket+".sock"), Resident: true, WorkerKey: bucket}, false},
		"its own worker":             {instanceRecord{Socket: d.workerSocketPath("sb-1"), WorkerKey: "sb-1"}, true},
		"another's worker":           {instanceRecord{Socket: d.workerSocketPath("sb-2"), WorkerKey: "sb-1"}, false},
	} {
		if got := d.recordRoutesValid("sb-1", tc.rec, false); got != tc.want {
			t.Errorf("%s: %v, want %v", name, got, tc.want)
		}
	}
}

// TestLentMountPreopens: a mount point the root helper keeps (privilege
// mode split) is a preopen sandboxd does not open: marked lent, and never
// sent to the worker as such (the worker sees a plain preopen).
func TestLentMountPreopens(t *testing.T) {
	pre := preopensFromBinds("/run/w", []mounts.ContainerBind{
		{HostPath: "/var/lib/aerolvm-rootd/mounts/sb-1/0", ContainerPath: "/data", Lent: true},
		{HostPath: "/var/lib/sandboxd/mounts/sb-1/1", ContainerPath: "/old", ReadOnly: true},
	})
	if len(pre) != 3 || pre[0].Lent || !pre[1].Lent || pre[2].Lent || !pre[2].ReadOnly {
		t.Fatalf("preopens %+v", pre)
	}
	raw, err := json.Marshal(pre[1])
	if err != nil || strings.Contains(strings.ToLower(string(raw)), "lent") {
		t.Fatalf("wire %s %v", raw, err)
	}
}

// shareGID is a group this test may give a folder to: its own, or, as
// root, whose gid 0 turns the worker's confinement off, another.
func shareGID() int {
	if g := os.Getgid(); g != 0 {
		return g
	}
	return 4242
}

// TestSplitRefusesAWorkerSingleStarted (#2341): after a switch to privilege
// mode split, a record of a worker privilege mode single started (its
// socket in the run dir) is refused: counted, said, removed, and the
// sandbox is restored in split. A record split wrote, by any release, is
// never taken for one, nor is any record in single mode.
func TestSplitRefusesAWorkerSingleStarted(t *testing.T) {
	bucket := residentBucketID("", "dig", 128)
	slot := "0123456789abcdef0123456789abcdef"
	for _, tc := range []struct {
		name    string
		split   bool
		rec     func(d *Driver) instanceRecord
		refused bool
	}{
		{name: "single's own worker", split: true, refused: true, rec: func(d *Driver) instanceRecord {
			return instanceRecord{Socket: filepath.Join(d.cfg.RunDir, socketsDirName, "sb-1.sock"), WorkerKey: "sb-1"}
		}},
		{name: "single's resident host", split: true, refused: true, rec: func(d *Driver) instanceRecord {
			return instanceRecord{Socket: filepath.Join(d.cfg.RunDir, "resident", bucket+".sock"), WorkerKey: bucket, Resident: true}
		}},
		{name: "single's warm slot", split: true, refused: true, rec: func(d *Driver) instanceRecord {
			return instanceRecord{Socket: filepath.Join(d.cfg.RunDir, "pool", "dig", slot, "worker.sock"), WorkerKey: slot, WarmPool: true}
		}},
		{name: "single's worker of a release with its socket in /work", split: true, refused: true, rec: func(d *Driver) instanceRecord {
			return instanceRecord{Socket: d.legacyWorkerSocketPath("sb-1"), WorkerKey: "sb-1"}
		}},
		{name: "split's own worker, a record with nothing new in it", split: true, rec: func(d *Driver) instanceRecord {
			return instanceRecord{Socket: d.workerSocketPath("sb-1"), WorkerKey: "sb-1"}
		}},
		{name: "split's resident host", split: true, rec: func(d *Driver) instanceRecord {
			return instanceRecord{Socket: d.residentSocketPath(bucket, 0), WorkerKey: d.residentHostKey(bucket, 0), Resident: true}
		}},
		{name: "a socket in neither folder is unusable, not a change", split: true, rec: func(*Driver) instanceRecord {
			return instanceRecord{Socket: "/elsewhere/sb-1.sock", WorkerKey: "sb-1"}
		}},
		{name: "in single, single's own worker is single's", rec: func(d *Driver) instanceRecord {
			return instanceRecord{Socket: d.workerSocketPath("sb-1"), WorkerKey: "sb-1"}
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var d *Driver
			if tc.split {
				d, _, _, _ = splitDriver(t)
			} else {
				d, _, _, _ = adoptDriver(t, true)
			}
			var logs bytes.Buffer
			d.logger = slog.New(slog.NewTextHandler(&logs, nil))
			if err := d.ensureHostDirs(); err != nil {
				t.Fatal(err)
			}
			rec := tc.rec(d)
			rec.SandboxID = "sb-1"
			path := d.instanceRecordPath("sb-1")
			if err := writeFileAtomic(path, rec); err != nil {
				t.Fatal(err)
			}
			before := adoptModeChangedTotal.Value()
			_, _, ok := d.readInstanceRecord("sb-1")
			counted := adoptModeChangedTotal.Value() - before
			_, statErr := os.Stat(path)
			said := strings.Contains(logs.String(), "wasm adopt refused: the privilege mode changed")
			if tc.refused {
				if ok || counted != 1 || !errors.Is(statErr, os.ErrNotExist) || !said ||
					!strings.Contains(logs.String(), "sandbox_id=sb-1") || !strings.Contains(logs.String(), "socket="+rec.Socket) {
					t.Fatalf("ok %v counted %d record %v said %v: %s", ok, counted, statErr, said, logs.String())
				}
				// The record is gone, so the next sandboxd start does not
				// count the sandbox again.
				if _, _, ok := d.readInstanceRecord("sb-1"); ok || adoptModeChangedTotal.Value()-before != 1 {
					t.Fatal("counted twice")
				}
				// AdoptSandbox refuses it, and the caller restores it.
				if err := writeFileAtomic(path, rec); err != nil {
					t.Fatal(err)
				}
				if _, err := d.AdoptSandbox(context.Background(), &models.Sandbox{ID: "sb-1"}, nil); !errors.Is(err, ErrNotAdopted) {
					t.Fatalf("AdoptSandbox: %v", err)
				}
				return
			}
			if counted != 0 || said {
				t.Fatalf("counted %d said %v: %s", counted, said, logs.String())
			}
		})
	}
}

// TestStartedBySingle: only a socket in the run dir is one single
// served; split's helper folder is not, even inside the run dir, nor is a
// folder whose name only starts with the run dir's.
func TestStartedBySingle(t *testing.T) {
	d, _, _, _ := splitDriver(t)
	run := d.cfg.RunDir
	for _, tc := range []struct {
		name, sock, helper string
		want               bool
	}{
		{"a worker socket in the run dir", run + "/.sockets/sb-1.sock", helperSockets, true},
		{"a resident host's socket in the run dir", run + "/resident/b.sock", helperSockets, true},
		{"the helper's folder", helperSockets + "/w-sb-1.sock", helperSockets, false},
		{"the helper's folder inside the run dir", run + "/helper/w-sb-1.sock", run + "/helper", false},
		{"a folder beside the run dir with its name as a prefix", run + "-old/.sockets/sb-1.sock", helperSockets, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			d.cfg.HelperSockets = tc.helper
			if got := d.startedBySingle(instanceRecord{Socket: tc.sock}); got != tc.want {
				t.Fatalf("startedBySingle(%s) = %v, want %v", tc.sock, got, tc.want)
			}
		})
	}
}

// TestRefuseModeChangedRecordNotRemoved: a record that cannot be removed
// is said, and the sandbox is still refused.
func TestRefuseModeChangedRecordNotRemoved(t *testing.T) {
	d, _, _, _ := splitDriver(t)
	var logs bytes.Buffer
	d.logger = slog.New(slog.NewTextHandler(&logs, nil))
	// A folder at the record's name: os.Remove fails on a folder that is
	// not empty.
	path := filepath.Join(t.TempDir(), "sb-1.json")
	if err := os.MkdirAll(filepath.Join(path, "x"), 0o700); err != nil {
		t.Fatal(err)
	}
	d.refuseModeChanged(path, instanceRecord{SandboxID: "sb-1", Socket: "/run/s.sock"})
	if !strings.Contains(logs.String(), "was not removed") || !strings.Contains(logs.String(), "wasm adopt refused") {
		t.Fatalf("logs: %s", logs.String())
	}
	d.logger = nil
	d.refuseModeChanged(path, instanceRecord{SandboxID: "sb-1"})
	if d.startedBySingle(instanceRecord{}) {
		t.Fatal("a record with no socket")
	}
	d.cfg.RunDir = ""
	if d.startedBySingle(instanceRecord{Socket: "/run/s.sock"}) {
		t.Fatal("no run dir")
	}
}
