package nodeops

import (
	"context"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"testing"
	"time"
)

// fakeProc writes one /proc/<pid>/cmdline per entry (argv joined by NULs).
func fakeProc(t *testing.T, procs map[int][]string) string {
	t.Helper()
	root := t.TempDir()
	for pid, argv := range procs {
		dir := filepath.Join(root, strconv.Itoa(pid))
		if err := os.MkdirAll(dir, 0o755); err != nil {
			t.Fatal(err)
		}
		raw := ""
		if len(argv) > 0 {
			raw = strings.Join(argv, "\x00") + "\x00"
		}
		if err := os.WriteFile(filepath.Join(dir, "cmdline"), []byte(raw), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	// Entries that are not processes are skipped.
	if err := os.WriteFile(filepath.Join(root, "uptime"), []byte("1 1"), 0o644); err != nil {
		t.Fatal(err)
	}
	return root
}

func TestPodHostUnitActive(t *testing.T) {
	cases := []struct {
		name  string
		procs map[int][]string
		unit  string
		want  bool
	}{
		{name: "the daemon runs", procs: map[int][]string{1: {"/usr/local/bin/sandboxd"}}, unit: "sandboxd", want: true},
		{name: "maintenance: a holding process only", procs: map[int][]string{1: {"sleep", "infinity"}}, unit: "sandboxd", want: false},
		{name: "the tool itself is not the daemon", procs: map[int][]string{1: {"sleep", "infinity"}, 42: {"sandboxd", "recover-quorum", "--node-id", "s1"}}, unit: "sandboxd", want: false},
		{name: "a wasm helper is not the daemon", procs: map[int][]string{7: {"/usr/local/bin/sandboxd", "--wasm-worker"}}, unit: "sandboxd", want: false},
		{name: "a kernel thread has no cmdline", procs: map[int][]string{2: nil}, unit: "sandboxd", want: false},
		{name: "this process never counts", procs: map[int][]string{99: {"sandboxd"}}, unit: "sandboxd", want: false},
		{name: "another unit", procs: map[int][]string{1: {"sandboxd"}}, unit: "caddy", want: false},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			h := &PodHost{ProcRoot: fakeProc(t, tc.procs), Self: 99}
			if got := h.UnitActive(context.Background(), tc.unit); got != tc.want {
				t.Fatalf("UnitActive = %v, want %v", got, tc.want)
			}
		})
	}
	// The binary says which command lines are its daemon: one started with
	// a flag still counts, the tools and helpers still do not.
	daemon := func(argv []string) bool { return len(argv) == 1 || argv[1] == "--log-json" }
	withFlag := &PodHost{ProcRoot: fakeProc(t, map[int][]string{1: {"sandboxd", "--log-json"}, 2: {"sandboxd", "backup"}}), Self: 99, IsDaemon: daemon}
	if !withFlag.UnitActive(context.Background(), "sandboxd") {
		t.Fatal("a daemon started with a flag read as not running")
	}
	toolOnly := &PodHost{ProcRoot: fakeProc(t, map[int][]string{2: {"sandboxd", "backup"}}), Self: 99, IsDaemon: daemon}
	if toolOnly.UnitActive(context.Background(), "sandboxd") {
		t.Fatal("a tool read as the daemon")
	}
	// An unreadable /proc reads as running, so a tool refuses rather than
	// races a live daemon.
	h := &PodHost{ProcRoot: filepath.Join(t.TempDir(), "missing")}
	if !h.UnitActive(context.Background(), "sandboxd") {
		t.Fatal("unreadable /proc read as not running")
	}
}

func TestPodHostStopStartRefuse(t *testing.T) {
	h := NewPodHost()
	if h.ProcRoot != "/proc" || h.Self != os.Getpid() {
		t.Fatalf("NewPodHost = %+v", h)
	}
	for _, err := range []error{h.StopUnit(context.Background(), "sandboxd"), h.StartUnit(context.Background(), "sandboxd")} {
		if !errors.Is(err, errPodUnit) || !strings.Contains(err.Error(), "aerolvm.io/maintenance") {
			t.Fatalf("err = %v", err)
		}
	}
	// The default root works when unset.
	if (&PodHost{}).UnitActive(context.Background(), "nothing") {
		t.Fatal("unknown unit active")
	}
	_ = InPod() // depends on the machine; both answers are valid here
	if h.StopHint() == "" || !strings.Contains(h.StopHint(), "aerolvm.io/maintenance=true") {
		t.Fatalf("StopHint = %q", h.StopHint())
	}
}

// A pod is a container kubelet made (KUBERNETES_SERVICE_HOST) with no
// systemd. No systemd alone is a plain container or VM, not a server pod.
func TestInPod(t *testing.T) {
	missing := func(string) error { return os.ErrNotExist }
	present := func(string) error { return nil }
	for _, tc := range []struct {
		name    string
		k8s     string
		systemd func(string) error
		want    bool
	}{
		{name: "a server pod", k8s: "10.96.0.1", systemd: missing, want: true},
		{name: "a plain container without systemd", systemd: missing, want: false},
		{name: "a systemd machine", systemd: present, want: false},
		{name: "a systemd machine that is also a kubelet node", k8s: "10.96.0.1", systemd: present, want: false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			env := func(k string) string {
				if k == "KUBERNETES_SERVICE_HOST" {
					return tc.k8s
				}
				return ""
			}
			if got := inPod(env, tc.systemd); got != tc.want {
				t.Fatalf("inPod = %v, want %v", got, tc.want)
			}
		})
	}
}

// recover-quorum in a maintenance pod: with only the holding process it runs
// and writes peers.json; with the daemon still up it refuses, and --start
// is refused before it changes anything, saying to leave maintenance mode
// instead (#2055).
func TestRecoverQuorumInAPod(t *testing.T) {
	n := survivor(t, "")
	running := &PodHost{ProcRoot: fakeProc(t, map[int][]string{1: {"/usr/local/bin/sandboxd"}}), Self: 2}
	if _, _, err := recoverQuorum(t, n, QuorumOptions{NoBackup: true, Host: running}); err == nil || !strings.Contains(err.Error(), "sandboxd is running here") ||
		strings.Contains(err.Error(), "systemctl") || !strings.Contains(err.Error(), "aerolvm.io/maintenance=true") {
		t.Fatalf("with the daemon up: %v", err)
	}
	held := &PodHost{ProcRoot: fakeProc(t, map[int][]string{1: {"sleep", "infinity"}, 2: {"sandboxd", "recover-quorum"}}), Self: 2}
	res, out, err := recoverQuorum(t, n, QuorumOptions{NoBackup: true, Host: held})
	if err != nil || !exists(res.PeersFile) {
		t.Fatalf("in maintenance: %+v %v\n%s", res, err, out)
	}
	// The next steps are a pod's: annotate and kubectl exec, no systemctl.
	if strings.Contains(out, "systemctl") || !strings.Contains(out, "kubectl exec") {
		t.Fatalf("rejoin steps in a pod:\n%s", out)
	}
	written := read(t, res.PeersFile)
	if _, _, err := recoverQuorum(t, n, QuorumOptions{Force: true, Start: true, RaftAddress: "server-1.internal:7000", Host: held}); err == nil ||
		!errors.Is(err, ErrUsage) || !strings.Contains(err.Error(), "aerolvm.io/maintenance-") {
		t.Fatalf("--start in a pod: %v", err)
	}
	if read(t, res.PeersFile) != written || exists(filepath.Join(n.lib, "backups")) {
		t.Fatal("a refused --start rewrote peers.json or took a backup")
	}
}

// treeOf is every file and folder under dir, with each file's body: a run
// that changed nothing leaves it exactly as it found it.
func treeOf(t *testing.T, dir string) map[string]string {
	t.Helper()
	tree := map[string]string{}
	err := filepath.WalkDir(dir, func(p string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		rel, err := filepath.Rel(dir, p)
		if err != nil {
			return err
		}
		if d.IsDir() {
			tree[rel+"/"] = ""
			return nil
		}
		b, err := os.ReadFile(p)
		if err != nil {
			return err
		}
		tree[rel] = string(b)
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	return tree
}

// treeChanges names what differs between two treeOf answers.
func treeChanges(before, after map[string]string) []string {
	var d []string
	for k, v := range after {
		if old, ok := before[k]; !ok {
			d = append(d, "added "+k)
		} else if old != v {
			d = append(d, "changed "+k)
		}
	}
	for k := range before {
		if _, ok := after[k]; !ok {
			d = append(d, "removed "+k)
		}
	}
	sort.Strings(d)
	return d
}

// maintenancePod is a server pod in maintenance mode: the holding process
// and the tool, no daemon (C22).
func maintenancePod(t *testing.T) *PodHost {
	return &PodHost{ProcRoot: fakeProc(t, map[int][]string{1: {"sleep", "infinity"}, 2: {"sandboxd", "recover-quorum"}}), Self: 2}
}

// #2055: in a pod, recover-quorum --start is refused before it changes
// anything: no backup, no peers.json, no Raft folder moved aside. Before,
// it did all of that, then failed at PodHost.StartUnit without the next
// steps, and a second run stopped at its own peers.json. Without --start a
// pod's run does the work and prints a pod's next steps. On a machine
// --start starts sandboxd, as before.
func TestRecoverQuorumStartInAPodChangesNothing(t *testing.T) {
	now := time.Unix(1762500000, 0)
	for _, tc := range []struct {
		name                string
		pod, rejoin, start  bool
		refused             bool     // a usage error, the node left as it was
		want, never         []string // in the output, or in the error when refused
		wantStart, wantWork bool
	}{
		{name: "pod, survivor, --start", pod: true, start: true, refused: true,
			want: []string{"nothing was changed", "Run `sandboxd recover-quorum` without --start", "aerolvm.io/maintenance-"}},
		{name: "pod, rejoin, --start", pod: true, rejoin: true, start: true, refused: true,
			want: []string{"nothing was changed", "Run `sandboxd recover-quorum --rejoin` without --start", "aerolvm.io/maintenance-"}},
		{name: "pod, survivor", pod: true, wantWork: true,
			want:  []string{"aerolvm.io/maintenance- (this server only", "one at a time and only once this node leads", "kubectl exec <server pod> -- sandboxd recover-quorum --rejoin --peers <this server's gossip address, host:7001>\n"},
			never: []string{"systemctl", "start sandboxd on this node only"}},
		{name: "pod, rejoin", pod: true, rejoin: true, wantWork: true,
			want:  []string{"aerolvm.io/maintenance-; it rejoins through gossip"},
			never: []string{"systemctl", "start sandboxd: it rejoins"}},
		{name: "machine, survivor, --start", start: true, wantStart: true, wantWork: true,
			want: []string{"recovery applied", "sudo sandboxd recover-quorum --rejoin --start"}, never: []string{"kubectl"}},
		{name: "machine, rejoin, --start", rejoin: true, start: true, wantStart: true, wantWork: true,
			want: []string{"sandboxd is up"}, never: []string{"kubectl"}},
		{name: "machine, survivor", wantWork: true,
			want:  []string{"start sandboxd on this node only", "one at a time and only once this node leads", "  sudo systemctl disable --now sandboxd-healthcheck.timer && sudo systemctl stop sandboxd-healthcheck.service && sudo systemctl disable --now sandboxd && sudo systemctl reset-failed sandboxd\n  systemctl is-active sandboxd sandboxd-healthcheck.timer   # inactive, twice\n  sudo sandboxd recover-quorum --rejoin --start && sudo systemctl enable --now sandboxd sandboxd-healthcheck.timer && sudo systemctl start sandboxd-healthcheck.service\n  systemctl list-timers sandboxd-healthcheck.timer   # NEXT shows a time\n"},
			never: []string{"kubectl", "systemctl stop sandboxd\n", "disable --now sandboxd-healthcheck.timer sandboxd"}},
		{name: "machine, rejoin", rejoin: true, wantWork: true,
			want: []string{"start sandboxd: it rejoins"}, never: []string{"kubectl"}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			n := survivor(t, "")
			raft := filepath.Join(n.lib, "raft")
			machine := &fakeHost{onStart: func() {
				// sandboxd's Raft setup applies peers.json at boot.
				if !tc.rejoin {
					_ = os.Rename(filepath.Join(raft, peersFile), filepath.Join(raft, fmt.Sprintf("%s.applied.%d", peersFile, now.Unix())))
				}
			}}
			o := QuorumOptions{Rejoin: tc.rejoin, Start: tc.start, Timeout: 5 * time.Second, Host: machine, now: func() time.Time { return now }}
			if tc.pod {
				o.Host = maintenancePod(t)
			}
			before := treeOf(t, n.dir)
			res, out, err := recoverQuorum(t, n, o)
			if tc.refused {
				if err == nil || !errors.Is(err, ErrUsage) || errors.Is(err, errPodUnit) {
					t.Fatalf("err = %v, want a usage error before any change\n%s", err, out)
				}
				for _, s := range tc.want {
					if !strings.Contains(err.Error(), s) {
						t.Errorf("the refusal lacks %q: %v", s, err)
					}
				}
				if d := treeChanges(before, treeOf(t, n.dir)); len(d) > 0 {
					t.Fatalf("a refused --start changed the node: %v", d)
				}
				if out != "" || res != (QuorumResult{}) {
					t.Fatalf("a refused --start did something: %+v\n%s", res, out)
				}
				return
			}
			if err != nil {
				t.Fatalf("recover-quorum: %v\n%s", err, out)
			}
			for _, s := range tc.want {
				if !strings.Contains(out, s) {
					t.Errorf("output lacks %q:\n%s", s, out)
				}
			}
			for _, s := range tc.never {
				if strings.Contains(out, s) {
					t.Errorf("output has %q:\n%s", s, out)
				}
			}
			if got := machine.called("start"); got != tc.wantStart {
				t.Errorf("started sandboxd %v, want %v", got, tc.wantStart)
			}
			switch {
			case tc.rejoin && res.MovedAside == "":
				t.Errorf("the rejoin moved nothing aside: %+v", res)
			case !tc.rejoin && (res.Backup == "" || res.PeersFile == ""):
				t.Errorf("no backup or peers.json: %+v", res)
			case !tc.rejoin && tc.start && res.Applied == "":
				t.Errorf("--start did not wait for the recovery: %+v", res)
			}
		})
	}
}

// #2055, the same for restore: into the node itself, --start in a pod is
// refused before the archive is copied or anything is moved aside. A
// restore into another folder starts nothing, so it goes on.
func TestRestoreStartInAPodChangesNothing(t *testing.T) {
	src := newDefaultNode(t, "SB_API_PORT=9999\n")
	makeDB(t, filepath.Join(src.lib, "state.db"), "x")
	archive := src.backup(t, BackupOptions{}).Output
	for _, tc := range []struct {
		name                string
		pod, start, staging bool
		refused             bool
		want, never         []string
		wantStart           bool
	}{
		{name: "pod, --start", pod: true, start: true, refused: true,
			want: []string{"nothing was changed", "Run `sandboxd restore` without --start", "aerolvm.io/maintenance-"}},
		{name: "pod", pod: true, want: []string{"restored ", "then take this server out of maintenance mode"}, never: []string{"then start sandboxd"}},
		{name: "pod, --start, into another folder", pod: true, start: true, staging: true,
			want: []string{"restored ", "then start sandboxd"}, never: []string{"maintenance"}},
		{name: "machine, --start", start: true, wantStart: true, want: []string{"sandboxd is up"}, never: []string{"kubectl"}},
		{name: "machine", want: []string{"then start sandboxd"}, never: []string{"kubectl"}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			root := t.TempDir()
			// A fresh install's database: a restore moves it aside.
			write(t, filepath.Join(root, "var", "lib", "sandboxd", "state.db"), "fresh")
			target := root
			if tc.staging {
				target = t.TempDir()
			}
			machine := &fakeHost{}
			o := RestoreOptions{Input: archive, TargetRoot: target, liveRoot: root, Start: tc.start, Host: machine, healthPoll: time.Millisecond}
			if tc.pod {
				o.Host = maintenancePod(t)
			}
			if tc.refused {
				// The archive's copy is a temporary file the restore
				// removes again, so the tree below cannot show it: the
				// hook does. The refusal comes before the copy.
				setRestoreHook(t, func(stage, _ string) {
					if stage == "copied" {
						t.Errorf("a refused --start copied the archive first")
					}
				})
			}
			before := treeOf(t, root)
			_, out, err := restore(t, o)
			if tc.refused {
				if err == nil || !errors.Is(err, ErrUsage) || errors.Is(err, errPodUnit) {
					t.Fatalf("err = %v, want a usage error before any change\n%s", err, out)
				}
				for _, s := range tc.want {
					if !strings.Contains(err.Error(), s) {
						t.Errorf("the refusal lacks %q: %v", s, err)
					}
				}
				if d := treeChanges(before, treeOf(t, root)); len(d) > 0 || out != "" {
					t.Fatalf("a refused --start changed the node: %v\n%s", d, out)
				}
				return
			}
			if err != nil {
				t.Fatalf("restore: %v\n%s", err, out)
			}
			for _, s := range tc.want {
				if !strings.Contains(out, s) {
					t.Errorf("output lacks %q:\n%s", s, out)
				}
			}
			for _, s := range tc.never {
				if strings.Contains(out, s) {
					t.Errorf("output has %q:\n%s", s, out)
				}
			}
			if got := machine.called("start"); got != tc.wantStart {
				t.Errorf("started sandboxd %v, want %v", got, tc.wantStart)
			}
		})
	}
}
