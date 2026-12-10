package nodeupgrade

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"reflect"
	"regexp"
	"slices"
	"strings"
	"syscall"
	"testing"

	"github.com/aerol-ai/microvm/internal/rootd"
	"github.com/aerol-ai/microvm/pkg/upgradewire"
)

// fcSet is one set of the four Firecracker files.
type fcSet struct{ firecracker, jailer, kernel, config []byte }

func newFCSet(tag string) fcSet {
	return fcSet{
		firecracker: []byte("firecracker " + tag + "\n"),
		jailer:      []byte("jailer " + tag + "\n"),
		kernel:      []byte("vmlinux " + tag + "\n"),
		config:      []byte("CONFIG_VMGENID=y # " + tag + "\n"),
	}
}

func (s fcSet) byRole() map[string][]byte {
	return map[string][]byte{roleFirecracker: s.firecracker, roleJailer: s.jailer, roleKernel: s.kernel, roleKernelConfig: s.config}
}

// fcRoles in swap order.
var fcRoles = []string{roleFirecracker, roleJailer, roleKernelConfig, roleKernel}

// pinned makes s a set an AerolVM release installed, as an earlier pin.
func pinned(t *testing.T, sets ...fcSet) {
	t.Helper()
	orig := previousFirecrackerPins
	t.Cleanup(func() { previousFirecrackerPins = orig })
	previousFirecrackerPins = nil
	for _, s := range sets {
		previousFirecrackerPins = append(previousFirecrackerPins, FirecrackerPin{Arch: "amd64",
			FirecrackerSHA256: sum(s.firecracker), JailerSHA256: sum(s.jailer),
			KernelSHA256: sum(s.kernel), KernelConfigSHA256: sum(s.config)})
	}
}

// withFirecracker gives the rig's node Firecracker on KVM, its files laid
// out as install.sh lays them out, with installed (nil: none yet) at
// install.sh's modes.
func (r *rig) withFirecracker(installed *fcSet) *rig {
	r.t.Helper()
	r.paths.Firecracker = filepath.Join(r.dir, "usr-local-bin", "firecracker")
	r.paths.Jailer = filepath.Join(r.dir, "usr-local-bin", "jailer")
	r.paths.Kernel = filepath.Join(r.dir, "usr-local-lib-aerolvm-firecracker", "vmlinux")
	for _, d := range []string{filepath.Dir(r.paths.Firecracker), filepath.Dir(r.paths.Kernel)} {
		if err := os.MkdirAll(d, 0o755); err != nil {
			r.t.Fatal(err)
		}
	}
	r.u.Paths = r.paths
	if installed != nil {
		for role, data := range installed.byRole() {
			writeMode(r.t, r.u.rolePath(role), data, defaultMode(role))
		}
	}
	return r
}

func writeMode(t *testing.T, path string, data []byte, mode os.FileMode) {
	t.Helper()
	writeFile(t, path, data)
	if err := os.Chmod(path, mode); err != nil {
		t.Fatal(err)
	}
}

// withFC adds a release's Firecracker files to a request under the names
// release.yml gives them, for roles (all four when none is named).
func (r *rig) withFC(req Request, set fcSet, roles ...string) Request {
	r.t.Helper()
	if len(roles) == 0 {
		roles = fcRoles
	}
	names := FirecrackerAssets("amd64")
	for _, role := range roles {
		data := set.byRole()[role]
		writeFile(r.t, filepath.Join(req.From, names[role]), data)
		req.SHA256[names[role]] = sum(data)
	}
	return req
}

// assertFC checks each role's installed file: want[role] (nil: no file).
func (r *rig) assertFC(want map[string][]byte) {
	r.t.Helper()
	for role, data := range want {
		path := r.u.rolePath(role)
		got, err := os.ReadFile(path)
		if data == nil {
			if !os.IsNotExist(err) {
				r.t.Fatalf("%s: %q, %v; want no file", path, got, err)
			}
			continue
		}
		if err != nil || string(got) != string(data) {
			r.t.Fatalf("%s = %q, %v; want %q", path, got, err, data)
		}
	}
}

func modeOf(t *testing.T, path string) os.FileMode {
	t.Helper()
	fi, err := os.Lstat(path)
	if err != nil {
		t.Fatal(err)
	}
	return fi.Mode()
}

// swapLog records the order apply swaps files in.
func (r *rig) swapLog() *[]string {
	var got []string
	r.u.hook = func(p string) {
		if role, ok := strings.CutPrefix(p, "swapped:"); ok {
			got = append(got, role)
		}
	}
	return &got
}

// §4.6: each of the four files is swapped like the other binaries, after
// Caddy and before sandboxd, the replaced file kept as .prev; a file the
// node lacks is installed at install.sh's mode; a file already the
// release's is left alone.
func TestFirecrackerFilesSwapAndKeepPrev(t *testing.T) {
	old, next := newFCSet("v1.15.1"), newFCSet("v1.18.0")
	for _, tc := range []struct {
		name      string
		installed *fcSet
		wantSwaps []string
		wantPrev  bool
	}{
		{"AerolVM's files are replaced", &old, []string{roleToolboxd, roleCaddy, roleFirecracker, roleJailer, roleKernelConfig, roleKernel, roleSandboxd}, true},
		{"missing files are installed", nil, []string{roleToolboxd, roleCaddy, roleFirecracker, roleJailer, roleKernelConfig, roleKernel, roleSandboxd}, false},
		{"the release's files stay", &next, []string{roleToolboxd, roleCaddy, roleSandboxd}, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			pinned(t, old)
			r := newRig(t, newRelease("v0.6.11")).withFirecracker(tc.installed)
			swaps := r.swapLog()
			req := r.withFC(r.from(newRelease("v0.6.12")), next)
			st, err := r.u.Run(context.Background(), req)
			if err != nil || st.Result != ResultUpgraded {
				t.Fatalf("%+v, %v\n%s", st, err, r.out)
			}
			if !slices.Equal(*swaps, tc.wantSwaps) {
				t.Fatalf("swapped %v, want %v", *swaps, tc.wantSwaps)
			}
			r.assertInstalled(newRelease("v0.6.12"), newRelease("v0.6.12").caddy)
			r.assertFC(next.byRole())
			for role, data := range old.byRole() {
				path := r.u.rolePath(role)
				if got := modeOf(t, path).Perm(); got != defaultMode(role) {
					t.Errorf("%s mode %o, want %o", path, got, defaultMode(role))
				}
				prev, err := os.ReadFile(path + ".prev")
				switch {
				case tc.wantPrev && string(prev) != string(data):
					t.Errorf("%s.prev = %q, %v; want the replaced file", path, prev, err)
				case !tc.wantPrev && !os.IsNotExist(err):
					t.Errorf("%s.prev exists: %q", path, prev)
				}
			}
			if len(st.KeptFiles()) != 0 {
				t.Fatalf("kept %v", st.KeptFiles())
			}
		})
	}
}

// The plan's rule for an upgrade from a release without the new assets: no
// asset means nothing of Firecracker's is touched, and no failure. A node
// that runs no Firecracker on KVM, or whose folder for them is missing,
// skips the assets a release ships, with the other file of the pair.
func TestFirecrackerFilesAreOptional(t *testing.T) {
	old, next := newFCSet("v1.15.1"), newFCSet("v1.18.0")
	for _, tc := range []struct {
		name    string
		node    func(r *rig)
		withFC  bool
		wantLog string
		swapped []string // the roles that get the release's file
	}{
		{name: "a release without them", node: func(*rig) {}},
		{name: "a node without Firecracker", withFC: true, wantLog: "this node runs no Firecracker on the KVM backend", node: func(r *rig) {
			r.u.Paths.Firecracker, r.u.Paths.Jailer, r.u.Paths.Kernel = "", "", ""
		}},
		{name: "a missing kernel folder", withFC: true, wantLog: "the kernel_config folder", node: func(r *rig) {
			r.u.Paths.Kernel = filepath.Join(r.dir, "no-such-folder", "vmlinux")
		}, swapped: []string{roleFirecracker, roleJailer}},
		{name: "a relative jailer path", withFC: true, wantLog: `the jailer path "jailer" is not a clean absolute path`, node: func(r *rig) {
			r.u.Paths.Jailer = "jailer"
		}, swapped: []string{roleKernelConfig, roleKernel}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			pinned(t, old)
			r := newRig(t, newRelease("v0.6.11")).withFirecracker(&old)
			// Where install.sh put the files, before the case moves the
			// node's settings.
			paths := map[string]string{}
			for _, role := range fcRoles {
				paths[role] = r.u.rolePath(role)
			}
			tc.node(r)
			req := r.from(newRelease("v0.6.12"))
			if tc.withFC {
				req = r.withFC(req, next)
			}
			st, err := r.u.Run(context.Background(), req)
			if err != nil || st.Result != ResultUpgraded {
				t.Fatalf("%+v, %v\n%s", st, err, r.out)
			}
			r.assertInstalled(newRelease("v0.6.12"), newRelease("v0.6.12").caddy)
			if !strings.Contains(r.out.String(), tc.wantLog) {
				t.Fatalf("log lacks %q:\n%s", tc.wantLog, r.out)
			}
			for _, role := range fcRoles {
				want := old.byRole()[role]
				if slices.Contains(tc.swapped, role) {
					want = next.byRole()[role]
				}
				if got := readFile(t, paths[role]); got != string(want) {
					t.Errorf("%s = %q, want %q", paths[role], got, want)
				}
			}
			var recorded []string
			for _, f := range st.Files {
				if isFirecrackerRole(f.Role) {
					recorded = append(recorded, f.Role)
				}
			}
			slices.Sort(recorded)
			want := slices.Clone(tc.swapped)
			slices.Sort(want)
			if !slices.Equal(recorded, want) {
				t.Fatalf("the record names %v, want %v", recorded, want)
			}
		})
	}
}

// The replace rule: an installed file whose SHA-256 is no AerolVM pin, or
// that is not a plain file, is the operator's own. It is kept with the
// other file of its pair, logged, and named in the record and the API's
// answer; the other pair and the other binaries still upgrade.
func TestFirecrackerOwnFileIsKeptAndReported(t *testing.T) {
	old, next := newFCSet("v1.15.1"), newFCSet("v1.18.0")
	own := []byte("a firecracker this node built itself\n")
	for _, tc := range []struct {
		name     string
		make     func(r *rig)
		ownRoles []string // the files that are the operator's own
		keptWith []string // the files kept because their pair is
	}{
		{"own firecracker", func(r *rig) { writeMode(t, r.paths.Firecracker, own, 0o755) }, []string{roleFirecracker}, []string{roleJailer}},
		{"own jailer", func(r *rig) { writeMode(t, r.paths.Jailer, own, 0o755) }, []string{roleJailer}, []string{roleFirecracker}},
		{"own kernel", func(r *rig) { writeMode(t, r.paths.Kernel, own, 0o644) }, []string{roleKernel}, []string{roleKernelConfig}},
		{"own kernel config", func(r *rig) { writeMode(t, r.paths.Kernel+".config", own, 0o644) }, []string{roleKernelConfig}, []string{roleKernel}},
		{"a link, even to a pinned file", func(r *rig) {
			target := filepath.Join(r.dir, "opt-firecracker")
			writeMode(t, target, old.firecracker, 0o755)
			if err := os.Remove(r.paths.Firecracker); err != nil {
				t.Fatal(err)
			}
			if err := os.Symlink(target, r.paths.Firecracker); err != nil {
				t.Fatal(err)
			}
		}, []string{roleFirecracker}, []string{roleJailer}},
		{"both pairs", func(r *rig) {
			writeMode(t, r.paths.Jailer, own, 0o755)
			writeMode(t, r.paths.Kernel, own, 0o644)
		}, []string{roleJailer, roleKernel}, []string{roleFirecracker, roleKernelConfig}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			pinned(t, old)
			r := newRig(t, newRelease("v0.6.11")).withFirecracker(&old)
			tc.make(r)
			before := map[string][]byte{}
			for _, role := range fcRoles {
				before[role], _ = os.ReadFile(r.u.rolePath(role))
			}
			req := r.withFC(r.from(newRelease("v0.6.12")), next)
			st, err := r.u.Run(context.Background(), req)
			if err != nil || st.Result != ResultUpgraded {
				t.Fatalf("%+v, %v\n%s", st, err, r.out)
			}
			r.assertInstalled(newRelease("v0.6.12"), newRelease("v0.6.12").caddy)

			want := map[string][]byte{}
			var wantKept []string
			for _, role := range fcRoles {
				switch {
				case slices.Contains(tc.ownRoles, role) || slices.Contains(tc.keptWith, role):
					want[role] = before[role]
					wantKept = append(wantKept, r.u.rolePath(role))
					if _, err := os.Lstat(r.u.rolePath(role) + ".prev"); !os.IsNotExist(err) {
						t.Errorf("a kept %s got a .prev", role)
					}
				default:
					want[role] = next.byRole()[role]
				}
			}
			r.assertFC(want)
			if tc.name == "a link, even to a pinned file" && modeOf(t, r.paths.Firecracker)&os.ModeSymlink == 0 {
				t.Fatal("the operator's link was replaced by a file")
			}
			slices.Sort(wantKept)
			got := st.KeptFiles()
			slices.Sort(got)
			if !slices.Equal(got, wantKept) {
				t.Fatalf("kept %v, want %v", got, wantKept)
			}
			resp := toResponse(st)
			slices.Sort(resp.Kept)
			if !slices.Equal(resp.Kept, wantKept) {
				t.Fatalf("the API answer names %v, want %v", resp.Kept, wantKept)
			}
			for _, role := range tc.ownRoles {
				if !strings.Contains(r.out.String(), "keeping "+r.u.rolePath(role)+": ") {
					t.Fatalf("no log line for the kept %s:\n%s", role, r.out)
				}
			}
			for _, role := range tc.keptWith {
				if !strings.Contains(r.out.String(), "keeping "+r.u.rolePath(role)+" too: it goes with "+pairOf(role)) {
					t.Fatalf("no log line for %s, kept with its pair:\n%s", role, r.out)
				}
			}
			// The record keeps the reason, so `-o json` and the next
			// upgrade see it.
			saved, err := LoadState(r.paths.StateDir, st.Op)
			if err != nil || !slices.Equal(func() []string { k := saved.KeptFiles(); slices.Sort(k); return k }(), wantKept) {
				t.Fatalf("saved record kept %v, %v", saved.KeptFiles(), err)
			}
		})
	}
	t.Run("only the node's own files differ: a noop", func(t *testing.T) {
		pinned(t, old)
		r := newRig(t, newRelease("v0.6.12")).withFirecracker(&old)
		writeMode(t, r.paths.Firecracker, own, 0o755)
		writeMode(t, r.paths.Kernel, own, 0o644)
		st, err := r.u.Run(context.Background(), r.withFC(r.from(newRelease("v0.6.12")), next))
		if err != nil || st.Result != ResultNoop || len(st.KeptFiles()) != 4 {
			t.Fatalf("%+v, %v\n%s", st, err, r.out)
		}
		r.never("stop sandboxd")
	})
}

// firecracker goes with jailer, and the kernel with its config: a request
// that names one without the other is refused before anything happens.
func TestFirecrackerPairsGoTogether(t *testing.T) {
	names := FirecrackerAssets("amd64")
	for _, tc := range []struct {
		files []string
		want  string // "" passes
	}{
		{[]string{roleFirecracker, roleJailer, roleKernel, roleKernelConfig}, ""},
		{[]string{roleFirecracker, roleJailer}, ""},
		{[]string{roleKernel, roleKernelConfig}, ""},
		{[]string{roleFirecracker}, "names firecracker_linux_amd64 but no jailer file"},
		{[]string{roleJailer}, "names jailer_linux_amd64 but no firecracker file"},
		{[]string{roleKernel}, "names firecracker-kernel_linux_amd64 but no kernel_config file"},
		{[]string{roleKernelConfig, roleFirecracker, roleJailer}, "names firecracker-kernel_linux_amd64.config but no kernel file"},
	} {
		req := Request{Version: "v0.6.12", SHA256: map[string]string{
			"sandboxd_linux_amd64": strings.Repeat("a", 64), "toolboxd_linux_amd64": strings.Repeat("b", 64)}}
		for _, role := range tc.files {
			req.SHA256[names[role]] = strings.Repeat("c", 64)
		}
		_, err := req.validate("linux", "amd64")
		if tc.want == "" {
			if err != nil {
				t.Errorf("%v: %v", tc.files, err)
			}
			continue
		}
		if !errors.Is(err, ErrUsage) || !strings.Contains(err.Error(), tc.want) {
			t.Errorf("%v: %v, want a usage error naming %q", tc.files, err, tc.want)
		}
	}
}

// A crash between the two files of a pair, or after both, before sandboxd:
// boot recovery puts back every file swapped, so the node never runs a new
// firecracker with an old jailer or a new kernel with an old config.
func TestFirecrackerBootRecoveryNeverSplitsAPair(t *testing.T) {
	old, next := newFCSet("v1.15.1"), newFCSet("v1.18.0")
	for _, point := range []string{"swapped:" + roleFirecracker, "swapped-unrecorded:" + roleJailer, "swapped:" + roleKernelConfig, "swapped:" + roleKernel} {
		t.Run(point, func(t *testing.T) {
			pinned(t, old)
			r := newRig(t, newRelease("v0.6.11")).withFirecracker(&old)
			req := r.withFC(r.from(newRelease("v0.6.12")), next)
			crashAt(t, r, req, point, "")
			res, err := Recover(context.Background(), r.paths, r.host, r.out)
			if err != nil || len(res) != 1 || res[0].Err != nil || res[0].Result != ResultRevertedAtBoot {
				t.Fatalf("%+v, %v\n%s", res, err, r.out)
			}
			r.assertFC(old.byRole())
			r.assertInstalled(newRelease("v0.6.11"), newRelease("v0.6.11").caddy)
			for _, role := range fcRoles {
				if got := modeOf(t, r.u.rolePath(role)).Perm(); got != defaultMode(role) {
					t.Errorf("%s put back at mode %o", role, got)
				}
			}
		})
	}
}

// Each swapped file keeps the owner and mode of the file it replaces (an
// operator's 0700 jailer stays 0700), and its .prev keeps them too, so a
// rollback puts back the same file the node had.
func TestFirecrackerSwapKeepsOwnerAndMode(t *testing.T) {
	old, next := newFCSet("v1.15.1"), newFCSet("v1.18.0")
	pinned(t, old)
	r := newRig(t, newRelease("v0.6.11")).withFirecracker(&old)
	modes := map[string]os.FileMode{roleFirecracker: 0o750, roleJailer: 0o700, roleKernel: 0o600, roleKernelConfig: 0o640}
	// A group of this user's other than the file's own: a chown a user may
	// make, which shows the group is carried over, not just left alone.
	gid := otherGroup(t, r.paths.Jailer)
	for role, m := range modes {
		if err := os.Chmod(r.u.rolePath(role), m); err != nil {
			t.Fatal(err)
		}
	}
	if gid >= 0 {
		if err := os.Chown(r.paths.Jailer, -1, gid); err != nil {
			t.Fatal(err)
		}
	}
	owners := map[string][2]uint32{}
	for _, role := range fcRoles {
		owners[role] = ownerOf(t, r.u.rolePath(role))
	}
	if _, err := r.u.Run(context.Background(), r.withFC(r.from(newRelease("v0.6.12")), next)); err != nil {
		t.Fatalf("%v\n%s", err, r.out)
	}
	r.assertFC(next.byRole())
	check := func(when string) {
		t.Helper()
		for role, m := range modes {
			path := r.u.rolePath(role)
			for _, p := range []string{path, path + ".prev"} {
				if got := modeOf(t, p); got != m {
					t.Errorf("%s: %s mode %v, want %v", when, p, got, m)
				}
				if got := ownerOf(t, p); got != owners[role] {
					t.Errorf("%s: %s owner %v, want %v", when, p, got, owners[role])
				}
			}
		}
	}
	check("after the upgrade")
	if _, err := r.u.Run(context.Background(), Request{Version: "v0.6.11", Rollback: true}); err != nil {
		t.Fatalf("rollback: %v\n%s", err, r.out)
	}
	r.assertFC(old.byRole())
	check("after the rollback")
}

// otherGroup is a group this user is in other than path's, or -1.
func otherGroup(t *testing.T, path string) int {
	t.Helper()
	groups, err := os.Getgroups()
	if err != nil {
		return -1
	}
	cur := int(ownerOf(t, path)[1])
	for _, g := range groups {
		if g != cur {
			return g
		}
	}
	return -1
}

func ownerOf(t *testing.T, path string) [2]uint32 {
	t.Helper()
	fi, err := os.Lstat(path)
	if err != nil {
		t.Fatal(err)
	}
	st := fi.Sys().(*syscall.Stat_t)
	return [2]uint32{st.Uid, st.Gid}
}

// In privilege mode split the root helper runs only a firecracker and
// jailer that are root's plain files no one else can write, in folders
// only root writes (internal/rootd checkRootBinaryFile; the test's user
// stands in for root, as there), and boots only such a kernel. Every file
// the upgrade swaps in passes that rule, as written; a folder others can
// write is refused before anything stops.
func TestFirecrackerSplitFilesPassTheRootHelpersRule(t *testing.T) {
	old, next := newFCSet("v1.15.1"), newFCSet("v1.18.0")
	t.Run("swapped files pass", func(t *testing.T) {
		pinned(t, old)
		r := splitRig(t, newRelease("v0.6.11"), nil).withFirecracker(&old)
		for _, role := range fcRoles {
			if _, err := rootd.CheckRootBinaryFile(r.u.rolePath(role)); err != nil {
				t.Fatalf("the rig's own %s fails the rule: %v", role, err)
			}
		}
		if _, err := r.u.Run(context.Background(), r.withFC(r.from(newRelease("v0.6.12")), next)); err != nil {
			t.Fatalf("%v\n%s", err, r.out)
		}
		r.assertFC(next.byRole())
		for _, role := range fcRoles {
			path := r.u.rolePath(role)
			if got, err := rootd.CheckRootBinaryFile(path); err != nil || got != path {
				t.Errorf("%s: %q, %v", role, got, err)
			}
		}
		if _, err := r.u.Run(context.Background(), Request{Version: "v0.6.11", Rollback: true}); err != nil {
			t.Fatalf("rollback: %v\n%s", err, r.out)
		}
		r.assertFC(old.byRole())
		for _, role := range fcRoles {
			if _, err := rootd.CheckRootBinaryFile(r.u.rolePath(role)); err != nil {
				t.Errorf("%s after the rollback: %v", role, err)
			}
		}
	})
	for _, tc := range []struct {
		name string
		bad  func(r *rig) string
		want string
	}{
		{"a folder others can write", func(r *rig) string {
			d := filepath.Dir(r.paths.Firecracker)
			if err := os.Chmod(d, 0o777); err != nil {
				t.Fatal(err)
			}
			return d
		}, "can be written by others"},
		{"a link to the kernel folder", func(r *rig) string {
			real := filepath.Join(r.dir, "real-kernel-folder")
			if err := os.Rename(filepath.Dir(r.paths.Kernel), real); err != nil {
				t.Fatal(err)
			}
			if err := os.Symlink(real, filepath.Dir(r.paths.Kernel)); err != nil {
				t.Fatal(err)
			}
			return filepath.Dir(r.paths.Kernel)
		}, "is a link"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			pinned(t, old)
			r := splitRig(t, newRelease("v0.6.11"), nil).withFirecracker(&old)
			dir := tc.bad(r)
			st, err := r.u.Run(context.Background(), r.withFC(r.from(newRelease("v0.6.12")), next))
			if err == nil || !strings.Contains(err.Error(), "privilege mode split") || !strings.Contains(err.Error(), tc.want) || st.Phase != PhaseFailed {
				t.Fatalf("%v (%+v), want a refusal naming %s", err, st, dir)
			}
			r.never("stop sandboxd")
			r.assertFC(old.byRole())
			r.assertInstalled(newRelease("v0.6.11"), newRelease("v0.6.11").caddy)
		})
	}
	t.Run("a single node is not held to it", func(t *testing.T) {
		pinned(t, old)
		r := newRig(t, newRelease("v0.6.11")).withFirecracker(&old)
		if err := os.Chmod(filepath.Dir(r.paths.Firecracker), 0o777); err != nil {
			t.Fatal(err)
		}
		if _, err := r.u.Run(context.Background(), r.withFC(r.from(newRelease("v0.6.12")), next)); err != nil {
			t.Fatalf("%v\n%s", err, r.out)
		}
	})
}

// A rollback after the upgrade, and a revert of an upgrade whose sandboxd
// never comes up, both put the Firecracker files back.
func TestFirecrackerRollbackRestoresThem(t *testing.T) {
	old, next := newFCSet("v1.15.1"), newFCSet("v1.18.0")
	t.Run("rollback", func(t *testing.T) {
		pinned(t, old)
		r := newRig(t, newRelease("v0.6.11")).withFirecracker(&old)
		if _, err := r.u.Run(context.Background(), r.withFC(r.from(newRelease("v0.6.12")), next)); err != nil {
			t.Fatalf("%v\n%s", err, r.out)
		}
		st, err := r.u.Run(context.Background(), Request{Version: "v0.6.11", Rollback: true})
		if err != nil || st.Result != ResultUpgraded || !st.Rollback {
			t.Fatalf("%+v, %v\n%s", st, err, r.out)
		}
		r.assertFC(old.byRole())
		r.assertInstalled(newRelease("v0.6.11"), newRelease("v0.6.11").caddy)
		for _, role := range fcRoles {
			r.assertPrev(r.u.rolePath(role), next.byRole()[role])
		}
	})
	t.Run("revert on a failed health check", func(t *testing.T) {
		pinned(t, old)
		r := newRig(t, newRelease("v0.6.11")).withFirecracker(&old)
		bad := newRelease("v0.6.12")
		bad.sandboxd = fakeBinary("v0.6.12", true, "UNHEALTHY")
		st, err := r.u.Run(context.Background(), r.withFC(r.from(bad), next))
		if err == nil || st.Result != ResultFailed {
			t.Fatalf("%+v, %v\n%s", st, err, r.out)
		}
		r.assertFC(old.byRole())
		for _, role := range fcRoles {
			if got := modeOf(t, r.u.rolePath(role)).Perm(); got != defaultMode(role) {
				t.Errorf("%s put back at mode %o", role, got)
			}
		}
	})
	t.Run("a rollback is refused when the upgrade installed a file the node lacked", func(t *testing.T) {
		pinned(t, old)
		r := newRig(t, newRelease("v0.6.11")).withFirecracker(nil)
		if _, err := r.u.Run(context.Background(), r.withFC(r.from(newRelease("v0.6.12")), next)); err != nil {
			t.Fatalf("%v\n%s", err, r.out)
		}
		_, err := r.u.Run(context.Background(), Request{Version: "v0.6.11", Rollback: true})
		if err == nil || !strings.Contains(err.Error(), "where there was none") {
			t.Fatalf("%v", err)
		}
	})
}

// The pins the upgrader treats as AerolVM's are install.sh's and
// versions.env's, so a file one of them installed is never taken for the
// operator's own, and a pin bump cannot miss this list.
func TestFirecrackerPinsMatchInstallShAndVersionsEnv(t *testing.T) {
	installSh, err := os.ReadFile(filepath.Join("..", "..", "scripts", "install.sh"))
	if err != nil {
		t.Fatal(err)
	}
	versionsEnv, err := os.ReadFile(filepath.Join("..", "..", "packaging", "images", "versions.env"))
	if err != nil {
		t.Fatal(err)
	}
	shVar := func(name string) string {
		t.Helper()
		m := regexp.MustCompile(`(?m)^` + name + `="([^"]*)"$`).FindSubmatch(installSh)
		if m == nil {
			t.Fatalf("install.sh sets no %s", name)
		}
		return string(m[1])
	}
	envVar := func(name string) string {
		t.Helper()
		m := regexp.MustCompile(`(?m)^` + name + `=(\S*)$`).FindSubmatch(versionsEnv)
		if m == nil {
			t.Fatalf("versions.env sets no %s", name)
		}
		return string(m[1])
	}
	pins := FirecrackerPins()
	if len(pins) != 2 {
		t.Fatalf("%d pins, want amd64 and arm64", len(pins))
	}
	for _, p := range pins {
		sh := map[string]string{"amd64": "X86_64", "arm64": "AARCH64"}[p.Arch]
		env := strings.ToUpper(p.Arch)
		if sh == "" || strings.ToUpper(p.UpstreamArch) != sh {
			t.Fatalf("pin for %q/%q", p.Arch, p.UpstreamArch)
		}
		want := FirecrackerPin{
			Arch: p.Arch, UpstreamArch: p.UpstreamArch,
			Version:            shVar("FIRECRACKER_VERSION"),
			TarballSHA256:      shVar("FIRECRACKER_SHA256_" + sh),
			FirecrackerSHA256:  shVar("FIRECRACKER_BIN_SHA256_" + sh),
			JailerSHA256:       shVar("JAILER_BIN_SHA256_" + sh),
			KernelCIVersion:    shVar("FIRECRACKER_KERNEL_CI_VERSION"),
			KernelVersion:      shVar("FIRECRACKER_KERNEL_VERSION"),
			KernelSHA256:       shVar("FIRECRACKER_KERNEL_SHA256_" + sh),
			KernelConfigSHA256: shVar("FIRECRACKER_KERNEL_CONFIG_SHA256_" + sh),
		}
		if p != want {
			t.Errorf("pin %s =\n%+v\ninstall.sh has\n%+v", p.Arch, p, want)
		}
		for got, name := range map[string]string{
			p.Version: "FIRECRACKER_VERSION", p.TarballSHA256: "FIRECRACKER_SHA256_" + env,
			p.KernelCIVersion: "FIRECRACKER_KERNEL_CI_VERSION", p.KernelVersion: "FIRECRACKER_KERNEL_VERSION",
			p.KernelSHA256: "FIRECRACKER_KERNEL_SHA256_" + env, p.KernelConfigSHA256: "FIRECRACKER_KERNEL_CONFIG_SHA256_" + env,
		} {
			if v := envVar(name); v != got {
				t.Errorf("pin %s: %s is %q in versions.env, %q here", p.Arch, name, v, got)
			}
		}
		for _, role := range fcRoles {
			if !isKnownPin(role, p.knownSHA256(role)) {
				t.Errorf("pin %s: its %s is not known", p.Arch, role)
			}
		}
	}
	// FirecrackerPins is a copy: no caller changes what the upgrader trusts.
	pins[0].FirecrackerSHA256 = strings.Repeat("0", 64)
	if isKnownPin(roleFirecracker, strings.Repeat("0", 64)) {
		t.Fatal("a caller changed the pin list")
	}
	if isKnownPin(roleFirecracker, "") || isKnownPin(roleRelease, firecrackerPins[0].FirecrackerSHA256) {
		t.Fatal("no file, or another role's file, matched a pin")
	}
}

// The release asset pattern takes the four new names, with the tag prefix
// release.yml adds and without the platform suffix; a name for another CPU
// type is dropped as the others are, and a .config on anything but the
// kernel is no release file.
func TestFirecrackerAssetNames(t *testing.T) {
	for _, tc := range []struct {
		asset, role string
		usage       bool // a usage error
		otherCPU    bool // another CPU type's file
	}{
		{asset: "firecracker_linux_amd64", role: roleFirecracker},
		{asset: "jailer_linux_amd64", role: roleJailer},
		{asset: "firecracker-kernel_linux_amd64", role: roleKernel},
		{asset: "firecracker-kernel_linux_amd64.config", role: roleKernelConfig},
		{asset: "v0.7.9_firecracker_linux_amd64", role: roleFirecracker},
		{asset: "v0.7.9_firecracker-kernel_linux_amd64.config", role: roleKernelConfig},
		{asset: "firecracker", role: roleFirecracker},
		{asset: "jailer", role: roleJailer},
		{asset: "firecracker-kernel", role: roleKernel},
		{asset: "firecracker-kernel.config", role: roleKernelConfig},
		{asset: "firecracker_linux_arm64", otherCPU: true},
		{asset: "firecracker-kernel_linux_arm64.config", otherCPU: true},
		{asset: "jailer_darwin_amd64", otherCPU: true},
		{asset: "firecracker_linux_amd64.config", usage: true},
		{asset: "jailer.config", usage: true},
		{asset: "firecracker-kernel_linux_amd64.cfg", usage: true},
		{asset: "firecracker-kernel_linux", usage: true},
		{asset: "../firecracker", usage: true},
		{asset: "firecracker-nitro_linux_amd64", usage: true},
	} {
		role, err := roleOf(tc.asset, "linux", "amd64")
		switch {
		case tc.usage:
			if !errors.Is(err, ErrUsage) {
				t.Errorf("%s: %q, %v; want a usage error", tc.asset, role, err)
			}
		case tc.otherCPU:
			if err == nil || errors.Is(err, ErrUsage) || !strings.Contains(err.Error(), "this node is linux_amd64") {
				t.Errorf("%s: %q, %v; want another CPU type's file", tc.asset, role, err)
			}
		default:
			if err != nil || role != tc.role {
				t.Errorf("%s: %q, %v; want %s", tc.asset, role, err, tc.role)
			}
		}
	}
	for _, arch := range []string{"amd64", "arm64"} {
		for role, name := range FirecrackerAssets(arch) {
			if got, err := roleOf(name, "linux", arch); err != nil || got != role {
				t.Errorf("%s: %q, %v; want %s", name, got, err, role)
			}
		}
	}
	// The node's own route drops another CPU type's Firecracker files, as
	// it drops its sandboxd.
	l := &Local{GOOS: "linux", GOARCH: "amd64"}
	req, err := l.request(upgradewire.NodeUpgradeRequest{Version: "v0.6.12", Files: map[string]string{
		"sandboxd_linux_amd64": strings.Repeat("a", 64), "toolboxd_linux_amd64": strings.Repeat("b", 64),
		"firecracker_linux_amd64": strings.Repeat("c", 64), "jailer_linux_amd64": strings.Repeat("d", 64),
		"firecracker_linux_arm64": strings.Repeat("e", 64), "jailer_linux_arm64": strings.Repeat("f", 64),
	}})
	if err != nil {
		t.Fatal(err)
	}
	if _, ok := req.SHA256["firecracker_linux_arm64"]; ok || req.SHA256["firecracker_linux_amd64"] == "" || len(req.SHA256) != 4 {
		t.Fatalf("kept %v", req.SHA256)
	}
}

// ResolvePaths finds the Firecracker files where sandboxd runs them from,
// only on a node that runs Firecracker on KVM.
func TestResolvePathsFirecracker(t *testing.T) {
	for _, tc := range []struct {
		name, env               string
		firecracker, jailer, fk string
	}{
		{"off", "", "", "", ""},
		{"not a switch word", "SB_ENABLE_FIRECRACKER=maybe\n", "", "", ""},
		{"on, the daemon's defaults", "SB_ENABLE_FIRECRACKER=true\n", defaultFirecracker, defaultJailer, defaultKernel},
		{"on, KVM named", "SB_ENABLE_FIRECRACKER=1\nSB_FIRECRACKER_BACKEND=KVM\n", defaultFirecracker, defaultJailer, defaultKernel},
		{"on, Nitro", "SB_ENABLE_FIRECRACKER=true\nSB_FIRECRACKER_BACKEND=nitro\n", "", "", ""},
		{"split's paths", "SB_ENABLE_FIRECRACKER=true\nSB_PRIVILEGE_MODE=split\nSB_FIRECRACKER_BINARY=/usr/local/bin/firecracker\nSB_JAILER_BINARY=/usr/local/bin/jailer\nSB_FIRECRACKER_KERNEL=/usr/local/lib/aerolvm-firecracker/vmlinux\n",
			"/usr/local/bin/firecracker", "/usr/local/bin/jailer", "/usr/local/lib/aerolvm-firecracker/vmlinux"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			env := filepath.Join(t.TempDir(), "sandboxd.env")
			writeFile(t, env, []byte(tc.env))
			p, err := ResolvePaths(env, func(string) string { return "" }, nil)
			if err != nil {
				t.Fatal(err)
			}
			if p.Firecracker != tc.firecracker || p.Jailer != tc.jailer || p.Kernel != tc.fk {
				t.Fatalf("%q %q %q", p.Firecracker, p.Jailer, p.Kernel)
			}
			u := &Upgrader{Paths: p}
			if want := map[bool]string{true: tc.fk + ".config", false: ""}[tc.fk != ""]; u.rolePath(roleKernelConfig) != want {
				t.Fatalf("kernel config at %q, want %q", u.rolePath(roleKernelConfig), want)
			}
		})
	}
}

// Boot recovery settles a record only at this node's own paths: one that
// names another path for a Firecracker file, or names one on a node that
// no longer runs Firecracker, is refused.
func TestCheckRecordPathsFirecracker(t *testing.T) {
	r := newRig(t, newRelease("v0.6.11")).withFirecracker(nil)
	for _, tc := range []struct {
		f    FileState
		want bool // refused
	}{
		{FileState{Role: roleFirecracker, Path: r.paths.Firecracker}, false},
		{FileState{Role: roleKernelConfig, Path: r.paths.Kernel + ".config"}, false},
		{FileState{Role: roleJailer, Path: "/usr/sbin/jailer"}, true},
		{FileState{Role: roleKernel, Path: r.paths.Kernel + ".config"}, true},
	} {
		err := r.u.checkRecordPaths(&State{Files: []FileState{tc.f}})
		if (err != nil) != tc.want {
			t.Errorf("%+v: %v", tc.f, err)
		}
	}
	r.u.Paths.Kernel = ""
	if err := r.u.checkRecordPaths(&State{Files: []FileState{{Role: roleKernelConfig, Path: r.paths.Kernel + ".config"}}}); err == nil {
		t.Fatal("a kernel config was settled on a node with no kernel")
	}
}

// swapIn and putBack never write through anything but a plain file at a
// Firecracker path, and never carry a set-id bit over.
func TestFirecrackerSwapAttrs(t *testing.T) {
	dir := t.TempDir()
	staged := filepath.Join(dir, "staged")
	writeFile(t, staged, []byte("new"))
	folder := filepath.Join(dir, "a-folder")
	if err := os.Mkdir(folder, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := swapIn(staged, folder, roleFirecracker); err == nil || !strings.Contains(err.Error(), "not a plain file") {
		t.Fatalf("swapped over a folder: %v", err)
	}
	if _, err := attrsOf(filepath.Join(staged, "x"), roleKernel); err == nil {
		t.Fatal("read the owner of a path under a file")
	}
	setid := filepath.Join(dir, "setid")
	writeMode(t, setid, []byte("old"), 0o755)
	if err := os.Chmod(setid, 0o755|os.ModeSetgid); err != nil {
		t.Fatal(err)
	}
	if err := swapIn(staged, setid, roleJailer); err != nil {
		t.Fatal(err)
	}
	if got := modeOf(t, setid); got != 0o755 {
		t.Fatalf("mode %v, want 0755 and no set-id bit", got)
	}
	// A file others could write is replaced by one they cannot.
	open := filepath.Join(dir, "open")
	writeMode(t, open, []byte("old"), 0o777)
	if err := swapIn(staged, open, roleFirecracker); err != nil {
		t.Fatal(err)
	}
	if got := modeOf(t, open); got != 0o755 {
		t.Fatalf("mode %v, want 0755: no write for group or others", got)
	}
	// Other roles are 0755 and the upgrader's, as before.
	other := filepath.Join(dir, "toolboxd")
	writeMode(t, other, []byte("old"), 0o700)
	if err := swapIn(staged, other, roleToolboxd); err != nil {
		t.Fatal(err)
	}
	if got := modeOf(t, other); got != 0o755 {
		t.Fatalf("toolboxd mode %v", got)
	}
	if err := putBack(filepath.Join(dir, "missing"), sum([]byte("old")), roleKernel); err == nil {
		t.Fatal("put back a file with no .prev")
	}
	writeFile(t, filepath.Join(dir, "k.prev"), []byte("old"))
	if err := os.Mkdir(filepath.Join(dir, "k.new"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := putBack(filepath.Join(dir, "k"), sum([]byte("old")), roleKernel); err == nil {
		t.Fatal("put back through a folder in the way")
	}
	for _, role := range fcRoles {
		if !isFirecrackerRole(role) || pairOf(pairOf(role)) != role {
			t.Errorf("%s: pair %q", role, pairOf(role))
		}
	}
	if isFirecrackerRole(roleSandboxd) || pairOf(roleSandboxd) != "" || (FirecrackerPin{}).knownSHA256(roleSandboxd) != "" {
		t.Fatal("sandboxd is a Firecracker file")
	}
	if !reflect.DeepEqual(FirecrackerPins(), firecrackerPins) {
		t.Fatal("FirecrackerPins is not the pin list")
	}
}
