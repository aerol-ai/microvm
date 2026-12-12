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
	// A rollback given files (--sha256) installs them through the normal
	// path, so it meets the whole replace rule: the node's own kernel is
	// kept, with its config, and only the other pair goes back.
	t.Run("a rollback given files keeps the node's own kernel", func(t *testing.T) {
		pinned(t, old, next)
		r := newRig(t, newRelease("v0.6.12")).withFirecracker(&next)
		own := []byte("a kernel this node built itself\n")
		writeMode(t, r.paths.Kernel, own, 0o644)
		req := r.withFC(r.from(newRelease("v0.6.11")), old)
		req.Rollback = true
		st, err := r.u.Run(context.Background(), req)
		if err != nil || st.Result != ResultUpgraded || !st.Rollback {
			t.Fatalf("%+v, %v\n%s", st, err, r.out)
		}
		r.assertFC(map[string][]byte{roleFirecracker: old.firecracker, roleJailer: old.jailer, roleKernel: own, roleKernelConfig: next.config})
		if k := st.file(roleKernel); k == nil || !strings.Contains(k.Kept, "no AerolVM release's") {
			t.Fatalf("kernel = %+v", k)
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

// clusterRollbackRig is a node release B (v0.6.12) upgraded from release
// A (v0.6.11): the firecracker/jailer pair went from old to next, and
// installed (nil: old) was the node's set before. Release B's upgrader
// pins both sets.
func clusterRollbackRig(t *testing.T, old, next fcSet, installed *fcSet) *rig {
	t.Helper()
	pinned(t, old, next)
	if installed == nil {
		installed = &old
	}
	r := newRig(t, newRelease("v0.6.11")).withFirecracker(installed)
	if st, err := r.u.Run(context.Background(), r.withFC(r.from(newRelease("v0.6.12")), next)); err != nil || st.Result != ResultUpgraded {
		t.Fatalf("upgrade: %+v, %v\n%s", st, err, r.out)
	}
	return r
}

// clusterRollback is the rollback a leader sends when no node of the CPU
// type reported the firecracker/jailer pair at staging (a split node's
// jailer, which sandboxd can't read: InstalledFiles), and the leader did
// not fill it (one still on release A: FirecrackerRollbackFill): release
// A's files and kernel pair, no firecracker or jailer.
func (r *rig) clusterRollback(old fcSet) (*State, error) {
	r.t.Helper()
	rb := r.withFC(r.from(newRelease("v0.6.11")), old, roleKernel, roleKernelConfig)
	rb.Rollback = true
	return r.u.Run(context.Background(), rb)
}

// Release B's side of plan §7, B1, gap 2: a rollback that leaves out the
// firecracker/jailer pair still ends on release A's pair, from the *.prev
// files the upgrade kept, so release A's replace rule, which has no pin
// for B's pair, never meets it. Every rollback the leader sends runs on
// the node's own upgrader, which is release B's on every node B's pair
// reached, so this holds whichever node led (putBackFirecrackerPairs).
func TestClusterRollbackPutsBackThePairItLeavesOut(t *testing.T) {
	old, next := newFCSet("v1.15.1"), newFCSet("v1.18.0")
	t.Run("the pair goes back from its *.prev files", func(t *testing.T) {
		r := clusterRollbackRig(t, old, next, nil)
		st, err := r.clusterRollback(old)
		if err != nil || st.Result != ResultUpgraded || !st.Rollback {
			t.Fatalf("cluster rollback: %+v, %v\n%s", st, err, r.out)
		}
		r.assertFC(old.byRole())
		r.assertPrev(r.paths.Firecracker, next.firecracker)
		r.assertPrev(r.paths.Jailer, next.jailer)
		for _, role := range []string{roleFirecracker, roleJailer} {
			if f := st.file(role); f == nil || !f.Swapped || f.SHA256 != sum(old.byRole()[role]) {
				t.Fatalf("%s = %+v; want it recorded as put back", role, f)
			}
		}
		if !strings.Contains(r.out.String(), "the rollback names neither") {
			t.Fatalf("no log line:\n%s", r.out)
		}
	})
	// The plan's "a B to A rollback of a node with that gap ends on A's
	// pair": release A pins only old, and its upgrader, given A's every
	// file, finds them all its own and installed.
	t.Run("the node then holds release A's own pins", func(t *testing.T) {
		r := clusterRollbackRig(t, old, next, nil)
		if _, err := r.clusterRollback(old); err != nil {
			t.Fatalf("%v\n%s", err, r.out)
		}
		pinned(t, old)
		orig := firecrackerPins
		t.Cleanup(func() { firecrackerPins = orig })
		firecrackerPins = nil
		req := r.withFC(r.from(newRelease("v0.6.11")), old)
		req.Rollback = true
		st, err := r.u.Run(context.Background(), req)
		if err != nil || st.Result != ResultNoop || len(st.KeptFiles()) != 0 {
			t.Fatalf("%+v, %v\n%s", st, err, r.out)
		}
	})
	t.Run("an operator's own pair stays", func(t *testing.T) {
		own := old
		own.firecracker, own.jailer = []byte("my firecracker\n"), []byte("my jailer\n")
		r := clusterRollbackRig(t, old, next, &own)
		r.assertFC(map[string][]byte{roleFirecracker: own.firecracker, roleJailer: own.jailer, roleKernel: next.kernel})
		if _, err := r.clusterRollback(old); err != nil {
			t.Fatalf("%v\n%s", err, r.out)
		}
		r.assertFC(map[string][]byte{roleFirecracker: own.firecracker, roleJailer: own.jailer, roleKernel: old.kernel, roleKernelConfig: old.config})
		// The same when the leader filled the pair (FirecrackerRollbackFill):
		// the replace rule keeps the operator's own.
		r2 := clusterRollbackRig(t, old, next, &own)
		rb := r2.withFC(r2.from(newRelease("v0.6.11")), old)
		rb.Rollback = true
		st, err := r2.u.Run(context.Background(), rb)
		if err != nil {
			t.Fatalf("%v\n%s", err, r2.out)
		}
		r2.assertFC(map[string][]byte{roleFirecracker: own.firecracker, roleJailer: own.jailer, roleKernel: old.kernel})
		if j := st.file(roleJailer); j == nil || j.Kept == "" {
			t.Fatalf("jailer = %+v; want it kept as the operator's own", j)
		}
	})
	t.Run("a pair the upgrade left alone stays", func(t *testing.T) {
		// The release rolled back to has this pair too (a later release
		// with the same pins): the upgrade did not swap it, so the
		// rollback has nothing of it to undo.
		same := next
		same.kernel, same.config = old.kernel, old.config
		r := clusterRollbackRig(t, old, next, &same)
		if _, err := r.clusterRollback(old); err != nil {
			t.Fatalf("%v\n%s", err, r.out)
		}
		r.assertFC(map[string][]byte{roleFirecracker: next.firecracker, roleJailer: next.jailer, roleKernel: old.kernel})
	})
	t.Run("a later op that changed other files does not hide it", func(t *testing.T) {
		// A re-run of release B's install.sh that swapped only Caddy.
		r := clusterRollbackRig(t, old, next, nil)
		rerun := newRelease("v0.6.12")
		rerun.caddy = []byte("caddy for v0.6.12, rebuilt\n")
		if st, err := r.u.Run(context.Background(), r.from(rerun)); err != nil || st.Result != ResultUpgraded {
			t.Fatalf("re-run: %+v, %v\n%s", st, err, r.out)
		}
		if _, err := r.clusterRollback(old); err != nil {
			t.Fatalf("%v\n%s", err, r.out)
		}
		r.assertFC(old.byRole())
	})
	t.Run("a rollback already done is not undone", func(t *testing.T) {
		r := clusterRollbackRig(t, old, next, nil)
		if _, err := r.clusterRollback(old); err != nil {
			t.Fatalf("%v\n%s", err, r.out)
		}
		st, err := r.clusterRollback(old)
		if err != nil || st.Result != ResultNoop {
			t.Fatalf("again: %+v, %v\n%s", st, err, r.out)
		}
		r.assertFC(old.byRole())
	})
	t.Run("a rollback that names the pair takes it as named", func(t *testing.T) {
		// The leader filled it (FirecrackerRollbackFill): nothing is added.
		r := clusterRollbackRig(t, old, next, nil)
		rb := r.withFC(r.from(newRelease("v0.6.11")), old)
		rb.Rollback = true
		st, err := r.u.Run(context.Background(), rb)
		if err != nil || st.Result != ResultUpgraded || strings.Contains(r.out.String(), "the rollback names neither") {
			t.Fatalf("%+v, %v\n%s", st, err, r.out)
		}
		r.assertFC(old.byRole())
	})
}

// The limit that remains, pinned down so a change to it is seen: when the
// *.prev pair is no longer the one the upgrade replaced, a rollback that
// leaves the pair out leaves it on the new files, and no `sandboxd upgrade
// node` command puts it back after that. Back on release A, whose replace
// rule has no pin for B's pair, it is the operator's own even under
// --rollback with every file named. The operator reinstalls it by hand:
// release A's install.sh, re-run, replaces a pair that is not its pin.
func TestNoUpgradeCommandPutsBackAPairAClusterRollbackLeft(t *testing.T) {
	old, next := newFCSet("v1.15.1"), newFCSet("v1.18.0")
	setup := func(t *testing.T) *rig {
		t.Helper()
		r := clusterRollbackRig(t, old, next, nil)
		writeFile(t, r.paths.Jailer+".prev", []byte("not the jailer it replaced\n"))
		if st, err := r.clusterRollback(old); err != nil || st.Result != ResultUpgraded {
			t.Fatalf("cluster rollback: %+v, %v\n%s", st, err, r.out)
		}
		r.assertFC(map[string][]byte{roleFirecracker: next.firecracker, roleJailer: next.jailer, roleKernel: old.kernel, roleKernelConfig: old.config})
		if !strings.Contains(r.out.String(), "is no longer the file op") {
			t.Fatalf("no log line:\n%s", r.out)
		}
		return r
	}
	t.Run("a --rollback with no files finds the cluster rollback and does nothing", func(t *testing.T) {
		r := setup(t)
		st, err := r.u.Run(context.Background(), Request{Version: "v0.6.11", Rollback: true})
		if err != nil || st.Result != ResultNoop {
			t.Fatalf("%+v, %v\n%s", st, err, r.out)
		}
		r.assertFC(map[string][]byte{roleFirecracker: next.firecracker, roleJailer: next.jailer})
	})
	t.Run("a --rollback that names only the pair is refused", func(t *testing.T) {
		r := setup(t)
		req := r.withFC(Request{Version: "v0.6.11", Rollback: true, From: filepath.Join(r.dir, "pair"), SHA256: map[string]string{}}, old, roleFirecracker, roleJailer)
		if _, err := r.u.Run(context.Background(), req); err == nil || !strings.Contains(err.Error(), "names no sandboxd file") {
			t.Fatalf("%v", err)
		}
		r.assertFC(map[string][]byte{roleFirecracker: next.firecracker, roleJailer: next.jailer})
	})
	// The node is back on a release that may not know the new pair's pin
	// (Release A does not know Release B's), so the replace rule takes the
	// pair for the operator's own and keeps it.
	t.Run("a --rollback that names every file keeps a pair this build has no pin for", func(t *testing.T) {
		r := setup(t)
		pinned(t, old)
		req := r.withFC(r.from(newRelease("v0.6.11")), old)
		req.Rollback = true
		st, err := r.u.Run(context.Background(), req)
		if err != nil || st.Result != ResultNoop {
			t.Fatalf("%+v, %v\n%s", st, err, r.out)
		}
		r.assertFC(map[string][]byte{roleFirecracker: next.firecracker, roleJailer: next.jailer})
		if j := st.file(roleJailer); j == nil || j.Kept == "" {
			t.Fatalf("jailer = %+v", j)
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
			Version:            shVar("FIRECRACKER_VERSION_" + sh),
			TarballSHA256:      shVar("FIRECRACKER_SHA256_" + sh),
			FirecrackerSHA256:  shVar("FIRECRACKER_BIN_SHA256_" + sh),
			JailerSHA256:       shVar("JAILER_BIN_SHA256_" + sh),
			KernelCIVersion:    shVar("FIRECRACKER_KERNEL_CI_VERSION_" + sh),
			KernelVersion:      shVar("FIRECRACKER_KERNEL_VERSION_" + sh),
			KernelSHA256:       shVar("FIRECRACKER_KERNEL_SHA256_" + sh),
			KernelConfigSHA256: shVar("FIRECRACKER_KERNEL_CONFIG_SHA256_" + sh),
		}
		if p != want {
			t.Errorf("pin %s =\n%+v\ninstall.sh has\n%+v", p.Arch, p, want)
		}
		// A slice, not a map keyed by value: two fields with one value
		// (amd64's tarball and the Nitro one, say) must each be checked.
		for _, c := range []struct{ got, name string }{
			{p.Version, "FIRECRACKER_VERSION_" + env}, {p.TarballSHA256, "FIRECRACKER_SHA256_" + env},
			{p.KernelCIVersion, "FIRECRACKER_KERNEL_CI_VERSION_" + env}, {p.KernelVersion, "FIRECRACKER_KERNEL_VERSION_" + env},
			{p.KernelSHA256, "FIRECRACKER_KERNEL_SHA256_" + env}, {p.KernelConfigSHA256, "FIRECRACKER_KERNEL_CONFIG_SHA256_" + env},
		} {
			if v := envVar(c.name); v != c.got {
				t.Errorf("pin %s: %s is %q in versions.env, %q here", p.Arch, c.name, v, c.got)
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

// previousFirecrackerPins and install.sh's lists of the kernels an earlier
// release installed (FIRECRACKER_PREVIOUS_KERNEL_*) hold the same files,
// so install.sh and the upgrader replace the same kernels and keep the
// same ones. install.sh's download_pins keeps each previous release's
// tarball and binaries, so the mirror (scripts/mirror-sync.sh --deps)
// still serves them for a rollback.
func TestPreviousFirecrackerPinsMatchInstallSh(t *testing.T) {
	raw, err := os.ReadFile(filepath.Join("..", "..", "scripts", "install.sh"))
	if err != nil {
		t.Fatal(err)
	}
	installSh := string(raw)
	shList := func(name string) []string {
		t.Helper()
		m := regexp.MustCompile(`(?m)^` + name + `="([^"]*)"$`).FindStringSubmatch(installSh)
		if m == nil {
			t.Fatalf("install.sh sets no %s", name)
		}
		out := strings.Fields(m[1])
		slices.Sort(out)
		return out
	}
	if len(previousFirecrackerPins) == 0 {
		t.Fatal("no previous pins: v1.15.1 on amd64 is one")
	}
	for _, arch := range []struct{ goarch, sh string }{{"amd64", "X86_64"}, {"arm64", "AARCH64"}} {
		kernels, configs := []string{}, []string{}
		for _, p := range previousFirecrackerPins {
			if p.Arch != arch.goarch {
				continue
			}
			if strings.ToUpper(p.UpstreamArch) != arch.sh {
				t.Errorf("previous pin %s %s names CPU type %q", p.Arch, p.Version, p.UpstreamArch)
			}
			kernels = append(kernels, p.KernelSHA256)
			configs = append(configs, p.KernelConfigSHA256)
			for _, c := range firecrackerPins {
				if c.Arch == p.Arch && (c.Version == p.Version || c.KernelSHA256 == p.KernelSHA256) {
					t.Errorf("previous pin %s %s is this release's own", p.Arch, p.Version)
				}
			}
			rel := p.Version + "-" + p.UpstreamArch
			for _, row := range []string{
				"firecracker " + p.Version + " firecracker-" + rel + ".tgz " + p.TarballSHA256 + " ",
				"firecracker " + p.Version + " firecracker-" + rel + " " + p.FirecrackerSHA256 + " ",
				"firecracker " + p.Version + " jailer-" + rel + " " + p.JailerSHA256 + " ",
			} {
				if !strings.Contains(installSh, row) {
					t.Errorf("install.sh's download_pins has no row %q", row)
				}
			}
		}
		slices.Sort(kernels)
		slices.Sort(configs)
		if got := shList("FIRECRACKER_PREVIOUS_KERNEL_SHA256_" + arch.sh); !slices.Equal(got, kernels) {
			t.Errorf("install.sh's previous %s kernels %v, previousFirecrackerPins %v", arch.sh, got, kernels)
		}
		if got := shList("FIRECRACKER_PREVIOUS_KERNEL_CONFIG_SHA256_" + arch.sh); !slices.Equal(got, configs) {
			t.Errorf("install.sh's previous %s kernel configs %v, previousFirecrackerPins %v", arch.sh, got, configs)
		}
	}
}

// Every node installed before Release B runs Firecracker v1.15.1 and
// kernel 5.10.245 (install.sh). Those files must stay AerolVM's after a
// pin bump: the bump moves them to previousFirecrackerPins, or the first
// upgrade keeps every node's files as its own. These hashes are written
// out here, not read from the pin list, so a bump cannot drop them unseen.
func TestFirecrackerV1151StaysAKnownPin(t *testing.T) {
	for _, f := range []struct{ arch, role, sum string }{
		{"amd64", roleFirecracker, "7e8b57e88c459396d4680d83dcdd8c7f72305447cb55b11f4ac98ad70a3f7825"},
		{"amd64", roleJailer, "4830a9b1fc6cece036d8992ff12f1fe9c5247aacad77f42c7aba683c7a08622e"},
		{"amd64", roleKernel, "c453f36520d2f2792ab8e4532a814e4a647a4a41a4c94d4e9083a502800159b1"},
		{"amd64", roleKernelConfig, "bccb4a2403d902e1e184e6281270b2b755c6ad6eff1a830c5b8bc788c7b205f8"},
		{"arm64", roleFirecracker, "e9ce7466c3b0d879d7a9158f4bf710dd5e131bbc5e580e5269fec66d5b5a0f0a"},
		{"arm64", roleJailer, "7faa581395fd1994ee005efc0a9c8826b4a9f0616dd942c2486adb8a8eac13f0"},
		{"arm64", roleKernel, "f88e4f934b8d9c3f3a58a4df24c3cef4e6d94976d34a9360525c008e7e5df0a7"},
		{"arm64", roleKernelConfig, "ecd245d7a011920456813472f5182db730884a3088dbe79aad4c1e7e23401656"},
	} {
		if !isKnownPin(f.role, f.sum) {
			t.Errorf("v1.15.1's %s %s is no known pin: keep it in previousFirecrackerPins", f.arch, f.role)
		}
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
// only on a node that runs Firecracker on KVM. It reads the env files as
// systemd loads them for sandboxd: sandboxd.env, then cluster.env, which
// wins. The Terraform bootstrap and Ansible write the switch and the paths
// to cluster.env only. A value in the process's environment still wins
// over both; a rollout's child has none.
func TestResolvePathsFirecracker(t *testing.T) {
	const (
		tfPaths = "SB_FIRECRACKER_BINARY=/opt/fc/firecracker\nSB_JAILER_BINARY=/opt/fc/jailer\nSB_FIRECRACKER_KERNEL=/opt/fc/vmlinux\n"
		on      = "SB_ENABLE_FIRECRACKER=true\n"
	)
	for _, tc := range []struct {
		name, env               string
		cluster                 string // cluster.env; "" is none
		process                 map[string]string
		firecracker, jailer, fk string
	}{
		{"off", "", "", nil, "", "", ""},
		{"not a switch word", "SB_ENABLE_FIRECRACKER=maybe\n", "", nil, "", "", ""},
		{"on, the daemon's defaults", on, "", nil, defaultFirecracker, defaultJailer, defaultKernel},
		{"on, KVM named", "SB_ENABLE_FIRECRACKER=1\nSB_FIRECRACKER_BACKEND=KVM\n", "", nil, defaultFirecracker, defaultJailer, defaultKernel},
		{"on, Nitro", "SB_ENABLE_FIRECRACKER=true\nSB_FIRECRACKER_BACKEND=nitro\n", "", nil, "", "", ""},
		{"split's paths", "SB_ENABLE_FIRECRACKER=true\nSB_PRIVILEGE_MODE=split\nSB_FIRECRACKER_BINARY=/usr/local/bin/firecracker\nSB_JAILER_BINARY=/usr/local/bin/jailer\nSB_FIRECRACKER_KERNEL=/usr/local/lib/aerolvm-firecracker/vmlinux\n", "", nil,
			"/usr/local/bin/firecracker", "/usr/local/bin/jailer", "/usr/local/lib/aerolvm-firecracker/vmlinux"},
		{"the switch only in cluster.env", "SB_API_PORT=21212\n", on, nil, defaultFirecracker, defaultJailer, defaultKernel},
		{"the switch and paths only in cluster.env", "SB_API_PORT=21212\n", on + tfPaths, nil, "/opt/fc/firecracker", "/opt/fc/jailer", "/opt/fc/vmlinux"},
		{"no sandboxd.env, a cluster.env", "-", on + tfPaths, nil, "/opt/fc/firecracker", "/opt/fc/jailer", "/opt/fc/vmlinux"},
		{"the paths only in cluster.env", on, tfPaths, nil, "/opt/fc/firecracker", "/opt/fc/jailer", "/opt/fc/vmlinux"},
		{"cluster.env's paths win", "SB_ENABLE_FIRECRACKER=true\nSB_PRIVILEGE_MODE=split\nSB_FIRECRACKER_BINARY=/usr/local/bin/firecracker\nSB_JAILER_BINARY=/usr/local/bin/jailer\nSB_FIRECRACKER_KERNEL=/usr/local/lib/aerolvm-firecracker/vmlinux\n",
			"SB_FIRECRACKER_KERNEL=/opt/fc/vmlinux\n", nil, "/usr/local/bin/firecracker", "/usr/local/bin/jailer", "/opt/fc/vmlinux"},
		{"cluster.env turns it off", on + tfPaths, "SB_ENABLE_FIRECRACKER=false\n", nil, "", "", ""},
		// systemd sets an empty value, and sandboxd takes its default.
		{"a later KEY= clears the earlier path: the default kernel", on + "SB_FIRECRACKER_KERNEL=/x\n", "SB_FIRECRACKER_KERNEL=\n", nil, defaultFirecracker, defaultJailer, defaultKernel},
		{"cluster.env picks Nitro", on, "SB_FIRECRACKER_BACKEND=nitro\n", nil, "", "", ""},
		{"the process's switch wins over cluster.env", "", on + tfPaths, map[string]string{"SB_ENABLE_FIRECRACKER": "false"}, "", "", ""},
		{"the process's path wins over cluster.env", "", on + tfPaths, map[string]string{"SB_FIRECRACKER_KERNEL": "/srv/vmlinux"}, "/opt/fc/firecracker", "/opt/fc/jailer", "/srv/vmlinux"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			dir := t.TempDir()
			env := filepath.Join(dir, "sandboxd.env")
			if tc.env != "-" {
				writeFile(t, env, []byte(tc.env))
			}
			if tc.cluster != "" {
				writeFile(t, filepath.Join(dir, "cluster.env"), []byte(tc.cluster))
			}
			p, err := ResolvePaths(env, func(k string) string { return tc.process[k] }, nil)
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

// In privilege mode split the root helper starts the VMs, so the
// Firecracker switch and paths are the ones its unit hands it: sandboxd.env,
// cluster.env, rootd.env, and never local.env, which only sandboxd's
// drop-in loads. Every other setting is still sandboxd's (local.env
// included): the health URL is sandboxd's API port.
func TestResolvePathsFirecrackerOnASplitNode(t *testing.T) {
	const (
		split = "SB_PRIVILEGE_MODE=split\n"
		on    = "SB_ENABLE_FIRECRACKER=true\n"
		off   = "SB_ENABLE_FIRECRACKER=false\n"
		mine  = "SB_FIRECRACKER_BINARY=/opt/mine/firecracker\nSB_JAILER_BINARY=/opt/mine/jailer\nSB_FIRECRACKER_KERNEL=/opt/mine/vmlinux\n"
	)
	for _, tc := range []struct {
		name                        string
		sandboxd, cluster, local    string // "" is no file
		rootd                       string // "" is none
		firecracker, kernel, health string
	}{
		{"the switch only in local.env: the helper runs none", split, "", on, "", "", "", "21212"},
		{"local.env's paths are not the helper's", split + on, "", mine, "", defaultFirecracker, defaultKernel, "21212"},
		{"local.env cannot turn it off for the helper", split + on, "", off, "", defaultFirecracker, defaultKernel, "21212"},
		{"cluster.env is the helper's too", split, on + mine, "", "", "/opt/mine/firecracker", "/opt/mine/vmlinux", "21212"},
		{"rootd.env loads last for the helper", split + on, mine, "", "SB_FIRECRACKER_KERNEL=/opt/rootd/vmlinux\n", "/opt/mine/firecracker", "/opt/rootd/vmlinux", "21212"},
		{"sandboxd's other settings still come from local.env", split + on, "", "SB_API_PORT=21500\n", "", defaultFirecracker, defaultKernel, "21500"},
		{"single: local.env is sandboxd's, and sandboxd runs the VMs", "", "", on + mine, "", "/opt/mine/firecracker", "/opt/mine/vmlinux", "21212"},
		{"single: rootd.env is not sandboxd's", on, "", "", "SB_FIRECRACKER_KERNEL=/opt/rootd/vmlinux\n", defaultFirecracker, defaultKernel, "21212"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			dir := t.TempDir()
			for name, body := range map[string]string{"sandboxd.env": tc.sandboxd, "cluster.env": tc.cluster, "local.env": tc.local, "rootd.env": tc.rootd} {
				if body != "" {
					writeFile(t, filepath.Join(dir, name), []byte(body))
				}
			}
			p, err := ResolvePaths(filepath.Join(dir, "sandboxd.env"), func(string) string { return "" }, nil)
			if err != nil {
				t.Fatal(err)
			}
			if p.Firecracker != tc.firecracker || p.Kernel != tc.kernel || p.HealthURL != "http://127.0.0.1:"+tc.health+"/health" {
				t.Fatalf("firecracker %q kernel %q health %q", p.Firecracker, p.Kernel, p.HealthURL)
			}
		})
	}
	// A rootd.env it cannot read fails on a split node, as any env file
	// does, rather than guess the helper's paths.
	dir := t.TempDir()
	writeFile(t, filepath.Join(dir, "sandboxd.env"), []byte(split+on))
	if err := os.Mkdir(filepath.Join(dir, "rootd.env"), 0o755); err != nil {
		t.Fatal(err)
	}
	if _, err := ResolvePaths(filepath.Join(dir, "sandboxd.env"), func(string) string { return "" }, nil); err == nil {
		t.Fatal("read a directory as rootd.env")
	}
}

// On a split node `sandboxd upgrade recover` runs as sandboxd.service's
// ExecStartPre (install.sh's split_sandboxd_unit), so its process
// environment is sandboxd's: sandboxd.env, cluster.env and local.env. The
// upgrade that wrote the record ran with a clean one (Launch) or sudo's.
// Recovery must find the same Firecracker paths; otherwise checkRecordPaths
// refuses the upgrade's own record, and resolve leaves the files half
// swapped and marks the op failed.
func TestSplitRecoveryFindsTheUpgradesFirecrackerPaths(t *testing.T) {
	const (
		split = "SB_PRIVILEGE_MODE=split\n"
		on    = "SB_ENABLE_FIRECRACKER=true\n"
		mine  = "SB_FIRECRACKER_BINARY=/opt/mine/firecracker\nSB_JAILER_BINARY=/opt/mine/jailer\nSB_FIRECRACKER_KERNEL=/opt/mine/vmlinux\n"
	)
	for _, tc := range []struct {
		name                     string
		sandboxd, cluster, local string            // "" is no file
		shell                    map[string]string // more in recovery's environment (sudo -E, say)
		kernel                   string            // the kernel both find; "" is no Firecracker
	}{
		{"split: the paths in local.env", split + on, "", mine, nil, defaultKernel},
		{"split: the switch in local.env", split, "", on + mine, nil, ""},
		{"split: cluster.env's kernel, another in local.env", split + on, "SB_FIRECRACKER_KERNEL=/opt/cluster/vmlinux\n", mine, nil, "/opt/cluster/vmlinux"},
		{"split: a kernel only in the process environment", split + on, "", "", map[string]string{"SB_FIRECRACKER_KERNEL": "/opt/shell/vmlinux"}, defaultKernel},
		{"split: the switch only in the process environment", split, "", "", map[string]string{"SB_ENABLE_FIRECRACKER": "true"}, ""},
		{"single: local.env is sandboxd's, in both", on, "", mine, nil, "/opt/mine/vmlinux"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			dir := t.TempDir()
			// What systemd hands sandboxd.service: its files, a later one winning.
			unitEnv := map[string]string{}
			for _, f := range [][2]string{{"sandboxd.env", tc.sandboxd}, {"cluster.env", tc.cluster}, {"local.env", tc.local}} {
				if f[1] == "" {
					continue
				}
				writeFile(t, filepath.Join(dir, f[0]), []byte(f[1]))
				vals, err := ParseEnv([]byte(f[1]))
				if err != nil {
					t.Fatal(err)
				}
				for k, v := range vals {
					unitEnv[k] = v
				}
			}
			for k, v := range tc.shell {
				unitEnv[k] = v
			}
			env := filepath.Join(dir, "sandboxd.env")
			forward, err := ResolvePaths(env, func(string) string { return "" }, nil)
			if err != nil {
				t.Fatal(err)
			}
			recovery, err := ResolvePaths(env, func(k string) string { return unitEnv[k] }, nil)
			if err != nil {
				t.Fatal(err)
			}
			if forward.Firecracker != recovery.Firecracker || forward.Jailer != recovery.Jailer || forward.Kernel != recovery.Kernel {
				t.Fatalf("the upgrade found %q %q %q, recovery %q %q %q", forward.Firecracker, forward.Jailer, forward.Kernel, recovery.Firecracker, recovery.Jailer, recovery.Kernel)
			}
			if forward.Kernel != tc.kernel {
				t.Fatalf("kernel %q, want %q", forward.Kernel, tc.kernel)
			}
			// The record the upgrade writes for the four files it swapped.
			up := &Upgrader{Paths: forward}
			st := &State{}
			for _, role := range fcRoles {
				if p := up.rolePath(role); p != "" {
					st.Files = append(st.Files, FileState{Role: role, Path: p, Changed: true})
				}
			}
			if err := (&Upgrader{Paths: recovery}).checkRecordPaths(st); err != nil {
				t.Fatalf("recovery refuses the upgrade's own record: %v", err)
			}
		})
	}
}

// An upgrade, run as a rollout runs it (a clean process environment, the
// paths from ResolvePaths), carries the Firecracker files wherever systemd
// hands sandboxd the switch and paths: cluster.env, where the Terraform
// bootstrap and Ansible write them, or local.env, where the docs put
// Firecracker set up by hand. Read from sandboxd.env alone, every such
// node skipped all four ("this node runs no Firecracker on the KVM
// backend") and never got the new release's Firecracker. A later file
// wins, in systemd's order: sandboxd.env, cluster.env, local.env.
func TestUpgradeFindsFirecrackerInTheNodeEnvFiles(t *testing.T) {
	old, next := newFCSet("v1.15.1"), newFCSet("v1.18.0")
	// @ is the rig's folder; the files sit where withFirecracker puts them.
	const (
		on    = "SB_ENABLE_FIRECRACKER=true\n"
		off   = "SB_ENABLE_FIRECRACKER=false\n"
		port  = "SB_API_PORT=21212\n"
		split = "SB_PRIVILEGE_MODE=split\n"
		paths = "SB_FIRECRACKER_BINARY=@/usr-local-bin/firecracker\nSB_JAILER_BINARY=@/usr-local-bin/jailer\nSB_FIRECRACKER_KERNEL=@/usr-local-lib-aerolvm-firecracker/vmlinux\n"
		other = "SB_FIRECRACKER_BINARY=@/elsewhere/firecracker\nSB_JAILER_BINARY=@/elsewhere/jailer\nSB_FIRECRACKER_KERNEL=@/elsewhere/vmlinux\n"
	)
	for _, tc := range []struct {
		name, sandboxdEnv, clusterEnv, localEnv string // "" is no file
		swapped                                 bool
	}{
		{"the switch and paths only in cluster.env", port, on + paths, "", true},
		{"the paths only in cluster.env", on, paths, "", true},
		{"cluster.env's paths win over sandboxd.env's", on + other, paths, "", true},
		{"cluster.env turns it off", on + paths, off, "", false},
		{"no cluster.env: sandboxd.env alone, as before", on + paths, "", "", true},
		{"neither file turns it on", paths, port, "", false},
		{"the switch and paths only in local.env (set up by hand)", port, "", on + paths, true},
		{"local.env's paths win over cluster.env's", on, other, paths, true},
		{"local.env turns it off over cluster.env", port, on + paths, off, false},
		{"local.env turns it on over cluster.env", port + paths, off, on, true},
		{"local.env turns it off over sandboxd.env", on + paths, "", off, false},
		{"a local.env without Firecracker settings changes nothing", port, on + paths, port, true},
		// Split: the root helper runs the VMs and never loads local.env.
		{"split: the switch only in local.env, which the helper never sees", split + port, "", on + paths, false},
		{"split: the helper's paths from cluster.env, not local.env's", split + port, on + paths, other, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			pinned(t, old)
			r := newRig(t, newRelease("v0.6.11")).withFirecracker(&old)
			fc := map[string]string{}
			for _, role := range fcRoles {
				fc[role] = r.u.rolePath(role)
			}
			for name, body := range map[string]string{"sandboxd.env": tc.sandboxdEnv, "cluster.env": tc.clusterEnv, "local.env": tc.localEnv} {
				if body != "" {
					writeFile(t, filepath.Join(filepath.Dir(r.paths.EnvFile), name), []byte(strings.ReplaceAll(body, "@", r.dir)))
				}
			}
			p, err := ResolvePaths(r.paths.EnvFile, func(string) string { return "" }, nil)
			if err != nil {
				t.Fatal(err)
			}
			r.paths.Firecracker, r.paths.Jailer, r.paths.Kernel = p.Firecracker, p.Jailer, p.Kernel
			r.u.Paths = r.paths
			req := r.withFC(r.from(newRelease("v0.6.12")), next)
			st, err := r.u.Run(context.Background(), req)
			if err != nil || st.Result != ResultUpgraded {
				t.Fatalf("%+v, %v\n%s", st, err, r.out)
			}
			want, skipped := old, "this node runs no Firecracker on the KVM backend"
			if tc.swapped {
				want = next
				if strings.Contains(r.out.String(), skipped) {
					t.Fatalf("skipped the Firecracker files:\n%s", r.out)
				}
			} else if !strings.Contains(r.out.String(), skipped) {
				t.Fatalf("no skip logged:\n%s", r.out)
			}
			for role, data := range want.byRole() {
				if got := readFile(t, fc[role]); got != string(data) {
					t.Errorf("%s = %q, want %q", fc[role], got, data)
				}
			}
			if _, err := os.Stat(filepath.Join(r.dir, "elsewhere")); !os.IsNotExist(err) {
				t.Errorf("wrote to sandboxd.env's paths, which cluster.env overrides: %v", err)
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
	for _, bit := range []os.FileMode{os.ModeSetgid, os.ModeSetuid} {
		setid := filepath.Join(dir, "setid-"+bit.String())
		writeMode(t, setid, []byte("old"), 0o755)
		if err := os.Chmod(setid, 0o755|bit); err != nil {
			t.Fatal(err)
		}
		if modeOf(t, setid)&bit == 0 {
			t.Fatalf("this file system dropped %v", bit)
		}
		if err := swapIn(staged, setid, roleJailer); err != nil {
			t.Fatal(err)
		}
		if got := modeOf(t, setid); got != 0o755 {
			t.Fatalf("mode %v, want 0755 and no %v bit", got, bit)
		}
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
	// A folder with something in it cannot be removed, so nothing is put
	// back through it.
	writeFile(t, filepath.Join(dir, "k.new", "inside"), []byte("x"))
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

// ownPins makes s this build's own pin for amd64, as a release's
// firecrackerPins.
func ownPins(t *testing.T, s fcSet) {
	t.Helper()
	orig := firecrackerPins
	t.Cleanup(func() { firecrackerPins = orig })
	firecrackerPins = []FirecrackerPin{{Arch: "amd64", FirecrackerSHA256: sum(s.firecracker), JailerSHA256: sum(s.jailer),
		KernelSHA256: sum(s.kernel), KernelConfigSHA256: sum(s.config)}}
}

// A cluster node keeps, of the Firecracker files the leader names, only
// its own CPU type's, and only when it runs Firecracker on KVM: a node
// that runs none downloads none.
func TestFirecrackerInstallSet(t *testing.T) {
	h := strings.Repeat("a", 64)
	files := map[string]string{
		"firecracker_linux_amd64": h, "jailer_linux_amd64": h,
		"firecracker-kernel_linux_amd64": h, "firecracker-kernel_linux_amd64.config": h,
		"firecracker_linux_arm64": h, "jailer_linux_arm64": h,
	}
	fc := Paths{Firecracker: "/usr/local/bin/firecracker", Jailer: "/usr/local/bin/jailer", Kernel: "/var/lib/sandboxd/firecracker/vmlinux"}
	got := FirecrackerInstallSet(fc, "amd64", files)
	if len(got) != 4 || got["firecracker_linux_arm64"] != "" || got["firecracker-kernel_linux_amd64.config"] != h {
		t.Fatalf("amd64 node keeps %v", got)
	}
	if got := FirecrackerInstallSet(fc, "arm64", files); len(got) != 2 || got["jailer_linux_arm64"] != h {
		t.Fatalf("arm64 node keeps %v", got)
	}
	if got := FirecrackerInstallSet(fc, "riscv64", files); got != nil {
		t.Fatalf("a CPU type with none keeps %v", got)
	}
	for _, p := range []Paths{{}, {Firecracker: fc.Firecracker, Jailer: fc.Jailer}} {
		if got := FirecrackerInstallSet(p, "amd64", files); got != nil {
			t.Fatalf("a node without Firecracker on KVM (%+v) keeps %v", p, got)
		}
	}
}

// What a rollback may put back: whole pairs of this build's own pins that
// the target replaces, never a node's own build or an older pin.
func TestFirecrackerPrevFiles(t *testing.T) {
	cur, older, own := newFCSet("v1.15.1"), newFCSet("v1.14"), newFCSet("own build")
	ownPins(t, cur)
	pinned(t, older)
	installed := func(fc, jailer, kernel, config []byte) map[string]string {
		m := map[string]string{"sandboxd": "s"}
		for role, b := range map[string][]byte{roleFirecracker: fc, roleJailer: jailer, roleKernel: kernel, roleKernelConfig: config} {
			if b != nil {
				m[role] = sum(b)
			}
		}
		return m
	}
	h := strings.Repeat("b", 64)
	target := map[string]string{"sandboxd_linux_amd64": h}
	for _, name := range FirecrackerAssets("amd64") {
		target[name] = h
	}
	assets := FirecrackerAssets("amd64")
	for _, tc := range []struct {
		name      string
		installed map[string]string
		target    map[string]string
		arch      string
		want      []string
	}{
		{"all four are this build's", installed(cur.firecracker, cur.jailer, cur.kernel, cur.config), target, "amd64",
			[]string{roleFirecracker, roleJailer, roleKernel, roleKernelConfig}},
		{"an own jailer drops its firecracker too", installed(cur.firecracker, own.jailer, cur.kernel, cur.config), target, "amd64",
			[]string{roleKernel, roleKernelConfig}},
		{"an older pin is not taken", installed(older.firecracker, older.jailer, cur.kernel, cur.config), target, "amd64",
			[]string{roleKernel, roleKernelConfig}},
		{"a kernel the target leaves alone", installed(cur.firecracker, cur.jailer, cur.kernel, cur.config),
			map[string]string{assets[roleFirecracker]: h, assets[roleJailer]: h}, "amd64", []string{roleFirecracker, roleJailer}},
		{"a node that runs none", installed(nil, nil, nil, nil), target, "amd64", nil},
		{"a CPU type this build pins nothing for", installed(cur.firecracker, cur.jailer, cur.kernel, cur.config), target, "arm64", nil},
	} {
		t.Run(tc.name, func(t *testing.T) {
			got := FirecrackerPrevFiles(tc.installed, tc.arch, tc.target)
			if len(got) != len(tc.want) {
				t.Fatalf("got %v, want roles %v", got, tc.want)
			}
			for _, role := range tc.want {
				if got[assets[role]] != tc.installed[role] {
					t.Fatalf("%s = %q, want %q (got %v)", assets[role], got[assets[role]], tc.installed[role], got)
				}
			}
		})
	}
}

// Plan §7, B1, gap 1: a rollback's leader fills a pair the record lacks
// from the one earlier pin the nodes ran, and only when the target is
// this build's own pins (a leader still on the older release fills
// nothing). It never guesses between two earlier pins, and never fills a
// pair the record holds.
func TestFirecrackerRollbackFill(t *testing.T) {
	cur, prev, older := newFCSet("v1.18.0"), newFCSet("v1.15.1"), newFCSet("v1.14")
	ownPins(t, cur)
	pinned(t, prev)
	assets := FirecrackerAssets("amd64")
	files := func(s fcSet, roles ...string) map[string]string {
		out := map[string]string{"sandboxd_linux_amd64": strings.Repeat("s", 64)}
		for _, role := range roles {
			out[assets[role]] = sum(s.byRole()[role])
		}
		return out
	}
	all := []string{roleFirecracker, roleJailer, roleKernel, roleKernelConfig}
	kernelPair := []string{roleKernel, roleKernelConfig}
	fcPair := []string{roleFirecracker, roleJailer}
	for _, tc := range []struct {
		name         string
		target, prev map[string]string
		arch         string
		older        bool // a second earlier pin that fits as well
		want         []string
	}{
		{"no node reported the jailer: the pair comes from the earlier pin", files(cur, all...), files(prev, kernelPair...), "amd64", false, fcPair},
		{"no node reported either pair", files(cur, all...), files(prev), "amd64", false, all},
		{"the record holds both pairs", files(cur, all...), files(prev, all...), "amd64", false, nil},
		{"a target that is not this build's (a leader still on the older release)", files(prev, all...), files(prev, kernelPair...), "amd64", false, nil},
		{"the record's kernel pair is no earlier pin", files(cur, all...), files(older, kernelPair...), "amd64", false, nil},
		{"two earlier pins fit: no guess", files(cur, all...), files(prev), "amd64", true, nil},
		{"two earlier pins, the record's kernel pair picks one", files(cur, all...), files(prev, kernelPair...), "amd64", true, fcPair},
		{"a CPU type with no earlier pin", files(cur, all...), files(prev), "arm64", false, nil},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if tc.older {
				pinned(t, older, prev)
			}
			got := FirecrackerRollbackFill(tc.arch, tc.target, tc.prev)
			if len(got) != len(tc.want) {
				t.Fatalf("got %v, want roles %v", got, tc.want)
			}
			for _, role := range tc.want {
				if want := sum(prev.byRole()[role]); got[assets[role]] != want {
					t.Fatalf("%s = %q, want the earlier pin's %q (got %v)", assets[role], got[assets[role]], want, got)
				}
			}
		})
	}
}

// With this release's own pins, a rollback whose record lacks every
// Firecracker file fills release A's amd64 set, and nothing for arm64,
// whose pins did not move (D8).
func TestFirecrackerRollbackFillWithThisReleasesPins(t *testing.T) {
	if len(previousFirecrackerPins) != 1 {
		t.Fatalf("%d earlier pins; this test expects release A's amd64 one", len(previousFirecrackerPins))
	}
	for _, pin := range FirecrackerPins() {
		got := FirecrackerRollbackFill(pin.Arch, pin.Files(), nil)
		if pin.Arch != "amd64" {
			if got != nil {
				t.Fatalf("%s: filled %v with no earlier pin", pin.Arch, got)
			}
			continue
		}
		if want := previousFirecrackerPins[0].Files(); !reflect.DeepEqual(got, want) {
			t.Fatalf("amd64 fill = %v, want release A's %v", got, want)
		}
	}
}

// Staging sizes the Firecracker files from the installed ones, reports
// them, and a rollback (or a peer) finds a node's own *.prev of them.
func TestFirecrackerStageHelpers(t *testing.T) {
	p, _, store := stageRig(t)
	dir := filepath.Dir(p.Sandboxd)
	p.Firecracker, p.Jailer, p.Kernel = filepath.Join(dir, "firecracker"), filepath.Join(dir, "jailer"), filepath.Join(dir, "vmlinux")
	set := newFCSet("installed")
	for role, b := range set.byRole() {
		writeFile(t, p.rolePath(role), b)
	}
	for asset, want := range map[string]string{
		"firecracker_linux_amd64": p.Firecracker, "jailer_linux_arm64": p.Jailer,
		"firecracker-kernel_linux_amd64": p.Kernel, "firecracker-kernel_linux_amd64.config": p.Kernel + ".config",
		"firecracker_linux_amd64.config": "",
	} {
		if got := installedPath(p, asset); got != want {
			t.Errorf("installedPath(%s) = %q, want %q", asset, got, want)
		}
	}
	if n := stagedSizeEstimate(p, "firecracker-kernel_linux_amd64"); n != uint64(len(set.kernel))+uint64(len(set.kernel))/4 {
		t.Errorf("kernel estimate = %d", n)
	}
	none := Paths{StateDir: p.StateDir}
	for asset, want := range map[string]uint64{
		"firecracker_linux_arm64": 32 << 20, "firecracker-kernel_linux_arm64": 128 << 20,
		"firecracker-kernel_linux_arm64.config": 1 << 20, "sandboxd_linux_arm64": unknownFileEstimate,
	} {
		if n := stagedSizeEstimate(none, asset); n != want {
			t.Errorf("guess for %s = %d, want %d", asset, n, want)
		}
	}
	got, err := InstalledFiles(p, true)
	if err != nil {
		t.Fatal(err)
	}
	for role, b := range set.byRole() {
		if got[role] != sum(b) {
			t.Errorf("InstalledFiles[%s] = %q", role, got[role])
		}
	}
	prev := []byte("CONFIG_VMGENID=y # previous\n")
	writeFile(t, p.Kernel+".config.prev", prev)
	if !PutLocalCopy(p, store, sum(prev)) || !store.Has(sum(prev)) {
		t.Fatal("the kernel config's *.prev was not stored")
	}
	if !PutLocalCopy(p, store, sum(set.jailer)) {
		t.Fatal("the installed jailer was not stored")
	}
}

// The node's own route takes the Firecracker files from their own field,
// under the same rules as the others; an older node ignores the field.
func TestLocalRequestFirecrackerFiles(t *testing.T) {
	h := func(c string) string { return strings.Repeat(c, 64) }
	base := map[string]string{"sandboxd_linux_amd64": h("a"), "toolboxd_linux_amd64": h("b")}
	fc := map[string]string{
		"firecracker_linux_amd64": h("c"), "jailer_linux_amd64": h("d"),
		"firecracker_linux_arm64": h("e"), "jailer_linux_arm64": h("f"),
	}
	l := &Local{GOOS: "linux", GOARCH: "amd64"}
	req, err := l.request(upgradewire.NodeUpgradeRequest{Version: "v0.6.12", Files: base, FirecrackerFiles: fc})
	if err != nil {
		t.Fatal(err)
	}
	if len(req.SHA256) != 4 || req.SHA256["jailer_linux_amd64"] != h("d") || req.SHA256["jailer_linux_arm64"] != "" {
		t.Fatalf("kept %v", req.SHA256)
	}
	for _, tc := range []struct {
		name  string
		files map[string]string
		fc    map[string]string
		want  string
	}{
		{"not a Firecracker file", base, map[string]string{"sandboxd_linux_amd64": h("a")}, "is not a Firecracker file"},
		{"half a pair", base, map[string]string{"firecracker_linux_amd64": h("c")}, "the two go together"},
		{"without the binaries", nil, fc, "come with files"},
		{"two hashes", map[string]string{"sandboxd_linux_amd64": h("a"), "toolboxd_linux_amd64": h("b"), "firecracker_linux_amd64": h("9"), "jailer_linux_amd64": h("d")},
			map[string]string{"firecracker_linux_amd64": h("c"), "jailer_linux_amd64": h("d")}, "has two hashes"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			_, err := l.request(upgradewire.NodeUpgradeRequest{Version: "v0.6.12", Files: tc.files, FirecrackerFiles: tc.fc})
			if !errors.Is(err, ErrUsage) || !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("err = %v, want a usage error with %q", err, tc.want)
			}
		})
	}
}
